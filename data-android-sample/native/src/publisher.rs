use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use data_webrtc::{
    MAX_H264_FRAME_BYTES, RTCPeerConnectionState, RtcSession, SessionConfig, VideoCodec,
    VideoDirection, VideoSource,
};
use data_webrtc_firebase::{FirebaseSignaling, RoomId};
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JClass, JString};
use jni::strings::JNIString;
use jni::sys::{JNI_FALSE, JNI_TRUE, jboolean, jint, jlong};
use jni::{EnvUnowned, jni_str};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::watch;

use crate::rtc::{Server, ice_config, runtime, trace_rtp};
use crate::video::VideoQueue;

const SEND_RECOVERY_BUDGET: Duration = Duration::from_secs(3);
static PUBLISHER: Mutex<Option<Arc<Publisher>>> = Mutex::new(None);
static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Settings {
    database_url: String,
    id_token: String,
    offerer_uid: String,
    answerer_uid: String,
    #[serde(default)]
    ice_servers: Vec<Server>,
}

struct Publisher {
    handle: jlong,
    room: RoomId,
    status: Mutex<(&'static str, String)>,
    ready: AtomicBool,
    cancel: watch::Sender<bool>,
    video: VideoQueue,
}

impl Publisher {
    fn status(&self, phase: &'static str, message: impl Into<String>) {
        *self.status.lock().unwrap() = (phase, message.into());
    }
}

async fn publish(
    publisher: Arc<Publisher>,
    firebase: FirebaseSignaling,
    config: SessionConfig,
    offerer: String,
    answerer: String,
    mut cancel: watch::Receiver<bool>,
) {
    let room = publisher.room;
    let mut session = None;
    let mut created = false;
    let result: Result<(), String> = tokio::select! {
        biased;
        _ = cancel.wait_for(|cancel| *cancel) => Ok(()),
        result = async {
            let peer = session.insert(RtcSession::with_config(config).await.map_err(str::to_owned)?);
            // Attempt cleanup even if the creation request is cancelled after the server commits.
            created = true;
            firebase.create_room(room, &offerer, &answerer).await.map_err(|e| e.to_string())?;
            publisher.status("waiting", "Waiting for the browser");
            firebase.negotiate_offerer(room, peer, Duration::from_secs(120)).await.map_err(|e| e.to_string())?;
            send_frames(&publisher, peer).await
        } => result,
    };
    publisher.ready.store(false, Ordering::Release);
    match result {
        Ok(()) => publisher.status("closed", "Sharing stopped"),
        Err(error) => publisher.status("failed", error),
    }
    if let Some(peer) = &mut session {
        let _ = peer.close().await;
    }
    if created {
        let _ = tokio::time::timeout(Duration::from_secs(4), firebase.delete_room(room)).await;
    }
}

async fn send_frames(publisher: &Publisher, peer: &RtcSession) -> Result<(), String> {
    let mut keyframes = peer
        .subscribe_video_keyframes(VideoSource::Camera)
        .map_err(str::to_owned)?;
    let mut connection = peer.subscribe_connection_state();
    let mut send_failure_at: Option<Instant> = None;
    publisher.ready.store(true, Ordering::Release);
    publisher.status("live", "Sharing detection video");
    loop {
        tokio::select! {
            biased;
            state = connection.changed() => {
                if state.is_err() || matches!(*connection.borrow_and_update(), RTCPeerConnectionState::Closed | RTCPeerConnectionState::Failed) {
                    return Err("The remote WebRTC connection ended".into());
                }
            }
            feedback = keyframes.changed() => {
                feedback.map_err(|_| "WebRTC keyframe feedback ended".to_owned())?;
                publisher.video.next_idr();
            }
            frame = publisher.video.receive() => {
                // A timeout can leave part of an access unit on the wire.
                // Flush dependent pictures and resume with an IDR in the same room.
                match peer.send_h264_at(VideoSource::Camera, frame.bytes, frame.pts_us).await {
                    Ok(timestamp) => {
                        send_failure_at = None;
                        trace_rtp("send", frame.pts_us, timestamp);
                    }
                    Err(error) => {
                        publisher.video.next_idr();
                        if send_failure_at.get_or_insert_with(Instant::now).elapsed() >= SEND_RECOVERY_BUDGET {
                            return Err(error.into());
                        }
                    }
                }
            }
        }
    }
}

fn start(settings: Settings) -> Result<jlong, String> {
    let Settings {
        database_url,
        id_token,
        offerer_uid,
        answerer_uid,
        ice_servers,
    } = settings;
    if [&id_token, &offerer_uid, &answerer_uid]
        .iter()
        .any(|s| s.is_empty())
    {
        return Err("Firebase token and both user IDs are required".to_owned());
    }
    let firebase = FirebaseSignaling::new(&database_url, move |_| {
        let token = id_token.clone();
        async move { Ok(token) }
    })
    .map_err(|e| e.to_string())?;
    let config = SessionConfig {
        audio: false,
        video: true,
        video_direction: VideoDirection::SendOnly,
        video_codec: VideoCodec::H264,
        screen_track: false,
        data_channel: false,
        gather_timeout: Some(Duration::from_secs(4)),
        ice: ice_config(ice_servers),
        ..Default::default()
    };
    config.validate().map_err(str::to_owned)?;
    let runtime = runtime()?;
    let mut slot = PUBLISHER.lock().unwrap();
    if slot.is_some() {
        return Err("A WebRTC publisher is already active".to_owned());
    }
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    let video = VideoQueue::new();
    let (cancel, cancelled) = watch::channel(false);
    let publisher = Arc::new(Publisher {
        handle,
        room: RoomId::new_v4(),
        status: Mutex::new(("opening", "Creating Firebase signaling room".to_owned())),
        ready: AtomicBool::new(false),
        cancel,
        video,
    });
    *slot = Some(publisher.clone());
    runtime.spawn(publish(
        publisher,
        firebase,
        config,
        offerer_uid,
        answerer_uid,
        cancelled,
    ));
    Ok(handle)
}

fn current(handle: jlong) -> Option<Arc<Publisher>> {
    PUBLISHER
        .lock()
        .unwrap()
        .as_ref()
        .filter(|publisher| publisher.handle == handle)
        .cloned()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_camera_WebRtcNative_start<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    settings: JString<'local>,
) -> jlong {
    env.with_env(|env| -> jni::errors::Result<_> {
        let settings = settings.try_to_string(env)?;
        match serde_json::from_str::<Settings>(&settings)
            .map_err(|_| "Invalid WebRTC settings".to_owned())
            .and_then(start)
        {
            Ok(handle) => Ok(handle),
            Err(error) => {
                env.throw_new(
                    jni_str!("java/lang/IllegalStateException"),
                    JNIString::from(error),
                )?;
                Ok(0)
            }
        }
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_camera_WebRtcNative_status<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
) -> JString<'local> {
    env.with_env(|env| -> jni::errors::Result<_> {
        let Some(publisher) = current(handle) else {
            return Ok(JString::null());
        };
        let status = publisher.status.lock().unwrap();
        let value =
            json!({"state": status.0, "message": status.1, "roomId": publisher.room.to_string()});
        JString::from_str(env, value.to_string())
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

struct RetainedPicture {
    data: *const u8,
    len: usize,
    owner: *mut c_void,
    release: unsafe extern "C" fn(*mut c_void),
}

// The graph hands over an independent reference to immutable bytes. Only the
// originating library releases it, and its reference count is thread-safe.
unsafe impl Send for RetainedPicture {}

impl AsRef<[u8]> for RetainedPicture {
    fn as_ref(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.data, self.len) }
    }
}

impl Drop for RetainedPicture {
    fn drop(&mut self) {
        unsafe { (self.release)(self.owner) };
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_camera_WebRtcNative_packet<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
    data: jlong,
    length: jint,
    owner: jlong,
    release: jlong,
    pts_us: jlong,
    idr: jboolean,
) -> jboolean {
    if owner == 0 || release == 0 {
        return JNI_FALSE;
    }
    // This function pointer comes from H264GraphCodec in the same process.
    let frame = RetainedPicture {
        data: data as *const u8,
        len: usize::try_from(length).unwrap_or(0),
        owner: owner as *mut c_void,
        release: unsafe {
            std::mem::transmute::<usize, unsafe extern "C" fn(*mut c_void)>(release as usize)
        },
    };
    let Some(publisher) = current(handle) else {
        return JNI_FALSE;
    };
    if !publisher.ready.load(Ordering::Acquire)
        || frame.data.is_null()
        || frame.len == 0
        || frame.len > MAX_H264_FRAME_BYTES
        || pts_us < 0
    {
        return JNI_FALSE;
    }
    if publisher
        .video
        .accept(Bytes::from_owner(frame), pts_us as u64, idr != JNI_FALSE)
    {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_camera_WebRtcNative_takeKeyframeRequest<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
) -> jboolean {
    if current(handle).is_some_and(|publisher| {
        publisher.ready.load(Ordering::Acquire) && publisher.video.take_keyframe_request()
    }) {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_camera_WebRtcNative_stop<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
) {
    let mut slot = PUBLISHER.lock().unwrap();
    if slot
        .as_ref()
        .is_some_and(|publisher| publisher.handle == handle)
        && let Some(publisher) = slot.take()
    {
        publisher.cancel.send_replace(true);
    }
}

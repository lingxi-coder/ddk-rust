use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use data_webrtc::{
    IceConfig, IceServer, RtcSession, SessionConfig, VideoCodec, VideoDirection, VideoSource,
};
use data_webrtc_firebase::{FirebaseSignaling, RoomId};
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JByteBuffer, JClass, JString};
use jni::strings::JNIString;
use jni::sys::{JNI_FALSE, JNI_TRUE, jboolean, jint, jlong};
use jni::{EnvUnowned, jni_str};
use serde::Deserialize;
use serde_json::json;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{mpsc, watch};

use crate::avc::Avc;

const QUEUE_DEPTH: usize = 3;
const MAX_PACKET_BYTES: usize = 4 * 1024 * 1024;
const FRAME_DURATION_US: i64 = 33_333;
static RUNTIME: OnceLock<std::io::Result<Runtime>> = OnceLock::new();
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Server {
    urls: Vec<String>,
    #[serde(default)]
    username: String,
    #[serde(default)]
    credential: String,
}

struct EncodedFrame {
    pts_us: i64,
    bytes: Vec<u8>,
}

struct Packetizer {
    avc: Avc,
    needs_idr: bool,
}

struct Publisher {
    handle: jlong,
    room: RoomId,
    status: Mutex<(&'static str, String)>,
    ready: AtomicBool,
    cancel: watch::Sender<bool>,
    frames: mpsc::Sender<EncodedFrame>,
    packetizer: Mutex<Packetizer>,
}

impl Publisher {
    fn status(&self, phase: &'static str, message: impl Into<String>) {
        *self.status.lock().unwrap() = (phase, message.into());
    }

    fn accept(&self, data: &[u8], pts_us: i64, config_only: bool) -> bool {
        if data.is_empty() || data.len() > MAX_PACKET_BYTES {
            return false;
        }
        let mut packetizer = self.packetizer.lock().unwrap();
        if config_only {
            packetizer.avc.config(data);
            return false;
        }
        if !self.ready.load(Ordering::Acquire) {
            return false;
        }
        let Ok(slot) = self.frames.try_reserve() else {
            packetizer.needs_idr = true;
            return true;
        };
        let needs_idr = packetizer.needs_idr;
        let Some(frame) = packetizer.avc.frame(data, needs_idr) else {
            return needs_idr;
        };
        if frame.idr {
            packetizer.needs_idr = false;
        }
        slot.send(EncodedFrame {
            pts_us,
            bytes: frame.bytes,
        });
        false
    }
}

async fn publish(
    publisher: Arc<Publisher>,
    firebase: FirebaseSignaling,
    config: SessionConfig,
    offerer: String,
    answerer: String,
    mut cancel: watch::Receiver<bool>,
    mut frames: mpsc::Receiver<EncodedFrame>,
) {
    let room = publisher.room;
    let mut session = None;
    let mut created = false;
    let result: Result<(), String> = tokio::select! {
        _ = cancel.wait_for(|cancel| *cancel) => Ok(()),
        result = async {
            let peer = session.insert(RtcSession::with_config(config).await.map_err(str::to_owned)?);
            // Attempt cleanup even if the creation request is cancelled after the server commits.
            created = true;
            firebase.create_room(room, &offerer, &answerer).await.map_err(|e| e.to_string())?;
            publisher.status("waiting", "Waiting for the browser");
            firebase.negotiate_offerer(room, peer, Duration::from_secs(120)).await.map_err(|e| e.to_string())?;
            publisher.ready.store(true, Ordering::Release);
            publisher.status("live", "Sharing detection video");
            let mut previous_pts = None;
            while let Some(frame) = frames.recv().await {
                let delta = previous_pts.map_or(FRAME_DURATION_US, |pts| frame.pts_us.saturating_sub(pts));
                previous_pts = Some(frame.pts_us);
                let duration = Duration::from_micros(delta.clamp(1, 1_000_000) as u64);
                peer.send_video(VideoSource::Camera, frame.bytes, duration).await.map_err(str::to_owned)?;
            }
            Ok(())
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
        ice: IceConfig {
            servers: ice_servers
                .into_iter()
                .map(|s| IceServer {
                    urls: s.urls,
                    username: s.username,
                    credential: s.credential,
                })
                .collect(),
            ..Default::default()
        },
        ..Default::default()
    };
    config.validate().map_err(str::to_owned)?;
    let runtime = RUNTIME
        .get_or_init(|| {
            Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("DG WebRTC")
                .enable_all()
                .build()
        })
        .as_ref()
        .map_err(|error| error.to_string())?;
    let mut slot = PUBLISHER.lock().unwrap();
    if slot.is_some() {
        return Err("A WebRTC publisher is already active".to_owned());
    }
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    let (frames, receiver) = mpsc::channel(QUEUE_DEPTH);
    let (cancel, cancelled) = watch::channel(false);
    let publisher = Arc::new(Publisher {
        handle,
        room: RoomId::new_v4(),
        status: Mutex::new(("opening", "Creating Firebase signaling room".to_owned())),
        ready: AtomicBool::new(false),
        cancel,
        frames,
        packetizer: Mutex::new(Packetizer {
            avc: Avc::default(),
            needs_idr: true,
        }),
    });
    *slot = Some(publisher.clone());
    runtime.spawn(publish(
        publisher,
        firebase,
        config,
        offerer_uid,
        answerer_uid,
        cancelled,
        receiver,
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

/// The codec owns the direct buffer until this JNI call returns.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_camera_WebRtcNative_packet<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
    buffer: JByteBuffer<'local>,
    offset: jint,
    length: jint,
    pts_us: jlong,
    config_only: jboolean,
) -> jboolean {
    env.with_env(|env| -> jni::errors::Result<_> {
        let Some(publisher) = current(handle) else {
            return Ok(JNI_FALSE);
        };
        let (Ok(offset), Ok(length)) = (usize::try_from(offset), usize::try_from(length)) else {
            return Ok(JNI_FALSE);
        };
        if length == 0
            || length > MAX_PACKET_BYTES
            || offset.saturating_add(length) > env.get_direct_buffer_capacity(&buffer)?
        {
            return Ok(JNI_FALSE);
        }
        let address = env.get_direct_buffer_address(&buffer)?;
        // A checked range in the Java buffer remains live for this call. Nothing retains the slice.
        let data = unsafe { std::slice::from_raw_parts(address.add(offset), length) };
        Ok(
            if publisher.accept(data, pts_us, config_only != JNI_FALSE) {
                JNI_TRUE
            } else {
                JNI_FALSE
            },
        )
    })
    .resolve::<ThrowRuntimeExAndDefault>()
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

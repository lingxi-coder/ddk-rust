use std::collections::VecDeque;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use data_media_codec::h264::AnnexB;
use data_webrtc::{
    H264RtpReceiver, RTCPeerConnectionState, RtcSession, SessionConfig, VideoCodec, VideoDirection,
};
use data_webrtc_firebase::{FirebaseSignaling, RoomId};
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JByteArray, JByteBuffer, JClass, JLongArray, JString};
use jni::strings::JNIString;
use jni::sys::{jint, jlong};
use jni::{EnvUnowned, jni_str};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::watch;

use crate::playout::{PlayoutClock, Presentation};
use crate::rtc::{Server, ice_config, runtime};

const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
const FRAME_QUEUE: usize = 8;
const FRAME_QUEUE_BYTES: usize = 2 * MAX_FRAME_BYTES;
const KEYFRAME_INTERVAL: Duration = Duration::from_millis(500);
static ACTIVE: Mutex<Option<Arc<Receiver>>> = Mutex::new(None);
static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Settings {
    database_url: String,
    room_id: RoomId,
    id_token: String,
    #[serde(default)]
    ice_servers: Vec<Server>,
}

struct Frame {
    bytes: Vec<u8>,
    pts_us: i64,
    width: u32,
    height: u32,
    generation: i64,
    configuration: Option<[Vec<u8>; 2]>,
    presentation: Presentation,
}

#[derive(Default)]
struct ReadQueue {
    frames: VecDeque<Frame>,
    next: Option<Frame>,
    bytes: usize,
    last_taken: Option<Instant>,
}

impl ReadQueue {
    fn clear_pending(&mut self) {
        self.frames.clear();
        // Java may still be reading this frame's configuration before copying it.
        self.bytes = self.next.as_ref().map_or(0, |frame| frame.bytes.len());
        self.last_taken = None;
    }

    fn push(&mut self, frame: Frame) {
        self.bytes += frame.bytes.len();
        self.frames.push_back(frame);
    }

    fn reserve(&mut self, now: Instant) -> Option<&Frame> {
        if self.next.is_none() {
            let head = self.frames.front()?;
            let following = self.frames.get(1).map(|frame| &frame.presentation);
            if head.presentation.ready_at(self.last_taken, following) > now {
                return None;
            }
            self.next = self.frames.pop_front();
            self.last_taken = Some(now);
        }
        self.next.as_ref()
    }
}

struct Receiver {
    handle: jlong,
    status: Mutex<(&'static str, String)>,
    cancel: watch::Sender<bool>,
    queue: Mutex<ReadQueue>,
}

impl Receiver {
    fn status(&self, phase: &'static str, message: impl Into<String>) {
        *self.status.lock().unwrap() = (phase, message.into());
    }
}

#[derive(Default)]
struct RtpClock {
    previous: Option<u32>,
    ticks: u64,
}

impl RtpClock {
    fn micros(&mut self, timestamp: u32) -> i64 {
        if let Some(previous) = self.previous {
            let elapsed = timestamp.wrapping_sub(previous) as i32;
            if elapsed > 0 {
                self.ticks += elapsed as u64;
                self.previous = Some(timestamp);
            }
        } else {
            self.previous = Some(timestamp);
        }
        (self.ticks * 1_000_000 / 90_000) as i64
    }
}

async fn receive_frames(peer: &mut RtcSession, receiver: &Receiver) -> Result<(), String> {
    let mut rtp = H264RtpReceiver::default();
    let mut annex_b = AnnexB::default();
    let mut clock = RtpClock::default();
    let mut playout = PlayoutClock::default();
    let mut connection = peer.subscribe_connection_state();
    let mut needs_idr = true;
    let mut generation = 0;
    let mut size = (0, 0);
    let mut last_request: Option<Instant> = None;

    loop {
        let packet = tokio::select! {
            result = peer.receive_video_packet() => result.map_err(str::to_owned)?,
            result = connection.changed() => {
                if result.is_err() || matches!(*connection.borrow(), RTCPeerConnectionState::Closed | RTCPeerConnectionState::Failed) {
                    return Err("The remote WebRTC connection ended".into());
                }
                continue;
            }
        };
        let Some(packet) = packet else { return Ok(()) };
        rtp.push(packet);
        while let Some(frame) = rtp.pop() {
            needs_idr |= frame.lost_packets > 0;
            let pts_us = clock.micros(frame.timestamp);
            if frame.bytes.len() > MAX_FRAME_BYTES {
                needs_idr = true;
                continue;
            }
            let Some(unit) = annex_b.access_unit(&frame.bytes, needs_idr) else {
                continue;
            };
            let mut new_size = size;
            if unit.idr {
                let Some(dimensions) = annex_b.dimensions() else {
                    needs_idr = true;
                    continue;
                };
                if !(1..=4096).contains(&dimensions.0) || !(1..=4096).contains(&dimensions.1) {
                    return Err("Remote video dimensions are outside the decoder limit".into());
                }
                new_size = dimensions;
            }
            if unit.bytes.len() > MAX_FRAME_BYTES {
                needs_idr = true;
                continue;
            }
            let mut queue = receiver.queue.lock().unwrap();
            needs_idr |= queue.frames.len() + usize::from(queue.next.is_some()) >= FRAME_QUEUE
                || queue.bytes + unit.bytes.len() > FRAME_QUEUE_BYTES;
            let discontinuity = needs_idr || new_size != size;
            if discontinuity {
                queue.clear_pending();
            }
            if needs_idr && !unit.idr {
                continue;
            }
            if discontinuity {
                generation += 1;
            }
            queue.push(Frame {
                bytes: unit.bytes,
                pts_us,
                width: new_size.0,
                height: new_size.1,
                generation,
                configuration: discontinuity.then(|| annex_b.decoder_config()).flatten(),
                presentation: playout.observe(Instant::now(), pts_us, discontinuity),
            });
            size = new_size;
            needs_idr = false;
        }
        if needs_idr
            && last_request.is_none_or(|last| last.elapsed() >= KEYFRAME_INTERVAL)
            && let Some(ssrc) = rtp.ssrc()
        {
            last_request = Some(Instant::now());
            let _ = tokio::time::timeout(
                Duration::from_millis(100),
                peer.request_video_keyframe(ssrc),
            )
            .await;
        }
    }
}

async fn receive(
    receiver: Arc<Receiver>,
    firebase: FirebaseSignaling,
    room: RoomId,
    config: SessionConfig,
    mut cancel: watch::Receiver<bool>,
) {
    let mut session = None;
    let result = tokio::select! {
        _ = cancel.wait_for(|cancel| *cancel) => Ok(()),
        result = async {
            let peer = session.insert(RtcSession::with_config(config).await.map_err(str::to_owned)?);
            peer.set_video_suppressed(false).map_err(str::to_owned)?;
            firebase.negotiate_answerer(room, peer, Duration::from_secs(120)).await.map_err(|error| error.to_string())?;
            receiver.status("connected", "Connected. Waiting for a video keyframe");
            receive_frames(peer, &receiver).await
        } => result,
    };
    match result {
        Ok(()) => receiver.status("closed", "Remote video ended"),
        Err(error) => receiver.status("failed", error),
    }
    if let Some(peer) = &mut session {
        let _ = peer.close().await;
    }
}

fn start(settings: Settings) -> Result<jlong, String> {
    let Settings {
        database_url,
        room_id,
        id_token,
        ice_servers,
    } = settings;
    if id_token.is_empty() {
        return Err("The invited Android user's Firebase ID token is required".into());
    }
    let firebase = FirebaseSignaling::new(&database_url, move |_| {
        let token = id_token.clone();
        async move { Ok(token) }
    })
    .map_err(|error| error.to_string())?;
    let config = SessionConfig {
        audio: false,
        video: true,
        data_channel: false,
        answerer: true,
        screen_track: false,
        video_codec: VideoCodec::H264,
        video_direction: VideoDirection::ReceiveOnly,
        gather_timeout: Some(Duration::from_secs(4)),
        ice: ice_config(ice_servers),
        ..Default::default()
    };
    config.validate().map_err(str::to_owned)?;
    let runtime = runtime()?;
    let mut active = ACTIVE.lock().unwrap();
    if active.is_some() {
        return Err("A WebRTC receiver is already active".into());
    }
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    let (cancel, cancelled) = watch::channel(false);
    let receiver = Arc::new(Receiver {
        handle,
        status: Mutex::new(("waiting", "Waiting for the WebRTC offer".into())),
        cancel,
        queue: Mutex::new(ReadQueue::default()),
    });
    *active = Some(receiver.clone());
    runtime.spawn(receive(receiver, firebase, room_id, config, cancelled));
    Ok(handle)
}

fn current(handle: jlong) -> Option<Arc<Receiver>> {
    ACTIVE
        .lock()
        .unwrap()
        .as_ref()
        .filter(|receiver| receiver.handle == handle)
        .cloned()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_camera_WebRtcReceiverNative_start<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    settings: JString<'local>,
) -> jlong {
    env.with_env(|env| -> jni::errors::Result<_> {
        let settings = settings.try_to_string(env)?;
        match serde_json::from_str::<Settings>(&settings)
            .map_err(|_| "Invalid WebRTC receiver settings".to_owned())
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
pub extern "system" fn Java_org_lingxi_datagraph_camera_WebRtcReceiverNative_status<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
) -> JString<'local> {
    env.with_env(|env| -> jni::errors::Result<_> {
        let Some(receiver) = current(handle) else {
            return Ok(JString::null());
        };
        let status = receiver.status.lock().unwrap();
        JString::from_str(
            env,
            json!({"state": status.0, "message": status.1}).to_string(),
        )
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_camera_WebRtcReceiverNative_peek<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
    metadata: JLongArray<'local>,
) -> jint {
    env.with_env(|env| -> jni::errors::Result<_> {
        let Some(receiver) = current(handle) else {
            return Ok(0);
        };
        let mut queue = receiver.queue.lock().unwrap();
        let Some(frame) = queue.reserve(Instant::now()) else {
            return Ok(0);
        };
        metadata.set_region(
            env,
            0,
            &[
                frame.pts_us,
                frame.width.into(),
                frame.height.into(),
                frame.generation,
            ],
        )?;
        Ok(frame.bytes.len() as jint)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

/// Transfer one compressed picture into the decoder's own input buffer.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_camera_WebRtcReceiverNative_copy<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
    buffer: JByteBuffer<'local>,
) -> jint {
    env.with_env(|env| -> jni::errors::Result<_> {
        let Some(receiver) = current(handle) else {
            return Ok(0);
        };
        let mut queue = receiver.queue.lock().unwrap();
        let Some(frame) = &queue.next else {
            return Ok(0);
        };
        if frame.bytes.len() > env.get_direct_buffer_capacity(&buffer)? {
            return Ok(-1);
        }
        let address = env.get_direct_buffer_address(&buffer)?;
        // The decoder owns this checked input range until Java queues it.
        unsafe { std::ptr::copy_nonoverlapping(frame.bytes.as_ptr(), address, frame.bytes.len()) };
        let length = frame.bytes.len() as jint;
        queue.bytes -= frame.bytes.len();
        queue.next = None;
        Ok(length)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_camera_WebRtcReceiverNative_parameterSet<
    'local,
>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
    index: jint,
) -> JByteArray<'local> {
    env.with_env(|env| -> jni::errors::Result<_> {
        let (Some(receiver), Ok(index)) = (current(handle), usize::try_from(index)) else {
            return Ok(JByteArray::null());
        };
        let queue = receiver.queue.lock().unwrap();
        let Some(data) = queue
            .next
            .as_ref()
            .and_then(|frame| frame.configuration.as_ref())
            .and_then(|sets| sets.get(index))
        else {
            return Ok(JByteArray::null());
        };
        env.byte_array_from_slice(data)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_camera_WebRtcReceiverNative_stop<'local>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
) {
    let mut active = ACTIVE.lock().unwrap();
    if active
        .as_ref()
        .is_some_and(|receiver| receiver.handle == handle)
        && let Some(receiver) = active.take()
    {
        receiver.cancel.send_replace(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reserved_picture_stays_available_when_pending_pictures_are_cleared() {
        let start = Instant::now();
        let mut clock = PlayoutClock::default();
        let mut queue = ReadQueue::default();
        for (index, length) in [4, 8].into_iter().enumerate() {
            let pts = index as i64 * 33_333;
            let arrival = start + Duration::from_micros(pts as u64);
            queue.push(Frame {
                bytes: vec![0; length],
                pts_us: pts,
                width: 640,
                height: 360,
                generation: 1,
                configuration: None,
                presentation: clock.observe(arrival, pts, false),
            });
        }
        assert!(queue.reserve(start - Duration::from_millis(1)).is_none());
        assert_eq!(queue.reserve(start).unwrap().pts_us, 0);
        queue.clear_pending();
        assert_eq!(
            queue
                .reserve(start + Duration::from_millis(100))
                .unwrap()
                .pts_us,
            0
        );
        assert_eq!(queue.bytes, 4);
        assert!(queue.frames.is_empty());
    }
}

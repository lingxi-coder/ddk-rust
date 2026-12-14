use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use data_media_codec::h264::{AnnexB, MAX_ANNEX_B_NALS, MAX_PARAMETER_BYTES};
use data_webrtc::{
    H264NalFragment, H264RtpFragments, H264RtpPayload, H264RtpReceiver, MAX_H264_FRAME_BYTES,
    RTCPeerConnectionState, RtcSession, SessionConfig, VideoCodec, VideoDirection,
};
use data_webrtc_firebase::{FirebaseSignaling, RoomId};
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JClass, JLongArray, JString};
use jni::strings::JNIString;
use jni::sys::{JNI_FALSE, jboolean, jint, jlong};
use jni::{EnvUnowned, jni_str};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{Notify, watch};

use crate::playout::{PlayoutClock, Presentation};
use crate::rtc::{Server, ice_config, runtime, trace_rtp};

// Three frames cover the playout budget at 30 FPS. The remaining slots
// absorb packets that arrived in a burst, bounded separately by encoded bytes.
const FRAME_QUEUE: usize = 8;
const FRAME_QUEUE_BYTES: usize = 2 * MAX_H264_FRAME_BYTES;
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
    bytes: FrameBytes,
    pts_us: i64,
    width: u32,
    height: u32,
    idr: bool,
    discontinuity: bool,
    presentation: Presentation,
}

enum FrameBytes {
    Contiguous(Bytes),
    Fragmented {
        picture: H264RtpFragments,
        config: Vec<u8>,
        prepend_config: bool,
        size: usize,
    },
}

impl FrameBytes {
    fn from_rtp(
        payload: H264RtpPayload,
        annex_b: &mut AnnexB,
        require_idr: bool,
    ) -> Option<(Self, bool)> {
        let picture = match payload {
            H264RtpPayload::Contiguous(bytes) => {
                let (bytes, idr) = annex_b.received_picture(bytes, require_idr)?;
                return Some((Self::Contiguous(bytes), idr));
            }
            H264RtpPayload::Fragmented(picture) => picture,
        };
        let mut idr = false;
        let mut has_slice = false;
        let mut parameter_bytes = 0;
        if picture.nals().take(MAX_ANNEX_B_NALS + 1).count() > MAX_ANNEX_B_NALS {
            return None;
        }
        for nal in picture.nals() {
            match nal[0].nal_type()? {
                7 | 8 => {
                    // Only SPS/PPS need a contiguous view for parsing. Preserve the
                    // codec's oversize rejection without copying a whole invalid NAL.
                    let mut parameter = Vec::new();
                    for part in nal.iter().flat_map(H264NalFragment::annex_b_parts) {
                        parameter_bytes += part.len();
                        let remaining = MAX_PARAMETER_BYTES + 5 - parameter.len();
                        parameter.extend_from_slice(&part[..part.len().min(remaining)]);
                    }
                    annex_b.update_parameter_sets(&parameter);
                }
                kind @ 1..=5 => {
                    has_slice = true;
                    idr |= kind == 5;
                }
                _ => {}
            }
        }
        if !has_slice || (require_idr && !idr) || !annex_b.has_decoder_config() {
            return None;
        }
        let (config, prepend_config) = if idr {
            let sets = annex_b.decoder_config()?;
            let has_in_band_config = sets.iter().all(|set| {
                picture
                    .nals()
                    .take_while(|nal| !matches!(nal[0].nal_type(), Some(1..=5)))
                    .any(|nal| {
                        nal.iter()
                            .flat_map(H264NalFragment::annex_b_parts)
                            .try_fold(set.as_slice(), |left, part| left.strip_prefix(part))
                            == Some(&[])
                    })
            });
            (sets.concat(), !has_in_band_config)
        } else {
            (Vec::new(), false)
        };
        let size = if prepend_config {
            config.len() + picture.annex_b_len() - parameter_bytes
        } else {
            picture.annex_b_len()
        };
        (size <= MAX_H264_FRAME_BYTES).then_some((
            Self::Fragmented {
                picture,
                config,
                prepend_config,
                size,
            },
            idr,
        ))
    }

    fn len(&self) -> usize {
        match self {
            Self::Contiguous(bytes) => bytes.len(),
            Self::Fragmented { size, .. } => *size,
        }
    }

    fn write_fragments(&self, mut output: &mut [u8]) -> bool {
        let Self::Fragmented {
            picture,
            config,
            prepend_config,
            size,
        } = self
        else {
            return false;
        };
        if output.len() != *size {
            return false;
        }
        let parts = picture
            .nals()
            .filter(|nal| !prepend_config || !matches!(nal[0].nal_type(), Some(7 | 8)))
            .flatten()
            .flat_map(H264NalFragment::annex_b_parts);
        let prefix = prepend_config.then_some(config.as_slice());
        for part in prefix.into_iter().chain(parts) {
            let Some((target, rest)) = output.split_at_mut_checked(part.len()) else {
                return false;
            };
            target.copy_from_slice(part);
            output = rest;
        }
        output.is_empty()
    }
}

#[derive(Default)]
struct ReadQueue {
    frames: VecDeque<Frame>,
    bytes: usize,
    last_taken: Option<Instant>,
    generation: u64,
    closed: bool,
}

impl ReadQueue {
    fn clear(&mut self) {
        self.frames.clear();
        self.bytes = 0;
        self.last_taken = None;
    }
}

struct Receiver {
    handle: jlong,
    status: Mutex<(&'static str, String)>,
    cancel: watch::Sender<bool>,
    queue: Mutex<ReadQueue>,
    available: Condvar,
    recovery: Notify,
    retain_fragments: bool,
}

impl Receiver {
    fn status(&self, phase: &'static str, message: impl Into<String>) {
        *self.status.lock().unwrap() = (phase, message.into());
    }

    fn reset_queue(&self) {
        let mut queue = self.queue.lock().unwrap();
        queue.clear();
        queue.generation += 1;
        self.recovery.notify_one();
    }

    fn complete(&self) {
        self.queue.lock().unwrap().closed = true;
        self.available.notify_all();
    }

    fn take(&self) -> Option<Frame> {
        let mut queue = self.queue.lock().unwrap();
        let status_check = Instant::now() + Duration::from_millis(250);
        loop {
            if queue.closed {
                return None;
            }
            let now = Instant::now();
            let mut wake = status_check;
            if let Some(frame) = queue.frames.front() {
                let following = queue.frames.get(1).map(|next| &next.presentation);
                let ready = frame.presentation.ready_at(queue.last_taken, following);
                if ready <= now {
                    let frame = queue.frames.pop_front()?;
                    queue.bytes -= frame.bytes.len();
                    queue.last_taken = Some(now);
                    return Some(frame);
                }
                wake = wake.min(ready);
            }
            if wake <= now {
                return None;
            }
            (queue, _) = self.available.wait_timeout(queue, wake - now).unwrap();
        }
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
    let requester = peer.video_keyframe_requester();
    let (request, mut requests) = watch::channel(None);
    let feedback = async move {
        while requests.changed().await.is_ok() {
            let ssrc = *requests.borrow_and_update();
            if let Some(ssrc) = ssrc {
                let _ =
                    tokio::time::timeout(Duration::from_millis(100), requester.request(ssrc)).await;
            }
        }
    };
    tokio::select! {
        result = assemble_frames(peer, receiver, request) => result,
        _ = feedback => Ok(()),
    }
}

async fn wait_until(deadline: Option<Instant>) {
    if let Some(deadline) = deadline {
        tokio::time::sleep_until(deadline.into()).await;
    } else {
        std::future::pending::<()>().await;
    }
}

async fn assemble_frames(
    peer: &mut RtcSession,
    receiver: &Receiver,
    request: watch::Sender<Option<u32>>,
) -> Result<(), String> {
    let mut rtp = if receiver.retain_fragments {
        H264RtpReceiver::retaining_fragments()
    } else {
        H264RtpReceiver::default()
    };
    let mut annex_b = AnnexB::default();
    let mut clock = RtpClock::default();
    let mut playout = PlayoutClock::default();
    let mut connection = peer.subscribe_connection_state();
    let mut needs_idr = true;
    let mut last_sent_pts = None;
    let mut last_request: Option<Instant> = None;
    let mut generation = 0;
    let mut decoded_config = None;

    loop {
        // Process already-admitted packets and expired holes before waiting for new traffic.
        let mut frame = rtp.pop_payload();
        needs_idr |= rtp.take_discontinuity();
        let current_generation = receiver.queue.lock().unwrap().generation;
        if current_generation != generation {
            generation = current_generation;
            needs_idr = true;
        }
        while let Some(picture) = frame {
            needs_idr |= picture.lost_packets > 0;
            let pts_us = clock.micros(picture.timestamp);
            if last_sent_pts.is_none_or(|last| pts_us > last)
                && let Some((bytes, idr)) =
                    FrameBytes::from_rtp(picture.bytes, &mut annex_b, needs_idr)
                && let Some((width, height)) = annex_b.dimensions()
            {
                let config = annex_b.configuration_generation();
                needs_idr |= decoded_config != Some(config);
                let mut queue = receiver.queue.lock().unwrap();
                if queue.closed {
                    return Ok(());
                }
                if queue.generation != generation
                    || queue.frames.len() == FRAME_QUEUE
                    || queue.bytes + bytes.len() > FRAME_QUEUE_BYTES
                {
                    queue.clear();
                    generation = queue.generation;
                    needs_idr = true;
                }
                if idr || !needs_idr {
                    if needs_idr {
                        queue.clear();
                    }
                    let presentation = playout.observe(Instant::now(), pts_us, needs_idr);
                    queue.bytes += bytes.len();
                    queue.frames.push_back(Frame {
                        bytes,
                        pts_us,
                        width,
                        height,
                        idr,
                        discontinuity: needs_idr,
                        presentation,
                    });
                    trace_rtp("receive", pts_us as u64, picture.timestamp);
                    receiver.available.notify_one();
                    last_sent_pts = Some(pts_us);
                    decoded_config = Some(config);
                    needs_idr = false;
                }
            } else if annex_b.dimensions().is_none() {
                needs_idr = true;
            }
            frame = rtp.pop_payload();
            needs_idr |= rtp.take_discontinuity();
        }
        let mut next_feedback = None;
        if needs_idr && let Some(ssrc) = rtp.ssrc() {
            let now = Instant::now();
            let mut deadline = last_request.map_or(now, |last| last + KEYFRAME_INTERVAL);
            if deadline <= now {
                request.send_replace(Some(ssrc));
                last_request = Some(now);
                deadline = now + KEYFRAME_INTERVAL;
            }
            next_feedback = Some(deadline);
        }
        tokio::select! {
            result = peer.receive_video_packet() => {
                let Some(packet) = result.map_err(str::to_owned)? else { return Ok(()); };
                rtp.push(packet);
            }
            _ = receiver.recovery.notified() => {},
            _ = wait_until(rtp.deadline()) => {},
            _ = wait_until(next_feedback) => {},
            result = connection.changed() => {
                if result.is_err() || matches!(*connection.borrow(), RTCPeerConnectionState::Closed | RTCPeerConnectionState::Failed) {
                    return Err("The remote WebRTC connection ended".into());
                }
            }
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
    receiver.complete();
    if let Some(peer) = &mut session {
        let _ = peer.close().await;
    }
}

fn start(settings: Settings, retain_fragments: bool) -> Result<jlong, String> {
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
        available: Condvar::new(),
        recovery: Notify::new(),
        retain_fragments,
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
    retain_fragments: jboolean,
) -> jlong {
    env.with_env(|env| -> jni::errors::Result<_> {
        let settings = settings.try_to_string(env)?;
        match serde_json::from_str::<Settings>(&settings)
            .map_err(|_| "Invalid WebRTC receiver settings".to_owned())
            .and_then(|settings| start(settings, retain_fragments != JNI_FALSE))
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

extern "C" fn release_frame(owner: *mut c_void) {
    // The originating library owns the allocation across the JNI boundary.
    drop(unsafe { Box::from_raw(owner.cast::<FrameBytes>()) });
}

extern "C" fn write_fragments(owner: *const c_void, output: *mut u8, size: usize) -> bool {
    let frame = unsafe { &*owner.cast::<FrameBytes>() };
    if size != frame.len() || output.is_null() {
        return false;
    }
    frame.write_fragments(unsafe { std::slice::from_raw_parts_mut(output, size) })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_camera_WebRtcReceiverNative_takeFrame<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
    metadata: JLongArray<'local>,
) -> jint {
    env.with_env(|env| -> jni::errors::Result<_> {
        let Some(frame) = current(handle).and_then(|receiver| receiver.take()) else {
            return Ok(0);
        };
        let owner = Box::new(frame.bytes);
        let size = owner.len() as jint;
        let (data, writer, config, config_size) = match &*owner {
            FrameBytes::Contiguous(bytes) => (bytes.as_ptr() as jlong, 0, 0, 0),
            FrameBytes::Fragmented { config, .. } => (
                0,
                write_fragments as *const () as jlong,
                config.as_ptr() as jlong,
                config.len() as jlong,
            ),
        };
        metadata.set_region(
            env,
            0,
            &[
                frame.pts_us,
                frame.width.into(),
                frame.height.into(),
                i64::from(frame.idr),
                i64::from(frame.discontinuity),
                data,
                (&*owner as *const FrameBytes) as jlong,
                release_frame as *const () as jlong,
                writer,
                config,
                config_size,
            ],
        )?;
        let _ = Box::into_raw(owner);
        Ok(size)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_lingxi_datagraph_camera_WebRtcReceiverNative_requestKeyframe<
    'local,
>(
    _env: EnvUnowned<'local>,
    _class: JClass<'local>,
    handle: jlong,
) {
    if let Some(receiver) = current(handle) {
        receiver.reset_queue();
    }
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
        receiver.complete();
    }
}

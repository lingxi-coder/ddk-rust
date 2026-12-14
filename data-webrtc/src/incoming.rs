//! Takes incoming Opus RTP before the upstream track queue, preserving network arrival time.
//! Packet and byte permits follow owned data through the consumer, not merely through this queue.
//! Stale or saturated media is discarded so a slow worker can resume with fresh speaker audio.

use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use std::time::Instant;

use std::collections::{HashMap, VecDeque};

use bytes::Bytes;
use rtc::interceptor::Interceptor;
use rtc::interceptor::Packet;
use rtc::interceptor::StreamInfo;
use rtc::interceptor::TaggedPacket;
use rtc::rtcp::payload_feedbacks::full_intra_request::FullIntraRequest;
use rtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use rtc::sansio::Protocol;
use rtc::shared::error::Error;
use rtc::shared::marshal::Marshal;
use rtc::shared::marshal::MarshalSize;
use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::Semaphore;
use tokio::sync::mpsc;
use tokio::sync::watch;

const PACKETS: usize = 64;
const BYTES: usize = 2 * 1024 * 1024;
const PACKET_BYTES: usize = 64 * 1024;

struct State {
    epoch: AtomicU64,
    failed: AtomicBool,
    packets: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
}

pub struct ReceivedRtp {
    packet: rtc::rtp::Packet,
    wire: OnceLock<Bytes>,
    pub at: Instant,
    epoch: u64,
    _packet: OwnedSemaphorePermit,
    _bytes: OwnedSemaphorePermit,
}

impl ReceivedRtp {
    pub(crate) fn into_packet(self) -> rtc::rtp::Packet {
        self.packet
    }
}

impl AsRef<[u8]> for ReceivedRtp {
    fn as_ref(&self) -> &[u8] {
        self.wire
            .get_or_init(|| self.packet.marshal().unwrap_or_default().freeze())
    }
}

pub struct Incoming {
    state: Arc<State>,
    receiver: mpsc::Receiver<ReceivedRtp>,
}

/// The only interceptor in the chain: it consumes inbound RTP and passes outbound packets through.
pub struct Ingress {
    writes: VecDeque<TaggedPacket>,
    state: Arc<State>,
    sender: mpsc::Sender<ReceivedRtp>,
    payload_type: u8,
    negotiated_payloads: HashMap<u32, u8>,
    streams: std::collections::HashSet<u32>,
    stream_limit: usize,
    video: Option<Box<Ingress>>,
    keyframes: Vec<(u32, watch::Sender<()>)>,
}

impl Incoming {
    pub fn new() -> (Self, Ingress) {
        let state = Arc::new(State {
            epoch: AtomicU64::new(/*v*/ 1),
            failed: AtomicBool::new(false),
            packets: Arc::new(Semaphore::new(/*permits*/ PACKETS)),
            bytes: Arc::new(Semaphore::new(/*permits*/ BYTES)),
        });
        let (sender, receiver) = mpsc::channel(/*buffer*/ PACKETS);
        (
            Self {
                state: state.clone(),
                receiver,
            },
            Ingress {
                writes: VecDeque::new(),
                state,
                sender,
                payload_type: 111,
                negotiated_payloads: HashMap::new(),
                streams: Default::default(),
                stream_limit: 1,
                video: None,
                keyframes: Vec::new(),
            },
        )
    }

    /// Separate admission budgets for audio and the negotiated video tracks.
    pub fn with_video() -> (Self, Ingress, Self) {
        let (audio, mut ingress) = Self::new();
        let (video, mut video_ingress) = Self::new();
        video_ingress.payload_type = 96;
        video_ingress.stream_limit = 2;
        ingress.video = Some(Box::new(video_ingress));
        (audio, ingress, video)
    }

    pub fn set_suppressed(&self, suppressed: bool) -> Result<(), &'static str> {
        let epoch = self.state.epoch.load(Ordering::Acquire);
        if (epoch % 2 == 1) != suppressed {
            self.state.epoch.store(
                epoch.checked_add(1).ok_or("audio epoch exhausted")?,
                Ordering::Release,
            );
        }
        Ok(())
    }

    pub fn take(&mut self) -> Result<Option<ReceivedRtp>, &'static str> {
        if self.state.failed.load(Ordering::Acquire) {
            return Err("incoming audio failed");
        }
        let epoch = self.state.epoch.load(Ordering::Acquire);
        for _ in 0..PACKETS {
            let Ok(packet) = self.receiver.try_recv() else {
                return Ok(None);
            };
            if epoch.is_multiple_of(2) && packet.epoch == epoch {
                if packet.at.elapsed() > Duration::from_secs(/*secs*/ 1) {
                    continue;
                }
                return Ok(Some(packet));
            }
        }
        Ok(None)
    }

    pub(crate) async fn receive(&mut self) -> Result<Option<ReceivedRtp>, &'static str> {
        loop {
            if self.state.failed.load(Ordering::Acquire) {
                return Err("incoming video failed");
            }
            let Some(packet) = self.receiver.recv().await else {
                return Ok(None);
            };
            let epoch = self.state.epoch.load(Ordering::Acquire);
            if epoch.is_multiple_of(2)
                && packet.epoch == epoch
                && packet.at.elapsed() <= Duration::from_secs(1)
            {
                return Ok(Some(packet));
            }
        }
    }
}

impl Ingress {
    pub(crate) fn observe_keyframes(&mut self, ssrc: u32, sender: watch::Sender<()>) {
        self.keyframes.push((ssrc, sender));
    }

    fn receive_feedback(&self, packets: &[Box<dyn rtc::rtcp::Packet>]) {
        for (ssrc, notify) in &self.keyframes {
            if packets.iter().any(|packet| {
                let feedback = packet.as_any();
                feedback
                    .downcast_ref::<PictureLossIndication>()
                    .is_some_and(|pli| pli.media_ssrc == *ssrc)
                    || feedback
                        .downcast_ref::<FullIntraRequest>()
                        .is_some_and(|fir| fir.fir.iter().any(|entry| entry.ssrc == *ssrc))
            }) {
                notify.send_replace(());
            }
        }
    }

    fn expected_payload(&self, ssrc: u32) -> u8 {
        self.negotiated_payloads
            .get(&ssrc)
            .copied()
            .unwrap_or(self.payload_type)
    }
}

impl Protocol<TaggedPacket, TaggedPacket, ()> for Ingress {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, message: TaggedPacket) -> Result<(), Self::Error> {
        if let Packet::Rtcp(packets) = &message.message.packet {
            self.receive_feedback(packets);
            return Ok(());
        }
        if let Packet::Rtp(packet) = &message.message.packet
            && let Some(video) = &mut self.video
            && packet.header.payload_type == video.expected_payload(packet.header.ssrc)
        {
            return video.handle_read(message);
        }
        let Packet::Rtp(packet) = message.message.packet else {
            return Ok(());
        };
        let epoch = self.state.epoch.load(Ordering::Acquire);
        if epoch % 2 == 1 || self.state.failed.load(Ordering::Acquire) {
            return Ok(());
        }
        let size = packet.marshal_size();
        if size > PACKET_BYTES
            || packet.header.payload_type != self.expected_payload(packet.header.ssrc)
            || (!self.streams.contains(&packet.header.ssrc)
                && self.streams.len() >= self.stream_limit)
        {
            self.state.failed.store(true, Ordering::Release);
            return Ok(());
        }
        self.streams.insert(packet.header.ssrc);
        if message.now.elapsed() > Duration::from_secs(/*secs*/ 1) {
            return Ok(());
        }
        let Ok(packet_permit) = self.state.packets.clone().try_acquire_owned() else {
            return Ok(());
        };
        let Ok(bytes_permit) = self.state.bytes.clone().try_acquire_many_owned(size as u32) else {
            return Ok(());
        };
        let _ = self.sender.try_send(ReceivedRtp {
            packet,
            wire: OnceLock::new(),
            at: message.now,
            epoch,
            _packet: packet_permit,
            _bytes: bytes_permit,
        });
        // Consume here: no second copy is retained by the upstream track-event queue.
        Ok(())
    }

    fn poll_read(&mut self) -> Option<Self::Rout> {
        None
    }

    fn handle_write(&mut self, message: TaggedPacket) -> Result<(), Self::Error> {
        self.writes.push_back(message);
        Ok(())
    }

    fn poll_write(&mut self) -> Option<Self::Wout> {
        self.writes.pop_front()
    }
}

impl Interceptor for Ingress {
    fn bind_local_stream(&mut self, _info: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _info: &StreamInfo) {}
    fn bind_remote_stream(&mut self, info: &StreamInfo) {
        if info
            .mime_type
            .get(..6)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("video/"))
            && let Some(video) = &mut self.video
        {
            video
                .negotiated_payloads
                .insert(info.ssrc, info.payload_type);
        }
    }

    fn unbind_remote_stream(&mut self, info: &StreamInfo) {
        if let Some(video) = &mut self.video {
            video.negotiated_payloads.remove(&info.ssrc);
            video.streams.remove(&info.ssrc);
        }
    }
}

#[cfg(test)]
#[path = "incoming_tests.rs"]
mod tests;

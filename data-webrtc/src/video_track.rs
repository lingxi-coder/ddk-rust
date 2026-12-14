use bytes::Bytes;
use rtc::{
    media::Sample,
    rtp::{
        codec::h264::H264Payloader,
        packetizer::{Packetizer, new_packetizer},
        sequence::new_random_sequencer,
    },
    rtp_transceiver::rtp_sender::{
        RTCPFeedback, RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters,
        RTCRtpEncodingParameters, RtpCodecKind,
    },
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, watch};
use webrtc::{
    media_stream::{
        MediaStreamTrack,
        track_local::{
            TrackLocal, static_rtp::TrackLocalStaticRTP, static_sample::TrackLocalStaticSample,
        },
    },
    peer_connection::MediaEngine,
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoSource {
    Camera,
    Screen,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VideoCodec {
    #[default]
    Vp8,
    /// H.264 Constrained Baseline, level 3.1, RFC 6184 packetization mode 1.
    /// Pass one Annex B access unit per `RtcSession::send_video` call.
    H264,
}

impl VideoCodec {
    fn rtp(self) -> RTCRtpCodec {
        let (mime, fmtp) = match self {
            Self::Vp8 => ("video/VP8", ""),
            Self::H264 => (
                "video/H264",
                "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f",
            ),
        };
        RTCRtpCodec {
            mime_type: mime.into(),
            clock_rate: 90_000,
            channels: 0,
            sdp_fmtp_line: fmtp.into(),
            rtcp_feedback: if self == Self::H264 {
                vec![RTCPFeedback {
                    typ: "nack".into(),
                    parameter: "pli".into(),
                }]
            } else {
                vec![]
            },
        }
    }
}

pub(crate) struct VideoTrack {
    track: Writer,
    pub ssrc: u32,
    pub keyframes: watch::Receiver<()>,
}

enum Writer {
    Sample(Arc<TrackLocalStaticSample>),
    H264(Arc<TrackLocalStaticRTP>, Mutex<AvcClock>),
}

struct AvcClock {
    packetizer: Box<dyn Packetizer>,
    first_pts_us: Option<u64>,
    capture_ticks: u64,
}

impl AvcClock {
    fn advance_to(&mut self, pts_us: u64) {
        let first = *self.first_pts_us.get_or_insert(pts_us);
        let ticks = pts_us.saturating_sub(first).saturating_mul(9) / 100;
        if ticks > self.capture_ticks {
            self.packetizer
                .skip_samples((ticks - self.capture_ticks) as u32);
            self.capture_ticks = ticks;
        }
    }
}

impl VideoTrack {
    pub fn new(
        source: VideoSource,
        codec: VideoCodec,
    ) -> Result<(Self, watch::Sender<()>), &'static str> {
        let ssrc = rand::random_range(1..=u32::MAX);
        let label = match source {
            VideoSource::Camera => "camera",
            VideoSource::Screen => "screen",
        };
        let media_track = MediaStreamTrack::new(
            "lingxi".into(),
            format!("{label}-{ssrc}"),
            label.into(),
            RtpCodecKind::Video,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    ssrc: Some(ssrc),
                    ..Default::default()
                },
                codec: codec.rtp(),
                active: true,
                ..Default::default()
            }],
        );
        let track = match codec {
            VideoCodec::Vp8 => Writer::Sample(Arc::new(
                TrackLocalStaticSample::new(Instant::now(), media_track)
                    .map_err(|_| "video track creation failed")?,
            )),
            VideoCodec::H264 => Writer::H264(
                Arc::new(TrackLocalStaticRTP::new(media_track)),
                Mutex::new(AvcClock {
                    packetizer: Box::new(new_packetizer(
                        Instant::now(),
                        1200,
                        96,
                        ssrc,
                        Box::<H264Payloader>::default(),
                        Box::new(new_random_sequencer()),
                        90_000,
                    )),
                    first_pts_us: None,
                    capture_ticks: 0,
                }),
            ),
        };
        let (notify, keyframes) = watch::channel(());
        Ok((
            Self {
                track,
                ssrc,
                keyframes,
            },
            notify,
        ))
    }

    pub fn track(&self) -> Arc<dyn TrackLocal + Send + Sync> {
        match &self.track {
            Writer::Sample(track) => track.clone(),
            Writer::H264(track, _) => track.clone(),
        }
    }

    pub fn register_codec(media: &mut MediaEngine, codec: VideoCodec) -> Result<(), &'static str> {
        media
            .register_codec(
                RTCRtpCodecParameters {
                    rtp_codec: codec.rtp(),
                    payload_type: 96,
                },
                RtpCodecKind::Video,
            )
            .map_err(|_| "video codec registration failed")
    }

    pub async fn send(&self, data: Vec<u8>, duration: Duration) -> Result<(), &'static str> {
        if data.is_empty()
            || data.len() > crate::MAX_H264_FRAME_BYTES
            || duration.is_zero()
            || duration > Duration::from_secs(1)
        {
            return Err("invalid encoded video frame");
        }
        match &self.track {
            Writer::Sample(track) => tokio::time::timeout(
                Duration::from_millis(100),
                track.write_sample(
                    self.ssrc,
                    96,
                    &Sample {
                        data: data.into(),
                        duration,
                        ..Sample::new(Instant::now())
                    },
                    &[],
                ),
            )
            .await
            .map_err(|_| "video send timed out")?
            .map_err(|_| "video send failed"),
            Writer::H264(track, clock) => Self::write_avc(
                track,
                clock,
                data.into(),
                None,
                ((duration.as_nanos() * 90_000 / 1_000_000_000) as u32).max(1),
            )
            .await
            .map(|_| ()),
        }
    }

    pub async fn send_at(&self, data: Bytes, pts_us: u64) -> Result<u32, &'static str> {
        if data.is_empty() || data.len() > crate::MAX_H264_FRAME_BYTES {
            return Err("invalid encoded video frame");
        }
        let Writer::H264(track, clock) = &self.track else {
            return Err("explicit video timestamps require H.264");
        };
        Self::write_avc(track, clock, data, Some(pts_us), 0).await
    }

    async fn write_avc(
        track: &TrackLocalStaticRTP,
        clock: &Mutex<AvcClock>,
        data: Bytes,
        pts_us: Option<u64>,
        duration_ticks: u32,
    ) -> Result<u32, &'static str> {
        tokio::time::timeout(Duration::from_millis(100), async {
            let mut clock = clock.lock().await;
            if let Some(pts_us) = pts_us {
                clock.advance_to(pts_us);
            }
            let packets = clock
                .packetizer
                .packetize(Instant::now(), &data, duration_ticks)
                .map_err(|_| "video packetization failed")?;
            let timestamp = packets
                .first()
                .ok_or("empty H.264 picture")?
                .header
                .timestamp;
            for packet in packets {
                track
                    .write_rtp(packet)
                    .await
                    .map_err(|_| "video send failed")?;
            }
            Ok(timestamp)
        })
        .await
        .map_err(|_| "video send timed out")?
    }
}

use rtc::{
    media::Sample,
    rtp_transceiver::rtp_sender::{
        RTCPFeedback, RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters,
        RTCRtpEncodingParameters, RtpCodecKind,
    },
};
use std::{sync::Arc, time::Duration};
use webrtc::{
    media_stream::{MediaStreamTrack, track_local::static_sample::TrackLocalStaticSample},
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
    pub track: Arc<TrackLocalStaticSample>,
    ssrc: u32,
}
impl VideoTrack {
    pub fn new(source: VideoSource, codec: VideoCodec) -> Result<Self, &'static str> {
        let ssrc = rand::random();
        let label = match source {
            VideoSource::Camera => "camera",
            VideoSource::Screen => "screen",
        };
        let track = TrackLocalStaticSample::new(
            std::time::Instant::now(),
            MediaStreamTrack::new(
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
            ),
        )
        .map_err(|_| "video track creation failed")?;
        Ok(Self {
            track: Arc::new(track),
            ssrc,
        })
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
            || data.len() > 4 * 1024 * 1024
            || duration.is_zero()
            || duration > Duration::from_secs(1)
        {
            return Err("invalid encoded video frame");
        }
        tokio::time::timeout(
            Duration::from_millis(100),
            self.track.write_sample(
                self.ssrc,
                96,
                &Sample {
                    data: data.into(),
                    duration,
                    ..Sample::new(std::time::Instant::now())
                },
                &[],
            ),
        )
        .await
        .map_err(|_| "video send timed out")?
        .map_err(|_| "video send failed")
    }
}

//! Embedded Codex-derived WebRTC transport. The host owns the Tokio runtime.
//! No process entrypoint, process exits, device access or global environment changes.
mod audio_track;
mod h264_receive;
pub mod incoming;
mod transport;
mod transport_runtime;
pub use transport::{AnswerOutcome, Transport as RtcSession};
pub use webrtc::peer_connection::RTCPeerConnectionState;

pub use incoming::ReceivedRtp;
pub use h264_receive::{H264RtpFrame, H264RtpReceiver};

mod video_track;
pub use video_track::{VideoCodec, VideoSource};

mod config;
pub use config::{IceConfig, IceServer, MdnsMode, SessionConfig, VideoDirection};

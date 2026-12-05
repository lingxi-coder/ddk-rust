//! Muse ASR HTTP and WebSocket clients from ADK-Rust's `adk-model/src/muse`.

mod asr;
mod asr_realtime;
mod config;

pub use asr::{MUSE_VOICE_MODEL, MuseAsrClient, TranscribeOptions, Transcript, TranscriptSegment};
pub use asr_realtime::{
    AsrEncoding, AsrEvent, AsrEventStream, AsrMode, MuseRealtimeAsrClient, RealtimeAsrOptions,
};
pub use config::{MUSE_API_BASE, MuseConfig};

use crate::AudioError;

pub(super) fn error(code: &str, message: impl std::fmt::Display) -> AudioError {
    AudioError::Stt { provider: "muse".into(), message: format!("{message} ({code})") }
}

// From adk-core/src/error.rs. Keep excerpts bounded and decoding errors free of response data.
fn upstream_excerpt(text: &str) -> &str {
    let text = text.trim();
    &text[..text.floor_char_boundary(512)]
}

fn json_error_summary(error: &serde_json::Error) -> String {
    let class = match error.classify() {
        serde_json::error::Category::Io => "io",
        serde_json::error::Category::Syntax => "syntax",
        serde_json::error::Category::Data => "schema",
        serde_json::error::Category::Eof => "truncated input",
    };
    match error.line() {
        0 => format!("{class} error"),
        line => format!("{class} error at line {line} column {}", error.column()),
    }
}

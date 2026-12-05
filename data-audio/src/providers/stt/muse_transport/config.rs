// Modified from ADK-Rust (fa30cd6e) for Data Audio.

//! Configuration types for the Meta Muse provider.

use serde::{Deserialize, Serialize};

/// Default Meta Model API base URL.
pub const MUSE_API_BASE: &str = "https://api.meta.ai/v1";

use super::asr::MUSE_VOICE_MODEL;

/// Configuration for the Meta Model API.
///
/// The key is read from `META_API_KEY` (Meta also documents `MODEL_API_KEY`); see the
/// [provider documentation](crate::MuseStt) for an example.
///
/// The API key is redacted from `Debug` output and omitted when serializing.
#[derive(Clone, Serialize, Deserialize)]
pub struct MuseConfig {
    /// Meta Model API key. Never serialized; deserializing a config without it yields an empty key.
    #[serde(skip_serializing, default)]
    pub api_key: String,
    /// Model name.
    pub model: String,
    /// Optional custom base URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
}

impl std::fmt::Debug for MuseConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuseConfig")
            .field("api_key", &"[REDACTED]")
            .field("model", &self.model)
            .field("base_url", &self.base_url)
            .finish()
    }
}

impl Default for MuseConfig {
    fn default() -> Self {
        Self { api_key: String::new(), model: MUSE_VOICE_MODEL.to_string(), base_url: None }
    }
}

impl MuseConfig {
    /// Create a new Muse config with the given API key and model.
    pub fn new(api_key: impl Into<String>, model: impl Into<String>) -> Self {
        Self { api_key: api_key.into(), model: model.into(), ..Default::default() }
    }

    /// Set custom base URL.
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into());
        self
    }

    /// Get the effective base URL.
    pub fn effective_base_url(&self) -> &str {
        self.base_url.as_deref().unwrap_or(MUSE_API_BASE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_selects_the_voice_model() {
        assert_eq!(MuseConfig::default().model, MUSE_VOICE_MODEL);
    }

    #[test]
    fn debug_redacts_the_api_key() {
        let rendered = format!("{:?}", MuseConfig::new("test-secret", MUSE_VOICE_MODEL));
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("test-secret"));
    }
}

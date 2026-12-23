// Reduced from LingXi `harness-runtime/crates/llm-runtime/src/error.rs`: the errors its compaction
// tells apart. They carry no wrapper here, so an error is its own source.
//! Errors of a model call.

use std::time::Duration;

/// Public provider-neutral error type for LLM client operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LlmError {
    /// Authentication failed or credentials are missing/invalid.
    ///
    /// `message` preserves the PROVIDER's own text (with the SDK status prefix,
    /// see `providers::api_error_message`). It exists because the whole
    /// user-facing auth-copy family gates on that text — "OAuth token has been
    /// revoked", "api key authentication is disabled", "x-api-key",
    /// "OAuth authentication is currently not allowed for this organization".
    /// While this was a UNIT variant the decoder dropped the message at the
    /// provider boundary, so every one of those branches was unreachable and
    /// the user got the bare `Display` instead.
    ///
    /// `Display` deliberately stays the fixed string: consumers that render or
    /// match on it are unaffected. Read the provider text via
    /// [`LlmError::provider_message`].
    #[error("authentication failed")]
    Authentication {
        /// Provider error text, empty when constructed internally.
        message: String,
    },
    /// Caller is authenticated but not allowed to perform the request.
    ///
    /// Carries the provider's text for the same reason as
    /// [`Self::Authentication`]; `Display` is unchanged.
    #[error("permission denied")]
    PermissionDenied {
        /// Provider error text, empty when constructed internally.
        message: String,
    },
    /// Provider rejected the request as invalid.
    #[error("invalid request: {message}")]
    InvalidRequest {
        /// Provider or validation message explaining why the request is invalid.
        message: String,
    },
    /// Provider rate-limited the request.
    #[error("rate limited")]
    RateLimited {
        /// Optional server-provided retry-after duration.
        retry_after: Option<Duration>,
        /// Optional provider-specific rate-limit scope.
        scope: Option<String>,
    },
    /// Provider quota or billing limit was exceeded.
    #[error("quota exceeded")]
    QuotaExceeded,
    /// Request exceeded provider/model context limits.
    ///
    /// `token_gap` is the actual-minus-limit token gap when the provider
    /// reported counts in the error message; `0` when unknown.
    #[error("context overflow")]
    ContextOverflow {
        /// How many tokens over the limit the prompt was, or `0` when unknown.
        token_gap: u64,
    },
    /// Request body exceeded the provider's maximum size — a 413 whose message
    /// does NOT mention the context window (accumulated images/attachments
    /// pushed the raw request over the byte limit, not token overflow).
    ///
    /// Parity: claude-code 2.1.212 splits status 413 — a message containing
    /// `"context window"` stays prompt-too-long ([`LlmError::ContextOverflow`],
    /// which drives compaction); everything else becomes this DISTINCT variant,
    /// surfaced with the byte-exact `"Request too large (max 32MB). Accumulated
    /// images and attachments…"` notice. Terminal: compaction cannot shed image
    /// bytes, so it is never retried and never triggers the PTL recovery loop.
    #[error("request too large")]
    RequestTooLarge,
    /// Requested model is unavailable.
    #[error("model unavailable")]
    ModelUnavailable,
    /// Provider returned a transient/internal failure.
    #[error("provider internal error")]
    ProviderInternal,
    /// Provider reported overload (Anthropic 529 / `overloaded_error`).
    ///
    /// `repeated` is `true` when the caller has seen `consecutive_overloaded >=
    /// MAX_529_RETRIES` with no fallback available — the orchestrator sets this
    /// flag so upper layers can surface the byte-locked
    /// `"Repeated 529 Overloaded errors"` copy (`errors.ts:166`).  All sources
    /// that decode a fresh 529 from the wire set `repeated: false`.
    #[error("provider overloaded")]
    Overloaded {
        /// `true` when this is the repeated-overload terminal error; `false`
        /// for a fresh 529 from the wire.
        repeated: bool,
    },
    /// Transport failed before a provider response was decoded.
    #[error("transport error: {message}")]
    Transport {
        /// Transport-layer failure message.
        message: String,
    },
    /// The operation's explicit API-attempt budget was exhausted before this
    /// provider dispatch. This is terminal and has no HTTP status because no
    /// request was sent.
    #[error("Not sent: no API attempts left")]
    ApiAttemptsExhausted,
    /// A stream failed after semantic events had been yielded.
    #[error("stream interrupted: {message}")]
    StreamInterrupted {
        /// Stream interruption detail safe for caller-facing diagnostics.
        message: String,
    },
    /// Request used a capability the route/model does not support.
    #[error("unsupported capability: {capability}")]
    UnsupportedCapability {
        /// Unsupported capability name.
        capability: String,
    },
}

impl LlmError {
    /// Classification used for retries and policy; retain `self` when propagating the error.
    #[must_use]
    pub fn classification_source(&self) -> &Self {
        self
    }

    /// The HTTP status the message starts with, when it does.
    #[must_use]
    pub fn http_status(&self) -> Option<u16> {
        self.provider_message().and_then(api_error_status)
    }

    /// The provider's own error text, for the errors that keep it.
    #[must_use]
    pub fn provider_message(&self) -> Option<&str> {
        match self {
            LlmError::Authentication { message }
            | LlmError::PermissionDenied { message }
            | LlmError::InvalidRequest { message }
            | LlmError::Transport { message }
            | LlmError::StreamInterrupted { message } => Some(message),
            _ => None,
        }
    }
}

/// Parse the leading `${status} ` that `api_error_message` writes.
///
/// Deliberately strict, because [`LlmError::InvalidRequest`] has ~200
/// construction sites that never went through a provider decoder and whose
/// messages are arbitrary prose. The shape must be exactly what `makeMessage`
/// emits:
///
/// * three ASCII digits,
/// * in `100..=599` — a real HTTP status, so `"999 bottles"` is prose,
/// * followed by a single space with a non-empty remainder.
///
/// Residual ambiguity is accepted and bounded: prose beginning `"404 "` parses
/// as a status. In practice a decoded provider error's remainder is the
/// stringified body (`{"type":"error",…}`), and the only consumer is an
/// `apiErrorStatus` field that previously held a hardcoded guess — so a rare
/// false positive replaces a systematic one.
#[must_use]
pub fn api_error_status(message: &str) -> Option<u16> {
    let (head, rest) = message.split_at(message.char_indices().nth(3).map_or(0, |(i, _)| i));
    if head.len() != 3 || !head.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let rest = rest.strip_prefix(' ')?;
    if rest.is_empty() {
        return None;
    }
    let status: u16 = head.parse().ok()?;
    (100..=599).contains(&status).then_some(status)
}

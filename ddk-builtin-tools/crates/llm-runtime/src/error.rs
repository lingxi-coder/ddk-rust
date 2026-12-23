// Reduced from LingXi `harness-runtime/crates/llm-runtime/src/error.rs`: only what the tools here use.
//! Provider-neutral error taxonomy.

use std::time::Duration;

/// Public provider-neutral error type for LLM client operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LlmError {
    /// A selected account's secure storage could not be read. This does not
    /// mean that credentials are invalid and must never become needs_auth.
    #[error("account credential storage unavailable")]
    AccountStorageUnavailable,
    #[error("all provider accounts are unavailable: {accounts:?}; earliest recovery (unix ms): {earliest_recovery_ms:?}")]
    AllAccountsUnavailable {
        accounts: Vec<crate::accounts::AccountUnavailable>,
        earliest_recovery_ms: Option<u64>,
    },
    /// Exact provider text retained independently of the host recovery classification.
    #[error("{source}")]
    ProviderErrorText {
        source: Box<LlmError>,
        text: lingxi_llm_client::protocol::ProviderErrorText,
        native_anthropic_facts: Option<lingxi_llm_client::protocol::NativeAnthropicErrorFacts>,
    },
    /// Host correlation and display data captured from the same response.
    #[error("{source}")]
    ResponseDiagnostics {
        source: Box<LlmError>,
        request_id: Option<String>,
        rate_limit_message: Option<String>,
        /// The admitted wire route forbids another automatic generation.
        route_replay_forbidden: bool,
    },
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
    /// The stored OAuth refresh token was REJECTED by the IdP — the session is
    /// dead and only a fresh `/login` can revive it.
    ///
    /// Parity: claude-code models this as a distinct error class
    /// (`OAuthRefreshDeadError`, minified `qQt`) rather than a flavour of
    /// [`Self::Authentication`], and renders it with its own copy ("Login
    /// expired · Please run /login"). Kept a separate variant here for the same
    /// reason: a stale token hash or an unreachable IdP are also refresh
    /// failures, but neither means the user has to log in again.
    #[error("oauth session expired")]
    OAuthRefreshDead,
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
    /// A host-owned settings source failed while preparing a request. Both
    /// projections remain available to orchestration and machine consumers;
    /// callers must not reduce this to a default settings value.
    #[error("host settings could not be resolved")]
    SettingsSource {
        /// Native source-state discriminator.
        kind: String,
        /// Source-preserving user-facing message.
        message: lingxi_core::types::utf16_json::Utf16JsonProjection,
        /// Full source-preserving diagnostic rows.
        diagnostics: lingxi_core::types::utf16_json::Utf16JsonProjection,
        /// Healthy effective source assembled alongside incomplete readers.
        effective: Option<lingxi_core::types::utf16_json::Utf16JsonProjection>,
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
    /// A local application policy requires a smaller input. This is distinct
    /// from provider overflow, particularly when the count is an estimate.
    #[error("Application input budget exceeded: {precision} {input_tokens} tokens, budget {budget}. Compact the conversation, select long context, or increase the custom input budget. The input was not truncated.", precision = if *estimated { "estimated" } else { "provider-counted" })]
    InputBudgetExceeded {
        /// Count of the assembled request, including its system and tools.
        input_tokens: u64,
        /// The selected route's application input budget.
        budget: u64,
        /// Whether the count came from local estimation rather than the provider.
        estimated: bool,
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
    /// The provider returned success, but its response exceeded the local
    /// collection limit. The dispatched generation must not be replayed.
    #[error("HTTP {status} response exceeds the {limit_bytes}-byte collection limit")]
    ResponseBodyLimitExceeded {
        status: u16,
        request_id: Option<String>,
        limit_bytes: u64,
    },
    /// The provider accepted generation but the response body could not be read.
    #[error("HTTP {status} response body ended before it could be collected")]
    ResponseBodyInterrupted {
        status: u16,
        request_id: Option<String>,
    },
    /// A provider upload was dispatched but its outcome cannot be established.
    /// Retrying the model request could create another provider resource.
    #[error("file upload outcome unknown: {message}")]
    FileUploadOutcomeUnknown {
        /// Safe diagnostic from the shared client's upload lifecycle.
        message: String,
    },
    /// Requested model is unavailable.
    #[error("model unavailable")]
    ModelUnavailable,
    /// Provider returned a transient/internal failure.
    #[error("provider internal error")]
    ProviderInternal,
    /// The provider reported `timeout_error`; not a local transport timeout.
    #[error("provider timeout: {message}")]
    ProviderTimeout {
        message: String,
        status: Option<u16>,
    },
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
    /// A typed HTTP CONNECT response from a proxy. A 407 is terminal unless
    /// the SDK attached live proxy-helper evidence to `ProxyAuthHelperRetry`.
    #[error("HTTP proxy tunnel rejected the connection with status {status}")]
    ProxyTunnelResponse {
        /// HTTP status returned by the proxy tunnel.
        status: u16,
        /// Raw typed challenge header, redacted by the SDK's Debug implementation.
        proxy_authenticate: Option<lingxi_llm_client::protocol::ProxyAuthHeader>,
    },
    /// A real HTTP 407 challenge was passed to the configured Native helper.
    /// The source error preserves its decoded provider/transport taxonomy and
    /// the helper status is process-local retry evidence.
    #[error("{source}")]
    ProxyAuthHelperRetry {
        /// Original error returned by the proxy or provider.
        source: Box<LlmError>,
        /// Live typed challenge; deserialized wrappers have no retry authority.
        challenge: Option<lingxi_llm_client::protocol::ProxyAuthHelperChallenge>,
    },
    /// The host rejected this prepared request at the logical SDK dispatch boundary.
    /// `prior_dispatch` is true when an earlier physical attempt in this drive was admitted.
    #[error("model request was not admitted for dispatch")]
    RequestDispatchRejected {
        /// Whether this logical drive admitted an earlier physical attempt.
        prior_dispatch: bool,
    },
    /// The operation's explicit API-attempt budget was exhausted before this
    /// provider dispatch. This is terminal and has no HTTP status because no
    /// request was sent.
    #[error("Not sent: no API attempts left")]
    ApiAttemptsExhausted,
    /// The request did not complete within the timeout.
    ///
    /// Split from [`Self::Transport`] because the oracle's `x2()` cause-chain
    /// yields a distinct `ETIMEDOUT` code and `sir()` renders distinct text for
    /// it. `HttpError::Timeout` is already a typed variant here, so keeping the
    /// distinction costs nothing and avoids recovering it by scanning message
    /// text — a predicate the oracle does not have.
    ///
    /// Retry/telemetry classification treats this exactly like `Transport`.
    #[error("transport error: {message}")]
    TransportTimeout {
        /// Transport-layer failure message.
        message: String,
    },
    /// Transport failed due to a TLS/SSL certificate error.
    ///
    /// A certificate failure (expired cert, self-signed cert, a corporate
    /// TLS-intercepting proxy, a protocol/handshake fault, …) is **terminal**:
    /// it is never retried, because retrying a handshake that can't succeed
    /// only burns the retry budget. This is split out from
    /// [`LlmError::Transport`] so retry classification can short-circuit it and
    /// callers can surface the fix hint.
    ///
    /// Parity: claude-code 2.1.201 `JF` cause-chain classifier + the `Gyo`/`bBp`
    /// code sets + the `YLe` hint (see [`crate::ssl`]). `code` is the matched
    /// Node/OpenSSL error code (e.g. `CERT_HAS_EXPIRED`); `message` is the
    /// user-facing `YLe` hint (which embeds the code and the remediation).
    #[error("{message}")]
    TlsCert {
        /// The matched TLS error code (a member of the `bBp` set), e.g.
        /// `CERT_HAS_EXPIRED`.
        code: String,
        /// The user-facing SSL fix hint (`YLe`) — includes the code and the
        /// `NODE_EXTRA_CA_CERTS` / `/doctor` remediation.
        message: String,
    },
    /// A stream failed after semantic events had been yielded.
    #[error("stream interrupted: {message}")]
    StreamInterrupted {
        /// Stream interruption detail safe for caller-facing diagnostics.
        message: String,
    },
    /// Model-generated tool arguments were not valid JSON. Never a transport failure.
    #[error(
        "malformed tool input for {tool_name} on block {block_index} ({input_bytes} bytes): {reason}"
    )]
    MalformedToolInput {
        /// Name of the tool whose arguments failed parsing.
        tool_name: String,
        /// Stream content block index.
        block_index: u32,
        /// Parser diagnosis without the generated input.
        reason: String,
        /// Byte length of the malformed arguments.
        input_bytes: usize,
        /// Whether another tool invocation started in this response, or the
        /// stream ended before its absence could be established.
        has_other_tool_calls: bool,
    },
    /// Pricing was required but unavailable.
    #[error("cost unavailable: {message}")]
    CostUnavailable {
        /// Pricing lookup failure message.
        message: String,
    },
    /// Request used a capability the route/model does not support.
    #[error("unsupported capability: {capability}")]
    UnsupportedCapability {
        /// Unsupported capability name.
        capability: String,
    },
    /// Vision delegation could not be performed for a non-vision route.
    #[error("media delegation unavailable: {message}")]
    MediaDelegationUnavailable {
        /// Caller-facing explanation of why delegation is unavailable.
        message: String,
    },
    /// Vision delegation spent one or more provider calls before a later batch
    /// failed. The partial accounting is retained for cost reporting, while the
    /// incomplete analysis is never persisted.
    #[error("media delegation failed: {message}")]
    MediaDelegationPartial {
        /// Caller-facing explanation of the batch failure.
        message: String,
        /// Usage and call accounting from completed/started batches.
        accounting: MediaDelegationAccounting,
    },
}

impl From<lingxi_core::settings::SettingsError> for LlmError {
    fn from(error: lingxi_core::settings::SettingsError) -> Self {
        match error {
            lingxi_core::settings::SettingsError::SourceFailure {
                kind,
                message,
                diagnostics,
                effective,
            } => Self::SettingsSource {
                kind,
                message,
                diagnostics,
                effective,
            },
            error => Self::SettingsSource {
                kind: "settings_error".to_owned(),
                message: error.message_projection(),
                diagnostics: error.diagnostic_projection(),
                effective: None,
            },
        }
    }
}

/// Cost/accounting counters carried across a failed multi-batch delegation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaDelegationAccounting {
    /// Input tokens from successful provider responses.
    pub input_tokens: u64,
    /// Output tokens from successful provider responses.
    pub output_tokens: u64,
    /// Standard prompt-cache writes.
    pub cache_write: u64,
    /// Prompt-cache reads.
    pub cache_read: u64,
    /// Reasoning output tokens.
    pub reasoning_output: u64,
    /// One-hour prompt-cache writes.
    pub cache_write_1h: u64,
    /// Elapsed wall-clock duration in milliseconds.
    pub elapsed_ms: u64,
    /// Retries reported by completed provider calls.
    pub retry_count: u32,
    /// Provider batches that were started.
    pub api_calls: u32,
}

impl MediaDelegationAccounting {
    /// Return the elapsed wall-clock duration.
    #[must_use]
    pub fn elapsed(self) -> Duration {
        Duration::from_millis(self.elapsed_ms)
    }
}

impl LlmError {
    /// Classification used for retries and policy; retain `self` when propagating the error.
    #[must_use]
    pub fn classification_source(&self) -> &Self {
        match self {
            Self::ProviderErrorText { source, .. }
            | Self::ProxyAuthHelperRetry { source, .. }
            | Self::ResponseDiagnostics { source, .. } => source.classification_source(),
            other => other,
        }
    }

    /// Live helper evidence, through provider-text wrappers.
    #[must_use]
    pub fn proxy_auth_helper_challenge(
        &self,
    ) -> Option<&lingxi_llm_client::protocol::ProxyAuthHelperChallenge> {
        match self {
            Self::ProxyAuthHelperRetry {
                source, challenge, ..
            } => challenge
                .as_ref()
                .or_else(|| source.proxy_auth_helper_challenge()),
            Self::ProviderErrorText { source, .. } | Self::ResponseDiagnostics { source, .. } => {
                source.proxy_auth_helper_challenge()
            }
            _ => None,
        }
    }

    /// User-facing limit message composed from this response's headers.
    pub fn rate_limit_message(&self) -> Option<&str> {
        match self {
            Self::ResponseDiagnostics {
                rate_limit_message,
                source,
                ..
            } => rate_limit_message
                .as_deref()
                .or_else(|| source.rate_limit_message()),
            _ => None,
        }
    }

    /// Recover the HTTP status this error was decoded from, when it is
    /// knowable — the inverse of `providers::api_error_message`.
    ///
    /// claude-code does not keep status in a side field either; the SDK's
    /// `makeMessage` prefixes it onto the message (`${status} ${body}`) and
    /// downstream code parses it back off — `replace(/^429\s+/,"")` @230600821,
    /// `replace(/^400\s+/,"")` @230602614. This is that parse, generalised.
    ///
    /// Returns `None` rather than guessing: a wrong status written to the
    /// transcript's `apiErrorStatus` is worse than an absent one, which is the
    /// same trade the oracle makes when the error is not an `APIError` with a
    /// numeric status.
    #[must_use]
    pub fn http_status(&self) -> Option<u16> {
        match self.classification_source() {
            Self::ProviderTimeout { status, .. } => return *status,
            Self::ProxyTunnelResponse { status, .. }
            | Self::ResponseBodyInterrupted { status, .. }
            | Self::ResponseBodyLimitExceeded { status, .. } => return Some(*status),
            _ => {}
        }
        if let Some(challenge) = self.proxy_auth_helper_challenge() {
            return Some(challenge.status);
        }
        self.provider_message().and_then(api_error_status)
    }

    /// The PROVIDER's own error text, for variants that preserved it.
    ///
    /// `Display` is not a substitute: several variants render a fixed string
    /// (`"permission denied"`), which is precisely why the auth branches that
    /// gate on the server's wording were unreachable before these variants
    /// carried a message. Returns `None` when the variant has no provider text.
    #[must_use]
    pub fn provider_message(&self) -> Option<&str> {
        match self {
            Self::ProviderErrorText { text, .. } => Some(text.display()),
            Self::ProxyAuthHelperRetry { source, .. }
            | Self::ResponseDiagnostics { source, .. } => source.provider_message(),
            LlmError::Authentication { message }
            | LlmError::ProviderTimeout { message, .. }
            | LlmError::PermissionDenied { message }
            | LlmError::InvalidRequest { message }
            | LlmError::Transport { message }
            | LlmError::TransportTimeout { message }
            | LlmError::StreamInterrupted { message }
            | LlmError::CostUnavailable { message }
            | LlmError::FileUploadOutcomeUnknown { message }
            | LlmError::MediaDelegationUnavailable { message }
            | LlmError::MediaDelegationPartial { message, .. } => Some(message),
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

// Reduced from LingXi `harness-runtime/crates/telemetry/src/tengu/api.rs`: only what the tools here use.
//! `tengu_api_*` event schemas — 25 events emitted by the Anthropic API
//! client middleware (M3-03 owner; M3-06 schema lock).
//!
//! Field set sourced from M3-03 plan (the four core events: started /
//! succeeded / failed / `rate_limited`) and from `claude-code` @ 6a25909's
//! `src/services/api/middleware/*.ts` emitters. All user-derived string
//! fields are typed [`Verified`](crate::Verified); none of these events
//! carries PII-tagged content (request IDs and provider names are safe).

// -- Event name constants (byte-locked) ---------------------------------------

/// `tengu_api_request_started` — fired before any HTTP send.
pub const REQUEST_STARTED: &str = "tengu_api_request_started";
/// `tengu_api_request_succeeded` — fired on 2xx response.
pub const REQUEST_SUCCEEDED: &str = "tengu_api_request_succeeded";
/// `tengu_api_request_failed` — fired on 4xx/5xx response after retries.
pub const REQUEST_FAILED: &str = "tengu_api_request_failed";
/// `tengu_api_rate_limited` — fired on 429.
pub const RATE_LIMITED: &str = "tengu_api_rate_limited";
/// `tengu_api_retry_started` — fired before a retry attempt.
pub const RETRY_STARTED: &str = "tengu_api_retry_started";
/// `tengu_api_retry_succeeded` — fired when a retry returned 2xx.
pub const RETRY_SUCCEEDED: &str = "tengu_api_retry_succeeded";
/// `tengu_api_retry_exhausted` — all retry attempts failed.
pub const RETRY_EXHAUSTED: &str = "tengu_api_retry_exhausted";
/// `tengu_api_count_tokens_requested` — `/v1/messages/count_tokens` POST.
pub const COUNT_TOKENS_REQUESTED: &str = "tengu_api_count_tokens_requested";
/// `tengu_api_count_tokens_succeeded` — `count_tokens` 200 response.
pub const COUNT_TOKENS_SUCCEEDED: &str = "tengu_api_count_tokens_succeeded";
/// `tengu_api_count_tokens_failed` — `count_tokens` error.
pub const COUNT_TOKENS_FAILED: &str = "tengu_api_count_tokens_failed";
/// `tengu_api_oauth_refresh_triggered` — middleware decided to refresh.
pub const OAUTH_REFRESH_TRIGGERED: &str = "tengu_api_oauth_refresh_triggered";
/// `tengu_api_oauth_refresh_succeeded` — refresh returned new tokens.
pub const OAUTH_REFRESH_SUCCEEDED: &str = "tengu_api_oauth_refresh_succeeded";
/// `tengu_api_oauth_refresh_failed` — refresh call errored.
pub const OAUTH_REFRESH_FAILED: &str = "tengu_api_oauth_refresh_failed";
/// `tengu_api_oauth_401_reauth_started` — 401 triggered reactive refresh.
pub const OAUTH_401_REAUTH_STARTED: &str = "tengu_api_oauth_401_reauth_started";
/// `tengu_api_oauth_401_reauth_succeeded` — reactive refresh + retry succeeded.
pub const OAUTH_401_REAUTH_SUCCEEDED: &str = "tengu_api_oauth_401_reauth_succeeded";
/// `tengu_api_streaming_started` — first SSE chunk received.
pub const STREAMING_STARTED: &str = "tengu_api_streaming_started";
/// `tengu_api_streaming_chunk_received` — fired per SSE event (sampled).
pub const STREAMING_CHUNK_RECEIVED: &str = "tengu_api_streaming_chunk_received";
/// `tengu_api_streaming_completed` — `message_stop` SSE event.
pub const STREAMING_COMPLETED: &str = "tengu_api_streaming_completed";
/// `tengu_api_streaming_failed` — SSE stream errored mid-response.
pub const STREAMING_FAILED: &str = "tengu_api_streaming_failed";
/// `tengu_api_beta_header_attached` — `anthropic-beta` header set on request.
pub const BETA_HEADER_ATTACHED: &str = "tengu_api_beta_header_attached";
/// `tengu_api_provider_selected` — chose Anthropic / Vertex / Bedrock.
pub const PROVIDER_SELECTED: &str = "tengu_api_provider_selected";
/// `tengu_api_model_resolved` — alias (e.g. `sonnet`) resolved to concrete model.
pub const MODEL_RESOLVED: &str = "tengu_api_model_resolved";
/// `tengu_api_extended_thinking_requested` — request used the extended thinking beta.
pub const EXTENDED_THINKING_REQUESTED: &str = "tengu_api_extended_thinking_requested";
/// `tengu_api_request_cancelled` — caller cancelled mid-flight.
pub const REQUEST_CANCELLED: &str = "tengu_api_request_cancelled";
/// `tengu_api_circuit_breaker_opened` — repeated 5xx tripped the breaker.
pub const CIRCUIT_BREAKER_OPENED: &str = "tengu_api_circuit_breaker_opened";

/// Order-locked array of all 25 names; consumed by `tengu::ALL_EVENT_NAMES`.
pub(crate) const NAMES: &[&str] = &[
    REQUEST_STARTED,
    REQUEST_SUCCEEDED,
    REQUEST_FAILED,
    RATE_LIMITED,
    RETRY_STARTED,
    RETRY_SUCCEEDED,
    RETRY_EXHAUSTED,
    COUNT_TOKENS_REQUESTED,
    COUNT_TOKENS_SUCCEEDED,
    COUNT_TOKENS_FAILED,
    OAUTH_REFRESH_TRIGGERED,
    OAUTH_REFRESH_SUCCEEDED,
    OAUTH_REFRESH_FAILED,
    OAUTH_401_REAUTH_STARTED,
    OAUTH_401_REAUTH_SUCCEEDED,
    STREAMING_STARTED,
    STREAMING_CHUNK_RECEIVED,
    STREAMING_COMPLETED,
    STREAMING_FAILED,
    BETA_HEADER_ATTACHED,
    PROVIDER_SELECTED,
    MODEL_RESOLVED,
    EXTENDED_THINKING_REQUESTED,
    REQUEST_CANCELLED,
    CIRCUIT_BREAKER_OPENED,
];

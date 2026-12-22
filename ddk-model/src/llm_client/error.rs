//! llm-client errors as `ddk-core` errors.
use ddk_core::{AdkError, ErrorCategory, ErrorComponent, RetryHint, upstream_excerpt};
use lingxi_llm_client::protocol::{LlmError, LlmErrorKind};

use super::retry::{can_pass, retry_after};

/// A request this client cannot express, found before anything is sent.
pub(super) fn unsupported(message: impl Into<String>) -> AdkError {
    AdkError::new(
        ErrorComponent::Model,
        ErrorCategory::Unsupported,
        "model.llm_client.unsupported",
        message,
    )
}

/// `error` as the agent loop reads it: its category, whether the same call can succeed later,
/// and the provider's own details.
pub(super) fn convert(error: LlmError, provider: &str) -> AdkError {
    let (category, code, advice) = match error.kind() {
        LlmErrorKind::Authentication => (
            ErrorCategory::Unauthorized,
            "model.llm_client.authentication",
            "the provider did not accept the credential",
        ),
        LlmErrorKind::PermissionDenied => (
            ErrorCategory::Forbidden,
            "model.llm_client.permission_denied",
            "the credential may not use this model",
        ),
        LlmErrorKind::InvalidRequest => (
            ErrorCategory::InvalidInput,
            "model.llm_client.invalid_request",
            "the provider rejected the request",
        ),
        LlmErrorKind::RateLimited => (
            ErrorCategory::RateLimited,
            "model.llm_client.rate_limited",
            "the provider is limiting requests",
        ),
        LlmErrorKind::QuotaExceeded => (
            ErrorCategory::ResourceExhausted,
            "model.llm_client.quota_exceeded",
            "the account's quota or credit is used up; retrying before it is renewed fails too",
        ),
        // `is_context_limit_error` recognizes these words, and the agent then compacts.
        LlmErrorKind::ContextOverflow => (
            ErrorCategory::InvalidInput,
            "model.llm_client.context_overflow",
            "the conversation does not fit the model's context window",
        ),
        LlmErrorKind::RequestTooLarge => (
            ErrorCategory::InvalidInput,
            "model.llm_client.request_too_large",
            "the request is larger than the provider accepts",
        ),
        LlmErrorKind::ModelUnavailable => (
            ErrorCategory::NotFound,
            "model.llm_client.model_unavailable",
            "the provider does not offer this model",
        ),
        LlmErrorKind::ProviderInternal => (
            ErrorCategory::Unavailable,
            "model.llm_client.provider_internal",
            "the provider failed",
        ),
        LlmErrorKind::Overloaded => (
            ErrorCategory::Unavailable,
            "model.llm_client.overloaded",
            "the provider is overloaded",
        ),
        LlmErrorKind::ProviderTimeout | LlmErrorKind::TransportTimeout => (
            ErrorCategory::Timeout,
            "model.llm_client.timeout",
            "the provider did not answer in time",
        ),
        LlmErrorKind::Transport | LlmErrorKind::TlsCert => (
            ErrorCategory::Unavailable,
            "model.llm_client.connection",
            "the provider could not be reached",
        ),
        LlmErrorKind::StreamInterrupted => (
            ErrorCategory::Unavailable,
            "model.llm_client.stream_interrupted",
            "the answer broke off",
        ),
        LlmErrorKind::UnsupportedCapability => (
            ErrorCategory::Unsupported,
            "model.llm_client.unsupported",
            "the model or its connection cannot do this",
        ),
        LlmErrorKind::FileUploadOutcomeUnknown
        | LlmErrorKind::ProviderFileProcessing
        | LlmErrorKind::CostUnavailable => {
            (ErrorCategory::Internal, "model.llm_client.failed", "the model call failed")
        }
    };
    let retry = RetryHint {
        should_retry: can_pass(&error),
        retry_after_ms: retry_after(&error)
            .map(|wait| u64::try_from(wait.as_millis()).unwrap_or(u64::MAX)),
        max_attempts: None,
    };
    let details = error.to_string();
    let mut converted = AdkError::new(
        ErrorComponent::Model,
        category,
        code,
        format!("{advice}: {}", upstream_excerpt(&details)),
    )
    .with_retry(retry)
    .with_provider(provider);
    if let LlmError::ProviderResponse { status, request_id, .. } = error.classification_source() {
        converted = converted.with_upstream_status(*status);
        if let Some(request_id) = request_id {
            converted = converted.with_request_id(request_id);
        }
    }
    converted.with_source(error)
}

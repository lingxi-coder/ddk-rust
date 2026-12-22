//! When a failed model call is sent again.
use std::time::Duration;

use lingxi_llm_client::protocol::{LlmError, LlmErrorKind};

/// How often, and how soon, a failed call is sent again.
///
/// Only failures that can pass are retried: a rate limit, an overloaded or failing provider, a
/// timeout and a broken connection. A call is never sent again once the caller has received
/// part of its answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Attempts after the first one.
    pub max_retries: u32,
    /// The wait before the first retry; it doubles each time.
    pub initial_delay: Duration,
    /// The longest wait this policy chooses itself.
    pub max_delay: Duration,
    /// The longest wait the provider may ask for. A longer one ends the call with the error,
    /// which carries the wait as its retry hint.
    pub max_server_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 3,
            initial_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(8),
            max_server_delay: Duration::from_secs(60),
        }
    }
}

impl RetryPolicy {
    /// Never sends a call again.
    pub fn none() -> Self {
        Self { max_retries: 0, ..Self::default() }
    }

    /// How long to wait before the retry that follows `retries` earlier ones, or `None` when
    /// `error` is final.
    pub(super) fn delay(&self, error: &LlmError, retries: u32) -> Option<Duration> {
        if retries >= self.max_retries || !can_pass(error) {
            return None;
        }
        match retry_after(error) {
            Some(asked) => (asked <= self.max_server_delay).then_some(asked),
            None => {
                let doubled = self.initial_delay.saturating_mul(1 << retries.min(16));
                Some(doubled.min(self.max_delay))
            }
        }
    }
}

/// Whether the same request can succeed later.
pub(super) fn can_pass(error: &LlmError) -> bool {
    // The proxy wants credentials, which a retry does not bring.
    if matches!(error.classification_source(), LlmError::ProxyTunnelResponse { status: 407, .. }) {
        return false;
    }
    matches!(
        error.kind(),
        LlmErrorKind::RateLimited
            | LlmErrorKind::ProviderInternal
            | LlmErrorKind::ProviderTimeout
            | LlmErrorKind::Overloaded
            | LlmErrorKind::Transport
            | LlmErrorKind::TransportTimeout
            | LlmErrorKind::StreamInterrupted
    )
}

/// The wait the provider asked for.
pub(super) fn retry_after(error: &LlmError) -> Option<Duration> {
    match error.classification_source() {
        LlmError::RateLimited { retry_after, .. }
        | LlmError::ProviderResponse { retry_after, .. } => *retry_after,
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rate_limited(retry_after: Option<Duration>) -> LlmError {
        LlmError::RateLimited { message: "slow down".into(), retry_after }
    }

    #[test]
    fn waits_double_up_to_the_limit_and_then_the_error_is_final() {
        let policy = RetryPolicy { max_retries: 6, ..RetryPolicy::default() };
        let waits: Vec<_> =
            (0..7).map(|retries| policy.delay(&rate_limited(None), retries)).collect();
        let millis = |n| Some(Duration::from_millis(n));
        assert_eq!(
            waits,
            [
                millis(500),
                millis(1000),
                millis(2000),
                millis(4000),
                millis(8000),
                millis(8000),
                None
            ]
        );
    }

    #[test]
    fn the_providers_wait_is_kept_in_full_or_not_waited_for() {
        let policy = RetryPolicy::default();
        let asked = |secs| policy.delay(&rate_limited(Some(Duration::from_secs(secs))), 0);
        assert_eq!(asked(45), Some(Duration::from_secs(45)));
        assert_eq!(asked(61), None);
    }

    #[test]
    fn only_failures_that_can_pass_are_retried() {
        let message = || "x".to_owned();
        let policy = RetryPolicy::default();
        for passing in [
            LlmError::Overloaded { message: message(), native_retry_base_eligible: false },
            LlmError::ProviderInternal { message: message() },
            LlmError::Transport { message: message() },
            LlmError::StreamInterrupted { message: message() },
            LlmError::ProxyTunnelResponse { status: 502, proxy_authenticate: None },
        ] {
            assert!(policy.delay(&passing, 0).is_some(), "{passing}");
        }
        for final_error in [
            LlmError::Authentication { message: message() },
            LlmError::InvalidRequest { message: message() },
            LlmError::QuotaExceeded { message: message() },
            LlmError::TlsCert { message: message() },
            LlmError::ProxyTunnelResponse { status: 407, proxy_authenticate: None },
        ] {
            assert!(policy.delay(&final_error, 0).is_none(), "{final_error}");
        }
    }
}

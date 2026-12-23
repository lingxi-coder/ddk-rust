// Reduced from LingXi `harness-runtime/crates/telemetry/src/lib.rs`: only what the tools here use.
//! Telemetry subsystem: analytics bus, sink trait, PII marker newtypes,
//! feature-flag client, killswitch, the `tengu_*` event schema tree, and
//! the standard sink implementations (`NoOp` / `InMemory` / Statsig).
//!
//! See spec §26 (Telemetry & Feature Flags) + §7 (Telemetry schema, M3-06).
//! This crate is the **single authoritative source** for `tengu_*` event
//! wire shapes; provider-specific adapters (`BigQuery`, real Statsig SDK,
//! OTLP) live in platform crates and plug in via [`AnalyticsSink`] /
//! [`FeatureFlagsFetcher`].

#![forbid(unsafe_code)]
// Documentation debt, not a decision that docs do not matter: this crate had
// 186 undocumented public item(s) when `missing_docs` was measured across the
// workspace (2026-09-16). The lint stays `warn` at the workspace level so a NEW
// crate still inherits the requirement; this allow is scoped here so the debt
// is visible per crate and can be repaid one crate at a time by deleting this
// line.
#![allow(missing_docs)]

#[cfg(test)]
pub(crate) static TEST_POLICY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub mod bus;
pub mod feature_flags;
pub mod killswitch;
pub mod otel;
pub mod pii;
pub mod sink;
pub mod sinks;
pub mod tengu;

pub use bus::{AnalyticsBus, OverflowPolicy};
pub use feature_flags::{
    flag_bool, flag_number, flag_string_list, push_notifications_enabled, test_clear_flag,
    test_clear_flag_list, test_clear_flag_number, test_set_flag, test_set_flag_list,
    test_set_flag_number, FeatureFlagsClient, FeatureFlagsFetcher, FeatureValue,
};
pub use killswitch::Killswitch;
pub use pii::{strip_proto_fields, PiiTagged, Verified};
pub use sink::{AnalyticsSink, AnalyticsValue, LogEventMetadata};
pub use sinks::{InMemorySink, NoOpSink, RecordedEvent};

/// Emit `tengu_auto_mode_denial_limit_exceeded` — claude-code's `dSm` trip
/// telemetry, fired when the auto-mode classifier denial breaker trips
/// (consecutive or total limit). `mode` is `"headless"`/`"cli"`
/// (`DenialBreakerTrip::mode_tag`); the counts and blocking tool round out the
/// tags. Byte-1:1 event name; the permission gate calls this on a trip.
pub fn emit_auto_mode_denial_limit_exceeded(
    mode: &str,
    consecutive_denials: u32,
    total_denials: u32,
    tool_name: &str,
) {
    tracing::info!(
        event = crate::tengu::agent::AUTO_MODE_DENIAL_LIMIT_EXCEEDED,
        mode = mode,
        consecutive_denials = consecutive_denials,
        total_denials = total_denials,
        tool_name = tool_name,
    );
}

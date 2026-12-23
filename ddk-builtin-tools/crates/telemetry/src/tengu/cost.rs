// Reduced from LingXi `harness-runtime/crates/telemetry/src/tengu/cost.rs`: only what the tools here use.
//! `tengu_cost_*` event schemas — 9 events. M3-05 emits 2; M3-06 locks all 9.
//!
//! Spec §7 line 730-745. The two M3-05-emitted events
//! (`tengu_cost_budget_warning`, `tengu_cost_budget_exceeded`) byte-match the
//! wire shape emitted on the budget-threshold path. The remaining 7 schemas
//! are M4-staged but locked here so M4 can emit without bumping the schema tree.
//!
//! Strict-parity note: the former `tengu_cost_recorded` event (per-API-call
//! cost record) was PORT-ONLY — 0 hits in claude-code 2.1.195 — and was
//! dropped. The per-request success telemetry is now `tengu_api_success`
//! (emitted by `cost::events::emit_api_success`), which IS present in 2.1.195.

/// `tengu_cost_budget_warning` — 80% threshold crossed. M3-05 emitter.
pub const BUDGET_WARNING: &str = "tengu_cost_budget_warning";
/// `tengu_cost_budget_exceeded` — 100% threshold crossed. M3-05 emitter.
pub const BUDGET_EXCEEDED: &str = "tengu_cost_budget_exceeded";
/// `tengu_cost_summary_requested` — `/cost` slash-command invocation.
pub const SUMMARY_REQUESTED: &str = "tengu_cost_summary_requested";
/// `tengu_cost_summary_generated` — `/cost` summary payload produced.
pub const SUMMARY_GENERATED: &str = "tengu_cost_summary_generated";
/// `tengu_cost_unknown_model` — a model lacked a pricing-table entry.
pub const UNKNOWN_MODEL: &str = "tengu_cost_unknown_model";
/// `tengu_cost_batch_discount_applied` — M4-only: `/v1/messages/batches` discount.
pub const BATCH_DISCOUNT_APPLIED: &str = "tengu_cost_batch_discount_applied";
/// `tengu_cost_pricing_table_refreshed` — pricing table reloaded.
pub const PRICING_TABLE_REFRESHED: &str = "tengu_cost_pricing_table_refreshed";
/// `tengu_cost_session_total_updated` — per-session aggregate moved.
pub const SESSION_TOTAL_UPDATED: &str = "tengu_cost_session_total_updated";
/// `tengu_cost_persistence_failed` — cost-state flush to disk failed.
pub const PERSISTENCE_FAILED: &str = "tengu_cost_persistence_failed";

pub(crate) const NAMES: &[&str] = &[
    BUDGET_WARNING,
    BUDGET_EXCEEDED,
    SUMMARY_REQUESTED,
    SUMMARY_GENERATED,
    UNKNOWN_MODEL,
    BATCH_DISCOUNT_APPLIED,
    PRICING_TABLE_REFRESHED,
    SESSION_TOTAL_UPDATED,
    PERSISTENCE_FAILED,
];

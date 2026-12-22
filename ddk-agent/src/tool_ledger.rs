// Modified for DDK from ADK-Rust 77ec8a22 (crate name).
//! Action-ledger bracketing for `LlmAgent`.
//!
//! The agent records a [`ToolEffect::NonIdempotent`] call in
//! [`RunConfig::action_ledger`](ddk_core::RunConfig::action_ledger) after the governed path
//! authorizes it and before it executes, and records its outcome after the effect-gated
//! retries end. The step itself is [`ddk_core::begin_ledgered_call`].

use ddk_core::{InvocationContext, LedgerAnswer, LedgeredCall, ToolEffect};
use serde_json::Value;

pub use ddk_core::held_call_ledger_key;
pub(crate) use ddk_core::interrupted_call_response;

/// [`ddk_core::begin_ledgered_call`] under the invocation's run configuration.
///
/// # Errors
///
/// Returns `audit.record_failed`, which ends the run, when an outcome-unknown answer
/// cannot be audited under [`AuditFailureMode::Block`](ddk_core::audit_log::AuditFailureMode::Block).
pub(crate) async fn begin_ledgered_call(
    ctx: &dyn InvocationContext,
    effect: ToolEffect,
    key: String,
    name: &str,
    args: &Value,
) -> ddk_core::Result<Result<Option<LedgeredCall>, LedgerAnswer>> {
    ddk_core::begin_ledgered_call(ctx.run_config(), ctx, effect, key, name, args).await
}

/// [`ddk_core::record_outcome_unknown`] under the invocation's run configuration.
///
/// # Errors
///
/// Returns `audit.record_failed` when the record cannot be written under
/// [`AuditFailureMode::Block`](ddk_core::audit_log::AuditFailureMode::Block).
pub(crate) async fn record_outcome_unknown(
    ctx: &dyn InvocationContext,
    name: &str,
    args: &Value,
    cause: &str,
) -> ddk_core::Result<()> {
    ddk_core::record_outcome_unknown(ctx.run_config(), ctx, name, args, cause).await
}

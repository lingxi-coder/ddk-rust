// Reduced from LingXi `harness-runtime/crates/cost/src/lib.rs`: only what the tools here use.
//! Cost subsystem: pricing catalog, token/non-token usage aggregation, a
//! saturating-arithmetic cost calculator, an in-process cost tracker, a
//! budget enforcer, and (M3-05) cost-event emission + budget alarms +
//! `/cost` data API.
//!
//! See design spec §7 (Cost), the M1 plan for the M1 scope, and the M3
//! engine-completion design (`docs/superpowers/specs/2026-05-23-m3-engine-completion-design.md`)
//! for the M3-05 extensions.
#![forbid(unsafe_code)]
// Documentation debt, not a decision that docs do not matter: this crate had
// 7 undocumented public item(s) when `missing_docs` was measured across the
// workspace (2026-09-16). The lint stays `warn` at the workspace level so a NEW
// crate still inherits the requirement; this allow is scoped here so the debt
// is visible per crate and can be repaid one crate at a time by deleting this
// line.
#![allow(missing_docs)]
// Dead code kept visible, not swept: this crate had 3 item(s) rustc could
// reach from nothing when the workspace was measured (2026-09-16). The lint
// stays `warn` at the workspace level so a NEW crate still inherits it; this
// allow is scoped here so the count is per crate and repayable by deleting this
// line. This is the category where "named, computed, never wired" hides — some
// of these read like features that were built and never connected. Each wants a
// decision (delete, or wire), not a blanket deletion.
// ⚠️ The count above is ONE macOS, lib-target measurement. It is not a list of
// deletable items — see docs/HANDOFF-dead-code-adjudication-2026-09-17.md,
// which records two near-misses where it said "dead" about live code.
#![allow(dead_code)]
pub mod usage;
pub use usage::{ApiSpeed, ServerToolUsage, TokenUsage, Usage};

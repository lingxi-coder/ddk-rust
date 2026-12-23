// Reduced from LingXi `harness-runtime/crates/hooks/src/lib.rs`: only what the tools here use.
//! Hook system — 28-event observability + intervention plane.
//!
//! Hooks fire around tool dispatch, session lifecycle, permission requests,
//! and many other engine touchpoints. Each registered hook can observe an
//! event and optionally return a [`HookResponse`] that blocks, approves, or
//! mutates the in-flight action.
//!
//! M1.4 ships the data model and an executor scaffold: the 28-variant event
//! enum, hook definition / source taxonomy, response aggregation, the
//! [`HookExecutorImpl`], and the [`SsrfGuard`]. The full Command / HTTP /
//! Agent executor bodies and the in-flight tracker land in Plan 09.
//!
//! See spec §9 (Hook System) and D17 (Runtime boundary — no direct tokio).

#![forbid(unsafe_code)]
// Documentation debt, not a decision that docs do not matter: this crate had
// 61 undocumented public item(s) when `missing_docs` was measured across the
// workspace (2026-09-16). The lint stays `warn` at the workspace level so a NEW
// crate still inherits the requirement; this allow is scoped here so the debt
// is visible per crate and can be repaid one crate at a time by deleting this
// line.
#![allow(missing_docs)]
pub mod attachment;
pub mod cwd_changed_firer;
pub mod registry;
pub mod task_completed_firer;
pub mod task_created_firer;
pub use cwd_changed_firer::{CwdChangedFire, CwdChangedFirer, OptionalCwdChangedFirer};
pub use registry::HookContext;
pub use task_completed_firer::{OptionalTaskCompletedFirer, TaskCompletedFire, TaskCompletedFirer};
pub use task_created_firer::{OptionalTaskCreatedFirer, TaskCreatedFire, TaskCreatedFirer};

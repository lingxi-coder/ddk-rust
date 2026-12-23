// Reduced from LingXi `harness-runtime/crates/cron/src/lib.rs`: only what the tools here use.
//! Cron scheduler subsystem (spec §28).
//!
//! Provides four modules:
//! - [`schedule`] — 5-field cron expression parser + minute-boundary matcher.
//! - [`lock`] — cross-process file lock with PID-liveness detection (A9).
//! - [`scheduler`] — tick loop wired to [`tasks::TaskRegistry`].
//! - [`tasks_file`] — single-file `scheduled_tasks.json` persistence shape
//!   (1:1 with claude-code `cronTasks.ts`), shared by the tools and scheduler.
//!
//! Unsafe code is permitted in this crate (workspace override) because
//! [`scheduler::pid_alive_check`] uses platform FFI (`libc::kill` on Unix,
//! `OpenProcess` on Windows) to detect stale lockholders. The unsafe block is
//! isolated to that single function.

// The workspace sets `unsafe_code = "deny"` rather than `forbid` precisely so a
// crate with audited platform FFI can opt out here, the way `platform-posix`
// does for `libc::setsid()`. Taken as a crate-level allow instead of a private
// copy of the whole workspace lint table: that copy is why this crate silently
// stopped tracking workspace lint decisions and accumulated findings the rest
// of the tree had already ruled on, and carried `unsafe_code = "allow"` where
// the workspace says deny.
#![allow(unsafe_code)]
// Documentation debt, not a decision that docs do not matter: this crate had
// 42 undocumented public item(s) when `missing_docs` was measured across the
// workspace (2026-09-16). The lint stays `warn` at the workspace level so a NEW
// crate still inherits the requirement; this allow is scoped here so the debt
// is visible per crate and can be repaid one crate at a time by deleting this
// line.
#![allow(missing_docs)]

pub mod autonomous_loop;

// `autonomous_loop` was relocated here from `tool-cron` to satisfy §8.1
// dependency layering (command / tool crates may depend on this root-level
// `cron` crate but not on the `tool-cron` tool crate). The re-exports below
// mirror `tool-cron`'s crate-root API so `cron::<Symbol>` resolves for every
// symbol the module previously exposed.
pub use autonomous_loop::{
    bounded_monitor_timeout_ms, bounded_monitors_enabled, is_push_notif_enabled, monitor_duration,
};

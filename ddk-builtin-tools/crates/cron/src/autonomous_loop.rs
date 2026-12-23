// Reduced from LingXi `harness-runtime/crates/cron/src/autonomous_loop.rs`: only what the tools here use.
//! Autonomous-loop subsystem — 1:1 port of the 2.1.191 binary's `T3e` module
//! (`mt(T3e,{resolveLoopFileFire,resolveLoopDefaultFire,resolveAutonomousLoopFire,
//! resetAutonomousLoopDelivered,readLoopFile,…})`, cc_all.txt:504950).
//!
//! The `/loop` dynamic / autonomous modes pass a *sentinel* string back through
//! `ScheduleWakeup`'s `prompt` arg (or a CronCreate prompt). At fire time the
//! runtime resolves the sentinel → the actual tick prompt:
//!   - first delivery: the full autonomous-loop PREAMBLE + the tick instructions
//!   - subsequent deliveries: a short reminder tick only ("the long instructions
//!     stay in the cached message-prefix").
//!
//! Sentinels (binary literals):
//!   - `<<autonomous-loop>>`         (`Wst`) — CronCreate-based autonomous loop
//!   - `<<autonomous-loop-dynamic>>` (`Jke`) — ScheduleWakeup self-paced loop
//!   - `<<loop.md>>`                 (`rKi`) — CronCreate loop.md-tasks loop
//!   - `<<loop.md-dynamic>>`         (`lFt`) — ScheduleWakeup loop.md-tasks loop
//!
//! In 2.1.270, delivery state belongs to the session (`e` in
//! `src_186131770.js`'s `se(e,t)`). [`LoopRuntime`] owns that state so each
//! transcript gets its own initial instructions. Process-global compatibility
//! wrappers remain for isolated callers.
//!
//! FEATURE FLAGS: every gate reads the binary's sync flag reader `nt(key,default)`
//! — ported as [`telemetry::flag_bool`] (an empty cached snapshot by default →
//! returns `default`, i.e. the shipped binary's GrowthBook-absent behavior) —
//! with the binary's EXACT per-gate env-vs-flag split:
//!   - resolution gate `isLoopDefaultPromptEnabled` — REMOVED in 2.1.263 (the
//!     flag `tengu_kairos_loop_prompt` no longer exists in the binary); the
//!     sentinel resolvers are unconditional
//!   - dynamic gate `isLoopDynamic` — REMOVED in 2.1.263 (`tengu_kairos_loop_dynamic`
//!     no longer exists); the dynamic `/loop` mode is unconditional
//!   - preamble variant `isLoopPersistentPreambleEnabled` = env `CLAUDE_CODE_LOOP_PERSISTENT` || `nt("tengu_kairos_loop_persistent",false)`
//!   - keepalive gate `isLoopKeepaliveEnabled` = env `CLAUDE_CODE_LOOP_KEEPALIVE` || `nt("tengu_kairos_loop_keepalive",false)`
//!   - `PushNotification` addendum `Yke()` = `nt("tengu_kairos_push_notifications",false)` && `agentPushNotifEnabled` setting
//! With no live GrowthBook fetcher wired (the prod default) every flag is at its
//! shipped `false`, so the whole subsystem is inert and byte-identical to the
//! shipped binary. Tests flip a flag via [`telemetry::test_set_flag`] (binary's
//! `ROt`/`Uvi` override layer) rather than env vars. NOTE: the earlier
//! `LINGXI_LOOP_PROMPT`/`CLAUDE_CODE_LOOP_DYNAMIC` env stand-ins were REMOVED
//! — the binary's `fJr`/`q_e` are flag-only (no env layer), so those envs were a
//! false-positive divergence. Only PERSISTENT/KEEPALIVE keep an env layer (the
//! binary's `YIn`/`iKi` genuinely have one).

/// `Yke` (cc_all.txt:504927): `Rle() && mc("agentPushNotifEnabled",false).value`,
/// where `Rle()` = `nt("tengu_kairos_push_notifications",false)`. Gates the
/// `PushNotification` addendum appended to tick prompts.
// PARITY: the flag `tengu_kairos_push_notifications` is read via `flag_bool`
// (default false, no live GrowthBook) and the `agentPushNotifEnabled` setting is
// not a supported port setting (binary `mc(...,false)` default → false), so
// `Yke()` resolves to `false` and `aFt()`/`Kpc()` render "" — byte-identical to
// the shipped binary's default config. The gate is now STRUCTURALLY 1:1 (it reads
// the real flag) rather than a hardcoded `false`, so it flips correctly if the
// flag/setting are ever enabled.
#[must_use]
pub fn is_push_notif_enabled() -> bool {
    // ONE implementation, hosted in `telemetry` so the orchestrator's
    // monitor-event renderer can gate on the same predicate without taking a
    // dependency on `cron`.
    telemetry::push_notifications_enabled()
}

pub use tasks::handlers::monitor::{
    bounded_monitor_timeout_ms, bounded_monitors_enabled, monitor_duration,
};

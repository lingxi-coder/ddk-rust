// Reduced from LingXi `harness-runtime/crates/core/src/host/traffic_mode.rs`: only what the tools here use.
//! TS-faithful traffic-mode / privacy kernel — port of claude-code's `M7a()` /
//! `ha()` / `F$e()` gate (CC 2.1.207).
//!
//! CC decides whether the CLI restricts non-essential network traffic and/or
//! telemetry from three env vars:
//!
//! ```js
//! function M7a(){
//!   if(process.env.CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC) return "essential-traffic";
//!   if(process.env.DISABLE_TELEMETRY)                        return "no-telemetry";
//!   if(ct(process.env.DO_NOT_TRACK))                          return "no-telemetry";
//!   return "default";
//! }
//! function ha(){  return M7a()==="essential-traffic"; }   // essential-only
//! function F$e(){ return M7a()!=="default"; }             // telemetry disabled
//! function Gvn(){                                          // disabling var name
//!   if(process.env.CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC) return "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC";
//!   if(process.env.DISABLE_TELEMETRY)                        return "DISABLE_TELEMETRY";
//!   if(ct(process.env.DO_NOT_TRACK))                          return "DO_NOT_TRACK";
//!   return null;
//! }
//! ```
//!
//! Byte-parity subtleties:
//!
//! * The first two vars use **plain JS truthiness** — ANY non-empty string
//!   (even `"0"`) disables; only unset or `""` is falsy. Mirrored here by
//!   [`env_present`] (present && non-empty), NOT [`crate::host::env::is_env_truthy`].
//! * `DO_NOT_TRACK` goes through CC's `ct()`, whose body is exactly the
//!   lowercase+trim+in-set{`1`,`true`,`yes`,`on`} predicate of
//!   [`crate::host::env::is_env_truthy`].
//!
//! Naming: LingXi renames `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` to
//! `LINGXI_DISABLE_NONESSENTIAL_TRAFFIC` (the workspace `CLAUDE_CODE_`→`LINGXI_`
//! convention) while still honoring the original spelling as a fallback — the
//! same dual-read pattern as the fast-mode gate in `tui::chat_widget`. The bare
//! vars (`DISABLE_TELEMETRY`, `DO_NOT_TRACK`, `DISABLE_ERROR_REPORTING`) keep
//! their CC names, matching how the repo already consumes `DISABLE_PROMPT_CACHING`
//! / `DISABLE_AUTOUPDATER` verbatim.
//!
//! Deferred: `DISABLE_COST_WARNINGS` (CC `_Dn()`) has exactly two call sites —
//! the exit-time `Cost:` stdout line and the `$5` `tengu_cost_threshold_reached`
//! UI warning — neither surface exists in LingXi yet, so its gate is deferred to
//! whenever that cost-warning surface is ported (do not invent a consumer here).
//! `DISABLE_NON_ESSENTIAL_MODEL_CALLS` is intentionally absent: it has zero hits
//! in the 2.1.207 binary (removed from CC); porting it would be anti-parity.

use crate::host::env::is_env_truthy;

/// Result of the traffic-mode kernel ([`traffic_mode`]) — the three return
/// values of CC's `M7a()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficMode {
    /// `"default"` — no privacy restriction.
    Default,
    /// `"no-telemetry"` — telemetry silenced (`DISABLE_TELEMETRY` / `DO_NOT_TRACK`).
    NoTelemetry,
    /// `"essential-traffic"` — only essential network traffic permitted
    /// (`LINGXI_DISABLE_NONESSENTIAL_TRAFFIC`).
    EssentialTraffic,
}

/// JS `process.env.X` truthiness: the var is present and non-empty. ANY
/// non-empty string (including `"0"` or whitespace) is truthy; only unset or
/// `""` is falsy. Distinct from [`is_env_truthy`], which additionally requires
/// membership in the `{1,true,yes,on}` set.
fn env_present(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.is_empty())
}

/// True when the non-essential-traffic switch is set under either the LingXi
/// spelling (primary) or the original CC spelling (compat fallback).
fn nonessential_traffic_disabled() -> bool {
    env_present("LINGXI_DISABLE_NONESSENTIAL_TRAFFIC")
        || env_present("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")
}

/// `ct(process.env.DO_NOT_TRACK)` — strict `is_env_truthy` parse.
fn do_not_track() -> bool {
    let raw = std::env::var("DO_NOT_TRACK").ok();
    is_env_truthy(raw.as_deref())
}

/// Port of CC `M7a()` — the traffic-mode kernel. Precedence (first match wins):
/// non-essential-traffic ⇒ [`TrafficMode::EssentialTraffic`], then
/// `DISABLE_TELEMETRY` ⇒ [`TrafficMode::NoTelemetry`], then `DO_NOT_TRACK` ⇒
/// [`TrafficMode::NoTelemetry`], else [`TrafficMode::Default`].
#[must_use]
pub fn traffic_mode() -> TrafficMode {
    if nonessential_traffic_disabled() {
        return TrafficMode::EssentialTraffic;
    }
    if env_present("DISABLE_TELEMETRY") {
        return TrafficMode::NoTelemetry;
    }
    if do_not_track() {
        return TrafficMode::NoTelemetry;
    }
    TrafficMode::Default
}

/// Port of CC `F$e()` — true when telemetry is disabled (any non-`Default`
/// mode). This is the gate the init-frame `analytics_disabled` flag and the
/// [`crate`]-wide telemetry sinks read.
#[must_use]
pub fn is_telemetry_disabled() -> bool {
    traffic_mode() != TrafficMode::Default
}

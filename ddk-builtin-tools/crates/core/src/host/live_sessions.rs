// Reduced from LingXi `harness-runtime/crates/core/src/host/live_sessions.rs`: only what the tools here use.
//! Live interactive-session directory (claude-code 2.1.232).
//!
//! Interactive sessions on one machine keep unique names. A user-typed name
//! another live session already holds yields a `name-<adj>-<noun>` (then
//! `name-<adj>-<noun>-N`) variant. `SendMessage` delivers to a bare name that
//! uniquely matches one live session. Inbound policy is
//! `crossSessionInbound`: `default`/`accept`/`hold`/`refuse`.
//!
//! On-disk records are the existing `sessions/<pid>.json` files (same
//! directory `agents_registry` writes). Inbox lines live beside them as
//! `<sessionId>.inbox.jsonl`.
use std::sync::Mutex;

use crate::host::env::{is_env_defined_falsy, is_env_truthy};

/// Read the OS process-start identity used by the live-session registry's
/// PID-reuse guard. This intentionally mirrors the existing registry format
/// instead of introducing another persisted identity field here.
#[cfg(unix)]
pub fn process_start_identity(pid: u32) -> Option<String> {
    if pid <= 1 {
        return None;
    }
    let output = std::process::Command::new("ps")
        .args(["-o", "lstart=", "-p", &pid.to_string()])
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let identity = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!identity.is_empty()).then_some(identity)
}

#[cfg(windows)]
pub fn process_start_identity(pid: u32) -> Option<String> {
    if pid <= 1 {
        return None;
    }
    let script = format!(
        "(Get-Process -Id {pid} -ErrorAction Stop).StartTime.ToUniversalTime().ToString('o')"
    );
    let output = std::process::Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &script,
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let identity = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!identity.is_empty()).then_some(identity)
}

#[cfg(not(any(unix, windows)))]
pub fn process_start_identity(_pid: u32) -> Option<String> {
    None
}

/// Subagent-steer latch (`N7()`). Absent / `"default"` keeps the long
/// session-guidance agent bullet.
static STEER: Mutex<String> = Mutex::new(String::new());

/// Publish the session steer (`default` or a non-default latch).
pub fn set_subagent_steer(steer: &str) {
    *STEER.lock().unwrap_or_else(|e| e.into_inner()) = steer.to_string();
}

/// `N7() === "default"`.
#[must_use]
pub fn subagent_steer_is_default() -> bool {
    if is_env_truthy(std::env::var("LINGXI_SUBAGENT_STEER").ok().as_deref()) {
        return false;
    }
    if is_env_defined_falsy(std::env::var("LINGXI_SUBAGENT_STEER").ok().as_deref()) {
        return true;
    }
    let g = STEER.lock().unwrap_or_else(|e| e.into_inner());
    g.is_empty() || *g == "default"
}

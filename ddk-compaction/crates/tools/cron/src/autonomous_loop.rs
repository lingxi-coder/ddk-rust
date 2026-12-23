// Reduced from LingXi `harness-runtime/crates/cron/src/autonomous_loop.rs`: only the state that a
// compaction resets. DDK has no autonomous loop, so the texts here are their first lines, which
// is what the engine's own test reads.
//! Whether an autonomous loop has got its instructions.

use lingxi_core::types::utf16_json::Utf16JsonProjection;
use std::sync::{Mutex, PoisonError};

/// The prompt of a loop that sets its own pace.
pub const AUTONOMOUS_LOOP_DYNAMIC_SENTINEL: &str = "<<autonomous-loop-dynamic>>";

const PREAMBLE: &str = "# Autonomous loop check\n";
const TICK: &str = "# Autonomous loop tick (dynamic pacing)\n";

/// Whether the instructions were sent since the last compaction.
static DELIVERED: Mutex<bool> = Mutex::new(false);

/// Serializes the tests that use the state.
pub static TEST_SERIAL: Mutex<()> = Mutex::new(());

/// Forgets that the instructions were sent, so the next tick sends them again.
pub fn reset_autonomous_loop_delivered() {
    *DELIVERED.lock().unwrap_or_else(PoisonError::into_inner) = false;
}

/// The prompt of a loop's tick: with the instructions the first time, short after that.
#[must_use]
pub fn resolve_autonomous_loop_fire(sentinel: &Utf16JsonProjection) -> Option<Utf16JsonProjection> {
    if sentinel.string_at("") != Some(AUTONOMOUS_LOOP_DYNAMIC_SENTINEL) {
        return None;
    }
    let mut delivered = DELIVERED.lock().unwrap_or_else(PoisonError::into_inner);
    if std::mem::replace(&mut *delivered, true) {
        return Some(TICK.into());
    }
    Some(format!("{PREAMBLE}\n---\n\n{TICK}").into())
}

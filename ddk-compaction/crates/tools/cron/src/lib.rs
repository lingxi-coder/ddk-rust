// Reduced from LingXi `harness-runtime/crates/tools/cron/src/lib.rs`: only the state that a
// compaction resets.
//! Whether an autonomous loop has got its instructions.
#![forbid(unsafe_code)]

pub mod autonomous_loop;

pub use autonomous_loop::{
    reset_autonomous_loop_delivered, resolve_autonomous_loop_fire, AUTONOMOUS_LOOP_DYNAMIC_SENTINEL,
};

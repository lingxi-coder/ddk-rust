// Reduced from LingXi `harness-runtime/crates/tasks/src/handlers/mod.rs`: only what the tools here use.
//! Per-type task handler stubs.
//!
//! Full implementations land in M2. The M1 stubs exist so dependents can
//! compile against the [`crate::Task`] trait surface.
pub mod local_bash;
pub mod monitor;
pub use local_bash::{LocalBashHandler, NoopStatusSink, TaskStatusSink};
pub use monitor::MonitorHandler;

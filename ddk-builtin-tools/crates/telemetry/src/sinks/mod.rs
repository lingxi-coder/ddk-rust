// Reduced from LingXi `harness-runtime/crates/telemetry/src/sinks/mod.rs`: only what the tools here use.
//! Concrete `AnalyticsSink` implementations: `NoOp` (default), `InMemory` (tests),
//! and the Statsig trait extension point.

pub mod in_memory;
pub mod noop;

pub use in_memory::{InMemorySink, RecordedEvent};
pub use noop::NoOpSink;

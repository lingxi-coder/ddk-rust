// Reduced from LingXi `harness-runtime/crates/core/src/host/mod.rs`: what its compaction uses.
//! Host helpers.

pub mod auto_compact;
pub mod effort;
pub mod effort_table;
pub mod env;
pub mod invoked_skills;
mod orchestrator;
mod source_tool_wire;

pub use orchestrator::SummarizeDirection;
pub use source_tool_wire::SourceToolWireDefinition;

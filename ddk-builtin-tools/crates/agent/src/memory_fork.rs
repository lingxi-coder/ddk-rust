// Reduced from LingXi `harness-runtime/crates/agent/src/memory_fork.rs`: only what the tools here use.
//! Frozen Native wire inputs for host-owned background memory forks.
//!
//! The task-local is an admission carrier only. The spawner captures its value
//! into the child context before allocating the worker, and every model call
//! then owns an explicit projection. Ordinary Agent calls never consume it.

use lingxi_core::host::{task_delivery::TaskDeliveryRequest, SourceToolWireDefinition};
use lingxi_core::types::{utf16_json::Utf16JsonProjection, MessageId};
use lingxi_llm_client::providers::anthropic::system_prompt::SystemPromptInput;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

mod results;
pub use results::MemoryToolResults;

pub use lingxi_core::host::memory_tool_scope::{
    current_memory_settlement as current_settlement, with_memory_settlement as with_settlement,
    MemoryForkLease, MemoryForkSettlement,
};

/// Source-backed request facts that flattening the rendered system text loses.
#[derive(Clone)]
pub struct MemoryForkProjection {
    /// Installed at spawn, never on the shared parent snapshot.
    pub tool_results: Option<Arc<MemoryToolResults>>,
    /// Host-only private file-tool state frozen with the inherited history.
    /// This capability is never serialized into the provider request.
    pub tool_invoker: Option<Arc<dyn lingxi_core::host::ToolInvoker>>,
    /// Native source vector, preserving section and cache-boundary identities.
    pub system_prompt_input: Option<SystemPromptInput>,
    /// Parent's source schemas in their original order.
    pub tools: Vec<SourceToolWireDefinition>,
    /// Identity metadata for typed messages already present in the prefix.
    pub typed_attachment_ids: HashSet<MessageId>,
    /// Native task-delivery snapshots indexed by durable message identity.
    pub task_deliveries: HashMap<MessageId, TaskDeliveryRequest>,
    /// Exact wire-model source when route resolution alone cannot reproduce it.
    pub model_source: Option<Utf16JsonProjection>,
}

impl std::fmt::Debug for MemoryForkProjection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MemoryForkProjection")
            .field("has_system_source", &self.system_prompt_input.is_some())
            .field("tool_count", &self.tools.len())
            .field("typed_attachment_count", &self.typed_attachment_ids.len())
            .field("task_delivery_count", &self.task_deliveries.len())
            .field("has_model_source", &self.model_source.is_some())
            .finish()
    }
}

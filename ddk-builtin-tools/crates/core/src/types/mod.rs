// Reduced from LingXi `harness-runtime/crates/core/src/types/mod.rs`: only what the tools here use.
//! Shared boundary values for the internal core.
//!
//! IDs, messages, effects, transport DTOs and capability flags are shared by
//! the conversation state and the host capability interfaces.
//!
//! See spec §3 (D16 Shared protocol boundary).

#![forbid(unsafe_code)]
pub mod ids;
pub mod mcp_name;
pub mod messages;
pub mod scope;
pub mod transport;
pub mod utf16_json;
pub use ids::{
    agent_id_in_file_name, AgentId, HookId, McpConnectionId, MessageId, PluginId, PrefetchId,
    RequestId, SessionId, SnapshotId, ToolUseId,
};
pub use mcp_name::normalize_name_for_mcp;
pub use messages::{
    is_nested_media_value, project_per_turn_effort, ApiSystemMessage, ApiSystemOutputConfig,
    CompactActiveGoalState, CompactBoundaryMetadata, CompactGoalOrigin, CompactTrigger,
    ContentBlock, ConversationMessage, DocumentSource, ImageSource, MediaAnalysis,
    MediaObservation, MemoryEntry, MessageRole, ModelFallbackMetadata, PreservedMessages,
    PreservedSegment, RefusalFallbackMetadata,
};
pub use scope::{MemoryEntryTier, Scope, SettingsScope, WritableScope};
pub use transport::{HttpMethod, HttpRequest, HttpResponse, SseEvent};

// Reduced from LingXi `harness-runtime/crates/core/src/types/mod.rs`: what its compaction uses.
//! Message and id types.

pub mod ids;
pub mod messages;
pub mod scope;
pub mod utf16_json;

pub use ids::{
    AgentId, HookId, McpConnectionId, MessageId, PluginId, PrefetchId, RequestId, SessionId,
    SnapshotId, ToolUseId,
};
pub use messages::{
    is_nested_media_value, project_per_turn_effort, ApiSystemMessage, ApiSystemOutputConfig,
    CompactActiveGoalState, CompactBoundaryMetadata, CompactGoalOrigin, CompactTrigger,
    ContentBlock, ConversationMessage, DocumentSource, ImageSource, MediaAnalysis,
    MediaObservation, MemoryEntry, MessageRole, ModelFallbackMetadata, PreservedMessages,
    PreservedSegment, RefusalFallbackMetadata,
};
pub use scope::{MemoryEntryTier, Scope, SettingsScope, WritableScope};

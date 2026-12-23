// Reduced from LingXi `harness-runtime/crates/tool-api/src/context.rs`: only the options of a call.
// Two of them are empty types here, since nothing sets them.
//! Options of a call of the main loop.

use lingxi_core::types::utf16_json::Utf16JsonProjection;
use lingxi_core::types::McpConnectionId;
use std::sync::Arc;

/// How much a Read may add to the context. It has no values.
#[derive(Debug)]
pub enum ReadContextRoom {}

/// The prompts chosen for a model. It has no values.
#[derive(Debug)]
pub enum ResolvedPromptPolicy {}

/// Per-call options.
#[derive(Clone)]
pub struct ToolUseOptions {
    /// Trusted per-query Read allowance. Shared clones retain successful Read
    /// claims; hosts without an authoritative context ceiling leave it absent.
    pub read_context_room: Option<Arc<ReadContextRoom>>,
    /// Owning session's interactivity, independent of background tool approval
    /// behavior. `None` uses `is_non_interactive_session` for legacy callers.
    pub session_interactive: Option<bool>,
    /// The owning request's resolved prompt policy, shared with nested tool
    /// calls. A new model route resolves a new policy instead of mutating it.
    pub prompt_policy: Option<Arc<ResolvedPromptPolicy>>,
    /// Emit debug-level traces from this call.
    pub debug: bool,
    /// Emit verbose informational traces from this call.
    pub verbose: bool,
    /// Identifier of the model driving the main agent loop.
    pub main_loop_model: String,
    /// Active provider profile for [`Self::main_loop_model`], when pinned
    /// (e.g. `github-copilot`). Tools that need provider-aware behavior should
    /// use this instead of unrelated host-specific request builders.
    pub model_profile: Option<String>,
    /// Owning request's live output style. `None` preserves the default style
    /// for hosts that do not provide a style selection.
    pub output_style_is_default: Option<bool>,
    /// Optional cost budget for this call, in nano-USD.
    pub max_budget_nano_usd: Option<u64>,
    /// MCP server connections available for this call.
    pub mcp_clients: Vec<McpConnectionId>,
    /// Whether this invocation must avoid interactive permission prompts.
    /// Background agents set this even when their owning session is interactive.
    pub is_non_interactive_session: bool,
    /// Optional source-preserving system prompt override (replaces the default).
    pub custom_system_prompt: Option<Utf16JsonProjection>,
    /// Optional source-preserving system prompt addendum (appended to the default).
    pub append_system_prompt: Option<Utf16JsonProjection>,
}

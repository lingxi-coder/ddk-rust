//! Tool hooks for calls that a sub-agent makes.
//!
//! The main conversation fires `PreToolUse`, `PostToolUse` and
//! `PostToolUseFailure` from its own dispatcher. A sub-agent reaches its tools
//! through a [`ToolInvoker`](super::tool_invoker::ToolInvoker), which cannot
//! depend on the hooks crate. The agent runner therefore hands the invoker this
//! interface, and the invoker calls it at the same points as the main
//! dispatcher: after the input is validated and before permissions are checked,
//! and again when the tool has finished.

use crate::types::utf16_json::Utf16JsonProjection;
use crate::types::ConversationMessage;
use async_trait::async_trait;
use std::sync::Arc;

/// Facts about one tool call that the invoker resolves.
#[derive(Debug, Clone)]
pub struct ToolHookCall {
    /// Name of the tool as the model called it.
    pub tool_name: String,
    /// Id of the `tool_use` block.
    pub tool_use_id: String,
    /// Permission mode this call is authorized under.
    pub permission_mode: Option<String>,
    /// The agent's conversation before this call, for prompt hooks.
    pub history: Arc<Vec<ConversationMessage>>,
    /// Other names of an MCP tool that a hook matcher may select it by.
    pub mcp_deny_aliases: Vec<String>,
    /// Configured server of an MCP tool.
    pub mcp_server: Option<ToolHookMcpServer>,
}

/// Configured identity of an MCP server, never derived from a tool name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolHookMcpServer {
    /// Raw configuration key as UTF-16 code units.
    pub name: Vec<u16>,
    /// Where the server was configured (`user`, `project`, `plugin`, …).
    pub source: String,
}

/// What the `PreToolUse` hooks decided about a call.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum PreToolUseDecision {
    /// No decision: the ordinary permission check applies.
    #[default]
    None,
    /// Skip the permission prompt. Deny rules, ask rules and safety checks
    /// still apply.
    Allow,
    /// Ask the user, even when a rule would allow the call.
    Ask {
        /// Text the prompt can show.
        reason: Option<Utf16JsonProjection>,
    },
    /// Do not run the tool.
    Block {
        /// Complete tool-result text for the model.
        message: Utf16JsonProjection,
    },
}

/// Result of the `PreToolUse` hooks.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PreToolUseOutcome {
    /// The combined decision.
    pub decision: PreToolUseDecision,
    /// Input that replaces what the model sent.
    pub updated_input: Option<Utf16JsonProjection>,
}

/// How a tool call that ran has ended.
#[derive(Debug, Clone, PartialEq)]
pub enum ToolHookResult {
    /// Fires `PostToolUse`.
    Success {
        /// Structured tool output.
        output: Utf16JsonProjection,
    },
    /// Fires `PostToolUseFailure`.
    Failure {
        /// Error text without any model-facing wrapper.
        error: Utf16JsonProjection,
        /// Whether the call was cancelled instead of failing by itself.
        interrupted: bool,
    },
}

/// Output that a `PostToolUse` hook returned in place of the tool's own.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolOutputRewrite {
    /// The replacement.
    pub output: Utf16JsonProjection,
    /// Set for the older field that applies to MCP tools only.
    pub mcp_only: bool,
}

/// Runs the hooks of one tool call.
///
/// A call can run more than once when a Mod repeats it. `pre_tool_use` starts
/// each run.
#[async_trait]
pub trait ToolHookRunner: Send + Sync {
    /// Run `PreToolUse` hooks on validated input.
    async fn pre_tool_use(
        &self,
        call: &ToolHookCall,
        input: &Utf16JsonProjection,
    ) -> PreToolUseOutcome;

    /// Run `PostToolUse` or `PostToolUseFailure` hooks. The rewrites are in
    /// hook order; the invoker validates each one and keeps the last valid one.
    async fn post_tool_use(
        &self,
        call: &ToolHookCall,
        input: &Utf16JsonProjection,
        result: ToolHookResult,
        duration_ms: u64,
    ) -> Vec<ToolOutputRewrite>;

    /// A rewrite did not match the tool's output schema and was not used.
    fn rewrite_rejected(&self, call: &ToolHookCall, message: Utf16JsonProjection);
}

/// Handle to the hooks of one tool call.
#[derive(Clone)]
pub struct ToolHooks(Arc<dyn ToolHookRunner>);

impl ToolHooks {
    /// Wrap a runner.
    #[must_use]
    pub fn new(runner: Arc<dyn ToolHookRunner>) -> Self {
        Self(runner)
    }
}

impl std::ops::Deref for ToolHooks {
    type Target = dyn ToolHookRunner;

    fn deref(&self) -> &Self::Target {
        self.0.as_ref()
    }
}

impl std::fmt::Debug for ToolHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ToolHooks")
    }
}

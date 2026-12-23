// Reduced from LingXi `harness-runtime/crates/tool-api/src/context.rs`: only what the tools here use.
//! Per-invocation tool context.
//!
//! [`ToolUseContext`] carries everything a tool needs about the surrounding
//! call: conversation history, the active tool-use id, agent id, options,
//! and shared state (content replacement, file-state cache in Plan 10).
use lingxi_core::host::tool_invoker::ToolExecutionPolicy;
use lingxi_core::types::{AgentId, MessageId, SessionId, ToolUseId};
use lingxi_core::SessionState;
use std::sync::Arc;
use tokio::sync::Mutex;

/// Transcript-writer acknowledgments shared with the owning dispatch. A tool
/// may use an invocation identity only after its exact assistant row is durable.
#[derive(Clone)]
pub struct DurableToolOrigins {
    /// Per-(tool-use ID, assistant UUID) durable row acknowledgment or write failure.
    pub sources: Arc<Mutex<std::collections::HashMap<(String, String), Result<String, String>>>>,
    /// Wake pending tools when the dispatch publishes their row acknowledgments.
    pub changed: Arc<tokio::sync::Notify>,
}

/// Meaning of the cancellation token for a tool invocation.
///
/// A model-turn interruption may hand a foreground Bash process to a background
/// task. A host request instead owns its work until it is stopped and settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolCancellationScope {
    /// Streaming/model turn cancellation retains the ordinary handoff behavior.
    ModelTurn,
    /// Cancellation of an external host request must terminate its owned work.
    HostRequest,
}

/// One physical request's pre-response history. Sharing the vector keeps
/// the prepared allocation intact. Call `Arc::make_mut` before a local edit
/// so siblings and retries continue to observe their own generation.
pub type RequestHistory = Arc<Vec<lingxi_core::types::ConversationMessage>>;

/// Per-invocation context passed to every [`crate::Tool`] method that needs
/// to reason about the current call (validation, permission, execution).
///
/// Handles and request history are shared. Source projections are owned.
/// Nested dispatch skips query fields that it immediately refreshes.
#[derive(Clone)]
pub struct ToolUseContext {
    /// Static per-call options (debug flags, budget, system-prompt overrides).
    pub options: ToolUseOptions,
    /// Conversation history up to (but not including) the current call.
    pub messages: RequestHistory,
    /// The tool-use id assigned by the model, if this call is bound to one.
    pub tool_use_id: Option<ToolUseId>,
    /// The current assistant message that owns this tool-use batch, if known.
    /// Main-loop dispatch sets this to the live assistant turn id so tools and
    /// telemetry hooks can attribute validation failures to the current
    /// request. Omitted for call sites that have no current assistant message
    /// (for example isolated unit tests and subagent helper invocations).
    pub assistant_message_id: Option<MessageId>,
    /// The agent that issued this call, if known.
    pub agent_id: Option<AgentId>,
    /// Native per-context nested-memory triggers; independent of file cache.
    pub nested_memory_triggers: Arc<crate::nested_memory_triggers::NestedMemoryTriggers>,
    /// The DISPLAY NAME of the teammate that issued this call, if known
    /// (claude-code `getAgentName()`). For an in-process teammate this is its
    /// human name (e.g. `"researcher"`), NOT the `agent:<uuid>` form of
    /// [`Self::agent_id`]. `None` for the main thread / leader (TS
    /// `getAgentName()` returns `undefined`). The swarm-only `TaskUpdate`
    /// side-effects (auto-owner, owner-change mailbox notification) key on this
    /// NAME so on-disk owners / mailbox senders match what `getAgentStatuses`
    /// looks up (name, never `agent:<uuid>`).
    pub agent_name: Option<String>,
    /// The TEAM NAME the issuing teammate belongs to, if known (claude-code
    /// `getTeammateContext()?.teamName`). Consulted by `getTaskListId()`
    /// (priority 2) so in-process teammates resolve to the leader's on-disk task
    /// directory. `None` for the main thread / standalone sessions.
    pub team_name: Option<String>,
    /// Trusted session that originated a nested subagent tool invocation.
    /// Main-loop calls normally leave this unset because [`Self::session`]
    /// exposes the live session directly. Subagent dispatch has no writable
    /// session state, so recursive Agent, Fusion, and Workflow calls use this
    /// immutable identity to keep their cost and budget accounting attached to
    /// the originating conversation.
    pub origin_session_id: Option<SessionId>,
    /// Trusted host-selected execution policy for this invocation. The nested
    /// dispatch path copies it from `SubagentInvocationContext`; ordinary
    /// callers use [`ToolExecutionPolicy::Ordinary`].
    pub tool_execution_policy: ToolExecutionPolicy,
    /// Trusted effective permission mode for recursive Agent launches. Nested
    /// dispatch derives this from its host override or the enforcing live gate.
    pub trusted_effective_permission_mode: Option<String>,
    /// Host snapshot inherited by ordinary and forked children.
    pub instruction_context: Option<lingxi_core::host::instructions::InstructionContext>,
    /// Mutable session state (M4-04). Tools that mutate the conversation
    /// (`TodoWrite`, `EnterPlanMode`, `ExitPlanMode`) acquire the `Mutex`
    /// before reading or writing. `None` for legacy call sites that have not
    /// wired a session yet; M4-04 tools surface a clear error in that case.
    pub session: Option<Arc<Mutex<SessionState>>>,
    /// Per-call cancellation token. Fired by the streaming executor when a
    /// sibling Bash tool errors (or the user interrupts). Phase 1 carries it;
    /// the Bash/subprocess tools observe it in Phase 2 to kill in-flight work.
    /// `None` for batched/legacy call sites.
    pub cancel: Option<tokio_util::sync::CancellationToken>,
    /// Trusted origin that determines whether cancellation may hand work off.
    pub cancellation_scope: ToolCancellationScope,
    /// Per-agent working directory OVERRIDE (claude-code's `agentWorktree` /
    /// `cwd`, threaded into the agent's `AsyncLocalStorage` cwd that every tool
    /// reads via `Mt()`). `Some` ONLY for a subagent isolated in a git worktree
    /// (`isolation:"worktree"`) or given an explicit `cwd` — the dispatch invoker
    /// populates it from [`crate::SubagentInvocationContext::cwd`]. Filesystem and
    /// shell tools resolve their base directory from this when present, else from
    /// the shared session [`crate::BuiltinToolContext::workspace`]. `None` for the
    /// main thread and every non-isolated call (byte-identical to before).
    pub cwd: Option<std::path::PathBuf>,
    /// (`/rewind`) Pre-edit file-history backup hook. The `Edit`/`Write`/
    /// `NotebookEdit` tools call `track_edit(path)` through this BEFORE writing,
    /// so `/rewind` can restore the pre-edit content. `None` (tests / no
    /// checkpointing) makes every write untracked (no behavior change).
    pub file_history: Option<Arc<dyn lingxi_core::host::FileHistorySink>>,
    // File state cache wired in Plan 10.
}

impl ToolUseContext {
    /// Clone retained tool-owned state without copying query data that the
    /// nested invoker immediately refreshes from trusted host facts.
    pub(crate) fn clone_for_nested_refresh(&self) -> Self {
        Self {
            options: self.options.clone(),
            messages: Arc::default(),
            tool_use_id: self.tool_use_id.clone(),
            assistant_message_id: self.assistant_message_id,
            agent_id: self.agent_id,
            nested_memory_triggers: self.nested_memory_triggers.clone(),
            agent_name: self.agent_name.clone(),
            team_name: self.team_name.clone(),
            origin_session_id: self.origin_session_id,
            tool_execution_policy: self.tool_execution_policy,
            trusted_effective_permission_mode: self.trusted_effective_permission_mode.clone(),
            instruction_context: self.instruction_context.clone(),
            session: self.session.clone(),
            cancel: self.cancel.clone(),
            cancellation_scope: self.cancellation_scope,
            cwd: self.cwd.clone(),
            file_history: self.file_history.clone(),
        }
    }
}

/// Per-call options that travel inside [`ToolUseContext`].
#[derive(Clone)]
pub struct ToolUseOptions {
    /// Trusted per-query Read allowance. Shared clones retain successful Read
    /// claims; hosts without an authoritative context ceiling leave it absent.
    pub read_context_room: Option<Arc<crate::read_context_room::ReadContextRoom>>,
    /// The owning request's resolved prompt policy, shared with nested tool
    /// calls. A new model route resolves a new policy instead of mutating it.
    pub prompt_policy: Option<Arc<lingxi_core::host::prompt_policy::ResolvedPromptPolicy>>,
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
    /// Whether this invocation must avoid interactive permission prompts.
    /// Background agents set this even when their owning session is interactive.
    pub is_non_interactive_session: bool,
}

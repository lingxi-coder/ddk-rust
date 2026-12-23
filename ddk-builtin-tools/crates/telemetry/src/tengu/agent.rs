// Reduced from LingXi `harness-runtime/crates/telemetry/src/tengu/agent.rs`: only what the tools here use.
//! `tengu_agent_*` event schemas — 30 events emitted by the agent loop and
//! orchestration layer (M5 owner; M3-06 schema lock).
//!
//! Spec §7 line 757-762. Field sets sourced from the M3-02 plan reference
//! and the `claude-code` @ 6a25909 agent-loop emitters. User-derived string
//! fields are typed [`Verified`](crate::Verified); truncated user content
//! is [`PiiTagged`](crate::PiiTagged).

// -- Event name constants (byte-locked) ---------------------------------------

/// `tengu_agent_started` — agent loop bootstrapped, before first turn.
pub const STARTED: &str = "tengu_agent_started";
/// `tengu_agent_completed` — agent loop exited normally (stop condition met).
pub const COMPLETED: &str = "tengu_agent_completed";
/// `tengu_agent_failed` — agent loop exited with an unrecoverable error.
pub const FAILED: &str = "tengu_agent_failed";
/// `tengu_agent_cancelled` — caller (or killswitch) cancelled the loop.
pub const CANCELLED: &str = "tengu_agent_cancelled";
/// `tengu_agent_turn_started` — fired before sending the model request for a turn.
pub const TURN_STARTED: &str = "tengu_agent_turn_started";
/// `tengu_agent_turn_completed` — fired after the turn's response/tool cycle finished.
pub const TURN_COMPLETED: &str = "tengu_agent_turn_completed";
/// `tengu_agent_turn_failed` — turn ended in an error (tool or API failure).
pub const TURN_FAILED: &str = "tengu_agent_turn_failed";
/// `tengu_agent_subagent_dispatched` — Agent tool spawned a subagent.
pub const SUBAGENT_DISPATCHED: &str = "tengu_agent_subagent_dispatched";
/// `tengu_agent_subagent_completed` — dispatched subagent returned successfully.
pub const SUBAGENT_COMPLETED: &str = "tengu_agent_subagent_completed";
/// `tengu_agent_subagent_failed` — dispatched subagent errored.
pub const SUBAGENT_FAILED: &str = "tengu_agent_subagent_failed";
/// `tengu_agent_memory_loaded` — LINGXI.md / memory files merged into prompt.
pub const MEMORY_LOADED: &str = "tengu_agent_memory_loaded";
/// `tengu_agent_system_prompt_built` — final system prompt was assembled.
pub const SYSTEM_PROMPT_BUILT: &str = "tengu_agent_system_prompt_built";
/// `tengu_agent_persona_resolved` — output style / persona was selected.
pub const PERSONA_RESOLVED: &str = "tengu_agent_persona_resolved";
/// `tengu_agent_compaction_triggered` — compaction decided to fire this turn.
pub const COMPACTION_TRIGGERED: &str = "tengu_agent_compaction_triggered";
/// `tengu_agent_compaction_completed` — compaction summary was applied to history.
pub const COMPACTION_COMPLETED: &str = "tengu_agent_compaction_completed";
/// `tengu_agent_compaction_failed` — compaction errored; the loop fell back to raw history.
pub const COMPACTION_FAILED: &str = "tengu_agent_compaction_failed";
/// `tengu_agent_resume_started` — `/resume` began restoring a prior session.
pub const RESUME_STARTED: &str = "tengu_agent_resume_started";
/// `tengu_agent_resume_completed` — resume succeeded; the loop is ready to continue.
pub const RESUME_COMPLETED: &str = "tengu_agent_resume_completed";
/// `tengu_agent_resume_failed` — resume errored (corrupt state, missing transcript, etc.).
pub const RESUME_FAILED: &str = "tengu_agent_resume_failed";
/// `tengu_agent_fork_started` — fork began (compaction summarizer or side-quest).
pub const FORK_STARTED: &str = "tengu_agent_fork_started";
/// `tengu_agent_fork_completed` — forked agent returned its summary/result.
pub const FORK_COMPLETED: &str = "tengu_agent_fork_completed";
/// `tengu_agent_fork_failed` — forked agent errored.
pub const FORK_FAILED: &str = "tengu_agent_fork_failed";
/// `tengu_agent_state_persisted` — agent state checkpoint was written to disk.
pub const STATE_PERSISTED: &str = "tengu_agent_state_persisted";
/// `tengu_agent_state_loaded` — agent state was rehydrated from disk.
pub const STATE_LOADED: &str = "tengu_agent_state_loaded";
/// `tengu_agent_state_load_failed` — state rehydration errored.
pub const STATE_LOAD_FAILED: &str = "tengu_agent_state_load_failed";
/// `tengu_agent_idle_timeout` — no activity within the idle window; loop self-cancelled.
pub const IDLE_TIMEOUT: &str = "tengu_agent_idle_timeout";
/// `tengu_agent_killswitch_activated` — killswitch tripped (user / engine / remote).
pub const KILLSWITCH_ACTIVATED: &str = "tengu_agent_killswitch_activated";
/// `tengu_agent_loop_iteration` — periodic loop-state snapshot (sampled).
pub const LOOP_ITERATION: &str = "tengu_agent_loop_iteration";
/// `tengu_agent_message_added` — a message was appended to the conversation history.
pub const MESSAGE_ADDED: &str = "tengu_agent_message_added";
/// `tengu_agent_message_truncated` — a message exceeded the per-message cap and was truncated.
pub const MESSAGE_TRUNCATED: &str = "tengu_agent_message_truncated";

/// `tengu_auto_mode_denial_limit_exceeded` — the auto-mode classifier denial
/// **circuit breaker** tripped (claude `dSm`, binary v2.1.183 offset ~205930031).
/// Fired by [`permission::denial_tracking::DenialTrackingState::trip`] when the
/// consecutive (`>=3`) or total (`>=20`) classifier-denial limit is crossed.
/// Fields: `limit` (`"total"`|`"consecutive"`), `mode` (`"headless"`|`"cli"`,
/// from `shouldAvoidPermissionPrompts`), `messageID`, `consecutiveDenials`,
/// `totalDenials`, `toolName`. Like [`AUTO_MODE_DECISION`] this belongs to the
/// auto-mode/classifier flow and is deliberately NOT in the count-locked
/// [`NAMES`] / `ALL_EVENT_NAMES` registry fixture (a snapshot of an OLDER claude
/// event set). It is also kept OUT of [`AGENT_TOOL_NAMES`] (string-locked to the
/// 5 AgentTool-flow events); its name is byte-locked by its own test.
pub const AUTO_MODE_DENIAL_LIMIT_EXCEEDED: &str = "tengu_auto_mode_denial_limit_exceeded";

/// Order-locked array of all 30 names; consumed by `tengu::ALL_EVENT_NAMES`.
pub(crate) const NAMES: &[&str] = &[
    STARTED,
    COMPLETED,
    FAILED,
    CANCELLED,
    TURN_STARTED,
    TURN_COMPLETED,
    TURN_FAILED,
    SUBAGENT_DISPATCHED,
    SUBAGENT_COMPLETED,
    SUBAGENT_FAILED,
    MEMORY_LOADED,
    SYSTEM_PROMPT_BUILT,
    PERSONA_RESOLVED,
    COMPACTION_TRIGGERED,
    COMPACTION_COMPLETED,
    COMPACTION_FAILED,
    RESUME_STARTED,
    RESUME_COMPLETED,
    RESUME_FAILED,
    FORK_STARTED,
    FORK_COMPLETED,
    FORK_FAILED,
    STATE_PERSISTED,
    STATE_LOADED,
    STATE_LOAD_FAILED,
    IDLE_TIMEOUT,
    KILLSWITCH_ACTIVATED,
    LOOP_ITERATION,
    MESSAGE_ADDED,
    MESSAGE_TRUNCATED,
];

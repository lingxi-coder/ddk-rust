// Reduced from LingXi `harness-runtime/crates/core/src/host/mod.rs`: only what the tools here use.
//! Internal host capability contracts and cross-platform primitives.
//!
//! Domain crates depend on these contracts; platform crates implement OS and
//! device capabilities. The runtime assembles concrete capabilities for hosts.
//!
//! See spec §4 (Trait System) and D17 (Runtime boundary).

// Platform filesystem primitives are safe by default. The Windows rooted-file
// implementation is the sole exception: the standard library has no
// handle-relative open/rename API, so that module wraps a small audited set of
// `ntdll` calls. Keeping this at `deny` lets the exception remain item-scoped.
#![deny(unsafe_code)]
// Documentation debt, not a decision that docs do not matter: this crate had
// 151 undocumented public item(s) when `missing_docs` was measured across the
// workspace (2026-09-16). The lint stays `warn` at the workspace level so a NEW
// crate still inherits the requirement; this allow is scoped here so the debt
// is visible per crate and can be repaid one crate at a time by deleting this
// line.
#![allow(missing_docs)]
// Dead code kept visible, not swept: this crate had 6 item(s) rustc could
// reach from nothing when the workspace was measured (2026-09-16). The lint
// stays `warn` at the workspace level so a NEW crate still inherits it; this
// allow is scoped here so the count is per crate and repayable by deleting this
// line. This is the category where "named, computed, never wired" hides — some
// of these read like features that were built and never connected. Each wants a
// decision (delete, or wire), not a blanket deletion.
// ⚠️ The count above is ONE macOS, lib-target measurement. It is not a list of
// deletable items — see docs/HANDOFF-dead-code-adjudication-2026-09-17.md,
// which records two near-misses where it said "dead" about live code.
#![allow(dead_code)]
pub mod prompt_policy;
pub mod session_context;

/// The claude-code version LingXi replicates byte-for-byte (the parity target),
/// distinct from this workspace's own `CARGO_PKG_VERSION`. claude-code embeds its
/// `VERSION` in outward-facing identifiers — the `AI_AGENT` child-env value
/// (`claude-code_2-1-267_agent`) and the WebFetch `User-Agent`
/// (`claude-code/2.1.267`). LingXi is a 1:1 copy, so it presents the same string.
/// Single source of truth (R-V1) so the AI_AGENT and User-Agent stamps never drift.
///
/// Raised 2.1.241 → 2.1.245 on 2026-08-25, once the main query-loop identity
/// (`querySource` / `print` vs non-interactive) matched the 2.1.245 binary.
/// Raised 2.1.246 → 2.1.252 on 2026-08-30 after the mcp/plugin byte-alignment
/// backlog was implemented against the newer oracle.
/// Raised 2.1.252 → 2.1.267 on 2026-09-10, after the 2.1.267 sweep: the oracle's
/// own `VERSION:"2.1.267"` sits in the metadata object that `Ma()` (User-Agent)
/// and `RMn()` (AI_AGENT) both read, and both templates are unchanged —
/// `claude-code/${…VERSION}` and `claude-code_${…VERSION.replace(/\./g,"-")}_${e}`
/// — so only the number moves. What the bump does NOT claim: the gaps the sweep
/// found are classified, not closed. Plugin surface modules and the JSX render
/// runtime were registered divergences. The then-disabled `SubagentHandback`
/// gate is enabled by default in 2.1.286; its old exemption has been retired.
///
/// The bump is deliberately LAST. It is what this session tells servers and child
/// processes it is, so raising it before the behaviour matched would overstate
/// the port — and the port has been burned by the opposite error too (it once
/// advertised 2.1.217 while implementing 2.1.220), which is why every outward
/// identifier derives from this one constant — including the LSP `clientInfo`,
/// which kept its own copy until this bump and would have been the next thing to
/// drift (oracle: `clientInfo:{name:"Claude Code",version:{…}.VERSION}`).
///
/// ## 2.1.270 sweep, 2026-09-14 — HELD at 2.1.267, deliberately
///
/// The 2.1.270 backlog is now swept to the bottom: every item is implemented,
/// verified as not-a-gap, or sized against the code with its evidence recorded
/// next to the thing that makes it true. This number still does NOT move, and
/// the reason is the rule above rather than an oversight.
///
/// Implemented this round: the `!` rule negation (HP-7, 2.1.269), inline-skill
/// `disallowed-tools` (MP-1), `/output-style`'s reinstatement (CLI-1, 2.1.269)
/// with a runtime switch that actually takes effect, the `Proactive` and
/// `Concise` built-in output styles with their per-turn reminders, the 1 GiB
/// persisted-tool-result cap (TL-6, 2.1.266), and the keep-recent clear's
/// persist hook (CMP-2).
///
/// The four items recorded by that sweep have since changed. The 2026-09-30
/// audit found the following live state (see docs/parity/claude-code-2.1.286.md):
///
/// * **CLI-4** `/cost` prompt-cache reporting — now wired to actual prepared
///   requests, stream/fallback usage and dispatch-time TTL. Exact mixed-TTL
///   breakdown presence remains an SDK-level evidence gap.
/// * **CLI-5** `bashEditDiffEnabled` — implemented in tool-shell's
///   `bash_edit_diff` and wired into the desktop composition root.
/// * **HP-6** `sandbox.credentials.awsPairs` — one field of a credential-masking
///   MITM proxy that substitutes sentinels for real secrets and RE-SIGNS AWS
///   SigV4 requests; the field is meaningless without the proxy.
/// * **CMP-1** summarize / summarize-up-to — implemented by the orchestrator's
///   live `summarize_at` path; host UI acceptance is a separate check.
///
/// The 2.1.286 audit includes new contracts beyond those four. Keep the existing
/// advertised baseline until that audit is complete; a reference binary's
/// version or passing local output hashes alone do not establish parity.
pub const CLAUDE_CODE_VERSION: &str = "2.1.267";

pub mod agent_name_registry;
pub mod agent_processes;
pub mod agent_statistics;
pub mod budget;
pub mod clock;
pub mod commands;
pub mod display;
pub mod effort;
pub mod env;
pub mod file_history_sink;
pub mod filesystem;
pub mod fusion;
pub mod fusion_strategy;

pub use fusion_strategy::{FusionStrategyError, FusionStrategyRef, FusionStrategySelection};
mod guard_pattern;
pub mod handback;
pub mod http;
pub mod live_sessions;
pub mod mailbox;
pub mod request_history;
pub use request_history::{NativeRequestHistoryMetadata, TaskDeliveryHistoryEnvelope};
// MCP's wire DTOs and the `McpTransport` interface live in `mcp-wire` so an out-of-tree
// service can implement a transport without the engine; the old path stays.
pub use mcp_wire::transport as mcp;
pub mod model_attempt;
pub mod model_capabilities;
pub mod model_safety;
pub mod observer_pairing;
pub mod orchestrator;
pub mod permission_gate;
pub mod plan_files;
pub mod plan_slug;
pub mod process;
pub mod prompting_gate;
pub mod read_auto_allow;
// The rooted filesystem primitives live in the `rooted-fs` crate; re-exporting
// the crate keeps `host::rooted_fs::…` resolving for every caller.
pub use ::rooted_fs;
pub mod runtime;
pub mod sandbox;
pub mod session_flags;
pub mod session_retention;
pub mod source_tool_wire;
pub mod subagent_output;
pub mod subagent_output_guard;
pub mod subagent_spawn;
pub mod task_activity;
pub mod task_delivery;
pub mod task_registry;
pub mod team_registry;
pub mod team_spawn;
pub mod tool_hooks;
pub mod tool_invoker;
pub mod traffic_mode;
pub mod workflow_output;
pub use session_retention::{
    SessionRetentionError, SessionRetentionGate, SessionRetentionPin, SessionRetirement,
};
pub mod worktree;
pub use source_tool_wire::SourceToolWireDefinition;

pub use ::rooted_fs::{
    atomic_write_pinned, lock_exclusive_pinned, open_read_file_pinned, sync_parent_pinned,
    truncate_file_pinned, AtomicWriteOptions, RootIdentity, RootedFileLock,
};
pub use budget::{
    BudgetCommitReceipt, BudgetEnforcerHandle, BudgetError, BudgetReservationId,
    BudgetSettlementReceipt,
};
pub use clock::Clock;
pub use commands::{SlashCommandDispatcher, SlashDispatchResult, SlashSkillIdentity};
pub use file_history_sink::FileHistorySink;
pub use filesystem::{
    apply_line_window, file_content_from_prefix_bytes, FileContent, FileEvent, FileEventKind,
    FileSystem, FileSystemCacheIdentity, FileWatchScope, FlockGuard, FsError,
};
pub use fusion::{
    is_fusion_panel_type, normalize_dimensions, normalize_dimensions_for, panel_never_dispatched,
    parse_fusion_model_ref, parse_fusion_models, render_fusion_material, truncate_at_char_boundary,
    truncate_tail, validate_panel_report, validate_verify_commands, ClaimVerdict,
    DurableFusionOutboxRecord, DurableFusionTerminalRecord, EvidenceCheckCounts,
    EvidenceCheckStatus, EvidenceKind, FusionActivation, FusionAgentSurface, FusionAnalysis,
    FusionAttemptSettlementStatus, FusionContradiction, FusionCostClass, FusionError,
    FusionExecutor, FusionImplementHost, FusionInheritance, FusionLatencyClass, FusionModelChoice,
    FusionModelHints, FusionModelRef, FusionModelRole, FusionOrigin, FusionPanelMode,
    FusionPreparedSummary, FusionPreset, FusionProgress, FusionPublicationReceipt,
    FusionPublicationStatus, FusionRequest, FusionResult, FusionRunControl, FusionRunFacts,
    FusionRunFactsRecorder, FusionRunId, FusionRunIdentity, FusionRunOutcome, FusionRunRecorder,
    FusionRunRecorderFactory, FusionSlashPublicationTarget, FusionStage, FusionStatus,
    FusionStrategyMetadata, FusionSubmission, FusionTerminalCapability, FusionTiming,
    FusionUniqueInsight, FusionUsage, ImplementConfirmation, MaterialClaim, MaterialEvidence,
    PanelClaim, PanelEvidence, PanelMaterial, PanelOutcome, PanelPatch, PanelPosition, PanelReport,
    PanelRisk, PanelRunStatus, PanelVerification, PreparedFusionRun, RiskSeverity, SupportedPoint,
    VerificationOutcome, VerificationRun, VerifiedClaim, DEFAULT_FUSION_DIMENSIONS,
    DEFAULT_FUSION_DIMENSION_DESCRIPTIONS, DEFAULT_IMPLEMENT_FUSION_DIMENSIONS,
    DEFAULT_IMPLEMENT_FUSION_DIMENSION_DESCRIPTIONS, FUSION_ANALYST_TYPE, FUSION_IMPLEMENTER_TYPE,
    FUSION_MATERIAL_ANALYSIS_BYTE_CAP, FUSION_MATERIAL_ANSWERS_BYTE_BUDGET,
    FUSION_MATERIAL_ANSWER_BYTE_CAP, FUSION_MATERIAL_DIFF_BYTE_CAP, FUSION_MATERIAL_ITEM_BYTE_CAP,
    FUSION_MATERIAL_LOCATOR_BYTE_CAP, FUSION_MATERIAL_MAX_CLAIM_EVIDENCE,
    FUSION_MATERIAL_MAX_ITEMS, FUSION_MATERIAL_MAX_PATCH_FILES, FUSION_MATERIAL_SUMMARY_BYTE_CAP,
    FUSION_MATERIAL_TOTAL_BYTE_CAP, FUSION_MAX_PANEL, FUSION_MAX_VERIFY_COMMANDS,
    FUSION_MAX_VERIFY_COMMAND_BYTES, FUSION_MIN_PANEL, FUSION_PANEL_POOL_CAP, FUSION_PANEL_TYPE,
    FUSION_SCHEMA_VERSION, FUSION_VERIFICATION_OUTPUT_BYTE_CAP,
};

/// Test-only adapters that exercise the current prepared-run contract.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    pub use super::fusion::prepared_from_oneshot;
}

pub use handback::{
    BeginHandbackRun, HandbackAdmissionError, HandbackAdmissionOutcome, HandbackDisposition,
    HandbackEnvelope, HandbackPeerOrigin, HandbackReceipt, HandbackRecipient, HandbackReport,
    HandbackRunKey, HandbackRunToken, HandbackSessionScope, HandbackState, PreparedHandbackReport,
    ReportReview, ReportingAdmission,
};
pub use http::{HttpError, HttpTransport, RawByteStreamWithMeta, ResolvedAddressOverride};
pub use mailbox::{
    MailboxError as RouterMailboxError, MailboxMessage, MailboxRouterHandle, RouteAck,
};
pub use mcp::*;
pub use model_attempt::{
    ModelAttemptBillingMode, ModelAttemptContext, ModelAttemptContextError,
    ModelAttemptRegistrationId, ModelAttemptRun, ModelAttemptStage,
};
pub use orchestrator::{ModelProvenance, ModelRouteAnchor, ModelSourceBinding};
pub use permission_gate::{
    AutoModePrompt, ClassifierOnlyOnBlock, ClassifierOnlyOutcome, ClassifierOnlyPolicy,
    ClassifierOnlyReviewRequest, NativeMcpDenyContext, NativeMcpDenyRule, PermissionDecision,
    PermissionGate, PermissionRequestSource,
};
pub use process::{
    BackgroundExitSink, BackgroundTaskBinding, ForegroundOutcome, ForegroundRunResult,
    HookOutputObserver, HookRunOutcome, ProcessHandle, ProcessOutputFile, ProcessRunner,
};
pub use prompting_gate::{
    PermissionRequest, PromptDecision, PromptDefault, PromptError, PromptingGate,
};
pub use runtime::{BackgroundTaskHandle, RuntimeError, RuntimeSpawner};
pub use sandbox::{
    BackendPlanHandle, ProcessCommand, Sandbox, SandboxCapability, SandboxError, SandboxFeatures,
    SandboxPolicy, SandboxedCommand, SandboxedTag,
};
pub use subagent_spawn::{StructuredOutputMode, SubagentInheritance, SubagentSpawnRequest};
pub use task_registry::{
    TaskCreateInput, TaskListFilter, TaskOutputChunk, TaskRecord, TaskRegistryError,
    TaskRegistryHandle, TaskUpdatePatch,
};
pub use team_spawn::{TeamSpawnError, TeamSpawnSeam};
/// Shared cancellation handle for host-initiated interactive turns.
pub use tokio_util::sync::CancellationToken;
pub use tool_invoker::{
    SubagentInvocationContext, ToolExecutionPolicy, ToolInvoker, ToolInvokerError,
};
pub use workflow_output::{
    WorkflowOutputAccount, WorkflowOutputEventId, WorkflowOutputScope, WorkflowOutputScopes,
};
#[allow(unused_imports)]
pub use worktree::*;
pub use worktree::{WorktreeError, WorktreeHandle, WorktreeInfo, WorktreeManager};

pub mod teammate_plan;

pub mod task_notification;
mod task_notification_sanitize;

/// Shared task output layout and direct-child display parsing.
pub mod task_output;

/// Shared shell discovery and duration formatting.
pub mod shell_support;

pub mod shell_handoff;

/// Shared acknowledged shell supervision protocol.
pub mod shell_supervisor;
/// Platform-independent shell stall detector.
pub mod shell_watchdog;

pub mod instruction_announcements;
/// Shared main/subagent instruction-loading boundary.
pub mod instructions;
pub mod memory_tool_scope;

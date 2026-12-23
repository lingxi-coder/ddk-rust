// Reduced from LingXi `harness-runtime/crates/core/src/host/subagent_spawn.rs`: only what the tools here use.
//! `SubagentSpawner` — narrow trait abstracting `StateMachinePool::allocate`
//! plus the loop until the spawned subagent reports a terminal event.
//!
//! Concrete impl lives in `lingxi-agent` (production adapter over
//! `StateMachinePool` + `ToolRegistry` + `BudgetEnforcer`). Tests inject a
//! recording mock that captures the parent registry / budget Arcs so the
//! `Arc::ptr_eq` recursion-lock + budget-inheritance assertions can fire.
//!
//! See M4-05 wiring follow-up plan.

use crate::host::budget::BudgetEnforcerHandle;
use crate::host::tool_invoker::ToolInvoker;
use crate::types::utf16_json::Utf16JsonProjection;
use crate::types::{AgentId, SessionId};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Arc;

/// Current persisted observer schema version.
pub const OBSERVER_SCHEMA_VERSION: u32 = 1;
/// Internal query-source identity for independent observer sidecars.
pub const OBSERVER_QUERY_SOURCE: &str = "observer_activity";

const fn observer_schema_version() -> u32 {
    OBSERVER_SCHEMA_VERSION
}

const fn observer_default_true() -> bool {
    true
}

/// Versioned observer declaration carried by agent definitions and spawns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObserverSpec {
    /// Persistence schema version. Missing legacy values deserialize as v1.
    #[serde(default = "observer_schema_version")]
    pub schema_version: u32,
    /// Agent type to run as the observer.
    pub agent: String,
    /// Optional observer-specific instruction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Whether the declaration propagates to descendant spawns. Absent means
    /// true, matching Claude Code's `observeSubagents !== false`.
    #[serde(default = "observer_default_true")]
    pub observe_subagents: bool,
}

impl ObserverSpec {
    /// Create a v1 observer declaration with descendant propagation enabled.
    #[must_use]
    pub fn new(agent: impl Into<String>) -> Self {
        Self {
            schema_version: OBSERVER_SCHEMA_VERSION,
            agent: agent.into(),
            message: None,
            observe_subagents: true,
        }
    }
}

/// Per-turn `tool_choice` policy for a schema'd subagent spawn (see
/// [`SubagentSpawnRequest::structured_output_mode`]).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum StructuredOutputMode {
    /// Force `tool_choice: {type:"tool", name:"StructuredOutput"}` on every
    /// round-trip of the run. Matches the pre-existing (pre-Fusion) runner
    /// behavior: the child cannot use any other tool and must answer from
    /// turn 1. The default, so every caller that predates this field keeps
    /// byte-identical behavior.
    #[default]
    Forced,
    /// Use the model's normal (auto) `tool_choice` while turns remain, so the
    /// child can call its other tools (Read/Grep/Glob/WebFetch/…) across
    /// multiple turns. `StructuredOutput` is forced only on the run's LAST
    /// turn, or once the model has produced two consecutive turns with no
    /// tool call and no `StructuredOutput` call — whichever comes first.
    WhenDone,
}

fn is_zero_parse_retries(value: &u32) -> bool {
    *value == 0
}

fn deserialize_source_text<'de, D>(deserializer: D) -> Result<Utf16JsonProjection, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let projection = crate::types::utf16_json::raw_json_serde::deserialize(deserializer)?;
    if projection.string_units("").is_some() {
        Ok(projection)
    } else {
        Err(serde::de::Error::custom("expected a root JSON string"))
    }
}

fn serialize_source_text<S>(
    projection: &Utf16JsonProjection,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    if projection.string_units("").is_none() {
        return Err(serde::ser::Error::custom("expected a root JSON string"));
    }
    crate::types::utf16_json::raw_json_serde::serialize(projection, serializer)
}

fn deserialize_optional_source_text<'de, D>(
    deserializer: D,
) -> Result<Option<Utf16JsonProjection>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Box::<serde_json::value::RawValue>::deserialize(deserializer)?;
    if raw.get().trim() == "null" {
        return Ok(None);
    }
    let projection = Utf16JsonProjection::parse(raw.get()).map_err(serde::de::Error::custom)?;
    if projection.string_units("").is_some() {
        Ok(Some(projection))
    } else {
        Err(serde::de::Error::custom(
            "expected a root JSON string or null",
        ))
    }
}

fn serialize_optional_source_text<S>(
    projection: &Option<Utf16JsonProjection>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match projection {
        Some(projection) => serialize_source_text(projection, serializer),
        None => serializer.serialize_none(),
    }
}

fn deserialize_source_text_array<'de, D>(
    deserializer: D,
) -> Result<Vec<Utf16JsonProjection>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let array = crate::types::utf16_json::raw_json_serde::deserialize(deserializer)?;
    let Some(length) = array.at_pointer("").and_then(|root| root.array_len()) else {
        return Err(serde::de::Error::custom(
            "expected an array of source JSON strings",
        ));
    };
    let mut values = Vec::with_capacity(length);
    for index in 0..length {
        let value = array
            .subprojection(&format!("/{index}"))
            .map_err(serde::de::Error::custom)?;
        if value.string_units("").is_none() {
            return Err(serde::de::Error::custom(
                "expected a source JSON string array element",
            ));
        }
        values.push(value);
    }
    Ok(values)
}

fn serialize_source_text_array<S>(
    values: &[Utf16JsonProjection],
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    if values.iter().any(|value| value.string_units("").is_none()) {
        return Err(serde::ser::Error::custom(
            "expected an array of source JSON strings",
        ));
    }
    let array = Utf16JsonProjection::array(values.to_vec()).map_err(serde::ser::Error::custom)?;
    crate::types::utf16_json::raw_json_serde::serialize(&array, serializer)
}

/// Trusted plugin identity attached by the host before an `agent.spawn` hook
/// can rewrite its JSON input. The identity is retained for task-list
/// provenance, never accepted from a plugin-returned spawn payload.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSpawnProvenance {
    /// Native `$At`'s `hookCaller = r.plugin`, preserving undefined versus null.
    pub hook_caller: crate::host::task_registry::FieldPresence<Value>,
    /// Native `$At`'s `hookOrigin = r.origin`, preserving the source JSON.
    pub hook_origin: crate::host::task_registry::FieldPresence<Value>,
    /// An `agent` hook started this agent, or started an agent above it. Such
    /// an agent never fires `agent` hooks: its own tool calls would start the
    /// same hook again, without end.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub spawned_by_agent_hook: bool,
}

/// Host-selected terminal hook scope. Scoped hook agents and named teammates
/// run their local lifecycle without publishing an unused session-stop buffer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SubagentStopScope {
    /// An admitted dispatcher, foreground worker, or persistent forwarder owns
    /// the session/plugin terminal hooks and consumes the child's snapshot.
    Session,
    /// Only child-scoped hooks run; no global snapshot is retained.
    #[default]
    AgentScoped,
}

/// Internal spawn request shared by Agent tools, skills, and host lifecycle paths.
///
/// This contract carries host metadata in addition to the model-facing Agent
/// input, keeping the spawner independent of the tool implementation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubagentSpawnRequest {
    /// Agent-tool admission capability; absent for skills, workflows and internal agents.
    #[serde(skip)]
    pub agent_spawn_token: Option<crate::host::agent_statistics::AgentSpawnToken>,
    /// Trusted consumer scope; model/plugin JSON cannot claim lifecycle ownership.
    #[serde(skip)]
    pub stop_hook_scope: SubagentStopScope,
    /// The subagent type to resolve (built-in or user/project catalog). NOT
    /// validated here — the spawner resolves it with claude-code precedence
    /// (catalog overrides built-ins; unknown → `general-purpose`).
    #[serde(default)]
    pub subagent_type: String,
    /// Initial prompt seeded into the subagent's first turn.
    /// A root-string projection keeps the exact JavaScript UTF-16 units until
    /// the prompt becomes the child's first model-visible message.
    #[serde(
        default = "empty_prompt_projection",
        serialize_with = "serialize_source_text",
        deserialize_with = "deserialize_source_text"
    )]
    pub prompt: Utf16JsonProjection,
    /// Host-only Native query depth captured at the Agent tool call. The child
    /// starts at parent depth plus two, or depth one when no parent depth was
    /// observed. This is distinct from recursive Agent spawn depth.
    #[serde(skip)]
    pub parent_native_query_depth: Option<u32>,
    /// Host-trusted plugin caller/origin snapshot. It is intentionally omitted
    /// from JSON so a model or plugin cannot assert task-list provenance.
    #[serde(skip)]
    pub agent_spawn_provenance: AgentSpawnProvenance,
    /// Effective observer inherited or declared for this spawn. The runtime
    /// validates the agent name and observer chain before launching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observer: Option<ObserverSpec>,
    /// Optional context-path files injected as system-tagged messages.
    #[serde(default)]
    pub context_paths: Vec<PathBuf>,
    // ===== AgentTool spawn-surface parity (coordinator batch D2a) =====
    // Additive optional fields mirroring claude-code's `AgentTool` schema
    // (`AgentTool.tsx:82-101`). All `#[serde(default)]`/`Option` so existing
    // call sites and serialized payloads remain valid (frozen-crate rule).
    /// Short (3-5 word) human description of the task (TS `description`,
    /// required in the model-facing schema). Carried for telemetry / display.
    #[serde(
        default,
        serialize_with = "serialize_optional_source_text",
        deserialize_with = "deserialize_optional_source_text"
    )]
    pub description: Option<Utf16JsonProjection>,
    /// Model-family override (`"sonnet"` | `"opus"` | `"haiku"`). Takes
    /// precedence over the resolved [`crate::host::…`] agent definition's model
    /// (TS `model`). The spawner maps this onto the agent model override.
    #[serde(default)]
    pub model: Option<String>,
    /// Configured provider profile for the child's model selection. Model and
    /// profile are resolved together; aliases remain scoped to this profile.
    /// The immediate parent's route is carried separately by
    /// [`Self::parent_model_profile_override`].
    #[serde(default)]
    pub model_profile: Option<String>,
    /// Session-assigned teammate display color. Internal runtime metadata,
    /// populated by identity reservation rather than model-facing Agent input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub teammate_color: Option<String>,
    /// Whether to run the spawned agent in the background (TS `run_in_background`,
    /// `AgentTool.tsx:87` `z.boolean().optional()`). claude treats it as a
    /// boolean predicate (`run_in_background === true`), so it is collapsed to a
    /// plain `bool` (default `false`) at this seam — `None`/absent ⇒ `false` —
    /// rather than carrying an `Option<bool>`. The model-facing schema in
    /// `tools/agent` already declares + parses it; this field stops it being
    /// dropped when the request is built.
    #[serde(default)]
    pub run_in_background: bool,
    /// Name for the spawned agent, making it addressable via `SendMessage`
    /// (TS `name`). Carried through; teammate routing is deferred.
    #[serde(default)]
    pub name: Option<String>,
    /// Host-internal team scope. Ordinary Agent input uses the session team.
    #[serde(default)]
    pub team_name: Option<String>,
    /// DISPLAY name of the teammate / subagent that created this spawn request.
    /// Distinct from the TARGET child `name` above.
    #[serde(default)]
    pub creator_teammate_name: Option<String>,
    /// Team name of the teammate / subagent that created this spawn request.
    /// Distinct from the TARGET child `team_name` above.
    #[serde(default)]
    pub creator_team_name: Option<String>,
    /// Persistent agent id of the teammate / subagent that created this spawn
    /// request. Distinct from the TARGET child `name`/`team_name` display
    /// fields above, and defaulted so legacy serialized payloads still parse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_agent_id: Option<AgentId>,
    /// Internal inherited permission mode for a persistent teammate. The Agent
    /// tool resolves this from the live parent mode. The teammate runtime uses it for plan-mode
    /// requirements and child permission inheritance; ordinary Agent calls send
    /// `None` and inherit through their regular runtime context.
    #[serde(default)]
    pub mode: Option<String>,
    /// Isolation mode (`"worktree"` | `"remote"`, TS `isolation`). `worktree`
    /// is realized by the Agent/workflow spawn entrypoints before dispatch so
    /// both sync and async children run in the resolved cwd. `remote` is carried
    /// through for callers that understand it; local runners currently treat it
    /// as non-worktree execution.
    #[serde(default)]
    pub isolation: Option<String>,
    /// Absolute path to run the agent in (TS `cwd`). Carried through; the
    /// cwd-override behavior is deferred.
    #[serde(default)]
    pub cwd: Option<String>,
    /// The isolation worktree `AgentTool` created for this agent
    /// (`isolation:"worktree"`), resolved BEFORE the sync/async dispatch branch
    /// (claude 2.1.207 runs `createAgentWorktree` before branching and threads
    /// the handle into both). Carried so the BACKGROUND lifecycle owner (the
    /// `local_agent` task handler) can run the terminal keep/cleanup judgment —
    /// claude's `getWorktreeResult` closure handed to the detached task
    /// ([`crate::host::worktree::agent_worktree_result`]) — since the tool returns
    /// `async_launched` immediately and must NOT clean up at launch. The sync
    /// path's judgment stays in `AgentTool` itself; the spawner ignores this
    /// field. `#[serde(default)]` + skip-when-`None` so legacy serialized
    /// payloads round-trip byte-identically (frozen-crate rule).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree: Option<crate::host::worktree::WorktreeHandle>,
    // ===== Fork-subagent path (codex #5) =====
    // Populated ONLY on the `AgentTool` fork path (subagent_type omitted + the
    // fork gate ON). For every non-fork spawn they stay `None` and the spawner
    // builds the child's system prompt from the resolved `AgentDefinition` body
    // as before. Both `#[serde(default)]` so existing serialized payloads stay
    // valid (frozen-crate rule).
    /// The byte-exact forked conversation prefix the child replays as its cache
    /// prefix (TS `forkContextMessages = toolUseContext.messages`, threaded as
    /// `buildForkedMessages(prompt, assistantMessage)` output: the cloned parent
    /// assistant message + a user message of placeholder tool_results + the
    /// per-child directive). `AgentTool` owns the parent assistant message, so it
    /// builds these and ships them here; on the fork path the spawner seeds
    /// `prompt_messages = []` and lets the runner replay this prefix verbatim.
    #[serde(default)]
    pub fork_context_messages: Option<Vec<crate::types::ConversationMessage>>,
    /// The parent's already-rendered system prompt bytes (TS
    /// `override.systemPrompt = forkParentSystemPrompt`, sourced from
    /// `toolUseContext.renderedSystemPrompt`). When set, the spawner uses these
    /// bytes VERBATIM as the child's system prompt and SKIPS the subagent
    /// `Notes:` trailer (re-appending it would bust the prompt cache). `None`
    /// (non-fork, or the orchestrator has not yet threaded the rendered prompt
    /// onto `ToolUseContext`) keeps the existing body+trailer behavior.
    #[serde(
        default,
        serialize_with = "serialize_optional_source_text",
        deserialize_with = "deserialize_optional_source_text"
    )]
    pub fork_parent_system_prompt: Option<Utf16JsonProjection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork_prompt_policy: Option<crate::host::prompt_policy::PromptPolicyMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork_custom_system_prompt: Option<Utf16JsonProjection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork_append_system_prompt: Option<Utf16JsonProjection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork_role_system_prompt: Option<Utf16JsonProjection>,
    /// Private live instruction state. Forks treat this as an explicit context
    /// override; a cold restore rebuilds Gv and starts a fresh Ye cursor.
    #[serde(skip)]
    pub instruction_context: Option<crate::host::instructions::InstructionContext>,
    /// Structured-output schema (JSON Schema, serialised as a string) the child
    /// must satisfy: the runner injects a forced `StructuredOutput` tool whose
    /// `input_schema` IS this schema, forces `tool_choice` to it, and returns the
    /// model's tool input as the result (claude-code's workflow `agent({schema})`
    /// — validation happens at the tool-call layer). `None` ⇒ free-form text.
    #[serde(default)]
    pub schema: Option<String>,
    /// Per-turn `tool_choice` policy applied while [`Self::schema`] is `Some`.
    /// Additive — `#[serde(default)]` resolves to [`StructuredOutputMode::Forced`],
    /// byte-identical to the pre-existing behavior for every caller that predates
    /// this field (workflow `agent({schema})`). Fusion panels (`fusion::panel::spawn_request`)
    /// request [`StructuredOutputMode::WhenDone`] so the panel can use its Read /
    /// Grep / Glob / WebFetch tools instead of being forced to call
    /// `StructuredOutput` on turn 1.
    #[serde(default)]
    pub structured_output_mode: StructuredOutputMode,
    /// Opt-in malformed StructuredOutput argument recovery; supported range is 0..=2.
    /// A Host-verified Create workflow also shares this budget with malformed
    /// arguments to advertised local tools; ordinary callers retain the default.
    #[serde(default, skip_serializing_if = "is_zero_parse_retries")]
    pub structured_output_parse_retries: u32,
    /// Per-spawn thinking-effort override (claude-code workflow `agent({effort})`
    /// — `me={...ie,effort:ae}`): a level string (`"low"`..`"max"`) or an integer
    /// budget. When set, the spawner overrides the resolved agent definition's
    /// `effort`. `None` ⇒ the definition's own effort (frontmatter) stands.
    #[serde(default)]
    pub effort: Option<serde_json::Value>,
    /// Originating `tool_use_id` of the spawning Agent tool call. Threaded into a
    /// BACKGROUND agent's task so its `<task-notification>` carries the
    /// `<tool-use-id>` line (claude-code stamps `toolUseId` on the async task).
    /// `None` for sync spawns / call sites that don't carry it.
    #[serde(default)]
    pub tool_use_id: Option<String>,
    /// Per-spawn system-prompt override: replaces the resolved `AgentDefinition`'s
    /// `system_prompt` field before the `Notes:` trailer is appended. Used by the
    /// workflow runtime to substitute the schema-variant xBp prompt when
    /// `agent({schema})` is called without an explicit `agentType`
    /// (claude-code `DBp.getSystemPrompt => xBp`). `None` ⇒ use the definition's own body.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::types::utf16_json::raw_json_serde::serialize_option",
        deserialize_with = "crate::types::utf16_json::raw_json_serde::deserialize_option"
    )]
    pub system_prompt_override: Option<Utf16JsonProjection>,
    /// Per-spawn system-prompt addendum: appended to the fully-rendered system
    /// prompt (after Notes + env block). Used by the workflow runtime to inject
    /// the HBp/IBp NOTE addendum when the caller specifies an explicit `agentType`
    /// (claude-code's appended NOTE for workflow-context agents). `None` ⇒ no addendum.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::types::utf16_json::raw_json_serde::serialize_option",
        deserialize_with = "crate::types::utf16_json::raw_json_serde::deserialize_option"
    )]
    pub system_prompt_addendum: Option<Utf16JsonProjection>,
    /// Per-spawn additional disallowed tools: unioned with the resolved
    /// `AgentDefinition`'s `disallowed_tools` before tool resolution. Used by
    /// the workflow runtime to enforce `{SendUserMessage, Agent, Workflow}` on
    /// user-specified agentType spawns (claude-code's disallow union, §6). Empty ⇒ no extra tools denied.
    #[serde(default)]
    pub additional_disallowed_tools: Vec<String>,
    /// The CHILD's recursion depth = the spawning agent's depth + 1 (claude
    /// `spawnDepth = z6(parentContext) + 1`). The spawner stamps it onto the
    /// child's `SubagentContext.depth`, which the tool-resolver consults against
    /// `LINGXI_MAX_SUBAGENT_SPAWN_DEPTH` (default 3). `#[serde(default)]` ⇒
    /// `0` for legacy/serialized payloads, so a child that deserializes without
    /// it behaves like a top-level spawn (the conservative direction).
    #[serde(default)]
    pub depth: u32,
    /// Trusted originating session for nested tool calls and Fusion budget
    /// scoping. This is propagated explicitly across agent boundaries instead
    /// of being inferred from hook/session metadata; `None` preserves legacy
    /// call sites that have no owning session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_session_id: Option<SessionId>,
    /// The parent / main-loop model to resolve this spawn's `AgentModel::Inherit`
    /// + bare-family aliases against (claude-code `AgentTool.tsx:418`
    /// `getAgentModel(selectedAgent.model, toolUseContext.options.mainLoopModel, …)`).
    /// `AgentTool` fills it from `ToolUseContext.options.main_loop_model` — the
    /// LIVE session model at the top level (so a mid-session `/model` switch is
    /// reflected), or the IMMEDIATE parent subagent's resolved model on a NESTED
    /// spawn (claude `runAgent.ts:678` seeds each child's `mainLoopModel:
    /// resolvedAgentModel`). When set (and non-empty) it takes precedence over the
    /// spawner's boot/live `default_model`; `None`/empty ⇒ the spawner's own
    /// default is used (non-`AgentTool` spawn paths / legacy serialized payloads).
    #[serde(default)]
    pub parent_model_override: Option<String>,
    /// Provider profile of the immediate parent's model. This pins the parent
    /// route independently from the child's optional `model_profile` override,
    /// including when multiple providers expose the same parent model ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_model_profile_override: Option<String>,
    /// The SKILL this background agent IS, when it was launched by a
    /// `context: fork` skill (claude `forkedSkillName`).
    ///
    /// Distinct from every other identity on this request: `subagent_type` is
    /// the agent definition, `name` the `SendMessage` handle. This is the skill
    /// whose permission scoping the run adopted — it keys the live-duplicate
    /// guard (one live fork per skill) and is the identity a later resume
    /// corroborates against the on-disk scoping record
    /// (`session::forked_skill`). `None` for every non-fork spawn.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::types::utf16_json::raw_json_serde::serialize_option",
        deserialize_with = "crate::types::utf16_json::raw_json_serde::deserialize_option"
    )]
    pub forked_skill_name: Option<Utf16JsonProjection>,
    /// The display name a forked skill's run is attributed to (claude
    /// `attributionName`, from the launch's `spawnedBySkill`). Persisted in the
    /// scoping sidecar so a resume reconstructs the same attribution.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::types::utf16_json::raw_json_serde::serialize_option",
        deserialize_with = "crate::types::utf16_json::raw_json_serde::deserialize_option"
    )]
    pub forked_skill_attribution: Option<Utf16JsonProjection>,
    /// The forked skill's declared effort, persisted with its scoping.
    #[serde(default)]
    pub forked_skill_effort: Option<String>,
    /// File and template selected at launch, independent of the addressable task name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forked_skill_identity: Option<crate::host::SlashSkillIdentity>,
    /// Command-deny rules FROZEN at fork time and replayed ahead of the live
    /// deny list on resume, so a later settings edit cannot widen what an
    /// already-running fork is allowed to run. Empty ⇒ no key is persisted.
    #[serde(
        default,
        serialize_with = "serialize_source_text_array",
        deserialize_with = "deserialize_source_text_array"
    )]
    pub frozen_command_denies: Vec<Utf16JsonProjection>,
    /// A conversation recovered from this agent's persisted transcript, when
    /// this spawn is a RESTORE of an agent that parked in an earlier process.
    ///
    /// Distinct from [`Self::fork_context_messages`], and deliberately so: that
    /// field is a PREFIX the runner adds ahead of the prompt and the
    /// `SubagentStart` / skills preload, whereas this REPLACES all three. A
    /// restore that reused the fork field would re-inject context the agent has
    /// already seen and re-fire start hooks for a run that began elsewhere.
    #[serde(default)]
    pub resumed_history: Option<Vec<crate::types::ConversationMessage>>,
    /// Lower the resolved definition's `max_turns` for this spawn (cannot raise it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_turns_override: Option<u32>,
    /// Per-turn output token cap forwarded to the API client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens_per_turn: Option<u32>,
    /// Per-turn input payload cap in bytes (oldest messages dropped first).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_input_bytes_per_turn: Option<u64>,
    /// COGS query-source label (e.g. `"fusion_panel"`). String to avoid a
    /// `core::host` → `sidequery` cycle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_source_label: Option<String>,
    /// Caller correlation id (Fusion run id + panel index).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    /// Host-only registered model-call capability for this child. Neither
    /// model-authored input nor serialized task replay may mint this authority.
    ///
    /// Deliberately LAST: `main` grows this struct from the front, and both
    /// sides inserting one line after the same `{` is what turns a dozen
    /// mechanical additions into three-way conflicts.
    #[serde(skip)]
    pub model_attempt: Option<crate::host::ModelAttemptContext>,
    /// Ordinary Agent entrypoint opt-in. Serialized/model input cannot enable
    /// the private final-report contract; shared resolver callers default off.
    #[serde(skip)]
    pub handback_opt_in: bool,
    /// Trusted immediate parent's effective enforcing mode at launch. Kept
    /// separate from the deprecated model-authored `mode` argument.
    #[serde(skip)]
    pub parent_permission_mode: Option<String>,
    /// Host feature gate; absent uses the native default of true.
    #[serde(skip)]
    pub handback_enabled: Option<bool>,
    /// Independent trusted successful-report turn-ending gate. Absent means
    /// true; model input and environment variables cannot select it.
    #[serde(skip)]
    pub handback_ends_turn_enabled: Option<bool>,
    /// Restored dynamic report state. Persisted recipes cannot mint a live
    /// contract; the registered lifecycle owner revalidates this before start.
    #[serde(skip)]
    pub restored_handback_state: Option<crate::host::handback::HandbackState>,
    /// Previously archived full reports carried by the trusted cold-restore
    /// lifecycle. They remain historical and do not authorize this new run.
    #[serde(skip)]
    pub restored_handback_history: Vec<crate::host::handback::HandbackState>,
    /// Registered cold-restore batch startup. It publishes every recipient
    /// row/receiver before any member selects its reporting owner or calls APIs.
    #[serde(skip)]
    pub restore_handback_start: Option<crate::host::handback::HandbackRestoreParticipant>,
}

fn empty_prompt_projection() -> Utf16JsonProjection {
    Utf16JsonProjection::root_string(String::new(), Vec::new())
        .expect("empty UTF-16 text is a valid root string")
}

impl Default for SubagentSpawnRequest {
    fn default() -> Self {
        serde_json::from_str("{}").expect("all SubagentSpawnRequest fields default")
    }
}

/// Inheritance bundle the parent agent hands to a child spawn.
///
/// The recursion-lock + budget-inheritance invariants are asserted in
/// `lingxi-tools` tests via `Arc::ptr_eq` on these trait-object pointers.
#[derive(Clone)]
pub struct SubagentInheritance {
    /// Parent's tool invoker (`Arc<ToolRegistry>` wrapped). The recursion
    /// lock requires the child to reuse this exact `Arc`, NOT a fresh one.
    pub tool_invoker: Arc<dyn ToolInvoker>,
    /// Parent's budget enforcer. The child inherits this `Arc` so budget
    /// charges aggregate across the whole agent tree.
    pub budget: Arc<dyn BudgetEnforcerHandle>,
}

impl std::fmt::Debug for SubagentInheritance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The trait-object handles intentionally have no Debug contract. Keep
        // task-input diagnostics useful without exposing or fabricating their
        // concrete implementations.
        f.debug_struct("SubagentInheritance")
            .finish_non_exhaustive()
    }
}

// Reduced from LingXi `harness-runtime/crates/tool-api/src/tool_trait.rs`: only what the tools here use.
//! `Tool` trait — the contract every tool implements.
//!
//! Static methods reason about the tool itself (name, schemas, capabilities);
//! dynamic methods reason about a specific `(input, ctx)` pair (permission,
//! concurrency safety, validation, execution).

use async_trait::async_trait;
use lingxi_core::types::utf16_json::{JsonValueView, Utf16JsonBuilder, Utf16JsonProjection};
use permission::PermissionResult;
use serde_json::Value;
use std::collections::HashSet;
use std::path::PathBuf;
use thiserror::Error;

use crate::context::ToolUseContext;
use crate::progress::ToolProgressSender;

/// Contract implemented by every tool the agent can call.
///
/// A `Tool` exposes static metadata (name, input/output schema, enablement,
/// concurrency hints) and dynamic behavior (permission check, validation,
/// execution). The dispatcher consults the static side to decide scheduling
/// and the dynamic side to actually run a call.
#[async_trait]
pub trait Tool: Send + Sync {
    /// Canonical tool name (e.g. `"Read"`, `"Bash"`).
    fn name(&self) -> &str;

    /// The logical key this reader publishes for a supplied model path.
    /// This is pure lexical normalization, without filesystem I/O, translation
    /// into guest backing storage, or permission authority.
    fn read_state_request_path(&self, path: &std::path::Path) -> PathBuf {
        path.to_path_buf()
    }

    /// Translate a read-state key into the current filesystem I/O namespace.
    /// This grants no content-read permission; reminder callers still check the
    /// captured route before reading. Readers backed by a guest filesystem must
    /// override the identity translation so a missing host spelling cannot be
    /// mistaken for deletion of a model path.
    fn read_state_io_path(&self, path: &std::path::Path) -> Result<PathBuf, ToolError> {
        Ok(path.to_path_buf())
    }

    /// Open an already-read file for bounded post-compaction restoration.
    /// Implementations must apply their current model-path translation and
    /// noninteractive Read-deny/read-root policy and return a regular-file
    /// handle without reopening an approved pathname. Unsupported tools fail
    /// closed: callers must not replace `None` with direct filesystem access.
    async fn open_file_for_compaction(
        &self,
        _path: &std::path::Path,
    ) -> Result<Option<std::fs::File>, ToolError> {
        Ok(None)
    }

    /// Host-derived MCP provenance, never reconstructed from an FQN or alias.
    fn mcp_tool_identity(&self) -> Option<&crate::McpToolIdentity> {
        None
    }

    /// Configured MCP server that owns this tool. Hook inputs use the raw
    /// configuration key and source, independently of normalized tool aliases.
    fn mcp_server_provenance(&self) -> Option<&mcp::McpServerProvenance> {
        None
    }

    /// Additional host-derived MCP names for deny/ask/hooks/disallowed checks.
    /// These names must never satisfy an allow rule or select an RPC target.
    fn mcp_deny_aliases(&self) -> &[String] {
        &[]
    }

    /// Alternate names the dispatcher should accept for this tool.
    ///
    /// Defaults to no aliases.
    fn aliases(&self) -> &[&str] {
        &[]
    }

    /// Short hint shown in tool-search UIs, if any.
    fn search_hint(&self) -> Option<Utf16JsonProjection> {
        None
    }

    /// Human-readable label shown to the user for this tool (claude-code
    /// `userFacingName()`), distinct from the canonical wire [`name`](Self::name).
    /// `None` means "use the canonical name" — claude-code falls back to the tool
    /// name when no override is supplied.
    fn user_facing_name(&self) -> Option<&str> {
        None
    }

    /// Source-owned JSON Schema for the tool's input parameters.
    fn input_schema(&self) -> &Utf16JsonProjection;

    /// Optional presentation for the selected native headless template.
    /// Applied only to a request-local copy, before user and Mod overrides.
    /// Never changes the tool's parser, validation schema or cached definition.
    fn project_headless_wire(
        &self,
        _bare: bool,
        _options: &PromptOptions,
        _definition: &mut lingxi_core::host::SourceToolWireDefinition,
    ) {
    }

    /// Owned schema snapshot for capabilities that can change while a
    /// registry is live. The wire builder calls this for each model request,
    /// so a capability update cannot leave a stale action list in the schema
    /// cache or ToolSearch view. Static tools keep the borrowed schema above.
    fn input_schema_snapshot(&self) -> Option<Utf16JsonProjection> {
        None
    }

    /// Owned schema snapshot for the exact request being built. Tools whose
    /// schema depends on the selected session route can use the same trusted
    /// model/profile snapshot as their prompt without reading live session
    /// state synchronously.
    fn input_schema_snapshot_for_prompt(
        &self,
        _options: &PromptOptions,
    ) -> Option<Utf16JsonProjection> {
        self.input_schema_snapshot()
    }

    /// Authoritative source facts used by the pre-row streamed-input repair.
    /// `Unknown` is not equivalent to an absent schema or an absent exemption
    /// callback. Production registration and dispatch must reject it instead
    /// of silently skipping native input repair.
    fn input_repair_metadata(&self) -> ToolInputRepairMetadata;

    /// Revision token for a live schema snapshot. Include every non-content
    /// version component that changes its shape (for example a device service
    /// epoch and supported-operation revision) so per-session wire caches are
    /// invalidated before reusing serialized schemas.
    fn input_schema_revision(&self) -> Option<String> {
        None
    }

    /// Revision corresponding to [`Self::input_schema_snapshot_for_prompt`].
    /// The default preserves the static/live revision behavior for existing
    /// tools.
    fn input_schema_revision_for_prompt(&self, _options: &PromptOptions) -> Option<String> {
        self.input_schema_revision()
    }

    /// Host-owned execution state behind one member of a split Computer Use
    /// family. Resolve this only after the member itself passed catalog and
    /// session policy checks; the owner is not an independent permission grant.
    /// The canonical internal tool keeps the default to avoid ownership cycles.
    fn computer_control_owner(&self) -> Option<std::sync::Arc<dyn Tool>> {
        None
    }

    /// Release inputs held by this owner at cancellation or lifecycle completion.
    async fn cleanup_computer_inputs(&self, _ctx: &ToolUseContext) -> Result<(), ToolError> {
        Ok(())
    }

    /// Runtime parser schema, distinct from advertised foreign JSON Schema.
    /// MCP server schemas are inputJSONSchema on the wire; their local parser
    /// is the passthrough object inherited from H4 (Claude Code 2.1.263).
    fn input_validation_schema(&self) -> &Utf16JsonProjection {
        self.input_schema()
    }

    /// Native Zod-v4 issues for checks absent from exported JSON Schema.
    /// Preserve declaration order and object key insertion order: the fallback
    /// diagnostic is ZodError.message (JSON.stringify(issues, null, 2)).
    /// Return only refinement/custom checks; structural validation runs first.
    /// Validators must skip refinements on inputs whose base types cannot parse.
    fn input_validation_issues(&self, _input: &Utf16JsonProjection) -> Vec<Utf16JsonProjection> {
        Vec::new()
    }

    /// Use the shared native schema gate on nested invocations as well as the
    /// main turn. Opt-in tools use the default flat schema parser or override
    /// `parse_native_input` for native refinements and normalization.
    fn native_input_validation(&self) -> bool {
        false
    }

    /// Parse native schema defaults, stripping, and diagnostics at either dispatch boundary.
    /// Tools with refinements may override this while retaining the shared issue formatter.
    fn parse_native_input(
        &self,
        input: &Utf16JsonProjection,
    ) -> Option<Result<Utf16JsonProjection, crate::native_schema::NativeSchemaError>> {
        if !self.native_input_validation() {
            return None;
        }
        crate::native_schema::validate_flat_input(
            self.name(),
            self.input_validation_schema(),
            input,
        )
        .map(|result| {
            result.map(|()| {
                crate::native_schema::normalize_flat_input(input).unwrap_or_else(|| input.clone())
            })
        })
    }

    /// Optional JSON Schema for the tool's output.
    fn output_schema(&self) -> Option<&Utf16JsonProjection> {
        None
    }

    /// Parse a tool result through the tool's Native output parser, returning
    /// its parsed value (the equivalent of Zod `safeParse(...).data`). Tools
    /// without an output schema keep their input unchanged. A schema-bearing
    /// tool must provide its source-native parser; it must not silently treat
    /// the schema as an Ajv profile or accept the unparsed input.
    async fn parse_output(
        &self,
        output: &Utf16JsonProjection,
    ) -> Result<Utf16JsonProjection, ToolError> {
        if self.output_schema().is_none() {
            Ok(output.clone())
        } else {
            Err(ToolError::InvalidInput(
                format!(
                    "Native output parser is not mapped for schema-bearing tool '{}'",
                    self.name()
                )
                .into(),
            ))
        }
    }

    /// Model-facing text for a Mod-supplied result. Returning `None` selects
    /// the shared generic result mapper. This must not execute the tool body.
    fn map_result_text(&self, _result: &Utf16JsonProjection) -> Option<Utf16JsonProjection> {
        None
    }

    /// Error bit produced by a tool-specific result mapper. For example,
    /// Bash marks an interrupted result as an error even when it has output.
    fn map_result_is_error(&self, _result: &Utf16JsonProjection) -> Option<bool> {
        None
    }

    /// Whether this tool is enabled for the given static context
    /// (feature flags, environment, etc.).
    fn is_enabled(&self, ctx: &ToolStaticContext) -> bool;

    /// A host may present different protocols over one enabled device. Keep
    /// lookup of an already admitted call independent of another query's route.
    fn is_advertised(&self, _ctx: &ToolStaticContext) -> bool {
        true
    }

    /// Whether this tool is sourced from an MCP server.
    fn is_mcp(&self) -> bool {
        false
    }

    /// Opt in only when the implementation honors the trusted LocalAppChat
    /// profile before any result spill, binary persistence or background work.
    /// The default keeps unreviewed/dynamic tool implementations out of the
    /// persistent Local App catalog; this is never inferred from a tool name.
    fn supports_persistent_chat(&self) -> bool {
        false
    }

    /// Trusted per-call ceiling projected on the Native Mod `tool.check`
    /// surface. Implementations return a value only when they have an
    /// authoritative host fact for this exact input; the dispatcher does not
    /// infer organization policy from `is_mcp`, tool names, or payload fields.
    async fn tool_check_permission_ceiling(
        &self,
        _input: &Utf16JsonProjection,
    ) -> Option<lingxi_core::host::McpPermissionCeiling> {
        None
    }

    /// Whether this successful result asks the query loop to end immediately.
    ///
    /// Claude Code carries this as `ToolResult.endsTurn`. It is deliberately a
    /// result-sensitive hook rather than a static tool capability so a tool may
    /// decide per invocation. The default keeps every existing tool unchanged.
    fn result_ends_turn(&self, _result: &ToolCallResult) -> bool {
        false
    }

    /// Require the bound Auto classifier even when rules or hooks allow the
    /// call. Policy is host-owned tool metadata, never model arguments.
    fn classifier_only(&self) -> Option<lingxi_core::host::permission_gate::ClassifierOnlyPolicy> {
        None
    }

    /// Action reviewed by the classifier-only path after native input parsing.
    fn classifier_only_action(&self, input: &Utf16JsonProjection) -> String {
        input
            .to_json_string()
            .expect("validated source input serializes as JSON")
    }

    /// Whether this tool may require user interaction mid-call
    /// (e.g. an interactive prompt).
    fn requires_user_interaction(&self) -> bool {
        false
    }

    /// Invocation-scoped interaction metadata for tools shared with teammates.
    /// Ordinary tools retain their static contract; a leader-reviewed plan can
    /// distinguish its teammate requester without replacing the shared tool.
    fn requires_user_interaction_for_context(&self, _ctx: &ToolUseContext) -> bool {
        self.requires_user_interaction()
    }

    /// Whether ToolSearch may defer this tool's schema until it is discovered.
    fn should_defer(&self) -> bool {
        false
    }

    /// Whether strict JSON-schema validation is enforced on the input.
    fn strict(&self) -> bool {
        false
    }

    /// Maximum size (in characters) of the tool's serialized result before
    /// truncation kicks in.
    fn max_result_size_chars(&self) -> usize;

    /// BYTE length above which the model-facing `tool_result` content is
    /// written to `<session>/tool-results/<id>.txt` and replaced by a
    /// `<persisted-output>` reference
    /// (see `orchestrator::tool_result_persistence`).
    ///
    /// This is claude-code 2.1.220's `maxResultSizeChars` folded through `M0u`
    /// — a PERSISTENCE threshold, NOT a truncation cap. `None` is the oracle's
    /// `maxResultSizeChars: 1/0` (`Infinity`, e.g. `Read` @ 2.1.220:235738242)
    /// whose `!Number.isFinite(t)` arm returns early and never persists.
    ///
    /// Deliberately SEPARATE from [`Self::max_result_size_chars`]: the port
    /// returns `30_000` there for `Read`/`Grep`/`Glob`/`Edit`, but a census of
    /// every persisted result the real binary has written on this machine
    /// (1 324 of them, across 3 271 transcripts) found **Bash and nothing
    /// else** — reusing that value would persist output the oracle never does.
    ///
    /// This is the RAW declared value; the orchestrator folds it against
    /// [`Self::persistence_threshold_ceiling`] exactly as `M0u` does
    /// (`Math.min(maxResultSizeChars, ceiling ?? 50000)`).
    fn persistence_threshold(&self) -> Option<usize> {
        None
    }

    /// `persistenceThresholdCeiling` — the per-tool cap `M0u` folds
    /// [`Self::persistence_threshold`] against. `None` selects the oracle's
    /// `AKr = 50000` default (2.1.220 BIN off **230268660**); the MCP tool
    /// factory (BIN off 232139111) is the only builtin that raises it, to
    /// `gor = 500000`.
    fn persistence_threshold_ceiling(&self) -> Option<usize> {
        None
    }

    /// Whether the tool is safe to run concurrently with other tools given
    /// this specific input. Read-only tools typically return `true`.
    fn is_concurrency_safe(&self, input: &Utf16JsonProjection) -> bool;

    /// Whether this invocation is read-only with respect to the workspace.
    fn is_read_only(&self, input: &Utf16JsonProjection) -> bool;

    /// Whether this invocation can destroy data irreversibly.
    fn is_destructive(&self, _input: &Utf16JsonProjection) -> bool {
        false
    }

    /// Whether the tool reaches outside the local workspace (network, etc.).
    fn is_open_world(&self, _input: &Utf16JsonProjection) -> bool {
        false
    }

    /// How the tool should react when an in-flight call is interrupted.
    fn interrupt_behavior(&self, _input: &Utf16JsonProjection) -> InterruptBehavior {
        InterruptBehavior::Block
    }

    /// Normalize a model-supplied input BEFORE JSON-schema validation — the
    /// port of claude-code's `Tool.coerceInput(input)`.
    ///
    /// The oracle threads it through the shared helper
    /// `K7(tool, input) = tool.inputSchema.safeParse(tool.coerceInput?.(input)?.input ?? input)`
    /// (2.1.238 BIN off **284321584**) and, on the execution path, inline at the
    /// top of `checkPermissionsAndCallTool` (BIN off **294282716**):
    ///
    /// ```js
    /// let h=r,g=null;
    /// if(e.coerceInput){ if(g=e.coerceInput(r), g!==null) h=g.input }
    /// let y=e.inputSchema.safeParse(h);
    /// ```
    ///
    /// So a coercion that fires REPLACES the input for schema validation,
    /// `validateInput`, the hooks and `call` alike; `None` (the oracle's `null`)
    /// leaves the raw input untouched. Implementations must be PURE and return
    /// `None` when they changed nothing — the oracle's own
    /// `return r.length ? {input:t, shapeClass:r.join(",")} : null` shape, which
    /// deliberately DISCARDS a partially-rewritten copy when no key was actually
    /// coerced (see [`crate::tool_trait::CoercedInput`]).
    ///
    /// Defaults to `None` so every existing `Tool` impl is unaffected
    /// (frozen-trait rule).
    fn coerce_input(&self, _input: &Utf16JsonProjection) -> Option<CoercedInput> {
        None
    }

    /// Validate the input before any side-effects.
    ///
    /// # Errors
    /// Returns [`ValidationError`] if the input fails tool-specific checks
    /// that go beyond the static JSON schema (e.g. path exists, regex
    /// compiles).
    async fn validate_input(
        &self,
        _input: &Utf16JsonProjection,
        _ctx: &ToolUseContext,
    ) -> Result<(), ValidationError> {
        Ok(())
    }

    /// Compute the permission decision for this `(input, ctx)` pair.
    ///
    /// The dispatcher calls this before invoking [`Tool::call`]. Hooks may
    /// override the result (e.g. allow / deny via `PreToolUse`).
    async fn check_permissions(
        &self,
        input: &Utf16JsonProjection,
        ctx: &ToolUseContext,
    ) -> PermissionResult;

    /// Filesystem path this invocation primarily targets, if any.
    ///
    /// Used by the permission engine and file-state cache.
    fn get_path(&self, _input: &Utf16JsonProjection) -> Option<PathBuf> {
        None
    }

    /// Human-readable description of what this invocation will do.
    async fn description(&self, input: &Utf16JsonProjection, opts: &DescriptionOptions) -> String;

    /// Long-form source-backed tool prompt used when assembling the system prompt.
    async fn prompt(&self, opts: &PromptOptions) -> Utf16JsonProjection;

    /// Whether the description observes live host state outside PromptOptions.
    fn prompt_is_dynamic(&self) -> bool {
        false
    }

    /// Execute the tool.
    ///
    /// # Errors
    /// Returns [`ToolError`] on permission denial, validation failure,
    /// I/O issues, abort, or file-state cache violations.
    async fn call(
        &self,
        input: Utf16JsonProjection,
        ctx: ToolUseContext,
        progress_tx: ToolProgressSender,
    ) -> Result<ToolCallResult, ToolError>;

    /// Capture a dynamic contract locally, without executing or connecting a
    /// tool. A static native tool keeps using its own immutable instance.
    async fn output_parser_snapshot(
        &self,
    ) -> Result<
        Option<std::sync::Arc<dyn lingxi_core::host::tool_invoker::ToolOutputParser>>,
        ToolError,
    > {
        Ok(None)
    }

    /// Execute after authorization while exposing the exact physical call's
    /// output contract to middleware. The capture belongs only to this call.
    async fn call_with_output_parser(
        &self,
        input: Utf16JsonProjection,
        ctx: ToolUseContext,
        progress_tx: ToolProgressSender,
        _capture: lingxi_core::host::tool_invoker::ToolOutputParserCapture,
    ) -> Result<ToolCallResult, ToolError> {
        self.call(input, ctx, progress_tx).await
    }

    /// User-facing display name for this `(input)` pair, overriding [`name`] in
    /// the UI when the tool wants a per-invocation label.
    ///
    /// Port of claude-code's `Tool.userFacingName(input)` (the `AgentTool`
    /// override lives at `UI.tsx:760-775` — it shows the subagent type, e.g.
    /// `"Explore"`, instead of the generic `"Agent"`). Defaults to `None` so
    /// every other `Tool` impl is unaffected (frozen-trait rule); a `None` means
    /// "use [`name`]".
    ///
    /// Distinct from the input-less [`user_facing_name`](Self::user_facing_name)
    /// (a static label used by tools like `StopTask`/`TaskOutput`); this
    /// per-invocation variant takes the call `input` so `AgentTool` can show the
    /// requested subagent type.
    ///
    /// [`name`]: Tool::name
    fn user_facing_name_for_input(&self, _input: &Utf16JsonProjection) -> Option<String> {
        None
    }
}

/// Static context passed to [`Tool::is_enabled`]: feature flags and other
/// host-level toggles that do not depend on a specific invocation.
#[derive(Debug, Clone, Default)]
pub struct ToolStaticContext {
    /// Resolved request policy, when available. Standalone registries only
    /// have the canonical main-loop model for selecting the prompt family.
    pub native_tool_prompts: Option<bool>,
    /// Boolean feature flags keyed by name.
    pub feature_flags: std::collections::HashMap<String, bool>,
    /// The session's canonical main-loop model id (claude-code `J$e()` =
    /// `mainLoopCanonical()`), or `None` when it is not known.
    ///
    /// Callers do not normally fill this: [`crate::ToolRegistry::available_tools`]
    /// supplies it from the registry's session-scoped model
    /// ([`crate::ToolRegistry::set_main_loop_model`]) whenever the incoming
    /// context leaves it empty, so every advertise path — main loop, subagent
    /// pool, Tool Search view — sees the same answer. That is deliberately the
    /// **session** model and never the calling agent's, matching the oracle.
    ///
    /// It must already be canonical (alias-resolved, `[1m]` stripped): the
    /// `OO()` gate in [`crate::todo_tools_gate`] matches it against the
    /// oracle's literal `^claude-([a-z]+)-(\d+(?:-\d+)*)$`, and a bare alias
    /// like `opus` fails that regex and silently leaves the gate open.
    pub main_loop_model: Option<String>,
}

/// Options controlling [`Tool::description`] output.
#[derive(Debug, Clone)]
pub struct DescriptionOptions {
    /// Whether the agent is running in a non-interactive session (CI, batch).
    pub is_non_interactive_session: bool,
}

/// Model-visible skill suggestions for Bash's precommit guidance.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct BashPrecommitSkills {
    /// A model-visible `verify` skill loaded from a custom skill/command directory.
    pub custom_verify: bool,
    /// A model-visible `simplify` skill loaded from a custom skill/command directory.
    pub custom_simplify: bool,
    /// `code-review` is model-visible and its suggestion setting is enabled.
    pub code_review: bool,
}

/// Options controlling [`Tool::prompt`] output.
#[derive(Debug, Clone, Default)]
pub struct PromptOptions {
    /// Minimal headless session. Bash omits background controls in this mode.
    pub bare: bool,
    /// First inline Bash shape for a resumed session on the same native route.
    /// This hint affects wire presentation only, never validation or execution.
    pub resumed_bash_domains: Option<bool>,
    /// Versioned prompt policy resolved for this request's actual model route.
    /// All tool descriptions in a request share this value. Standalone callers
    /// may omit it and use the builtin model-based resolver.
    pub prompt_policy:
        Option<std::sync::Arc<lingxi_core::host::prompt_policy::ResolvedPromptPolicy>>,
    /// Whether to include illustrative examples in the prompt.
    pub include_examples: bool,
    /// Trusted session whose current model route is producing this tool
    /// definition. `None` is used for child-agent requests that do not own the
    /// host conversation session.
    pub session_id: Option<lingxi_core::types::SessionId>,
    /// Whether this definition is for a host-scheduled turn. Interactive-only
    /// capabilities use this to avoid advertising unsupported continuations.
    pub is_scheduled_turn: bool,
    /// Model used by the session or subagent. The resolved prompt policy is
    /// authoritative when present; this is the fallback identity for older
    /// callers and remains available to capability-aware tool renderers.
    pub model: Option<String>,
    /// Active provider profile for [`Self::model`] (e.g. `github-copilot`).
    /// Tool prompts that need provider-specific wording should use this instead
    /// of request-builder internals.
    pub model_profile: Option<String>,
    /// Whether the owning request uses the default output style. Older hosts
    /// omit this value; tools retain the Native default in that case.
    pub output_style_is_default: Option<bool>,
    /// Native hybrid-search prompt policy for this request, based on explicit
    /// search-tool opt-in, entrypoint, and host Bash support. It is independent
    /// of the advertised Bash tool and Auto Mode's model-specific policy.
    pub plan_mode_hybrid_search: Option<bool>,
    /// Whether this exact request can load the bundled `workflow-authoring` skill.
    /// This is captured per request so concurrent queries cannot observe another
    /// request's Skill-tool availability.
    pub workflow_authoring_available: bool,
    /// Skill suggestions from the owning session's current eligible skill set.
    /// Callers suppress these when the request does not offer the `Skill` tool.
    pub bash_precommit_skills: BashPrecommitSkills,
    /// Registry-owned session activation generation. Clear/resume increments
    /// it so a reused Bash tool starts a fresh precommit wording latch.
    pub bash_precommit_session_generation: u64,
    /// Selected headless shell template only. Some(false) omits Git guidance.
    pub headless_git_instructions: Option<bool>,
    /// Native headless Agent template only. The value reflects SendMessage
    /// availability in this exact tool pool, after policy filtering.
    pub headless_agent_can_continue: Option<bool>,
}

/// Provenance of a tool's input JSON Schema as carried in a host ToolSpec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolInputSchemaProvenance {
    /// Generated from a bounded, local builtin schema producer.
    GeneratedBuiltin,
    /// Received from a source-owned definition such as MCP, Mod, or plugin metadata.
    SourceNative,
}

/// Which schema Native's pre-row JSON repair sees for a tool definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolInputRepairSchema {
    /// Use the exact advertised Source schema (including the current live
    /// schema snapshot, if present).
    Advertised,
    /// The Native tool has no `inputJSONSchema` for the repair call.
    Absent,
    /// A separately retained Source schema, only when authoritative metadata
    /// proves Native's repair schema differs from the advertised schema.
    SourceNative(Utf16JsonProjection),
}

/// Source facts required to apply the pre-row schema repair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolInputRepairMetadata {
    /// The source did not establish repair facts. This is distinct from a
    /// known-absent schema and must not silently suppress the repair stage.
    Unknown,
    /// Authoritative facts for the registered tool definition.
    Known {
        /// Native's schema selection for the pre-row repair stage.
        schema: ToolInputRepairSchema,
        /// Whether the schema was generated locally or retained from an external source.
        schema_provenance: ToolInputSchemaProvenance,
        /// `None` means no native exemption callback; `Some(empty)` is an
        /// explicit empty callback result. Both exempt no keys.
        exempt_top_level_keys: Option<HashSet<Vec<u16>>>,
    },
}

/// A successful [`Tool::coerce_input`] rewrite — the port of the object
/// claude-code's `coerceInput` returns (`{input, shapeClass}`).
///
/// `shape_class` is the oracle's comma-joined list of the keys that were
/// coerced (e.g. `"timeout_ms"`, `"path,old_str"`). The oracle uses it only as
/// the `shapeClass` dimension of its `tengu_tool_input_coerced` analytics event;
/// it never reaches the model, so nothing on the wire depends on it. The port
/// keeps the field so the value is available to a future analytics wiring rather
/// than being recomputed.
#[derive(Debug, Clone)]
pub struct CoercedInput {
    /// The rewritten input the dispatcher must use from here on.
    pub input: Utf16JsonProjection,
    /// Comma-joined list of coerced keys, in the order the tool applied them.
    pub shape_class: String,
}

/// What becomes of an in-flight call when the user interrupts it. The tool hears
/// of the interruption through `ToolUseContext::cancel` in both cases.
#[derive(Debug, Clone, Copy)]
pub enum InterruptBehavior {
    /// Drop the in-flight call and return immediately.
    Cancel,
    /// Wait until the in-flight call returns, and keep its result.
    Block,
}

pub use lingxi_core::host::tool_invoker::{ToolResultTurnEnd, ToolResultTurnEndSource};

/// Classify whether a successful tool result requests turn termination.
///
/// Matches Claude Code 2.1.286's `dEo` in the dispatcher's single-result
/// boolean domain: `toolEndsTurn` wins over MCP metadata, and an error result
/// never ends the turn even when either marker is present. Whole raw frames
/// and truthy non-booleans are separate native evidence, not coerced inputs.
#[must_use]
pub fn tool_result_turn_end(
    tool_ends_turn: bool,
    is_error: bool,
    mcp_meta: Option<&Utf16JsonProjection>,
) -> Option<ToolResultTurnEnd> {
    if is_error {
        return None;
    }
    if tool_ends_turn {
        return Some(ToolResultTurnEnd {
            source: ToolResultTurnEndSource::Tool,
        });
    }
    mcp_meta
        .and_then(|meta| meta.get_property("_meta"))
        .and_then(|meta| meta.get_property("claude/endTurn"))
        .and_then(JsonValueView::as_bool)
        .filter(|value| *value)
        .map(|_| ToolResultTurnEnd {
            source: ToolResultTurnEndSource::McpMeta,
        })
}

/// A one-shot mutator a tool returns to adjust the turn's [`ToolUseContext`] —
/// the Rust twin of claude-code's `ToolResult.contextModifier`.
///
/// The turn loop folds a tool batch's modifiers POST-DISPATCH over a seed
/// context and reads the result back (SKILLEXEC.3, model scope: a Skill tool's
/// `model:` frontmatter switches the session's main-loop model for the rest of
/// the session). `Send` so the streaming concurrent dispatch can collect them
/// across `.await` points.
pub type ContextModifier = Box<dyn FnOnce(ToolUseContext) -> ToolUseContext + Send>;

/// Result of a successful [`Tool::call`].
///
/// `data` is the JSON payload returned to the model. `new_messages` carries
/// any extra conversation messages the tool wants to inject (rare).
/// `context_modifier` lets a tool mutate the [`ToolUseContext`] for
/// subsequent calls (e.g. record a side-effect). `mcp_meta` is opaque
/// metadata threaded through for MCP tools.
pub struct ToolCallResult {
    /// JSON payload returned to the model.
    pub data: Utf16JsonProjection,
    /// Optional faithful model-facing string. When `Some`, the dispatch uses
    /// this verbatim as the tool's model text (and the SDK frame's
    /// `tool_result.content`), keeping `data` as pure metadata. When `None`,
    /// the dispatch falls back to deriving the model text out of `data`.
    pub model_content: Option<Utf16JsonProjection>,
    /// Extra conversation messages to inject after this call.
    pub new_messages: Vec<lingxi_core::types::ConversationMessage>,
    /// Optional one-shot mutator for the [`ToolUseContext`].
    pub context_modifier: Option<ContextModifier>,
    /// Opaque per-call metadata (used by MCP tools).
    pub mcp_meta: Option<Utf16JsonProjection>,
    /// Whether this result is an ERROR — drives the `tool_result` block's
    /// `is_error` flag. `false` for every native tool's success path (a native
    /// failure surfaces as an `Err`, which the dispatch flags separately); MCP
    /// tools set it from the server's `isError` so an MCP error RESULT (a logical
    /// failure, not a transport error) is flagged to the model 1:1 with claude-code.
    pub is_error: bool,
    /// Host-only signal that this Agent call already fired its SubagentStart
    /// hook. It must not be encoded in model-visible JSON, since output
    /// parsing strips unknown fields and Mod hooks may replace the payload.
    pub subagent_hooks_fired: bool,
}

impl ToolCallResult {
    /// Build a result from a `data` payload only — the model text is derived
    /// from `data` by the dispatch (`model_content` stays `None`).
    pub fn from_data(data: Utf16JsonProjection) -> Self {
        Self {
            data,
            model_content: None,
            new_messages: vec![],
            context_modifier: None,
            is_error: false,
            mcp_meta: None,
            subagent_hooks_fired: false,
        }
    }
}

/// Import a schema generated locally from a bounded builtin definition.
/// Never use this for MCP, Mod, plugin, or other source-owned metadata.
#[must_use]
pub fn generated_builtin_schema(schema: &Value) -> Utf16JsonProjection {
    Utf16JsonProjection::from_serde_value(schema)
        .expect("locally generated builtin schema is representable as JSON")
}

/// Import a locally generated builtin result assembled only from literals,
/// validated typed values, or UTF-8-decoded process/filesystem text. Do not
/// use this for arbitrary values, or for MCP, Mod, plugin, or other source-owned
/// payloads; when a Source projection already exists, pass it directly.
#[must_use]
pub fn generated_builtin_result(result: &Value) -> Utf16JsonProjection {
    Utf16JsonProjection::from_serde_value(result)
        .expect("locally generated builtin result is representable as JSON")
}

/// Build a JSON string projection for Rust-owned UTF-8 tool text. External
/// MCP/plugin text that already has UTF-16 source units must use
/// [`source_text_projection_units`] instead.
#[must_use]
pub fn source_text_projection(text: &str) -> Utf16JsonProjection {
    let mut builder = Utf16JsonBuilder::new();
    let root = builder.push_string(text);
    builder
        .finish(root)
        .expect("a single Rust string is a valid JSON projection")
}

/// Build a JSON string projection without replacing unpaired UTF-16 units.
#[must_use]
pub fn source_text_projection_units(units: &[u16]) -> Utf16JsonProjection {
    let mut builder = Utf16JsonBuilder::new();
    let root = builder.push_string_units(units.to_vec());
    builder
        .finish(root)
        .expect("a single UTF-16 string is a valid JSON projection")
}

impl std::fmt::Debug for ToolCallResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `context_modifier` is a boxed `FnOnce` and cannot be `Debug`-printed.
        f.debug_struct("ToolCallResult")
            .field("data", &self.data)
            .field("model_content", &self.model_content)
            .field("new_messages", &self.new_messages)
            .field("mcp_meta", &self.mcp_meta)
            .field("is_error", &self.is_error)
            .field("subagent_hooks_fired", &self.subagent_hooks_fired)
            .finish_non_exhaustive()
    }
}

/// Error returned by [`Tool::validate_input`].
#[derive(Debug, Clone, Error)]
#[error("invalid tool input")]
pub struct ValidationError(
    /// Human-readable validation error message as an exact root-string source.
    pub Utf16JsonProjection,
);

/// Error returned by [`Tool::call`] and related dispatcher operations.
#[derive(Debug, Clone, Error)]
#[non_exhaustive]
pub enum ToolError {
    /// No tool registered under the requested name.
    #[error("tool not found: {0}")]
    NotFound(String),
    /// Input failed validation (schema or tool-specific checks).
    // The model-facing message is source text and may contain unpaired UTF-16
    // units. Keep it as a root-string projection; Display remains a concise
    // logging label while `model_facing_message` returns the exact payload.
    #[error("invalid input")]
    InvalidInput(Utf16JsonProjection),
    /// Permission engine denied the call.
    #[error("permission denied: {}", .0.string_at("").unwrap_or_default())]
    PermissionDenied(Utf16JsonProjection),
    /// Underlying I/O failure (network, disk, etc.). The model-facing detail
    /// remains an exact source string; `Display` is a logging label.
    #[error("io")]
    Io(Utf16JsonProjection),
    /// The call was aborted (interrupt, cancellation).
    #[error("aborted")]
    Aborted,
    /// Internal error: tool implementation bug or unexpected state.
    #[error("internal: {0}")]
    Internal(String),
    /// The call requires a live user interaction channel that this host does
    /// not provide. This is distinct from denial: no user decision was made.
    #[error("interaction required: {0}")]
    InteractionRequired(String),
    /// Edit attempted before the file was read in this session.
    /// Wired in Plan 10 via the file-state cache.
    #[error("edit before read: {path}")]
    EditWithoutRead {
        /// Path of the file the agent tried to edit.
        path: String,
    },
    /// File changed on disk after the agent last read it.
    /// Wired in Plan 10 via the file-state cache.
    #[error("file modified externally since last read: {path}")]
    FileModifiedExternally {
        /// Path of the file that changed externally.
        path: String,
    },
    /// The cached view of this file is partial; the agent must re-read it.
    /// Wired in Plan 10 via the file-state cache.
    #[error("partial view — please re-read {path}")]
    PartialViewMustReread {
        /// Path that the agent must re-read in full.
        path: String,
    },
    /// File content hash does not match the cached value.
    /// Wired in Plan 10 via the file-state cache.
    #[error("file content hash mismatch: {path}")]
    FileContentMismatch {
        /// Path of the file whose hash mismatched.
        path: String,
    },
    /// M4-01: file exceeds the size limit configured for the read.
    #[error("file too large: {size} bytes exceeds limit {limit}")]
    FileTooLarge {
        /// Actual size encountered, in bytes.
        size: u64,
        /// Configured maximum, in bytes.
        limit: u64,
    },
    /// M4-01: requested path resolves outside the trusted-dirs whitelist.
    #[error("path not in trusted directory: {path:?}")]
    PathBlocked {
        /// The canonicalised path that was rejected.
        path: std::path::PathBuf,
    },
    /// M4-01: file looks like a binary blob (NUL bytes in the head window).
    #[error("binary file detected at {path:?} ({reason})")]
    BinaryFile {
        /// Path of the file that was rejected.
        path: std::path::PathBuf,
        /// Short reason ("NUL byte at offset N").
        reason: &'static str,
    },
    /// M4-02: subprocess hit the watchdog (placeholder variant; emitter lives in M4-02).
    #[error("command timed out after {timeout_ms}ms")]
    Timeout {
        /// Configured watchdog, in milliseconds.
        timeout_ms: u64,
    },
    /// M4-01..M4-03: tool output exceeded `MAX_TOOL_OUTPUT_LENGTH`.
    #[error("output truncated at {limit} chars")]
    OutputTruncated {
        /// Char limit that was hit.
        limit: usize,
    },
    /// A spawned subagent terminated with an error. Preserve the allocated
    /// child's identity so the host can retain the correct lifecycle route.
    #[error("subagent failed: {}", .reason.string_at("").unwrap_or_default())]
    SubagentFailed {
        /// The allocated child, distinct from an admission failure.
        agent_id: lingxi_core::types::AgentId,
        /// Exact model-facing failure reason.
        reason: Utf16JsonProjection,
        /// An existing host lifecycle worker already owns the global stop.
        terminal_hooks_owned: bool,
    },
    /// M4-07: MCP server reported a tool-call failure.
    #[error("MCP tool error: {server}/{tool}")]
    McpFailure {
        /// MCP server identifier.
        server: String,
        /// MCP tool name.
        tool: String,
        /// Server-supplied detail string.
        detail: Utf16JsonProjection,
    },
    /// M4-07: LSP request failed. The model-facing message preserves the
    /// exact source text; `Display` remains a short logging label.
    #[error("LSP tool error")]
    LspFailure(Utf16JsonProjection),
    /// M4-03: HTTP transport error (DNS, connect, TLS, status code).
    #[error("transport error: {}", .0.string_at("").unwrap_or_default())]
    Transport(Utf16JsonProjection),
}

impl ToolError {
    /// The BARE, model-facing message — the string claude-code would have
    /// thrown as `error.message` and rendered verbatim into the `tool_result`
    /// content via `formatError` (`utils/toolErrors.ts` returns `error.message`
    /// unmodified; `services/tools/toolExecution.ts:1691` feeds it raw into the
    /// `is_error` tool_result block).
    ///
    /// This is DISTINCT from [`std::fmt::Display`] (used for internal logging),
    /// which prepends a per-variant prefix (`invalid input: `, `internal: `,
    /// …). Those prefixes are a LingXi-internal convenience and must NOT leak
    /// into the wire bytes the model sees — claude emits only the inner message
    /// (e.g. `Agent type 'x' not found. Available agents: …`).
    ///
    /// For the message-carrying variants, the inner string IS exactly what the
    /// equivalent claude-code tool throws, so we return it bare. The structured
    /// variants (file-state, size, path, timeout, …) keep their full `Display`
    /// rendering — that text IS the message claude would surface, and there is
    /// no spurious prefix to strip.
    #[must_use]
    pub fn model_facing_message(&self) -> Utf16JsonProjection {
        match self {
            ToolError::InvalidInput(message)
            | ToolError::PermissionDenied(message)
            | ToolError::Transport(message)
            | ToolError::Io(message)
            | ToolError::LspFailure(message) => message.clone(),
            ToolError::SubagentFailed { reason, .. } => reason.clone(),
            ToolError::McpFailure { detail, .. } => detail.clone(),
            // Single-string variants whose `Display` prepends a non-meaningful
            // prefix: the inner string is the claude `error.message`.
            ToolError::NotFound(s) | ToolError::Internal(s) | ToolError::InteractionRequired(s) => {
                s.clone().into()
            }
            // Structured / prefix-free variants: `Display` already renders the
            // exact model-facing message (no LingXi-only prefix to strip).
            other => other.to_string().into(),
        }
    }
}

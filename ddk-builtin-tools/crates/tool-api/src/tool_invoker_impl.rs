// Reduced from LingXi `harness-runtime/crates/tool-api/src/tool_invoker_impl.rs`: only what the tools here use.
//! `ToolInvoker` impl wrapping a `ToolRegistry`.
//!
//! `RegistryToolInvoker` is the production adapter `AgentTool` uses to hand
//! a tool-dispatch surface to the spawner. The wrapper stores
//! `Arc<ToolRegistry>` so the recursion-lock invariant (parent + child
//! subagent share the *same* `Arc`) survives across the spawn boundary —
//! a property asserted via `Arc::ptr_eq` in M4-05 wiring tests.

use crate::registry::ToolRegistry;
use async_trait::async_trait;
use lingxi_core::host::permission_gate::PermissionGate;
use lingxi_core::host::tool_hooks::{
    PreToolUseDecision, ToolHookCall, ToolHookMcpServer, ToolHookResult, ToolHooks,
};
use lingxi_core::host::tool_invoker::{
    SubagentInvocationContext, ToolInvocationContextModifier, ToolInvocationContextState,
    ToolInvoker, ToolInvokerError,
};
use lingxi_core::types::utf16_json::Utf16JsonProjection;
use std::sync::Arc;

/// Identify a tool-owned ASK without guessing from a wire name.  MCP tools
/// expose their clamp through `is_mcp`, while Workflow's nested Read check
/// carries a structured blocked path. `PermissionPromptTool` is the explicit
/// requires-user-interaction reason, and a `SafetyCheck` is no question that a
/// rule for the tool may answer. Ordinary Bash sandbox asks intentionally
/// do not use this protected path and retain their existing carve-outs.
fn tool_permission_ask_is_protected(
    tool: &dyn crate::tool_trait::Tool,
    result: &permission::PermissionResult,
) -> bool {
    let permission::PermissionResult::Ask {
        reason, metadata, ..
    } = result
    else {
        return false;
    };
    tool.is_mcp()
        || metadata.blocked_path.is_some()
        || matches!(
            reason,
            permission::PermissionDecisionReason::PermissionPromptTool { .. }
                | permission::PermissionDecisionReason::SafetyCheck { .. }
        )
}

/// Private child-tool carrier accepted only by the enforcing registry adapter.
/// The child runtime mints it; serialized model data cannot select its body.
pub struct SuppliedTool(pub Arc<dyn crate::Tool>);

/// Wraps an `Arc<ToolRegistry>` as a `dyn ToolInvoker`.
///
/// Cheap to construct; clones share the same registry `Arc`.
#[derive(Clone)]
pub struct RegistryToolInvoker {
    registry: Arc<ToolRegistry>,
    trusted_session_profile: Option<lingxi_core::host::session_context::SessionModeSnapshot>,
    durable_tool_origins: Option<crate::context::DurableToolOrigins>,
    /// Permission gate consulted before every dispatch (enforcement 3b).
    /// `None` (the default) preserves the legacy always-dispatch behavior for
    /// tests / hosts without enforcement wired. When `Some`, this is the SAME
    /// gate the main loop consults — so subagent and teammate tool calls are
    /// now subject to the same allow/deny rules, closing the bypass.
    gate: Option<Arc<dyn PermissionGate>>,
    /// (Finding 22) Marks every dispatch through this invoker as owned by a
    /// background task with no interactive turn — see
    /// [`lingxi_core::host::permission_gate::PermissionCheckContext::background_owned`].
    /// Default `false`; set only via [`Self::with_background_owned`].
    background_owned: bool,
    read_file_state: Option<crate::read_file_state::ReadFileStateMap>,
    memory_fork_state: Option<Arc<crate::read_file_state::MemoryForkReadState>>,
}

impl RegistryToolInvoker {
    /// Construct an invoker bound to `registry`. The `Arc` is stored
    /// verbatim — `Arc::ptr_eq` between this invoker's clone and the
    /// parent's clone returns `true`.
    #[must_use]
    pub fn new(registry: Arc<ToolRegistry>) -> Self {
        Self {
            registry,
            trusted_session_profile: None,
            durable_tool_origins: None,
            gate: None,
            background_owned: false,
            read_file_state: None,
            memory_fork_state: None,
        }
    }

    /// Attach the permission gate consulted before each dispatch (3b). Without
    /// it, dispatch is unconditional (legacy behavior).
    #[must_use]
    pub fn with_gate(mut self, gate: Arc<dyn PermissionGate>) -> Self {
        self.gate = Some(gate);
        self
    }

    /// Bind the file cache shared by this registry's builtin tools. Memory
    /// forks clone it without replacing the tools or changing session trust.
    #[must_use]
    pub fn with_read_file_state(mut self, state: crate::read_file_state::ReadFileStateMap) -> Self {
        self.read_file_state = Some(state);
        self
    }

    /// Current enforcing mode, for host-owned spawn decisions only.
    pub fn permission_mode(&self) -> Option<String> {
        self.gate.as_ref().and_then(|gate| gate.permission_mode())
    }
}

#[async_trait]
impl ToolInvoker for RegistryToolInvoker {
    fn fork_for_memory(&self, inherit_reads: bool) -> Option<Arc<dyn ToolInvoker>> {
        let parent = self.read_file_state.as_ref()?;
        let mut fork = self.clone();
        fork.memory_fork_state = Some(Arc::new(match &self.memory_fork_state {
            Some(seed) => seed.fork(),
            None => crate::read_file_state::MemoryForkReadState::new(parent.clone(), inherit_reads),
        }));
        Some(Arc::new(fork))
    }

    fn trusted_session_profile(
        &self,
    ) -> Option<lingxi_core::host::session_context::SessionModeSnapshot> {
        self.trusted_session_profile.clone()
    }

    fn durable_origin_state(
        &self,
    ) -> Option<lingxi_core::host::tool_invoker::ToolInvocationContextState> {
        self.durable_tool_origins.clone().map(|origins| {
            lingxi_core::host::tool_invoker::ToolInvocationContextState::new(Arc::new(origins))
        })
    }

    async fn cleanup_computer_inputs(
        &self,
        agent_id: lingxi_core::types::AgentId,
        origin_session_id: Option<lingxi_core::types::SessionId>,
    ) -> Result<(), ToolInvokerError> {
        let Some(tool) = self
            .registry
            .find_registered("computer")
            .filter(|tool| !tool.is_mcp())
        else {
            return Ok(());
        };
        let ctx = crate::context::ToolUseContext {
            options: crate::context::ToolUseOptions {
                read_context_room: None,
                prompt_policy: None,
                debug: false,
                verbose: false,
                main_loop_model: "subagent".into(),
                model_profile: None,
                is_non_interactive_session: true,
            },
            messages: Default::default(),
            tool_use_id: None,
            assistant_message_id: None,
            agent_id: Some(agent_id),
            origin_session_id,
            nested_memory_triggers: Arc::default(),
            agent_name: None,
            team_name: None,
            instruction_context: None,
            tool_execution_policy: Default::default(),
            trusted_effective_permission_mode: None,
            session: None,
            cancel: None,
            cancellation_scope: crate::context::ToolCancellationScope::ModelTurn,
            cwd: None,
            file_history: None,
        };
        tool.cleanup_computer_inputs(&ctx)
            .await
            .map_err(|error| ToolInvokerError::Internal(error.model_facing_message()))
    }

    fn permission_mode(&self) -> Option<String> {
        RegistryToolInvoker::permission_mode(self)
    }

    fn map_result_text(
        &self,
        name: &str,
        result: &Utf16JsonProjection,
    ) -> Option<Utf16JsonProjection> {
        self.registry
            .find_by_name(name)
            .and_then(|tool| tool.map_result_text(result))
    }

    fn map_result_is_error(&self, name: &str, result: &Utf16JsonProjection) -> Option<bool> {
        self.registry
            .find_by_name(name)
            .and_then(|tool| tool.map_result_is_error(result))
    }

    async fn parse_output(
        &self,
        name: &str,
        output: &Utf16JsonProjection,
    ) -> Result<Utf16JsonProjection, ToolInvokerError> {
        let tool = self
            .registry
            .find_by_name(name)
            .ok_or_else(|| ToolInvokerError::NotFound(name.to_owned()))?;
        tool.parse_output(output)
            .await
            .map_err(|error| match error {
                crate::tool_trait::ToolError::InvalidInput(detail) => {
                    ToolInvokerError::Validation(detail)
                }
                other => ToolInvokerError::Internal(other.model_facing_message()),
            })
    }

    fn tool_is_concurrency_safe(&self, name: &str, input: &Utf16JsonProjection) -> Option<bool> {
        self.registry
            .find_by_name(name)
            .map(|tool| tool.is_concurrency_safe(input))
    }

    async fn invoke(
        &self,
        name: &str,
        input: Utf16JsonProjection,
        ctx: SubagentInvocationContext,
    ) -> Result<Utf16JsonProjection, ToolInvokerError> {
        self.invoke_detailed(name, input, ctx)
            .await
            .map(|result| result.data)
    }

    async fn invoke_detailed(
        &self,
        name: &str,
        input: Utf16JsonProjection,
        ctx: SubagentInvocationContext,
    ) -> Result<lingxi_core::host::tool_invoker::ToolInvocationResult, ToolInvokerError> {
        let call = self.invoke_registered_or_supplied(name, input, ctx, None, None);
        if let Some(state) = &self.memory_fork_state {
            state.scope(call).await
        } else {
            call.await
        }
    }

    async fn output_parser_snapshot(
        &self,
        name: &str,
    ) -> Result<Option<Arc<dyn lingxi_core::host::tool_invoker::ToolOutputParser>>, ToolInvokerError>
    {
        let tool = self
            .registry
            .find_by_name(name)
            .ok_or_else(|| ToolInvokerError::NotFound(name.to_owned()))?;
        tool.output_parser_snapshot()
            .await
            .map_err(|error| match error {
                crate::ToolError::InvalidInput(detail) => ToolInvokerError::InvalidInput(detail),
                other => ToolInvokerError::Internal(other.model_facing_message()),
            })
    }

    async fn invoke_detailed_with_output_parser(
        &self,
        name: &str,
        input: Utf16JsonProjection,
        ctx: SubagentInvocationContext,
        capture: lingxi_core::host::tool_invoker::ToolOutputParserCapture,
    ) -> Result<lingxi_core::host::tool_invoker::ToolInvocationResult, ToolInvokerError> {
        let call = self.invoke_registered_or_supplied(name, input, ctx, None, Some(capture));
        if let Some(state) = &self.memory_fork_state {
            state.scope(call).await
        } else {
            call.await
        }
    }

    async fn invoke_supplied_detailed(
        &self,
        name: &str,
        input: Utf16JsonProjection,
        ctx: SubagentInvocationContext,
        supplied: Arc<dyn std::any::Any + Send + Sync>,
    ) -> Result<lingxi_core::host::tool_invoker::ToolInvocationResult, ToolInvokerError> {
        if self.gate.is_none() {
            return Err(ToolInvokerError::Internal(
                "Host-supplied tools require a bound permission gate".into(),
            ));
        }
        let tool = supplied
            .downcast_ref::<SuppliedTool>()
            .ok_or_else(|| ToolInvokerError::Internal("Unknown host-supplied tool carrier".into()))?
            .0
            .clone();
        if tool.name() != name && !tool.aliases().contains(&name) {
            return Err(ToolInvokerError::NotFound(name.into()));
        }
        self.invoke_registered_or_supplied(name, input, ctx, Some(tool), None)
            .await
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl RegistryToolInvoker {
    async fn invoke_registered_or_supplied(
        &self,
        name: &str,
        mut input: Utf16JsonProjection,
        ctx: SubagentInvocationContext,
        supplied: Option<Arc<dyn crate::Tool>>,
        output_parser_capture: Option<lingxi_core::host::tool_invoker::ToolOutputParserCapture>,
    ) -> Result<lingxi_core::host::tool_invoker::ToolInvocationResult, ToolInvokerError> {
        let registered = supplied.is_none();
        let tool = supplied
            .or_else(|| self.registry.find_by_name(name))
            .ok_or_else(|| ToolInvokerError::NotFound(name.to_string()))?;
        self.registry
            .check_session_tool_access(tool.as_ref())
            .map_err(|error| ToolInvokerError::Internal(error.model_facing_message()))?;
        let memory_scope_directory =
            lingxi_core::host::memory_tool_scope::memory_tool_scope_directory(name, &input);
        let memory_scope_source = memory_scope_directory.as_ref().map(|_| input.clone());

        // BASH-18 `coerceInput` (claude-code 2.1.238 BIN off **294282716**): the
        // tool's own pre-validation normalization of the model's raw arguments.
        // The oracle applies it once, at the TOP of `checkPermissionsAndCallTool`,
        // and the rewritten value is what the permission check and `call` both
        // see — so the subagent dispatch surface must coerce here too, BEFORE the
        // gate below, or a subagent's `Bash{timeout_ms}` would silently lose its
        // timeout where the main loop honours it. `None` for every tool but
        // `Bash` ⇒ strict no-op.
        //
        // Native-schema opt-in tools run their shared parse and validation
        // gates below; other tools retain their existing dispatch contract.
        if let Some(coerced) = tool.coerce_input(&input) {
            input = coerced.input;
        }

        if tool.native_input_validation() {
            match tool.parse_native_input(&input) {
                Some(Ok(parsed)) => {
                    input = parsed;
                }
                Some(Err(error)) => {
                    let mut message_units =
                        "InputValidationError: ".encode_utf16().collect::<Vec<_>>();
                    message_units.extend(
                        error
                            .display
                            .string_units("")
                            .expect("native schema error display is a root string"),
                    );
                    return Err(ToolInvokerError::Validation(
                        crate::tool_trait::source_text_projection_units(&message_units),
                    ));
                }
                // `None` means "schema vocabulary outside the flat collector",
                // not "invalid input". The main turn treats it that way —
                // `orchestrator::schema_validation::validate_tool_schema_detailed`
                // falls through to the generic collector — so hard-failing here
                // made nested/subagent dispatch the only surface that breaks
                // when an opt-in tool's schema grows an `enum`, an array, or a
                // nested object. Leave the input as-is and let the generic gate
                // downstream judge it, exactly like the main loop.
                None => {}
            }
        }
        // Schema parsing can rebuild the flat arena and strip inert fields.
        // Preserve the exact pre-schema authority while requiring that its
        // path/command identity survives trusted normalization unchanged.
        if let Some(source) = memory_scope_source.as_ref() {
            if ["/file_path", "/command"]
                .into_iter()
                .any(|field| source.string_units(field) != input.string_units(field))
            {
                return Err(ToolInvokerError::InvalidInput(
                    "The memory tool target changed during input normalization.".into(),
                ));
            }
        }
        let memory_scope_checked_input = memory_scope_directory.as_ref().map(|_| input.clone());

        // Tool-owned checks (MCP clamps and Workflow's nested Read gate) run
        // before either policy outcome can reach the tool body.
        let mut tool_use_ctx = match ctx.tool_context_state.as_ref() {
            Some(state) => state
                .downcast_arc::<crate::context::ToolUseContext>()
                .map_err(|error| {
                    ToolInvokerError::Internal(
                        format!("Nested tool context state is invalid: {error}").into(),
                    )
                })?
                .as_ref()
                .clone_for_nested_refresh(),
            None => crate::context::ToolUseContext {
                options: crate::context::ToolUseOptions {
                    read_context_room: None,
                    prompt_policy: None,
                    debug: false,
                    verbose: false,
                    main_loop_model: ctx
                        .parent_model
                        .clone()
                        .unwrap_or_else(|| "subagent".into()),
                    model_profile: ctx.parent_model_profile.clone(),
                    is_non_interactive_session: ctx.is_non_interactive_session,
                },
                messages: Default::default(),
                tool_use_id: None,
                assistant_message_id: None,
                agent_id: None,
                nested_memory_triggers: Arc::default(),
                agent_name: None,
                team_name: None,
                origin_session_id: None,
                instruction_context: None,
                tool_execution_policy: ctx.tool_execution_policy,
                trusted_effective_permission_mode: None,
                session: None,
                cancel: Some(ctx.cancellation_token.clone()),
                cancellation_scope: crate::context::ToolCancellationScope::ModelTurn,
                cwd: None,
                file_history: None,
            },
        };

        // Dynamic and trusted host facts always win over a previous call's
        // ToolUseContext snapshot. Other fields retain prior, tool-owned
        // context mutations so a nested agent sees the full modifier result.
        tool_use_ctx.options.main_loop_model = ctx
            .parent_model
            .clone()
            .unwrap_or_else(|| "subagent".into());
        tool_use_ctx.options.model_profile = ctx.parent_model_profile.clone();
        tool_use_ctx.options.prompt_policy = ctx.prompt_policy.clone();
        tool_use_ctx.options.is_non_interactive_session = ctx.is_non_interactive_session;
        tool_use_ctx.messages = Arc::new(ctx.current_history);
        tool_use_ctx.tool_use_id = ctx
            .tool_use_id
            .clone()
            .map(lingxi_core::types::ToolUseId::from);
        tool_use_ctx.assistant_message_id = ctx.assistant_message_id;
        tool_use_ctx.agent_id = ctx.parent_agent_id;
        tool_use_ctx.agent_name = ctx.agent_name.clone();
        tool_use_ctx.team_name = ctx.team_name.clone();
        tool_use_ctx.origin_session_id = ctx.origin_session_id;
        tool_use_ctx.instruction_context = ctx.instruction_context.clone();
        tool_use_ctx.tool_execution_policy = ctx.tool_execution_policy;
        tool_use_ctx.trusted_effective_permission_mode =
            ctx.mode_override.clone().or_else(|| self.permission_mode());
        // The current physical tool use owns this token. Do not carry a stale
        // token forward from the previous invocation's context snapshot.
        tool_use_ctx.cancel = Some(ctx.cancellation_token.clone());
        tool_use_ctx.cwd = ctx.cwd.clone();
        tool_use_ctx.file_history = None;
        if tool.native_input_validation() {
            if let Err(crate::ValidationError(message)) =
                tool.validate_input(&input, &tool_use_ctx).await
            {
                return Err(ToolInvokerError::Validation(message));
            }
        }

        // `PreToolUse` runs on validated input and before every permission
        // check, as in the main conversation. A supplied tool (a private MCP
        // tool or the hand-back) takes the same path.
        let hooks = ctx.tool_hooks.map(|hooks| {
            let hook_call = ToolHookCall {
                tool_name: name.to_owned(),
                tool_use_id: ctx.tool_use_id.clone().unwrap_or_default(),
                permission_mode: tool_use_ctx.trusted_effective_permission_mode.clone(),
                history: Arc::clone(&tool_use_ctx.messages),
                mcp_deny_aliases: tool.mcp_deny_aliases().to_vec(),
                mcp_server: tool
                    .mcp_server_provenance()
                    .map(|server| ToolHookMcpServer {
                        name: server.name.utf16_units().to_vec(),
                        source: server.source.clone(),
                    }),
            };
            (hooks, hook_call)
        });
        let mut hook_decision = PreToolUseDecision::None;
        if let Some((hooks, hook_call)) = &hooks {
            let outcome = hooks.pre_tool_use(hook_call, &input).await;
            if let PreToolUseDecision::Block { message } = outcome.decision {
                return Err(ToolInvokerError::Denied(message));
            }
            if let Some(updated) = outcome.updated_input {
                input = updated;
            }
            hook_decision = outcome.decision;
        }
        // An interaction that the tool itself needs, and plan mode, keep their
        // own checks whatever the hook approved.
        let hook_allowed = hook_decision == PreToolUseDecision::Allow
            && !tool.requires_user_interaction_for_context(&tool_use_ctx)
            && tool_use_ctx.trusted_effective_permission_mode.as_deref() != Some("plan");
        // The hand-back never opens a prompt, so a hook can only deny it.
        let hook_asks = matches!(hook_decision, PreToolUseDecision::Ask { .. })
            && tool.classifier_only().is_none();

        let tool_permission_result = tool.check_permissions(&input, &tool_use_ctx).await;
        let tool_ask_is_protected =
            tool_permission_ask_is_protected(tool.as_ref(), &tool_permission_result);

        // A tool-local DENY is authoritative even when no outer gate is
        // installed (and therefore also over every outer Allow/Auto/Bypass).
        if let permission::PermissionResult::Deny { explanation, .. } = &tool_permission_result {
            return Err(ToolInvokerError::Internal(
                explanation
                    .clone()
                    .unwrap_or_else(|| format!("Permission to use {name} has been denied.").into()),
            ));
        }
        // A protected ASK needs a transport to obtain a human decision.  No
        // gate or a headless owner must fail closed rather than silently run
        // the tool-local operation.
        if tool_ask_is_protected && (self.gate.is_none() || ctx.is_non_interactive_session) {
            return Err(ToolInvokerError::Internal(
                format!("Permission to use {name} has been denied.").into(),
            ));
        }

        if hook_asks && self.gate.is_none() {
            return Err(ToolInvokerError::Internal(
                format!("Permission to use {name} has been denied.").into(),
            ));
        }

        // The trusted requester owns one file, not a directory-wide grant.
        // A per-call allow layer only removes the plan-mode mutation ask;
        // explicit deny/ask rules and all earlier safety checks still run.
        let own_plan_path =
            if ctx.mode_override.as_deref() == Some("plan") && matches!(name, "Write" | "Edit") {
                input.string_at("/file_path").and_then(|path| {
                    lingxi_core::host::teammate_plan::own_plan_file_root(
                        ctx.parent_agent_id.as_ref(),
                        std::path::Path::new(path),
                    )
                    .map(|_| std::path::PathBuf::from(path))
                })
            } else {
                None
            };

        // Permission gate (enforcement 3b). The subagent/teammate dispatch
        // surface now consults the same gate as the main loop — previously it
        // dispatched any registered tool unconditionally (the bypass). A `Deny`
        // is surfaced as `Internal`, while a headless auto-mode breaker trip is
        // preserved as `Abort` so the subagent loop terminates instead of
        // rendering a recoverable `tool_result`. Checked AFTER `find_by_name`
        // so an unknown tool stays `NotFound`, and BEFORE the borrow of `input`
        // is moved into `call`.
        if let Some(gate) = &self.gate {
            // Attribute the prompt to the originating worker (claude-code 2.1.186:
            // a background subagent's permission prompt surfaces in the main
            // session with a `● @name` badge). Attach the worker identity only for
            // a NAMED worker that may surface prompts (`can_show_permission_prompts`)
            // — a one-shot subagent (no display name) carries `None`, leaving the
            // prompt unattributed exactly as before.
            let worker = (ctx.can_show_permission_prompts)
                .then(|| ctx.agent_name.clone())
                .flatten()
                .map(|name| lingxi_core::host::permission_gate::PromptWorker {
                    name,
                    team: ctx.team_name.clone(),
                    is_async: ctx.is_async,
                });
            // Use the richer `check_with_context` (not `check_with_worker`) so the
            // subagent path is byte-faithful to the main loop's: it carries the
            // REAL `tool_use_id` of the dispatching call (so a stdio
            // `can_use_tool` request is correlatable) AND applies the host/policy
            // `updatedInput` rewrite to the input the tool actually runs with —
            // mirroring the turn-loop Ask arm. The default `check_with_context`
            // delegates to `check_with_worker` and maps `Allow`→`Allow{None}`, so
            // a gate that only overrides `check_with_worker` (or `check`) is
            // unchanged. Behavior is identical when `updated_input` is `None`.
            let tool_check_ceiling = tool.tool_check_permission_ceiling(&input).await;
            let mut check_ctx = lingxi_core::host::permission_gate::PermissionCheckContext {
                tool_check_ceiling,
                pause_observer: ctx.permission_pause_observer.clone(),
                worker,
                cwd: tool_use_ctx.cwd.clone(),
                tool_use_id: ctx.tool_use_id.clone(),
                requires_user_interaction: tool
                    .requires_user_interaction_for_context(&tool_use_ctx),
                // A tool-owned interaction is always per-call. Carry the
                // persistence guard alongside the transport metadata so TUI,
                // adapter, and stdio hosts cannot offer or honor a stale
                // AllowAlways response for subagent dispatches.
                suppress_always_allow_rule: tool
                    .requires_user_interaction_for_context(&tool_use_ctx)
                    || tool_check_ceiling == Some(lingxi_core::host::McpPermissionCeiling::Ask),
                request_source: ctx.request_source,
                // Per-call permission-mode override (claude-code 2.1.207 Agent
                // `mode` → the child's `toolPermissionContext.mode`): a
                // `mode:"plan"` subagent's dispatch authorizes under Plan so
                // mutations are gated while reads stay frictionless. `None` for the
                // main thread / a spawn with no override.
                mode_override: ctx.mode_override.clone(),
                is_non_interactive_session: ctx.is_non_interactive_session,
                // Keep fork-time rules separate from ordinary permission
                // layers. Native `fLn` merges this source array before the
                // live Command bucket and then applies exact first-occurrence
                // Set semantics; a post-base `disallowed_tools` layer would
                // reverse same-source negation order.
                frozen_command_denies: ctx.frozen_command_denies.clone(),
                permission_layers: {
                    let mut layers = own_plan_path
                        .is_some()
                        .then(|| {
                            permission::PermissionLayer::AllowedTools(vec![name.into()]).to_wire()
                        })
                        .into_iter()
                        .collect::<Vec<_>>();
                    // The memory worker mints this task-local allowance only
                    // after validating the exact tool/input and memory path.
                    // Configured deny/ask rules and tool-owned safety checks
                    // still precede these per-call grants; no prompt is shown.
                    if let Some(directory) = memory_scope_directory.clone() {
                        layers.push(
                            permission::PermissionLayer::WorkingDirectory(directory.clone())
                                .to_wire(),
                        );
                        let file_roots =
                            lingxi_core::host::memory_tool_scope::memory_tool_scope_file_roots(
                                name,
                                memory_scope_source
                                    .as_ref()
                                    .expect("memory scope has source input"),
                            );
                        for root in file_roots.into_iter().filter(|root| root != &directory) {
                            layers.push(
                                permission::PermissionLayer::WorkingDirectory(root).to_wire(),
                            );
                        }
                        layers.push(
                            permission::PermissionLayer::AllowedTools(vec![name.into()]).to_wire(),
                        );
                    }
                    layers
                },
                // Finding 22: carry THIS invoker's background-owned marker
                // (set only on the dedicated background-task invoker, see
                // `with_background_owned`) onto every check so a transport
                // that serializes interactive prompts can tell a background
                // run's ask apart from the interactive turn's own.
                background_owned: self.background_owned,
                hook_ask_floor: hook_asks,
                ..Default::default()
            };
            if tool_ask_is_protected {
                permission::policy_gate::apply_ask_context(&mut check_ctx, &tool_permission_result);
            }
            // Tool-local DENY has priority over every policy result.  For a
            // protected tool ASK, resolve the policy without its transport
            // first, then send the single ASK through that same worker-aware
            // transport; re-running the policy would swallow MCP ceilings or
            // Workflow's nested Read requirement on an outer Allow.
            let outcome = if let Some(policy) = tool.classifier_only() {
                let reviewed = gate
                    .check_classifier_only_with_context_or_abort(
                        name,
                        &input,
                        &check_ctx,
                        policy,
                        &lingxi_core::host::permission_gate::ClassifierOnlyReviewRequest {
                            tool_name: name.to_owned(),
                            tool_input: input.clone(),
                            call_id: tool_use_ctx.tool_use_id.clone(),
                            transcript: std::borrow::Cow::Borrowed(&tool_use_ctx.messages),
                            action: tool.classifier_only_action(&input),
                        },
                    )
                    .await
                    .map_err(|abort| ToolInvokerError::Abort(abort.message))?;
                reviewed.permission
            } else if tool_ask_is_protected {
                let resolution = gate
                    .resolve_detailed_or_abort(name, &input, &check_ctx)
                    .await
                    .map_err(|abort| ToolInvokerError::Abort(abort.message))?;
                match resolution {
                    lingxi_core::host::permission_gate::PermissionResolution::Deny {
                        reason,
                        ..
                    } => {
                        return Err(ToolInvokerError::Internal(reason));
                    }
                    lingxi_core::host::permission_gate::PermissionResolution::Allow { .. }
                    | lingxi_core::host::permission_gate::PermissionResolution::Ask
                    | lingxi_core::host::permission_gate::PermissionResolution::AskWithContext {
                        ..
                    } => gate.ask_via_transport(name, &input, &check_ctx).await,
                }
            } else if let PreToolUseDecision::Ask { reason } = hook_decision {
                // A deny still wins. Whatever would allow the call does not
                // skip the question that the hook asks for.
                let resolution = gate
                    .resolve_detailed_or_abort(name, &input, &check_ctx)
                    .await
                    .map_err(|abort| ToolInvokerError::Abort(abort.message))?;
                if let lingxi_core::host::permission_gate::PermissionResolution::Deny {
                    reason,
                    ..
                } = resolution
                {
                    return Err(ToolInvokerError::Internal(reason));
                }
                check_ctx.decision_reason_type = Some("hook".into());
                check_ctx.decision_reason = reason;
                gate.ask_via_transport(name, &input, &check_ctx).await
            } else if hook_allowed
                && hook_allow_stands(gate.as_ref(), name, &input, &check_ctx).await?
            {
                lingxi_core::host::permission_gate::PermissionOutcome::Allow {
                    updated_input: None,
                    permission_updates: Vec::new(),
                    decision_classification: None,
                }
            } else {
                permission::policy::check_scoped_editor(
                    ctx.parent_agent_id.as_ref(),
                    name,
                    &input,
                    memory_scope_source.as_ref(),
                    gate.check_with_context_or_abort(name, &input, &check_ctx),
                )
                .await
                .map_err(|abort| ToolInvokerError::Abort(abort.message))?
            };
            match outcome {
                lingxi_core::host::permission_gate::PermissionOutcome::Allow {
                    updated_input,
                    ..
                } => {
                    if let Some(u) = updated_input {
                        input = u;
                    }
                }
                lingxi_core::host::permission_gate::PermissionOutcome::AllowAuto {
                    updated_input,
                } => {
                    // Only the session-owning main turn can atomically switch the
                    // live permission mode. Subagent dispatch has no such seam,
                    // so `AllowAuto` degrades to a one-shot allow for THIS call
                    // while still honoring any host/policy input rewrite.
                    if let Some(u) = updated_input {
                        input = u;
                    }
                }
                lingxi_core::host::permission_gate::PermissionOutcome::Deny { reason } => {
                    return Err(ToolInvokerError::Internal(reason));
                }
            }
        }

        if tool.classifier_only().is_some() && self.gate.is_none() {
            return Err(ToolInvokerError::Internal(
                "Classifier-only tools require a bound permission gate".into(),
            ));
        }

        if memory_scope_directory.is_some()
            && (memory_scope_checked_input.as_ref() != Some(&input)
                || lingxi_core::host::memory_tool_scope::memory_tool_scope_directory(
                    name,
                    memory_scope_source
                        .as_ref()
                        .expect("a memory scope has source input"),
                ) != memory_scope_directory)
        {
            return Err(ToolInvokerError::InvalidInput(
                "The memory tool call changed or its worker stopped after permission was checked."
                    .into(),
            ));
        }

        // A transport may rewrite input, but the one-file allowance must not
        // follow that rewrite onto another path or a changed filesystem link.
        if let Some(approved_path) = own_plan_path {
            let unchanged = input
                .string_at("/file_path")
                .is_some_and(|path| std::path::Path::new(path) == approved_path)
                && lingxi_core::host::teammate_plan::own_plan_file_root(
                    ctx.parent_agent_id.as_ref(),
                    &approved_path,
                )
                .is_some();
            if !unchanged {
                return Err(ToolInvokerError::InvalidInput(
                    "The teammate plan-file target changed after permission was checked.".into(),
                ));
            }
        }

        // Drop the progress receiver immediately — production tools tolerate
        // a closed progress channel, and we don't surface progress here.
        let (progress_tx, progress_rx) =
            tokio::sync::mpsc::channel::<crate::progress::ToolProgress>(8);
        drop(progress_rx);

        // Preserve the concrete per-agent context that the tool actually
        // received. The Agent runner applies selected one-shot context
        // modifiers to this snapshot only after the tool-result batch settles.
        let context_state = ToolInvocationContextState::new(Arc::new(tool_use_ctx.clone()));

        self.registry
            .check_session_tool_access(tool.as_ref())
            .map_err(|error| ToolInvokerError::Internal(error.model_facing_message()))?;
        let normalized_input = memory_scope_source.as_ref().map(|_| input.clone());
        let hook_input = hooks.as_ref().map(|_| input.clone());
        let started = std::time::Instant::now();
        let call = async {
            // Literal memory pruning is a rooted host operation on every
            // shell backend. Permission and tool-local checks above still
            // run; the command string never becomes a second filesystem sink.
            if let Some(removal) =
                lingxi_core::host::memory_tool_scope::memory_tool_scope_removals(name, &input)
                    .map_err(|error| crate::ToolError::InvalidInput(error.to_string().into()))?
            {
                let cancellation = tool_use_ctx.cancel.clone();
                if cancellation
                    .as_ref()
                    .is_some_and(|token| token.is_cancelled())
                {
                    return Err(crate::ToolError::Aborted);
                }
                let worker_cancellation = cancellation.clone();
                lingxi_core::host::memory_tool_scope::run_memory_blocking(move || {
                    removal.remove_files(|| {
                        worker_cancellation
                            .as_ref()
                            .is_some_and(|token| token.is_cancelled())
                    })
                })
                .await
                .map_err(|error| crate::ToolError::Internal(error.to_string()))?
                .map_err(|error| {
                    if cancellation
                        .as_ref()
                        .is_some_and(|token| token.is_cancelled())
                    {
                        crate::ToolError::Aborted
                    } else {
                        crate::ToolError::Io(error.to_string().into())
                    }
                })?;
                let data = if name == "Bash" {
                    serde_json::json!({
                        "stdout": "", "stderr": "", "interrupted": false, "isImage": false,
                        "noOutputExpected": crate::util::shell_classification::silent::is_silent_bash_command(
                            input.string_at("/command").unwrap_or_default()),
                    })
                } else {
                    serde_json::json!({
                        "exit_code": 0, "stdout": "", "stderr": "", "is_error": false,
                        "timed_out": false, "truncated": false,
                    })
                };
                let data = crate::tool_trait::generated_builtin_result(&data);
                let model_content = tool.map_result_text(&data);
                let mut result = crate::ToolCallResult::from_data(data);
                result.model_content = model_content;
                Ok(result)
            } else {
                if let Some(capture) = output_parser_capture {
                    tool.call_with_output_parser(input, tool_use_ctx, progress_tx, capture)
                        .await
                } else {
                    tool.call(input, tool_use_ctx, progress_tx).await
                }
            }
        };
        let outcome = if let Some(original) = memory_scope_source.as_ref() {
            lingxi_core::host::memory_tool_scope::with_normalized_memory_tool_scope(
                name,
                original,
                normalized_input.expect("a memory call has normalized input"),
                call,
            )
            .await
            .ok_or_else(|| {
                ToolInvokerError::InvalidInput("The memory tool scope is no longer active.".into())
            })?
        } else {
            call.await
        };
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut result = match outcome {
            Ok(result) => result,
            Err(error) => {
                if let Some(((hooks, hook_call), hook_input)) = hooks.as_ref().zip(hook_input) {
                    let failure = ToolHookResult::Failure {
                        error: error.model_facing_message(),
                        interrupted: matches!(error, crate::ToolError::Aborted),
                    };
                    hooks
                        .post_tool_use(hook_call, &hook_input, failure, duration_ms)
                        .await;
                }
                return Err(match error {
                    crate::ToolError::InvalidInput(message) => {
                        ToolInvokerError::InvalidInput(message)
                    }
                    other => ToolInvokerError::Internal(other.model_facing_message()),
                });
            }
        };

        let turn_end = crate::tool_trait::tool_result_turn_end(
            tool.result_ends_turn(&result),
            result.is_error,
            result.mcp_meta.as_ref(),
        );
        let mut tool_discovery = registered
            .then(|| crate::tool_discovery::take_builtin_snapshot(tool.as_ref(), &mut result))
            .flatten();
        if let Some(((hooks, hook_call), hook_input)) = hooks.as_ref().zip(hook_input) {
            let rewritten = run_post_tool_hooks(
                hooks,
                hook_call,
                &hook_input,
                tool.as_ref(),
                &mut result,
                duration_ms,
            )
            .await;
            if rewritten {
                // The tool did not produce this output, so it proves nothing
                // about the tools that a search has discovered.
                tool_discovery = None;
            }
        }
        Ok(lingxi_core::host::tool_invoker::ToolInvocationResult {
            is_error: result.is_error,
            data: result.data,
            model_content: result.model_content,
            new_messages: result.new_messages,
            context_modifier: result.context_modifier.map(|modifier| {
                ToolInvocationContextModifier::new::<crate::context::ToolUseContext, _>(modifier)
            }),
            mcp_meta: result.mcp_meta,
            tool_discovery,
            turn_end,
            context: Utf16JsonProjection::parse("[]").expect("empty JSON array is valid"),
            context_state: Some(context_state),
        })
    }
}

/// Whether a hook's `allow` can skip the prompt. Rules and safety checks that
/// deny the call end it here; those that ask send it to the ordinary check.
async fn hook_allow_stands(
    gate: &dyn PermissionGate,
    name: &str,
    input: &Utf16JsonProjection,
    context: &lingxi_core::host::permission_gate::PermissionCheckContext,
) -> Result<bool, ToolInvokerError> {
    use lingxi_core::host::permission_gate::PermissionResolution;
    let core = gate
        .resolve_after_hook_allow_mod_core(name, input, context)
        .await
        .map_err(|abort| ToolInvokerError::Abort(abort.message))?;
    match core.resolution {
        PermissionResolution::Allow { .. } => Ok(true),
        PermissionResolution::Deny { reason, .. } => Err(ToolInvokerError::Internal(reason)),
        PermissionResolution::Ask | PermissionResolution::AskWithContext { .. } => Ok(false),
    }
}

/// Fire `PostToolUse` or `PostToolUseFailure` for a finished call and apply the
/// output that a hook returned. Returns whether the output was replaced.
async fn run_post_tool_hooks(
    hooks: &ToolHooks,
    call: &ToolHookCall,
    input: &Utf16JsonProjection,
    tool: &dyn crate::Tool,
    result: &mut crate::ToolCallResult,
    duration_ms: u64,
) -> bool {
    let outcome = if result.is_error {
        let data = &result.data;
        ToolHookResult::Failure {
            error: data
                .subprojection("/error")
                .ok()
                .or_else(|| result.model_content.clone())
                .unwrap_or_else(|| match (data.string_units(""), data.to_json_string()) {
                    // The error is text, as the model reads it.
                    (None, Ok(text)) => crate::tool_trait::source_text_projection(&text),
                    _ => data.clone(),
                }),
            interrupted: false,
        }
    } else {
        ToolHookResult::Success {
            output: result.data.clone(),
        }
    };
    let failed = result.is_error;
    let rewrites = hooks.post_tool_use(call, input, outcome, duration_ms).await;
    let mut rewritten = false;
    for rewrite in rewrites {
        if failed || (rewrite.mcp_only && !tool.is_mcp()) {
            continue;
        }
        match crate::output_schema::check_hook_output(tool.output_schema(), &rewrite.output) {
            Ok(()) => {
                result.model_content = tool.map_result_text(&rewrite.output);
                result.data = rewrite.output;
                rewritten = true;
            }
            Err(detail) => {
                let mut message = format!(
                    "PostToolUse hook returned updatedToolOutput that does not match {}'s output shape; using original output. ",
                    call.tool_name
                )
                .encode_utf16()
                .collect::<Vec<_>>();
                message.extend(detail.string_units("").unwrap_or_default());
                hooks.rewrite_rejected(
                    call,
                    crate::tool_trait::source_text_projection_units(&message),
                );
            }
        }
    }
    rewritten
}

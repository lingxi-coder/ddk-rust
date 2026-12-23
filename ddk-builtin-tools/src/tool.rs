//! One of LingXi's tools as a tool of DDK.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use ddk_core::egress::ToolEgress;
use ddk_core::{
    AdkError, ErrorCategory, ErrorComponent, ModelCallScope, Result, TOOL_ERROR_RESULT_CODE, Tool,
    ToolContext, confirmation_pending_response,
};
use lingxi_core::host::source_tool_wire::SourceToolWireDefinition;
use lingxi_core::host::tool_invoker::{
    SubagentInvocationContext, ToolInvocationResult, ToolInvoker, ToolInvokerError,
};
use lingxi_core::types::utf16_json::Utf16JsonProjection;
use orchestrator::tool_result_persistence::resolve_threshold;
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use tool_api::tool_result_media::failed_exit_code;

use crate::BuiltinTools;
use crate::json::{projection, text, value};
use crate::permission::{Asked, Call};
use crate::recall::{self, Who};
use crate::result::{Shelf, for_model};
use crate::session::{AgentTools, Session};

/// How often a running call looks whether its run was cancelled.
const CANCEL_CHECK: Duration = Duration::from_millis(100);

/// Tools that only read, also when somebody else looks at the same thing.
const READ_ONLY: [&str; 8] =
    ["Read", "Glob", "Grep", "WebFetch", "WebSearch", "TaskGet", "TaskList", "TaskOutput"];

/// Tools whose calls can go on after they have answered.
const MAY_GO_ON: [&str; 3] = ["Bash", "PowerShell", "Monitor"];

pub(crate) struct BuiltinTool {
    tools: BuiltinTools,
    run: Arc<Run>,
    name: String,
    description: String,
    parameters: Value,
}

/// Shared by the tools that a run was given.
pub(crate) struct Run {
    listed: Arc<AgentTools>,
    /// The tools of the agent. Holding them says that the run is not over.
    agent: Mutex<Option<Arc<AgentTools>>>,
}

impl Run {
    pub(crate) fn new(listed: Arc<AgentTools>) -> Arc<Self> {
        Arc::new(Self { listed, agent: Mutex::default() })
    }

    fn agent(&self) -> Arc<AgentTools> {
        let agent = self.agent.lock().unwrap_or_else(PoisonError::into_inner);
        agent.as_ref().unwrap_or(&self.listed).clone()
    }

    fn holds(&self, agent: &Arc<AgentTools>) {
        *self.agent.lock().unwrap_or_else(PoisonError::into_inner) = Some(agent.clone());
    }
}

impl BuiltinTool {
    pub(crate) fn new(
        tools: BuiltinTools,
        run: Arc<Run>,
        definition: SourceToolWireDefinition,
    ) -> Self {
        let SourceToolWireDefinition { name, description, input_schema, .. } = definition;
        let (description, parameters) = (text(&description), value(&input_schema));
        Self { tools, run, name, description, parameters }
    }

    /// Runs the call in a task of its own. It ends by itself when nobody waits for it any more.
    async fn invoke(
        &self,
        ctx: &Arc<dyn ToolContext>,
        call: &Arc<Call>,
        session: &Session,
        agent: &Arc<AgentTools>,
        input: Utf16JsonProjection,
    ) -> Result<std::result::Result<ToolInvocationResult, ToolInvokerError>> {
        let cancelled = CancellationToken::new();
        let _abandoned = cancelled.clone().drop_guard();
        let context = invocation(ctx.as_ref(), session, &self.tools.model(), cancelled.clone());
        let (name, agent) = (self.name.clone(), agent.clone());
        let work = async move { agent.invoker.invoke_detailed(&name, input, context).await };
        let work = call.clone().run(work);
        // What the call spends on a model counts for the run, also from another task.
        let scope = ModelCallScope::current().unwrap_or_default();
        let mut running = tokio::spawn(scope.within(work));
        loop {
            tokio::select! {
                done = &mut running => {
                    return done.map_err(|error| AdkError::tool(format!("{}: {error}", self.name)));
                }
                () = tokio::time::sleep(CANCEL_CHECK), if !cancelled.is_cancelled() => {
                    if ctx.is_cancelled() {
                        cancelled.cancel();
                    }
                }
            }
        }
    }
}

#[async_trait]
impl Tool for BuiltinTool {
    fn name(&self) -> &str {
        &self.name
    }

    fn description(&self) -> &str {
        &self.description
    }

    fn parameters_schema(&self) -> Option<Value> {
        Some(self.parameters.clone())
    }

    fn is_read_only(&self) -> bool {
        READ_ONLY.contains(&self.name.as_str())
    }

    fn is_concurrency_safe(&self) -> bool {
        self.is_read_only()
    }

    fn may_overlap(&self, args: &Value) -> bool {
        let agent = self.run.agent();
        projection(args)
            .and_then(|input| agent.invoker.tool_is_concurrency_safe(&self.name, &input))
            .unwrap_or_default()
    }

    /// The tools have time limits of their own, and waiting for a person has none.
    fn timeout_override(&self) -> Option<Option<Duration>> {
        Some(None)
    }

    fn egress(&self, args: &Value) -> ToolEgress {
        match self.name.as_str() {
            "WebFetch" => {
                let page = args["url"].as_str().unwrap_or_default();
                let asked = self.tools.checks_domains().then_some(DOMAIN_SERVICE);
                ToolEgress::for_urls([page].into_iter().chain(asked))
            }
            "WebSearch" => ToolEgress::Configured,
            "Bash" | "PowerShell" | "REPL" | "Monitor" => ToolEgress::Undeclared,
            _ => ToolEgress::None,
        }
    }

    async fn execute(&self, ctx: Arc<dyn ToolContext>, args: Value) -> Result<Value> {
        let session = self.tools.session(ctx.app_name(), ctx.user_id(), ctx.session_id()).await;
        session.create_folder()?;
        let agent = session.agent(&Who::calls(ctx.as_ref()));
        self.run.holds(&agent);
        let input = projection(&args)
            .ok_or_else(|| failed(ErrorCategory::InvalidInput, "The arguments are not valid."))?;

        let id = ctx.function_call_id();
        let goes_on = MAY_GO_ON.contains(&self.name.as_str());
        if goes_on {
            session.starts(id, ctx.agent_name(), ctx.delegation_depth() > 0);
        }
        let call = Call::new(ctx.clone(), self, args);
        let outcome = self.invoke(&ctx, &call, &session, &agent, input).await;
        let task = |result: &ToolInvocationResult| {
            ["/backgroundTaskId", "/taskId"].iter().any(|id| result.data.string_at(id).is_some())
        };
        if goes_on && !matches!(&outcome, Ok(Ok(result)) if task(result)) {
            session.started_nothing(id);
        }

        if let Some(folder) = agent.moved() {
            recall::note_folder(ctx.as_ref(), &folder);
        }

        match call.asked() {
            Some(Asked::Waiting(request, reason)) => {
                session.waits(&Who::calls(ctx.as_ref()));
                let mut actions = ctx.actions();
                actions.tool_confirmation = Some(*request);
                ctx.set_actions(actions);
                return Ok(confirmation_pending_response(reason));
            }
            Some(Asked::Failed(error)) => return Err(error),
            None => {}
        }
        let result = outcome?.map_err(|error| refused(&error))?;
        // Of a command that failed, LingXi only tells the exit code.
        let is_error = result.is_error
            || failed_exit_code(&result.data).is_some()
            || agent.invoker.map_result_is_error(&self.name, &result.data) == Some(true);
        let tool = agent.registry.find_registered(&self.name);
        let shelf = Shelf {
            config_home: self.tools.config_home(),
            dir: session.results.clone(),
            limit: tool.and_then(|tool| {
                let ceiling = tool.persistence_threshold_ceiling();
                Some(resolve_threshold(tool.persistence_threshold()?, ceiling))
            }),
        };
        let answer = for_model(&self.name, &ctx.idempotency_key(), result, &shelf).await;
        match answer {
            Value::String(text) if is_error => Err(failed(ErrorCategory::Internal, text)),
            answer => Ok(answer),
        }
    }
}

/// Where LingXi asks whether a site may be fetched.
const DOMAIN_SERVICE: &str = "https://api.anthropic.com/";

fn failed(category: ErrorCategory, text: impl Into<String>) -> AdkError {
    AdkError::new(ErrorComponent::Tool, category, TOOL_ERROR_RESULT_CODE, text)
}

/// A call that did not run, in the words LingXi has for the model.
fn refused(error: &ToolInvokerError) -> AdkError {
    let text = text(&error.model_facing_message());
    match error {
        ToolInvokerError::Validation(_) => {
            failed(ErrorCategory::InvalidInput, format!("<tool_use_error>{text}</tool_use_error>"))
        }
        ToolInvokerError::InvalidInput(_) => failed(ErrorCategory::InvalidInput, text),
        ToolInvokerError::NotFound(_) => failed(ErrorCategory::NotFound, text),
        ToolInvokerError::Denied(_) | ToolInvokerError::Abort(_) => {
            failed(ErrorCategory::Forbidden, text)
        }
        ToolInvokerError::Internal(_) => failed(ErrorCategory::Internal, text),
    }
}

fn invocation(
    ctx: &dyn ToolContext,
    session: &Session,
    model: &Option<String>,
    cancelled: CancellationToken,
) -> SubagentInvocationContext {
    SubagentInvocationContext {
        session_interactive: Some(true),
        prompt_policy: None,
        cancellation_token: cancelled,
        permission_pause_observer: None,
        // LingXi keeps the files and the commands of its subagents apart by this. Here every
        // agent has tools of its own.
        parent_agent_id: None,
        native_query_depth: None,
        available_tool_names: ctx
            .agent_tool_names()
            .map(|names| names.into_iter().map(Utf16JsonProjection::from).collect()),
        origin_session_id: Some(session.id),
        tool_execution_policy: Default::default(),
        instruction_context: None,
        fork_context: None,
        agent_name: None,
        team_name: None,
        is_async: false,
        is_non_interactive_session: false,
        can_show_permission_prompts: true,
        cwd: None,
        tool_use_id: Some(ctx.function_call_id().to_owned()),
        assistant_message_id: None,
        depth: ctx.delegation_depth(),
        observer: None,
        parent_model: model.clone(),
        parent_model_profile: None,
        agent_spawn_provenance: Default::default(),
        tool_context_state: None,
        current_history: Vec::new(),
        assistant_message: None,
        same_turn_tool_uses: Vec::new(),
        mode_override: None,
        request_source: None,
        frozen_command_denies: Default::default(),
        // The agent runs its own hooks around each call.
        tool_hooks: None,
    }
}

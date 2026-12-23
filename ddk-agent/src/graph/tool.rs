//! A graph as a tool of an agent.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use data_graph::{
    DataGraph, ExecutionConfig, GraphApprovalPause, GraphError, Interrupt, InterruptedExecution,
    State,
};
use ddk_core::{
    AdkError, ApprovalScope, Content, ErrorCategory, ErrorComponent, Event, Result, RunConfig,
    Tool, ToolApproval, ToolConfirmationDecision, ToolConfirmationRequest, ToolContext, ToolGate,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::GraphCaller;

/// Session-state key prefix of the record a held graph run continues from.
pub(super) const HELD_STATE_PREFIX: &str = "adk:graph_tool:held:";

/// Lets an agent run a graph as one tool call.
///
/// The tool has the graph's name and description. Each call runs the graph from its start on
/// a thread of its own, with the call's arguments as its input channels, and returns the
/// graph's output channels.
///
/// The graph's agents and governed nodes run under the calling agent's run config, so the
/// same hooks, policy, approvals and budget apply to them. Their events reach the caller's
/// stream on a branch of the call, which the calling model does not read.
///
/// # When the graph waits for a person
///
/// The call is held, as one that needs approval itself is, with a request for each thing the
/// graph waits for:
///
/// | The graph waits for | The request |
/// |---|---|
/// | a decision on an agent's tool call | that call, under this call's ID |
/// | a decision on a governed node | the node's name and arguments |
/// | an answer to an [`Interrupt`](data_graph::Interrupt) | `<graph>.question` with the `question`, its `data` and `responseSchema` |
///
/// A person answers a question by approving the request with the answer as its edited
/// arguments, [`ToolApproval::with_edited_args`]`(json!({ "answer": … }))`; approving it
/// alone answers `true`. The run that brings the decision continues the graph where it
/// stopped. A denied question ends the call, and the model is told.
///
/// What the user sends to the caller's run while the graph works also reaches the graph: its
/// [`UserNode`](super::UserNode)s, and the agents of the nodes that
/// [take messages](super::AgentNode::with_messages). A message that arrives before a
/// `UserNode` has to ask leaves nothing to wait for.
///
/// A graph that can wait needs a [checkpointer](data_graph::Checkpointer) that lasts as long
/// as the session. What a call has saved there is deleted when the call is over, unless it
/// fails after a decision, so that a retry continues from there.
///
/// # Example
///
/// ```no_run
/// use data_graph::DataGraph;
/// use ddk_agent::graph::GraphTool;
/// use serde_json::json;
///
/// # fn build(refunds: DataGraph) -> data_graph::Result<GraphTool> {
/// GraphTool::new(
///     refunds,
///     json!({
///         "type": "object",
///         "properties": { "order": { "type": "string", "description": "The order number." } },
///         "required": ["order"]
///     }),
/// )?
/// .with_output(["refund_id", "amount"])
/// # }
/// ```
pub struct GraphTool {
    graph: Arc<DataGraph>,
    description: String,
    parameters: Value,
    output: Option<Vec<String>>,
    forward_events: bool,
    timeout: Option<Duration>,
}

/// A graph run that waits for decisions, kept in the caller's session state under its call.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct HeldRun {
    /// Fingerprint of the call the graph runs for.
    call: String,
    /// The graph's thread.
    thread: String,
    /// The calls made inside the graph, each under its own call ID.
    calls: Vec<ToolConfirmationRequest>,
    questions: Vec<Question>,
    /// The answers given so far, by interrupt ID.
    answers: BTreeMap<String, Value>,
}

#[derive(Serialize, Deserialize)]
struct Question {
    id: String,
    request: ToolConfirmationRequest,
}

/// What a call came to.
enum Outcome {
    Over(Value),
    /// The call is held, and continues from the graph's checkpoints.
    Waiting(Value),
}

/// Deletes what a new run has saved when the run is broken off, by a stop or a timeout.
struct BrokenOff(Option<(Arc<DataGraph>, String)>);

impl Drop for BrokenOff {
    fn drop(&mut self) {
        if let Some((graph, thread)) = self.0.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move { delete_checkpoints(&graph, &thread).await });
        }
    }
}

/// Deletes what the run on `thread` has saved. What cannot be deleted does no harm.
async fn delete_checkpoints(graph: &DataGraph, thread: &str) {
    if let Err(error) = graph.graph().delete_thread(thread).await {
        tracing::warn!(graph = graph.name(), %error, "a finished run's checkpoints stay");
    }
}

/// How a graph's question was answered.
enum Reply {
    Answer(Value),
    Declined(Option<String>),
    Waiting,
}

impl GraphTool {
    /// A tool that runs `graph`. `parameters` is the JSON Schema of its arguments, an object
    /// whose properties are the graph's input channels.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::InvalidGraph`] when a property is not a channel of the graph, or
    /// when the graph can wait for a person and has no checkpointer to wait in.
    pub fn new(graph: DataGraph, parameters: Value) -> data_graph::Result<Self> {
        let description = match graph.description() {
            "" => format!("Runs the '{}' workflow and returns its result.", graph.name()),
            description => description.to_string(),
        };
        let tool = Self {
            description,
            parameters,
            output: None,
            forward_events: true,
            timeout: None,
            graph: Arc::new(graph),
        };
        let Some(properties) = tool.parameters["properties"].as_object() else {
            return Err(tool.invalid("its parameters have no properties"));
        };
        tool.check_channels(properties.keys())?;
        if tool.graph.graph().can_pause() && !tool.graph.graph().has_checkpointer() {
            return Err(tool.invalid("it can wait for a person and has no checkpointer"));
        }
        Ok(tool)
    }

    /// Returns these channels to the model instead of the graph's whole final state.
    ///
    /// # Errors
    ///
    /// Returns [`GraphError::InvalidGraph`] when one is not a channel of the graph.
    pub fn with_output<I, S>(mut self, channels: I) -> data_graph::Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let channels: Vec<String> = channels.into_iter().map(Into::into).collect();
        self.check_channels(&channels)?;
        self.output = Some(channels);
        Ok(self)
    }

    /// Keeps the events of the graph's agents out of the caller's stream and session.
    #[must_use]
    pub fn without_events(mut self) -> Self {
        self.forward_events = false;
        self
    }

    /// Limits how long one call may take. Without a limit, a call takes as long as its graph.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    fn invalid(&self, reason: impl std::fmt::Display) -> GraphError {
        GraphError::InvalidGraph(format!("graph '{}' as a tool: {reason}", self.graph.name()))
    }

    fn check_channels<'a>(
        &self,
        names: impl IntoIterator<Item = &'a String>,
    ) -> data_graph::Result<()> {
        let channels = self.graph.graph().state_channels();
        match names.into_iter().find(|name| !channels.contains(name)) {
            Some(name) => Err(self.invalid(format_args!("'{name}' is not one of its channels"))),
            None => Ok(()),
        }
    }

    fn error(&self, category: ErrorCategory, code: &'static str, message: String) -> AdkError {
        AdkError::new(ErrorComponent::Graph, category, code, message)
    }

    /// The graph's input. A key the schema does not name is refused: it would let the model
    /// write a channel it was not given.
    fn input(&self, args: Value) -> Result<State> {
        let Value::Object(args) = args else {
            return Err(self.error(
                ErrorCategory::InvalidInput,
                "graph.tool.arguments",
                format!("graph '{}' takes an object", self.graph.name()),
            ));
        };
        if let Some(name) =
            args.keys().find(|name| self.parameters["properties"].get(name).is_none())
        {
            return Err(self.error(
                ErrorCategory::InvalidInput,
                "graph.tool.arguments",
                format!("graph '{}' has no parameter '{name}'", self.graph.name()),
            ));
        }
        Ok(args.into_iter().collect())
    }

    fn result(&self, mut state: State) -> Value {
        let result = match &self.output {
            Some(channels) => channels
                .iter()
                .map(|name| (name.clone(), state.remove(name).unwrap_or_default()))
                .collect(),
            None => state.into_iter().collect(),
        };
        Value::Object(result)
    }

    /// What the graph asks with `interrupt`, as a request a person decides.
    fn question(
        &self,
        ctx: &dyn ToolContext,
        interrupt: &Interrupt,
        run: &InterruptedExecution,
    ) -> Question {
        let mut args = json!({});
        let id = match interrupt {
            Interrupt::Dynamic { message, data, id, response_schema } => {
                args["question"] = json!(message);
                if let Some(data) = data {
                    args["data"] = data.clone();
                }
                if let Some(schema) = response_schema {
                    args["responseSchema"] = schema.clone();
                }
                id.clone().unwrap_or_default()
            }
            // A gate opens when the graph is resumed. Its checkpoint tells one pass of a loop
            // from the next.
            Interrupt::Before(node) => {
                args["question"] = json!(format!("Run '{node}'?"));
                format!("before:{node}@{}", run.checkpoint_id)
            }
            Interrupt::After(node) => {
                args["question"] = json!(format!("Continue after '{node}'?"));
                format!("after:{node}@{}", run.checkpoint_id)
            }
        };
        args["interruptId"] = json!(id);
        let request = ToolConfirmationRequest::new(format!("{}.question", self.graph.name()), args)
            .with_function_call_id(ctx.function_call_id())
            .with_acting_context(ctx.acting_context());
        Question { id, request }
    }

    /// Asks the run's decision sources about `question`. A call-ID decision names this call,
    /// so it reaches a question only while it is the one thing the call waits for.
    async fn ask(
        &self,
        ctx: &dyn ToolContext,
        config: &RunConfig,
        question: &Question,
    ) -> Result<Reply> {
        let scope = ApprovalScope::new(ctx.app_name(), ctx.user_id(), ctx.session_id());
        let gate = ToolGate::new(config, ctx.agent_name(), ctx.invocation_id(), scope)
            .with_acting_context(ctx.acting_context());
        let reason = format!("graph '{}' asks a question", self.graph.name());
        let approval = ddk_core::confirm_tool_call(&gate, &question.request, &reason).await?;
        Ok(match approval {
            None => Reply::Waiting,
            Some(ToolApproval { decision: ToolConfirmationDecision::Deny, message, .. }) => {
                Reply::Declined(message)
            }
            Some(ToolApproval { edited_args, .. }) => Reply::Answer(
                edited_args
                    .and_then(|mut args| args.get_mut("answer").map(Value::take))
                    .unwrap_or(Value::Bool(true)),
            ),
        })
    }

    fn declined(&self, question: &Question, message: Option<String>) -> Value {
        json!({
            "status": "declined",
            "question": question.request.args["question"],
            "message": message.unwrap_or_else(|| "The person declined.".to_string()),
        })
    }

    /// Holds this call for everything the graph waits for.
    async fn hold(&self, ctx: &dyn ToolContext, key: String, held: HeldRun) -> Result<Outcome> {
        let mut requests: Vec<_> = held
            .calls
            .iter()
            .chain(held.questions.iter().map(|question| &question.request))
            .map(|request| ToolConfirmationRequest {
                function_call_id: Some(ctx.function_call_id().to_string()),
                ..request.clone()
            })
            .collect();
        let names: Vec<_> = requests.iter().map(|request| request.tool_name.clone()).collect();
        let reason = format!(
            "workflow '{}' is waiting for a decision on {}",
            self.graph.name(),
            names.join(", ")
        );
        let record = serde_json::to_value(held).map_err(|error| {
            self.error(
                ErrorCategory::Internal,
                "graph.tool.hold_not_recorded",
                format!("graph '{}' could not be held: {error}", self.graph.name()),
            )
        })?;
        // The calling agent surfaces the last request as it ends its run; the others go
        // before it, in the order the graph stopped at them.
        let last = requests.pop();
        for request in requests {
            ctx.emit_event(confirmation_event(ctx, request)).await;
        }
        let mut actions = ctx.actions();
        actions.state_delta.insert(key, record);
        actions.tool_confirmation = last;
        ctx.set_actions(actions);
        Ok(Outcome::Waiting(ddk_core::confirmation_pending_response(reason)))
    }

    /// Refuses to continue on a `thread` without a checkpoint, as a graph would start over
    /// there, and without its input.
    async fn check_checkpoint(&self, thread: &str) -> Result<()> {
        let (category, reason) = match self.graph.graph().get_state(thread).await {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => (ErrorCategory::NotFound, "its checkpoint is gone".to_string()),
            Err(error) => (ErrorCategory::Unavailable, error.to_string()),
        };
        Err(self.error(
            category,
            "graph.tool.no_checkpoint",
            format!("graph '{}' cannot continue where it stopped: {reason}", self.graph.name()),
        ))
    }

    /// Runs the graph from its start with `input`, or continues `held` without one.
    async fn run(
        &self,
        ctx: &Arc<dyn ToolContext>,
        key: String,
        mut held: HeldRun,
        input: Option<State>,
    ) -> Result<Outcome> {
        let call_id = ctx.function_call_id();
        let mut config = ctx.run_config().cloned().unwrap_or_default();
        // A call-ID decision is for what this call waited for, not for whatever the graph
        // asks next.
        let decision = config.tool_confirmation_decisions.remove(call_id);
        let bound = config.tool_confirmation_fingerprints.remove(call_id);

        if input.is_none() {
            // Whatever this run ends with replaces the record.
            let mut actions = ctx.actions();
            actions.state_delta.insert(key.clone(), Value::Null);
            ctx.set_actions(actions);
            self.check_checkpoint(&held.thread).await?;

            let single = held.calls.len() + held.questions.len() == 1;
            let applies = |fingerprint: &str| match &bound {
                Some(bound) => bound == fingerprint,
                None => single,
            };
            for request in &held.calls {
                let fingerprint = request.fingerprint();
                if let (Some(decision), Some(id)) = (decision, &request.function_call_id)
                    && applies(&fingerprint)
                {
                    config.tool_confirmation_decisions.insert(id.clone(), decision);
                    config.tool_confirmation_fingerprints.insert(id.clone(), fingerprint);
                }
            }
            for question in std::mem::take(&mut held.questions) {
                let mut asked = config.clone();
                if let Some(decision) = decision
                    && applies(&question.request.fingerprint())
                {
                    asked.tool_confirmation_decisions.insert(call_id.to_string(), decision);
                }
                match self.ask(ctx.as_ref(), &asked, &question).await? {
                    Reply::Answer(answer) => {
                        held.answers.insert(question.id, answer);
                    }
                    Reply::Declined(message) => {
                        return Ok(Outcome::Over(self.declined(&question, message)));
                    }
                    Reply::Waiting => held.questions.push(question),
                }
            }
            // Only questions, and none of them answered: the graph has nothing to go on.
            if held.calls.is_empty() && held.answers.is_empty() {
                return self.hold(ctx.as_ref(), key, held).await;
            }
        }
        let mut input = input.unwrap_or_default();

        // What belongs to the calling agent alone.
        config.runtime_toolsets = Vec::new();
        config.cached_content = None;
        config.transfer_target_descriptions.clear();
        config.requested_call = None;

        loop {
            let branch = self
                .forward_events
                .then(|| ddk_core::history::tool_branch(ctx.branch(), self.name(), call_id));
            let caller = Arc::new(GraphCaller::for_tool(Arc::clone(ctx), config.clone(), branch));
            let mut run = caller.configure(ExecutionConfig::new(&held.thread));
            for (id, answer) in std::mem::take(&mut held.answers) {
                run = run.with_resume_value(id, answer);
            }
            let outcome = self.graph.invoke(std::mem::take(&mut input), run).await;

            let (state_delta, artifact_delta) = caller.take_writes();
            let mut actions = ctx.actions();
            actions.state_delta.extend(state_delta);
            actions.artifact_delta.extend(artifact_delta);
            ctx.set_actions(actions);

            let run = match outcome {
                Ok(state) => return Ok(Outcome::Over(self.result(state))),
                Err(GraphError::Interrupted(run)) => run,
                Err(error) => return Err(self.failure(&caller, error)),
            };
            if run.checkpoint_id.is_empty() {
                return Err(self.error(
                    ErrorCategory::Unsupported,
                    "graph.tool.no_checkpointer",
                    format!(
                        "graph '{}' has to wait for a person and has no checkpointer to wait in",
                        self.graph.name()
                    ),
                ));
            }
            held.calls = caller.held_calls();
            held.questions = Vec::new();
            for interrupt in run.interrupts.iter().filter(|interrupt| !waits_for_a_call(interrupt))
            {
                let question = self.question(ctx.as_ref(), interrupt, &run);
                match self.ask(ctx.as_ref(), &config, &question).await? {
                    Reply::Answer(answer) => {
                        held.answers.insert(question.id, answer);
                    }
                    Reply::Declined(message) => {
                        return Ok(Outcome::Over(self.declined(&question, message)));
                    }
                    Reply::Waiting => held.questions.push(question),
                }
            }
            if !held.calls.is_empty() || !held.questions.is_empty() {
                return self.hold(ctx.as_ref(), key, held).await;
            }
        }
    }

    fn failure(&self, caller: &GraphCaller, error: GraphError) -> AdkError {
        let (category, code) = match &error {
            GraphError::NodeTimedOut { .. } => (ErrorCategory::Timeout, "graph.node_timeout"),
            GraphError::Cancelled => (ErrorCategory::Cancelled, "graph.cancelled"),
            _ => (ErrorCategory::Internal, "graph.failed"),
        };
        match caller.cause(&error) {
            // The agent's own error keeps its category and code.
            Some(mut cause) => {
                cause.message = format!("graph '{}' failed: {}", self.graph.name(), cause.message);
                cause
            }
            None => {
                self.error(category, code, format!("graph '{}' failed: {error}", self.graph.name()))
            }
        }
    }
}

#[async_trait]
impl Tool for GraphTool {
    fn name(&self) -> &str {
        self.graph.name()
    }

    fn description(&self) -> &str {
        &self.description
    }

    fn parameters_schema(&self) -> Option<Value> {
        Some(self.parameters.clone())
    }

    fn is_agent_delegation(&self) -> bool {
        true
    }

    /// The graph's agents and nodes check their own destinations.
    fn egress(&self, _args: &Value) -> ddk_core::egress::ToolEgress {
        ddk_core::egress::ToolEgress::Configured
    }

    fn timeout_override(&self) -> Option<Option<Duration>> {
        Some(self.timeout)
    }

    async fn execute(&self, ctx: Arc<dyn ToolContext>, args: Value) -> Result<Value> {
        let depth = ctx.delegation_depth().saturating_add(1);
        if ctx.max_delegation_depth().is_some_and(|max| depth > max) {
            return Err(self.error(
                ErrorCategory::Forbidden,
                "graph.tool.delegation_depth",
                format!("graph '{}' would nest delegations {depth} deep", self.graph.name()),
            ));
        }
        let call_id = ctx.function_call_id();
        let call = ddk_core::tool_call_fingerprint(self.name(), &args);
        let key = format!(
            "{HELD_STATE_PREFIX}{}",
            ddk_core::json_digest(&json!([ctx.agent_name(), self.name(), call_id]))
        );
        let input = self.input(args)?;
        let held = ctx
            .session()
            .and_then(|session| session.state().get(&key))
            .and_then(|held| serde_json::from_value::<HeldRun>(held).ok())
            .filter(|held| held.call == call);
        let (held, input) = match held {
            Some(held) => (held, None),
            None => {
                let new = HeldRun {
                    call,
                    // Some providers repeat their call IDs, so the key alone is not a new
                    // thread.
                    thread: format!("{}/{}", ctx.idempotency_key(), uuid::Uuid::new_v4()),
                    calls: Vec::new(),
                    questions: Vec::new(),
                    answers: BTreeMap::new(),
                };
                (new, Some(input))
            }
        };
        let (thread, new) = (held.thread.clone(), input.is_some());
        let mut broken_off = BrokenOff(new.then(|| (Arc::clone(&self.graph), thread.clone())));
        let outcome = self.run(&ctx, key, held, input).await;
        broken_off.0 = None;
        let over = match &outcome {
            Ok(Outcome::Over(_)) => true,
            Ok(Outcome::Waiting(_)) => false,
            // A retry of a call that was held continues it from there, and so does another
            // decision after it was broken off. A new call starts over.
            Err(_) => new,
        };
        if over {
            delete_checkpoints(&self.graph, &thread).await;
        }
        match outcome? {
            Outcome::Over(response) | Outcome::Waiting(response) => Ok(response),
        }
    }
}

/// Whether `interrupt` is a call that waits for a decision, which the run's caller already
/// holds, and not a question.
fn waits_for_a_call(interrupt: &Interrupt) -> bool {
    if GraphApprovalPause::from_interrupt(interrupt, "", "").is_some() {
        return true;
    }
    let Interrupt::Dynamic { data: Some(data), .. } = interrupt else { return false };
    let mut data = data;
    // A subgraph passes on what stopped it.
    while data.get("subgraph").is_some()
        && let Some(inner) = data.get("data")
    {
        data = inner;
    }
    data.get(super::node::HELD_CALLS).is_some()
}

/// The event that shows one of several requests a call waits for.
fn confirmation_event(ctx: &dyn ToolContext, request: ToolConfirmationRequest) -> Event {
    let mut event = Event::new(ctx.invocation_id());
    event.author = ctx.agent_name().to_string();
    event.llm_response.interrupted = true;
    event.llm_response.turn_complete = true;
    event.set_content(Content::new("model").with_text(format!(
        "Tool confirmation required for '{}'. Provide approve/deny decision to continue.",
        request.tool_name
    )));
    event.actions.tool_confirmation = Some(request);
    event
}

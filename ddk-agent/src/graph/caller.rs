//! What a graph run acts for, and what its agents and governed nodes inherit from it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use data_graph::{ExecutionConfig, GraphError};
use ddk_core::{
    ActingContext, AdkError, AgentPrincipal, ApprovalScope, Event, KEY_PREFIX_CONVERSATION,
    RunConfig, SteeringInbox, StreamingMode, ToolConfirmationRequest, ToolContext, ToolGate,
};
use ddk_runner::IntraInvocationCompactor;
use serde_json::Value;

use super::approval::{CallerApproval, CallerLedger};

/// Session-state keys under which a tool keeps what its held call resumes from, or what it knows
/// about its agent's conversation. They belong to the session the tool ran in, never to the one
/// a graph reports to.
const OWN_STATE_PREFIXES: [&str; 3] =
    ["adk:agent_tool:held:", super::tool::HELD_STATE_PREFIX, KEY_PREFIX_CONVERSATION];

/// What a graph run acts for.
///
/// Its agents and governed nodes take their run settings, identity and approvals from it.
/// [`GraphTool`](super::GraphTool) makes one for the call it runs. A host that runs a graph
/// itself makes one from a [`RunConfig`]; without one, a graph's agents run under the default
/// config, in a session that has the name of the graph's thread.
///
/// # Example
///
/// ```no_run
/// use data_graph::{DataGraph, ExecutionConfig, GraphError, State};
/// use ddk_agent::graph::GraphCaller;
/// use ddk_core::{RunConfig, ToolApproval};
/// use std::sync::Arc;
///
/// # async fn run(graph: DataGraph) -> Result<(), Box<dyn std::error::Error>> {
/// let caller = Arc::new(GraphCaller::new(RunConfig::default()).with_user("shop", "ana"));
/// let config = caller.configure(ExecutionConfig::new("order-42"));
/// if let Err(GraphError::Interrupted(_)) = graph.invoke(State::new(), config).await {
///     // A person decides each call that waits, and the same thread continues.
///     let mut run = RunConfig::default();
///     for request in caller.held_calls() {
///         run.tool_approvals.insert(request.fingerprint(), ToolApproval::approve());
///     }
///     let caller = Arc::new(GraphCaller::new(run).with_user("shop", "ana"));
///     graph.invoke(State::new(), caller.configure(ExecutionConfig::new("order-42"))).await?;
/// }
/// # Ok(())
/// # }
/// ```
pub struct GraphCaller {
    pub(super) run_config: RunConfig,
    app: String,
    user: String,
    session: String,
    invocation: String,
    /// What its user sends while the graph runs.
    pub(super) inbox: Option<SteeringInbox>,
    /// The tool call the graph runs for, when an agent called it.
    pub(super) tool: Option<ToolCaller>,
    run: Mutex<RunRecord>,
}

/// The tool call a graph runs for.
pub(super) struct ToolCaller {
    pub(super) ctx: Arc<dyn ToolContext>,
    /// The branch the graph's events are recorded on, when they are forwarded.
    pub(super) branch: Option<String>,
}

/// What a run's nodes report to its caller.
#[derive(Default)]
struct RunRecord {
    held: Vec<ToolConfirmationRequest>,
    failure: Option<AdkError>,
    state_delta: HashMap<String, Value>,
    artifact_delta: HashMap<String, i64>,
}

impl GraphCaller {
    /// A run a host starts, under `run_config`.
    ///
    /// As under a runner, an agent whose history nears its model's context window goes on with
    /// a summary of the older part, unless [`intra_compaction`](RunConfig::intra_compaction)
    /// is off.
    pub fn new(mut run_config: RunConfig) -> Self {
        let compaction = run_config.intra_compaction.clone().unwrap_or_default();
        if run_config.history_compactor.is_none() && compaction.enabled {
            let compactor = IntraInvocationCompactor::with_model_summary(compaction);
            run_config.history_compactor = Some(compactor.for_run());
        }
        Self {
            run_config,
            app: "graph".to_string(),
            user: "user".to_string(),
            session: uuid::Uuid::new_v4().to_string(),
            invocation: uuid::Uuid::new_v4().to_string(),
            inbox: None,
            tool: None,
            run: Mutex::default(),
        }
    }

    /// Names the application and the user the graph's agents act for. Approvals are granted
    /// to both.
    #[must_use]
    pub fn with_user(mut self, app: impl Into<String>, user: impl Into<String>) -> Self {
        self.app = app.into();
        self.user = user.into();
        self
    }

    /// Names the session approvals and stored tool state belong to. Without one, each caller
    /// is a session of its own.
    #[must_use]
    pub fn with_session(mut self, session: impl Into<String>) -> Self {
        self.session = session.into();
        self
    }

    /// Gives the graph what its user says, which the host puts into `inbox` at any time: a
    /// [`UserNode`](super::UserNode) and the agents of nodes that
    /// [take messages](super::AgentNode::with_messages) read it there.
    ///
    /// The host may keep one inbox for all runs of a conversation. A graph that waits at a
    /// `UserNode` goes on with the next message when it is run again. A
    /// [`Now`](ddk_core::MessagePriority::Now) message that finds no agent at work waits for
    /// the next one who takes messages, unless the inbox was made
    /// [for a run](SteeringInbox::for_run) that it stops.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use data_graph::{DataGraph, ExecutionConfig, GraphError, State};
    /// use ddk_agent::graph::GraphCaller;
    /// use ddk_core::{Content, MessagePriority, RunConfig, SteeringInbox};
    /// use std::sync::Arc;
    ///
    /// # async fn next_line() -> Option<String> { None }
    /// # async fn talk(graph: DataGraph) -> Result<(), Box<dyn std::error::Error>> {
    /// let inbox = SteeringInbox::new();
    /// while let Some(line) = next_line().await {
    ///     let message = Content::new("user").with_text(line);
    ///     inbox.push_as(MessagePriority::Next, message.clone(), message, "ana", false)?;
    ///     // Goes on until the graph waits for the user again. What another task puts into the
    ///     // inbox meanwhile reaches it at once.
    ///     let caller = GraphCaller::new(RunConfig::default()).with_messages(inbox.clone());
    ///     let config = Arc::new(caller).configure(ExecutionConfig::new("conversation-42"));
    ///     match graph.invoke(State::new(), config).await {
    ///         Err(GraphError::Interrupted(_)) => {}
    ///         ended => return Ok(drop(ended?)),
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn with_messages(mut self, inbox: SteeringInbox) -> Self {
        self.inbox = Some(inbox);
        self
    }

    pub(super) fn for_tool(
        ctx: Arc<dyn ToolContext>,
        run_config: RunConfig,
        branch: Option<String>,
    ) -> Self {
        // A tool called outside a session still gives its graph's agents one of their own.
        let session = Some(ctx.session_id()).filter(|session| !session.is_empty());
        Self {
            run_config,
            app: ctx.app_name().to_string(),
            user: ctx.user_id().to_string(),
            session: session.unwrap_or(ctx.invocation_id()).to_string(),
            invocation: ctx.invocation_id().to_string(),
            inbox: ctx.steering_inbox(),
            tool: Some(ToolCaller { ctx, branch }),
            run: Mutex::default(),
        }
    }

    /// Runs a graph for this caller: its agents inherit the caller's run config, and its
    /// governed nodes use the caller's policy, approvals and
    /// [action ledger](RunConfig::action_ledger).
    #[must_use]
    pub fn configure(self: &Arc<Self>, config: ExecutionConfig) -> ExecutionConfig {
        let config = config
            .with_caller(Arc::clone(self))
            .with_approval(Arc::new(CallerApproval(Arc::clone(self))));
        match &self.run_config.action_ledger {
            Some(ledger) => config.with_action_ledger(Arc::new(CallerLedger(Arc::clone(ledger)))),
            None => config,
        }
    }

    /// The calls the run stopped at, each waiting for a decision under its
    /// [fingerprint](ToolConfirmationRequest::fingerprint) or its own call ID.
    pub fn held_calls(&self) -> Vec<ToolConfirmationRequest> {
        self.record().held.clone()
    }

    fn record(&self) -> MutexGuard<'_, RunRecord> {
        self.run.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn app(&self) -> &str {
        &self.app
    }

    pub(super) fn user(&self) -> &str {
        &self.user
    }

    pub(super) fn session(&self) -> &str {
        &self.session
    }

    pub(super) fn invocation(&self) -> &str {
        &self.invocation
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.tool.as_ref().is_some_and(|tool| tool.ctx.is_cancelled())
    }

    /// Who the caller acts as: the agent that called the graph, or the graph's host.
    fn acting(&self) -> ActingContext {
        match &self.tool {
            Some(tool) => tool.ctx.acting_context(),
            None => self.run_config.acting_context_for(&self.app, "graph", &self.user),
        }
    }

    /// The gate the graph's own governed nodes pass.
    pub(super) fn gate(&self) -> ToolGate<'_> {
        let scope = ApprovalScope::new(&self.app, &self.user, &self.session);
        ToolGate::new(&self.run_config, "graph", &self.invocation, scope)
            .with_acting_context(self.acting())
    }

    /// The run config an agent of the graph runs under. The agent acts for the caller's
    /// subject, with the caller in its delegation chain.
    pub(super) fn agent_config(&self, agent: &dyn ddk_core::Agent) -> RunConfig {
        let mut config = self.run_config.clone();
        // Streamed whatever the caller asked for, so a node's idle timeout sees the model at
        // work; `forward` drops the chunks a caller did not ask for.
        config.streaming_mode = StreamingMode::SSE;
        config.transfer_targets = Vec::new();
        config.parent_agent = None;
        agent.configure_run(agent.name(), &mut config);
        if let Some(targets) = agent.transfer_targets_for(agent.name()) {
            config.transfer_targets = targets;
        }
        if self.tool.is_some() {
            let caller = self.acting();
            let mut principal = AgentPrincipal::derived(&self.app, agent.name());
            principal.tenant = caller.agent.tenant.clone();
            let delegated = caller.delegate(principal);
            config.acting.principals.insert(agent.name().to_string(), delegated.agent);
            config.acting.on_behalf_of = delegated.on_behalf_of;
            config.acting.delegation_chain = delegated.delegation_chain;
        }
        config
    }

    /// Records calls that wait for a decision.
    pub(super) fn hold(&self, requests: impl IntoIterator<Item = ToolConfirmationRequest>) {
        self.record().held.extend(requests);
    }

    /// Records why `node` failed, so the caller gets the error itself and not the graph's
    /// description of it.
    pub(super) fn fail(&self, node: &str, error: AdkError) -> GraphError {
        let failed =
            GraphError::NodeExecutionFailed { node: node.to_string(), message: error.to_string() };
        self.record().failure = Some(error);
        failed
    }

    /// The agent's error behind `error`, which quotes it, also from inside a subgraph.
    pub(super) fn cause(&self, error: &GraphError) -> Option<AdkError> {
        let error = error.to_string();
        self.record().failure.take().filter(|failure| error.contains(&failure.to_string()))
    }

    /// The state and artifact writes of the run's agents.
    pub(super) fn take_writes(&self) -> (HashMap<String, Value>, HashMap<String, i64>) {
        let mut record = self.record();
        (std::mem::take(&mut record.state_delta), std::mem::take(&mut record.artifact_delta))
    }

    /// Passes an event of `node` on to the agent that called the graph, and returns whether
    /// that agent's run records it.
    ///
    /// It lands on a branch of the tool call, which the caller's history leaves out: the
    /// caller's model sees the call's result.
    pub(super) async fn forward(&self, node: &str, event: &Event) -> bool {
        let Some(tool) = &self.tool else { return false };
        // A summary of the node's conversation. In the caller's session it would stand for the
        // caller's own.
        if event.actions.compaction.is_some() {
            return false;
        }
        if !event.llm_response.partial {
            let mut record = self.record();
            let actions = &event.actions;
            record.artifact_delta.extend(actions.artifact_delta.clone());
            record.state_delta.extend(
                actions
                    .state_delta
                    .iter()
                    .filter(|(key, _)| !OWN_STATE_PREFIXES.iter().any(|own| key.starts_with(own)))
                    .map(|(key, value)| (key.clone(), value.clone())),
            );
        } else if self.run_config.streaming_mode == StreamingMode::None {
            return false;
        }
        let Some(branch) = &tool.branch else { return false };
        let mut event = event.clone();
        event.branch = if event.branch.is_empty() {
            format!("{branch}.{node}")
        } else {
            format!("{branch}.{node}.{}", event.branch)
        };
        // The tool call commits the writes and surfaces the holds, as its own. A transfer is
        // between the node's agents.
        event.actions.state_delta.clear();
        event.actions.artifact_delta.clear();
        event.actions.tool_confirmation = None;
        event.actions.transfer_to_agent = None;
        let recorded = !event.llm_response.partial;
        tool.ctx.emit_event(event).await;
        recorded
    }
}

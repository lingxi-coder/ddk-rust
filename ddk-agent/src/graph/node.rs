//! An agent as one step of a graph.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use async_trait::async_trait;
use data_graph::shape::NodeKind;
use data_graph::{GraphError, Node, NodeContext, NodeOutput, State, StreamEvent};
use ddk_core::{
    Agent, Content, ErrorCategory, Event, EventTextDeltas, InvocationContext, Part, RunConfig,
    ToolGate,
};
use futures::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::GraphCaller;
use super::session::{NodeInvocation, held_calls, node_session};

type Result<T> = data_graph::Result<T>;
type InputMapper = Box<dyn Fn(&State) -> Result<Vec<Content>> + Send + Sync>;
type OutputMapper = Box<dyn Fn(&[Event]) -> Result<HashMap<String, Value>> + Send + Sync>;
type GotoMapper = Box<dyn Fn(&HashMap<String, Value>) -> Option<Vec<String>> + Send + Sync>;

/// How many times the agents of a node may hand over to each other, unless the run config
/// sets [`max_transfer_depth`](RunConfig::max_transfer_depth).
const MAX_TRANSFERS: u32 = 10;

/// Where the interrupt of a node that waits for decisions lists the calls it waits on.
pub(super) const HELD_CALLS: &str = "toolConfirmations";

/// Runs an agent as one step of a graph.
///
/// The node reads a text prompt from its input channel and writes the agent's reply to its
/// output channel, or `null` when the agent finishes without text. The mappers replace either
/// side. An agent that transfers to one of its sub-agents hands the step over to it.
///
/// Every run of the node is a conversation of its own: what an agent should remember between
/// runs belongs in the graph's state.
///
/// # Tools
///
/// The agent's tool calls pass the hooks, policy and approvals of the run's
/// [`GraphCaller`]. When one has to wait for a decision, the node pauses, and the run that
/// brings the decision continues the same conversation from that call. The graph the node is
/// in needs a [checkpointer](data_graph::Checkpointer) for that, also when it is a subgraph.
///
/// The node is stateful, since its tools may act outside the graph: after a timeout or a
/// failure it is not run again on its own. Make it a
/// [governed node](data_graph::GovernedNode) to record its calls, and to have a person
/// approve its prompt.
///
/// # Example
///
/// ```no_run
/// use data_graph::{DataGraph, END, START};
/// use ddk_agent::graph::AgentNode;
/// # use std::sync::Arc;
/// # fn build(writer: Arc<dyn ddk_core::Agent>, editor: Arc<dyn ddk_core::Agent>)
/// #     -> data_graph::Result<DataGraph> {
/// DataGraph::builder("article")
///     .channels(&["topic", "draft", "article"])
///     .node(AgentNode::new("write", writer, "topic", "draft"))
///     .node(AgentNode::new("edit", editor, "draft", "article"))
///     .edge(START, "write")
///     .edge("write", "edit")
///     .edge("edit", END)
///     .build()
/// # }
/// ```
pub struct AgentNode {
    name: String,
    agent: Arc<dyn Agent>,
    input: Input,
    output: OutputMapper,
    goto: Option<GotoMapper>,
}

enum Input {
    Channel(String),
    Mapper(InputMapper),
}

/// What a node that waits for a decision continues from, kept in the graph's checkpoint.
#[derive(Serialize, Deserialize)]
struct Paused {
    /// The agent whose call waits.
    agent: String,
    conversation: Vec<Content>,
    events: Vec<Event>,
}

/// What a run of the node produces, in order.
enum Step {
    Text(String),
    Done(Box<NodeOutput>),
}

impl AgentNode {
    /// A node named `name` that gives `agent` the text in channel `input` and writes its
    /// reply to channel `output`.
    pub fn new(
        name: impl Into<String>,
        agent: Arc<dyn Agent>,
        input: impl Into<String>,
        output: impl Into<String>,
    ) -> Self {
        let output = output.into();
        Self {
            name: name.into(),
            agent,
            input: Input::Channel(input.into()),
            output: Box::new(move |events| {
                Ok(HashMap::from([(output.clone(), json!(reply(events)))]))
            }),
            goto: None,
        }
    }

    /// Builds the conversation the agent answers from the graph's state, in place of the
    /// input channel. It ends on the user's message.
    #[must_use]
    pub fn with_input<F>(mut self, mapper: F) -> Self
    where
        F: Fn(&State) -> Result<Vec<Content>> + Send + Sync + 'static,
    {
        self.input = Input::Mapper(Box::new(mapper));
        self
    }

    /// Turns what the agent did into state updates, in place of the output channel. The
    /// mapper gets the agent's complete events, never the chunks of a streamed one.
    #[must_use]
    pub fn with_output<F>(mut self, mapper: F) -> Self
    where
        F: Fn(&[Event]) -> Result<HashMap<String, Value>> + Send + Sync + 'static,
    {
        self.output = Box::new(mapper);
        self
    }

    /// Chooses the nodes that run next from the updates the agent's answer became. `None`
    /// leaves the node's edges in charge.
    #[must_use]
    pub fn with_goto<F>(mut self, mapper: F) -> Self
    where
        F: Fn(&HashMap<String, Value>) -> Option<Vec<String>> + Send + Sync + 'static,
    {
        self.goto = Some(Box::new(mapper));
        self
    }

    fn error(&self, message: impl Into<String>) -> GraphError {
        GraphError::NodeExecutionFailed { node: self.name.clone(), message: message.into() }
    }

    fn conversation(&self, state: &State) -> Result<Vec<Content>> {
        match &self.input {
            Input::Channel(channel) => match state.get(channel) {
                Some(Value::String(prompt)) => Ok(vec![Content::new("user").with_text(prompt)]),
                _ => Err(self.error(format!("expected text in input channel '{channel}'"))),
            },
            Input::Mapper(mapper) => {
                let conversation = mapper(state)?;
                if conversation.last().is_some_and(|last| last.role == "user") {
                    Ok(conversation)
                } else {
                    Err(self.error("the agent's input does not end on a user message"))
                }
            }
        }
    }

    fn run<'a>(
        &'a self,
        ctx: &'a NodeContext,
        conversation: Vec<Content>,
    ) -> impl Stream<Item = Result<Step>> + Send + 'a {
        async_stream::try_stream! {
            let caller = ctx
                .config
                .caller::<GraphCaller>()
                .unwrap_or_else(|| Arc::new(GraphCaller::new(RunConfig::default())));
            let paused = match ctx.pause_state() {
                Some(state) => Some(serde_json::from_value::<Paused>(state.clone())?),
                None => None,
            };
            let conversation =
                paused.as_ref().map_or(conversation, |paused| paused.conversation.clone());
            let session = node_session(&caller, self.agent.name(), &ctx.state, &conversation)
                .await
                .map_err(|error| self.failed(&caller, error))?;
            let session = Arc::new(session);
            let given = session.events_len();
            let mut agent = Arc::clone(&self.agent);
            let mut user_content =
                conversation.last().cloned().unwrap_or_else(|| Content::new("user"));
            let resumed = paused.is_some();
            if let Some(paused) = paused {
                agent = find_agent(&self.agent, &paused.agent)
                    .ok_or_else(|| self.error(format!("agent '{}' is gone", paused.agent)))?;
                for event in paused.events {
                    session.apply_state_delta(&event.actions.state_delta);
                    session.append_event(event);
                }
                // The run that brings a decision brings no message.
                user_content = Content::new("user");
            }

            let id = format!("graph-node-{}", uuid::Uuid::new_v4());
            let mut deltas = EventTextDeltas::default();
            let mut transfers = 0;
            loop {
                let invocation = Arc::new(NodeInvocation {
                    run_config: caller.agent_config(agent.as_ref()),
                    caller: Arc::clone(&caller),
                    agent: Arc::clone(&agent),
                    session: Arc::clone(&session),
                    user_content: user_content.clone(),
                    id: id.clone(),
                    // The same when the node resumes, and different in the next pass of a loop.
                    edge: format!("{}/{}@{}", ctx.config.thread_id, self.name, ctx.step),
                    graph: ctx.config.clone(),
                    ended: AtomicBool::new(false),
                });
                // Without a decision there is nothing to continue with: the node keeps
                // waiting, and its model is not asked again.
                if resumed && transfers == 0 && !self.decided(&invocation).await? {
                    let events = session.events_snapshot().split_off(given);
                    yield self.pause(ctx, &caller, agent.name(), conversation, events)?;
                    return;
                }
                let mut next = None;
                let run = agent.run(Arc::clone(&invocation) as Arc<dyn InvocationContext>);
                let mut events = unless_cancelled(ctx, run)
                    .await?
                    .map_err(|error| self.failed(&caller, error))?;
                while let Some(event) = unless_cancelled(ctx, events.next()).await? {
                    let event = event.map_err(|error| self.failed(&caller, error))?;
                    ctx.report_progress();
                    // What the node's own agents say, without the output of their tools or of
                    // agents behind those.
                    if event.tool_progress_stream().is_none()
                        && find_agent(&self.agent, &event.author).is_some()
                    {
                        let text = deltas.push(&event).content().map(text_of).unwrap_or_default();
                        if !text.is_empty() {
                            yield Step::Text(text);
                        }
                    }
                    caller.forward(&self.name, &event).await;
                    next = event.actions.transfer_to_agent.clone();
                    if !event.llm_response.partial {
                        session.apply_state_delta(&event.actions.state_delta);
                        session.append_event(event);
                    }
                    if next.is_some() {
                        break;
                    }
                }
                drop(events);
                if invocation.is_cancelled() {
                    Err(GraphError::Cancelled)?;
                }
                let Some(target) = next else { break };
                transfers += 1;
                let limit = invocation.run_config.max_transfer_depth.unwrap_or(MAX_TRANSFERS);
                if transfers > limit {
                    Err(self.error(format!("its agents transferred more than {limit} times")))?;
                }
                agent = find_agent(&self.agent, &target).ok_or_else(|| {
                    self.error(format!("'{}' transferred to unknown agent '{target}'", agent.name()))
                })?;
            }

            let events = session.events_snapshot().split_off(given);
            if !held_calls(&events).is_empty() {
                yield self.pause(ctx, &caller, agent.name(), conversation, events)?;
                return;
            }
            let updates = (self.output)(&events)?;
            let goto = self.goto.as_ref().and_then(|goto| goto(&updates));
            let mut output = NodeOutput::new().with_updates(updates);
            if let Some(targets) = goto {
                output = output.with_goto(targets);
            }
            for event in &events {
                let event = serde_json::to_value(event)?;
                output = output.with_event(StreamEvent::custom(&self.name, "agent_event", event));
            }
            yield Step::Done(Box::new(output));
        }
    }

    /// Whether one of the calls the node waits on has a decision now.
    async fn decided(&self, invocation: &NodeInvocation) -> Result<bool> {
        let gate = ToolGate::for_context(invocation);
        for request in held_calls(&invocation.session.events_snapshot()) {
            if ddk_core::confirmation_decision_available(&gate, &request)
                .await
                .map_err(|error| self.failed(&invocation.caller, error))?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Stops the node at the calls of `events` that wait for a decision. The run that brings
    /// one starts `agent` again.
    fn pause(
        &self,
        ctx: &NodeContext,
        caller: &GraphCaller,
        agent: &str,
        conversation: Vec<Content>,
        mut events: Vec<Event>,
    ) -> Result<Step> {
        let requests = held_calls(&events);
        for event in &mut events {
            // The provider's debug copies, which nothing continues from.
            event.provider_metadata.clear();
            event.llm_request = None;
        }
        let paused = Paused { agent: agent.to_string(), conversation, events };
        ctx.keep_for_resume(serde_json::to_value(paused)?)?;
        let tools: Vec<_> = requests.iter().map(|request| request.tool_name.as_str()).collect();
        let output = NodeOutput::interrupt_with_data(
            &format!("waiting for approval of {}", tools.join(", ")),
            json!({ HELD_CALLS: requests }),
        );
        caller.hold(requests);
        Ok(Step::Done(Box::new(output)))
    }

    fn failed(&self, caller: &GraphCaller, error: ddk_core::AdkError) -> GraphError {
        if error.category == ErrorCategory::Cancelled {
            GraphError::Cancelled
        } else {
            caller.fail(&self.name, error)
        }
    }

    async fn finish(&self, ctx: &NodeContext, conversation: Vec<Content>) -> Result<NodeOutput> {
        let run = self.run(ctx, conversation);
        futures::pin_mut!(run);
        while let Some(step) = run.next().await {
            if let Step::Done(output) = step? {
                return Ok(*output);
            }
        }
        Err(self.error("the agent ended without a result"))
    }
}

#[async_trait]
impl Node for AgentNode {
    fn name(&self) -> &str {
        &self.name
    }

    fn description(&self) -> &str {
        self.agent.description()
    }

    fn kind(&self) -> NodeKind {
        NodeKind::ModelStep
    }

    fn is_stateful(&self) -> bool {
        true
    }

    fn will_act(&self, ctx: &NodeContext) -> Result<bool> {
        self.conversation(&ctx.state).map(|_| true)
    }

    /// The prompt, or the conversation a mapper built.
    fn call_args(&self, ctx: &NodeContext) -> Option<Value> {
        match &self.input {
            Input::Channel(channel) => ctx.get(channel).cloned(),
            Input::Mapper(_) => serde_json::to_value(self.conversation(&ctx.state).ok()?).ok(),
        }
    }

    async fn run_call(&self, ctx: &NodeContext, args: Value) -> Result<NodeOutput> {
        let conversation = match args {
            Value::String(prompt) => vec![Content::new("user").with_text(prompt)],
            args => serde_json::from_value(args)
                .map_err(|error| self.error(format!("the approved input is not one: {error}")))?,
        };
        self.finish(ctx, conversation).await
    }

    async fn execute(&self, ctx: &NodeContext) -> Result<NodeOutput> {
        self.finish(ctx, self.conversation(&ctx.state)?).await
    }

    fn execute_stream<'a>(
        &'a self,
        ctx: &'a NodeContext,
    ) -> Pin<Box<dyn Stream<Item = Result<StreamEvent>> + Send + 'a>> {
        Box::pin(async_stream::try_stream! {
            let run = self.run(ctx, self.conversation(&ctx.state)?);
            futures::pin_mut!(run);
            while let Some(step) = run.next().await {
                match step? {
                    Step::Text(content) => {
                        yield StreamEvent::Message {
                            node: self.name.clone(),
                            content,
                            is_final: false,
                        };
                    }
                    Step::Done(output) => {
                        for event in output.into_stream_events(&self.name) {
                            yield event;
                        }
                    }
                }
            }
        })
    }
}

/// What `future` returns, unless the graph's run is cancelled first: the executor leaves a
/// running node to stop itself.
async fn unless_cancelled<T>(ctx: &NodeContext, future: impl Future<Output = T>) -> Result<T> {
    match &ctx.config.cancellation_token {
        Some(token) => token.run_until_cancelled(future).await.ok_or(GraphError::Cancelled),
        None => Ok(future.await),
    }
}

/// The agent called `name` in the tree under `agent`.
fn find_agent(agent: &Arc<dyn Agent>, name: &str) -> Option<Arc<dyn Agent>> {
    if agent.name() == name {
        return Some(Arc::clone(agent));
    }
    agent.sub_agents().iter().find_map(|agent| find_agent(agent, name))
}

/// The text an agent's run ended on.
fn reply(events: &[Event]) -> Option<String> {
    let answer = events.iter().rev().find(|event| {
        event.is_final_response()
            && event.content().is_some_and(|content| !content.parts.is_empty())
    })?;
    Some(text_of(answer.content()?)).filter(|text| !text.is_empty())
}

fn text_of(content: &Content) -> String {
    content
        .parts
        .iter()
        .filter_map(|part| match part {
            // A model may leave a blank line between its thoughts.
            Part::Text { text } if !text.trim().is_empty() => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

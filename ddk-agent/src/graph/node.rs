//! An agent as one step of a graph.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use async_trait::async_trait;
use data_graph::shape::NodeKind;
use data_graph::state::StateSchema;
use data_graph::{GraphError, Node, NodeContext, NodeOutput, State, StreamEvent};
use ddk_core::{
    Agent, Content, ErrorCategory, Event, EventTextDeltas, Interruptible, InvocationContext, Part,
    RunConfig, SteeringInbox, SteeringMessage, ToolConfirmationRequest, ToolGate,
};
use futures::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::GraphCaller;
use super::messages::{Message, check_channel};
use super::session::{Activation, NodeInvocation, held_calls};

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
/// runs belongs in the graph's state. A [chat](Self::chat) node keeps the whole conversation
/// there.
///
/// # Messages from the user
///
/// The user may write while the agent works. Those messages wait in the one queue of the run,
/// whichever agents work in it, and an agent takes them there only when its node
/// [says so](Self::with_messages). Otherwise nothing takes them that works for the agent, such
/// as a graph it calls. Their [priority](ddk_core::MessagePriority) says when:
///
/// | Priority | What happens |
/// |---|---|
/// | `Now` | The agent is broken off and goes on with the message as a new turn. It keeps what it had said. A tool call that was running may have taken effect, and its model is told so. |
/// | `Next` | The agent reads the message before its next request to its model, or answers it after the answer it is giving. |
/// | `Later` | The node leaves it to a [`UserNode`](super::UserNode), or to the caller's next turn. |
///
/// What an agent took is added to a channel, so it reaches the nodes after it like everything
/// else in a graph. A message no agent took waits for the next one that takes messages, and in
/// the end for the agent that called the graph. Of nodes that run side by side, let one take
/// messages: a message goes to whichever is first.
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
    output: Output,
    /// The list channel for the messages the agent takes while it works, if it takes any.
    messages: Option<String>,
    goto: Option<GotoMapper>,
}

enum Input {
    Prompt(String),
    /// A list channel with all that was said.
    Conversation(String),
    Mapper(InputMapper),
}

enum Output {
    Reply(String),
    /// The list channel the conversation is in.
    Conversation(String),
    Mapper(OutputMapper),
}

/// What a node that waits for a decision continues from, kept in the graph's checkpoint.
#[derive(Serialize, Deserialize)]
struct Paused {
    /// The agent whose call waits.
    agent: String,
    conversation: Vec<Message>,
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
        Self {
            name: name.into(),
            agent,
            input: Input::Prompt(input.into()),
            output: Output::Reply(output.into()),
            messages: None,
            goto: None,
        }
    }

    /// A node named `name` whose `agent` goes on with the conversation in the list channel
    /// `messages`, and adds to it what it says and does, and the
    /// [messages](Self::with_messages) it takes from its user while it works.
    ///
    /// Several nodes may share the channel: each agent reads what the others said as theirs.
    /// The channel keeps all of it. An agent whose model cannot take in that much starts from
    /// a summary of the older part. The message it says next keeps this as its `summary`, and
    /// the agents of its node start from there whenever they go on with the conversation.
    /// Others still read all that was said. When a message that the summary covers was changed
    /// or removed, the summary no longer counts, and an agent writes a new one if it has to.
    ///
    /// A message is a [`Content`] as JSON. Nodes that run no agent may also write one as text,
    /// which the user said, or with a `content` in place of the parts:
    ///
    /// ```json
    /// { "role": "user", "parts": [{ "text": "What does it cost?" }] }
    /// { "role": "model", "author": "assistant", "parts": [{ "text": "Four euros." }] }
    /// { "role": "assistant", "content": "Four euros." }
    /// "And for two?"
    /// ```
    ///
    /// # Example
    ///
    /// ```no_run
    /// use data_graph::state::StateSchema;
    /// use data_graph::{DataGraph, END, START};
    /// use ddk_agent::graph::AgentNode;
    /// # use std::sync::Arc;
    /// # fn build(planner: Arc<dyn ddk_core::Agent>, critic: Arc<dyn ddk_core::Agent>)
    /// #     -> data_graph::Result<DataGraph> {
    /// DataGraph::builder("plan")
    ///     .state_schema(StateSchema::builder().list_channel("messages").build())
    ///     .node(AgentNode::chat("plan", planner, "messages"))
    ///     .node(AgentNode::chat("review", critic, "messages"))
    ///     .edge(START, "plan")
    ///     .edge("plan", "review")
    ///     .edge("review", END)
    ///     .build()
    /// # }
    /// ```
    pub fn chat(
        name: impl Into<String>,
        agent: Arc<dyn Agent>,
        messages: impl Into<String>,
    ) -> Self {
        let messages = messages.into();
        Self {
            name: name.into(),
            agent,
            input: Input::Conversation(messages.clone()),
            output: Output::Conversation(messages.clone()),
            messages: Some(messages),
            goto: None,
        }
    }

    /// Lets the agent take the [messages](Self#messages-from-the-user) its user sends while it
    /// works, and adds each one it took to the list channel `channel`.
    ///
    /// An [output mapper](Self::with_output) that writes the channel itself finds them among
    /// the events, as the user's.
    #[must_use]
    pub fn with_messages(mut self, channel: impl Into<String>) -> Self {
        self.messages = Some(channel.into());
        self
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
    /// mapper gets the agent's complete events, never the chunks of a streamed one. An event
    /// with a [`compaction`](ddk_core::EventActions::compaction) is a summary the agent wrote
    /// of its history.
    #[must_use]
    pub fn with_output<F>(mut self, mapper: F) -> Self
    where
        F: Fn(&[Event]) -> Result<HashMap<String, Value>> + Send + Sync + 'static,
    {
        self.output = Output::Mapper(Box::new(mapper));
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

    fn conversation(&self, state: &State) -> Result<Vec<Message>> {
        match &self.input {
            Input::Prompt(channel) => match state.get(channel) {
                Some(Value::String(prompt)) => {
                    Ok(vec![Content::new("user").with_text(prompt).into()])
                }
                _ => Err(self.error(format!("expected text in input channel '{channel}'"))),
            },
            Input::Conversation(channel) => {
                let messages = Message::read(state.get(channel).unwrap_or(&Value::Null))
                    .map_err(|reason| self.error(format!("in channel '{channel}', {reason}")))?;
                if messages.is_empty() {
                    Err(self.error(format!("nobody has said anything in channel '{channel}'")))
                } else {
                    Ok(messages)
                }
            }
            Input::Mapper(mapper) => {
                let conversation = mapper(state)?;
                if conversation.last().is_some_and(|last| last.role == "user") {
                    Ok(conversation.into_iter().map(Message::from).collect())
                } else {
                    Err(self.error("the agent's input does not end on a user message"))
                }
            }
        }
    }

    /// What the `events` of its agents, which were given `conversation`, change in the graph's
    /// state.
    fn updates(
        &self,
        conversation: &[Message],
        events: &[Event],
    ) -> Result<HashMap<String, Value>> {
        let mut updates = match &self.output {
            Output::Reply(channel) => HashMap::from([(channel.clone(), json!(reply(events)))]),
            Output::Conversation(channel) => {
                let said = match &self.input {
                    Input::Conversation(_) => Message::said_after(conversation, events),
                    // The agents went on with something else than the channel holds.
                    Input::Prompt(_) | Input::Mapper(_) => Message::of_events(events),
                };
                HashMap::from([(channel.clone(), json!(said))])
            }
            Output::Mapper(mapper) => mapper(events)?,
        };
        if let Some(channel) = &self.messages
            && !updates.contains_key(channel)
        {
            let mut taken = Message::of_events(events);
            taken.retain(Message::is_users);
            if !taken.is_empty() {
                updates.insert(channel.clone(), json!(taken));
            }
        }
        Ok(updates)
    }

    fn run<'a>(
        &'a self,
        ctx: &'a NodeContext,
        conversation: Vec<Message>,
    ) -> impl Stream<Item = Result<Step>> + Send + 'a {
        async_stream::try_stream! {
            let caller = ctx.config.caller::<GraphCaller>().unwrap_or_else(|| {
                let caller = GraphCaller::new(RunConfig::default());
                Arc::new(caller.with_session(&ctx.config.thread_id))
            });
            let paused = match ctx.pause_state() {
                Some(state) => Some(serde_json::from_value::<Paused>(state.clone())?),
                None => None,
            };
            let conversation =
                paused.as_ref().map_or(conversation, |paused| paused.conversation.clone());
            let mut work =
                Activation::new(&self.name, &caller, &self.agent, &ctx.state, &conversation)
                    .await
                    .map_err(|error| self.failed(&caller, error))?;
            let mut agent = Arc::clone(&self.agent);
            let mut user_content = work.asked.clone();
            let mut resumed = paused.is_some();
            if let Some(paused) = paused {
                agent = find_agent(&self.agent, &paused.agent)
                    .ok_or_else(|| self.error(format!("agent '{}' is gone", paused.agent)))?;
                work.restore(paused.events);
                // The run that brings a decision brings no message.
                user_content = Content::new("user");
            }

            let inbox = self.messages.as_ref().and(caller.inbox.clone());
            let at_work = inbox.as_ref().map(SteeringInbox::interruptible);
            let new_turn = || format!("graph-node-{}", uuid::Uuid::new_v4());
            let mut id = new_turn();
            let mut deltas = EventTextDeltas::default();
            let mut transfers = 0;
            loop {
                let invocation = Arc::new(NodeInvocation {
                    run_config: caller.agent_config(agent.as_ref()),
                    caller: Arc::clone(&caller),
                    agent: Arc::clone(&agent),
                    session: Arc::clone(&work.session),
                    user_content: user_content.clone(),
                    inbox: inbox.clone(),
                    id: id.clone(),
                    // The same when the node resumes, and different in the next pass of a loop.
                    edge: format!("{}/{}@{}", ctx.config.thread_id, self.name, ctx.step),
                    conversation: match &self.input {
                        Input::Conversation(channel) => {
                            Some(format!("{}/{channel}", ctx.config.thread_id))
                        }
                        Input::Prompt(_) | Input::Mapper(_) => None,
                    },
                    graph: ctx.config.clone(),
                    ended: AtomicBool::new(false),
                    broken_off: AtomicBool::new(false),
                });
                // Without a decision there is nothing to continue with: the node keeps
                // waiting, and its model is not asked again.
                if std::mem::take(&mut resumed) && !self.decided(&invocation, &mut work).await? {
                    yield self.pause(ctx, &caller, agent.name(), conversation, work)?;
                    return;
                }
                let mut next = None;
                let run = agent.run(Arc::clone(&invocation) as Arc<dyn InvocationContext>);
                let urgent = match unless_stopped(ctx, at_work.as_ref(), run).await? {
                    Err(messages) => messages,
                    Ok(events) => {
                        let mut events = events.map_err(|error| self.failed(&caller, error))?;
                        loop {
                            let event =
                                match unless_stopped(ctx, at_work.as_ref(), events.next()).await? {
                                    Err(messages) => break messages,
                                    Ok(None) => break Vec::new(),
                                    Ok(Some(event)) => event,
                                };
                            let event = event.map_err(|error| self.failed(&caller, error))?;
                            ctx.report_progress();
                            // What the node's own agents say, without the output of their tools
                            // or of agents behind those.
                            if event.tool_progress_stream().is_none()
                                && find_agent(&self.agent, &event.author).is_some()
                            {
                                let text =
                                    deltas.push(&event).content().map(text_of).unwrap_or_default();
                                if !text.is_empty() {
                                    yield Step::Text(text);
                                }
                            }
                            next = event.actions.transfer_to_agent.clone();
                            work.record(event).await;
                            if next.is_some() {
                                break Vec::new();
                            }
                        }
                    }
                };
                if !urgent.is_empty() {
                    tracing::debug!(node = %self.name, "the user's message breaks its agent off");
                    user_content = work
                        .break_off(&invocation, urgent)
                        .await
                        .map_err(|error| self.failed(&caller, error))?;
                    ctx.report_progress();
                    (id, transfers) = (new_turn(), 0);
                    continue;
                }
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
            // From here on a message is for whoever works next.
            drop(at_work);

            let events = work.events();
            if !held_calls(&events).is_empty() {
                yield self.pause(ctx, &caller, agent.name(), conversation, work)?;
                return;
            }
            let updates = self.updates(&conversation, &events)?;
            let goto = self.goto.as_ref().and_then(|goto| goto(&updates));
            let mut output = NodeOutput::new().with_updates(updates);
            if let Some(targets) = goto {
                output = output.with_goto(targets);
            }
            for event in &events {
                let event = serde_json::to_value(event)?;
                output = output.with_event(StreamEvent::custom(&self.name, "agent_event", event));
            }
            work.report_messages();
            yield Step::Done(Box::new(output));
        }
    }

    /// Whether one of the calls the node waits on has a decision now, and so runs.
    async fn decided(&self, invocation: &NodeInvocation, work: &mut Activation) -> Result<bool> {
        let gate = ToolGate::for_context(invocation);
        let mut decided = false;
        for held in held_calls(&work.events()) {
            let mut runs = false;
            for request in &held.requests {
                runs |= ddk_core::confirmation_decision_available(&gate, request)
                    .await
                    .map_err(|error| self.failed(&invocation.caller, error))?;
            }
            if runs {
                work.take_up(held);
            }
            decided |= runs;
        }
        Ok(decided)
    }

    /// Stops the node at the calls of `work` that wait for a decision. The run that brings
    /// one starts `agent` again.
    fn pause(
        &self,
        ctx: &NodeContext,
        caller: &GraphCaller,
        agent: &str,
        conversation: Vec<Message>,
        mut work: Activation,
    ) -> Result<Step> {
        let mut events = work.events();
        let mut requests = Vec::<ToolConfirmationRequest>::new();
        for request in held_calls(&events).into_iter().flat_map(|held| held.requests) {
            if !requests.iter().any(|known| known.fingerprint() == request.fingerprint()) {
                requests.push(request);
            }
        }
        for event in &mut events {
            // The provider's debug copies, which nothing continues from.
            event.provider_metadata.clear();
            event.llm_request = None;
        }
        let paused = Paused { agent: agent.to_string(), conversation, events };
        ctx.keep_for_resume(serde_json::to_value(paused)?)?;
        work.report_messages();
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

    async fn finish(&self, ctx: &NodeContext, conversation: Vec<Message>) -> Result<NodeOutput> {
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

    fn validate_against(&self, schema: &StateSchema) -> Result<()> {
        let Some(channel) = &self.messages else { return Ok(()) };
        if matches!(&self.output, Output::Reply(reply) if reply == channel) {
            return Err(GraphError::InvalidGraph(format!(
                "node '{}' writes its reply and the user's messages to channel '{channel}': a \
                 node with one channel for both is an AgentNode::chat",
                self.name
            )));
        }
        check_channel(&self.name, channel, schema)
    }

    fn will_act(&self, ctx: &NodeContext) -> Result<bool> {
        self.conversation(&ctx.state).map(|_| true)
    }

    /// The prompt, or the conversation.
    fn call_args(&self, ctx: &NodeContext) -> Option<Value> {
        match &self.input {
            Input::Prompt(channel) | Input::Conversation(channel) => ctx.get(channel).cloned(),
            Input::Mapper(_) => serde_json::to_value(self.conversation(&ctx.state).ok()?).ok(),
        }
    }

    async fn run_call(&self, ctx: &NodeContext, args: Value) -> Result<NodeOutput> {
        let conversation = Message::read(&args)
            .map_err(|reason| self.error(format!("the approved input is not one: {reason}")))?;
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

/// As [`unless_cancelled`], unless a message of the user breaks the agent off first: then the
/// messages that did.
async fn unless_stopped<T>(
    ctx: &NodeContext,
    at_work: Option<&Interruptible>,
    future: impl Future<Output = T>,
) -> Result<std::result::Result<T, Vec<SteeringMessage>>> {
    unless_cancelled(ctx, async {
        let Some(at_work) = at_work else { return Ok(future.await) };
        tokio::select! {
            biased;
            messages = at_work.interrupted() => Err(messages),
            done = future => Ok(done),
        }
    })
    .await
}

/// The agent called `name` in the tree under `agent`.
pub(super) fn find_agent(agent: &Arc<dyn Agent>, name: &str) -> Option<Arc<dyn Agent>> {
    if agent.name() == name {
        return Some(Arc::clone(agent));
    }
    agent.sub_agents().iter().find_map(|agent| find_agent(agent, name))
}

/// The text an agent's run ended on.
fn reply(events: &[Event]) -> Option<String> {
    let answer = events.iter().rev().find(|event| {
        event.is_final_response()
            // The user's own words, and an answer they broke off, are none.
            && event.author != "user"
            && !event.llm_response.interrupted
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

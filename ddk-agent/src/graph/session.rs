//! The session and invocation an agent sees while it runs as a graph node.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use data_graph::ExecutionConfig;
use ddk_core::{
    ActingContext, Agent, Artifacts, CallbackContext, Content, Event, HeldToolCall,
    InvocationContext, KEY_PREFIX_CONVERSATION, Memory, ReadonlyContext, RunConfig, SecretRequest,
    Session, SharedState, SteeringInbox, SteeringMessage, ToolConfirmationRequest, ToolGate,
};
use ddk_runner::{InFlight, MutableSession};
use ddk_session::{CreateRequest, InMemorySessionService, SessionService};
use serde_json::Value;

use super::GraphCaller;
use super::messages::Message;
use super::node::find_agent;

/// One activation of an agent node: what its agents have said and done, and what of it is
/// still open.
pub(super) struct Activation {
    node: String,
    caller: Arc<GraphCaller>,
    /// Holds the conversation the node was given, and what its agents add to it.
    pub(super) session: Arc<MutableSession>,
    /// How many events the node was given.
    given: usize,
    /// The message the agents answer: none when they have it only as part of a summary.
    pub(super) asked: Content,
    in_flight: InFlight,
    /// The user's messages that no run records, by their IDs and those of their events.
    taken: Vec<(String, String)>,
}

impl Activation {
    /// A node named `node` that is given `conversation`, for `agent` to go on with.
    ///
    /// The session's state starts as the caller's session state under the graph's, so an
    /// instruction template resolves both. Its ID is the caller's, which approvals are
    /// recorded under. A summary that one of the node's agents wrote of the conversation
    /// earlier stands for the messages it covers.
    pub(super) async fn new(
        node: &str,
        caller: &Arc<GraphCaller>,
        agent: &Arc<dyn Agent>,
        graph_state: &data_graph::State,
        conversation: &[Message],
    ) -> ddk_core::Result<Self> {
        let mut state = caller
            .tool
            .as_ref()
            .and_then(|tool| tool.ctx.session())
            .map(|session| session.state().all())
            .unwrap_or_default();
        state.retain(|key, _| !key.starts_with(KEY_PREFIX_CONVERSATION));
        state.extend(graph_state.iter().map(|(key, value)| (key.clone(), value.clone())));
        let session = InMemorySessionService::new()
            .create(CreateRequest {
                app_name: caller.app().to_string(),
                user_id: caller.user().to_string(),
                session_id: Some(caller.session().to_string()),
                state: HashMap::new(),
            })
            .await?;
        let session = MutableSession::new(Arc::from(session));
        session.apply_state_delta(&state);
        let is_own = |author: &str| find_agent(agent, author).is_some();
        let summary = Message::summary_in(conversation, is_own);
        let events = Message::into_events(conversation, summary, caller.invocation(), agent.name());
        for event in events {
            session.append_event(event);
        }
        let unread = summary.map_or(conversation, |(_, summary)| summary.rest(conversation));
        Ok(Self {
            node: node.to_string(),
            caller: Arc::clone(caller),
            given: session.events_len(),
            asked: Message::asked(unread),
            session: Arc::new(session),
            in_flight: InFlight::default(),
            taken: Vec::new(),
        })
    }

    /// What the agents have added to the conversation.
    pub(super) fn events(&self) -> Vec<Event> {
        self.session.events_snapshot().split_off(self.given)
    }

    /// Takes over what the agents had done when the node paused.
    pub(super) fn restore(&mut self, events: Vec<Event>) {
        for event in events {
            self.in_flight.observe(&event);
            self.add(event);
        }
    }

    /// Adds an event of one of the agents, and passes it on to the caller.
    pub(super) async fn record(&mut self, event: Event) {
        self.in_flight.observe(&event);
        self.pass_on(&event).await;
        if !event.llm_response.partial {
            self.add(event);
        }
    }

    fn add(&self, event: Event) {
        self.session.apply_state_delta(&event.actions.state_delta);
        self.session.append_event(event);
    }

    async fn pass_on(&mut self, event: &Event) {
        let recorded = self.caller.forward(&self.node, event).await;
        if let Some(marker) = &event.actions.steering
            && !recorded
        {
            self.taken.push((marker.steer_id.clone(), event.id.clone()));
        }
    }

    /// Follows a held call as one that runs, since its decision is there.
    pub(super) fn take_up(&mut self, held: HeldCall) {
        let HeldCall { agent, branch, call, .. } = held;
        self.in_flight.take_back(&agent, &branch, self.caller.invocation(), call, false);
    }

    /// Breaks off the turn of `invocation` for `messages` of the user, and returns the turn
    /// they begin.
    ///
    /// What was said of an answer stays, and every call gets a result, as the model needs one
    /// for each to go on: a call that ran may have taken effect, and one that waited for a
    /// decision will not run.
    pub(super) async fn break_off(
        &mut self,
        invocation: &NodeInvocation,
        messages: Vec<SteeringMessage>,
    ) -> ddk_core::Result<Content> {
        invocation.broken_off.store(true, Ordering::SeqCst);
        self.close(invocation).await?;
        let gate = ToolGate::for_context(invocation);
        for HeldCall { agent, branch, call, requests } in held_calls(&self.events()) {
            for request in &requests {
                ddk_core::withdraw_held_call(&gate, request).await?;
            }
            self.in_flight.take_back(&agent, &branch, &invocation.id, call, true);
        }
        self.close(invocation).await?;

        let mut turn = Content::new("user");
        for message in messages {
            // On record as the message that was sent; the agents get all of them as one turn.
            self.pass_on(&message.to_event(&invocation.id, "")).await;
            turn.parts.extend(message.content.parts);
        }
        self.add(Message::from(turn.clone()).into_event(&invocation.id, &self.node));
        Ok(turn)
    }

    /// Closes what is in flight for a message of the user.
    async fn close(&mut self, invocation: &NodeInvocation) -> ddk_core::Result<()> {
        self.in_flight.settle_interrupted(invocation, "interrupted").await?;
        for event in self.in_flight.close_interrupted("the user sent a new message") {
            self.record(event).await;
        }
        Ok(())
    }

    /// Tells the senders of the messages that only the node's own output keeps that they
    /// arrived.
    pub(super) fn report_messages(&mut self) {
        for (message, event) in self.taken.drain(..) {
            if let Some(inbox) = &self.caller.inbox {
                inbox.delivered(&message, &event);
            }
        }
    }
}

/// A call that waits for a decision: one on the call itself, or one on each thing that an
/// agent or a graph behind it waits for.
pub(super) struct HeldCall {
    agent: String,
    branch: String,
    call: HeldToolCall,
    pub(super) requests: Vec<ToolConfirmationRequest>,
}

/// Every call of `events` that waits for a decision, in the order they were held.
pub(super) fn held_calls(events: &[Event]) -> Vec<HeldCall> {
    let mut holders = Vec::<(&str, &str)>::new();
    for event in events.iter().filter(|event| event.actions.tool_confirmation.is_some()) {
        let holder = (event.author.as_str(), event.branch.as_str());
        if !holders.contains(&holder) {
            holders.push(holder);
        }
    }
    let mut held = Vec::<HeldCall>::new();
    for (agent, branch) in holders {
        for call in ddk_core::held_tool_calls(events, agent, branch) {
            let same = |known: &&mut HeldCall| {
                call.id.is_some()
                    && (&*known.agent, &*known.branch, &known.call.id) == (agent, branch, &call.id)
            };
            match held.iter_mut().find(same) {
                Some(known) => known.requests.push(call.request),
                None => held.push(HeldCall {
                    agent: agent.to_string(),
                    branch: branch.to_string(),
                    requests: vec![call.request.clone()],
                    call,
                }),
            }
        }
    }
    held
}

/// The invocation of one agent of a node.
pub(super) struct NodeInvocation {
    pub(super) caller: Arc<GraphCaller>,
    pub(super) agent: Arc<dyn Agent>,
    pub(super) session: Arc<MutableSession>,
    pub(super) run_config: RunConfig,
    pub(super) user_content: Content,
    /// The messages its user sends while it works, when the node takes them.
    pub(super) inbox: Option<SteeringInbox>,
    /// Shared by the agents of one turn, and by no other: call IDs repeat between agents, and
    /// the action ledger tells their calls apart by invocation.
    pub(super) id: String,
    /// This activation of the node, which its agents' held calls are recorded under.
    pub(super) edge: String,
    /// The conversation in a channel of the graph, for a node that goes on with one.
    pub(super) conversation: Option<String>,
    pub(super) graph: ExecutionConfig,
    pub(super) ended: AtomicBool,
    /// The user's message has broken the turn off, and what still runs of it is to stop.
    pub(super) broken_off: AtomicBool,
}

impl ReadonlyContext for NodeInvocation {
    fn invocation_id(&self) -> &str {
        &self.id
    }

    fn agent_name(&self) -> &str {
        self.agent.name()
    }

    fn user_id(&self) -> &str {
        self.caller.user()
    }

    fn app_name(&self) -> &str {
        self.caller.app()
    }

    fn session_id(&self) -> &str {
        self.caller.session()
    }

    fn branch(&self) -> &str {
        ""
    }

    fn user_content(&self) -> &Content {
        &self.user_content
    }

    fn acting_context(&self) -> ActingContext {
        self.run_config.acting_context_for(self.app_name(), self.agent_name(), self.user_id())
    }

    fn is_authenticated(&self) -> bool {
        self.caller.tool.as_ref().is_some_and(|tool| tool.ctx.is_authenticated())
    }
}

#[async_trait]
impl CallbackContext for NodeInvocation {
    fn artifacts(&self) -> Option<Arc<dyn Artifacts>> {
        self.caller.tool.as_ref()?.ctx.artifacts()
    }

    fn shared_state(&self) -> Option<Arc<SharedState>> {
        self.caller.tool.as_ref()?.ctx.shared_state()
    }
}

#[async_trait]
impl InvocationContext for NodeInvocation {
    fn agent(&self) -> Arc<dyn Agent> {
        Arc::clone(&self.agent)
    }

    fn memory(&self) -> Option<Arc<dyn Memory>> {
        self.caller.tool.as_ref()?.ctx.memory()
    }

    fn session(&self) -> &dyn Session {
        self.session.as_ref()
    }

    fn run_config(&self) -> &RunConfig {
        &self.run_config
    }

    fn end_invocation(&self) {
        self.ended.store(true, Ordering::SeqCst);
    }

    fn ended(&self) -> bool {
        self.ended.load(Ordering::SeqCst)
    }

    fn is_cancelled(&self) -> bool {
        self.broken_off.load(Ordering::SeqCst)
            || self.caller.is_cancelled()
            || self.graph.cancellation_token.as_ref().is_some_and(|token| token.is_cancelled())
    }

    fn steering_inbox(&self) -> Option<SteeringInbox> {
        self.inbox.clone()
    }

    fn user_scopes(&self) -> Vec<String> {
        self.caller.tool.as_ref().map(|tool| tool.ctx.user_scopes()).unwrap_or_default()
    }

    fn request_metadata(&self) -> HashMap<String, Value> {
        match &self.caller.tool {
            Some(tool) => tool.ctx.request_metadata(),
            None => self
                .run_config
                .request_metadata
                .iter()
                .map(|(key, value)| (key.clone(), Value::String(value.clone())))
                .collect(),
        }
    }

    fn delegation_depth(&self) -> u32 {
        self.caller.tool.as_ref().map_or(0, |tool| tool.ctx.delegation_depth().saturating_add(1))
    }

    fn max_delegation_depth(&self) -> Option<u32> {
        self.caller.tool.as_ref()?.ctx.max_delegation_depth()
    }

    fn orchestration_root_invocation_id(&self) -> &str {
        self.caller
            .tool
            .as_ref()
            .map_or(self.id.as_str(), |tool| tool.ctx.orchestration_root_invocation_id())
    }

    fn orchestration_edge_id(&self) -> Option<&str> {
        Some(&self.edge)
    }

    fn conversation_id(&self) -> Option<&str> {
        Some(self.conversation.as_deref().unwrap_or(&self.edge))
    }

    async fn get_secret(&self, name: &str) -> ddk_core::Result<Option<String>> {
        match &self.caller.tool {
            Some(tool) => tool.ctx.get_secret(name).await,
            None => Ok(None),
        }
    }

    async fn get_secret_for(&self, request: &SecretRequest) -> ddk_core::Result<Option<String>> {
        match (&self.caller.tool, &request.purpose) {
            (Some(tool), Some(purpose)) => {
                tool.ctx.get_secret_for_purpose(&request.name, purpose).await
            }
            (Some(tool), None) => tool.ctx.get_secret(&request.name).await,
            (None, _) => Ok(None),
        }
    }
}

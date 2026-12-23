//! What a user says while a graph runs: to the agent of a node, and through a node of their own.
//!
//! The tests drive real `LlmAgent`s. A model or a tool stops at a gate, the user writes, and the
//! test looks at what the model read and what the graph's state kept.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use data_graph::state::StateSchema;
use data_graph::{
    DataGraph, DataGraphBuilder, END, ExecutionConfig, GraphError, MemoryCheckpointer, START, State,
};
use ddk_agent::{AgentNode, GraphCaller, GraphTool, LlmAgentBuilder, SequentialAgent, UserNode};
use ddk_core::history::{ProviderOrigin, REPLAY_ONLY_KEY, system_notice};
use ddk_core::intra_compaction::{
    COMPACTION_REQUEST_KEY, NATIVE_COMPACTION_KEY, compaction_summary_text,
};
use ddk_core::{
    AdkIdentity, Agent, AppName, ApprovalScope, ApprovalStore, Content, Event,
    InMemoryApprovalStore, IntraCompactionConfig, InvocationContext, Llm, LlmRequest, LlmResponse,
    LlmResponseStream, MessagePriority, NativeCompaction, Part, ReadonlyContext, Result, RunConfig,
    SessionId, SteerOutcome, SteerReceipt, SteeringInbox, Tool, ToolApproval, ToolContext,
    ToolExecutionStrategy, Toolset, UserId,
};
use ddk_runner::Runner;
use ddk_session::{CreateRequest, GetRequest, InMemorySessionService, SessionService};
use futures::StreamExt;
use serde_json::{Value, json};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use MessagePriority::{Later, Next, Now};

// --- Harness ---

/// Where a model or a tool waits for the test.
#[derive(Default)]
struct Gate {
    entered: Notify,
    release: Notify,
    /// How often what waited here was dropped before it got through.
    dropped: AtomicUsize,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::default()
    }

    async fn pass(&self) {
        struct Waiting<'a>(&'a Gate, bool);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.dropped.fetch_add(usize::from(!self.1), Ordering::SeqCst);
            }
        }
        let mut waiting = Waiting(self, false);
        self.entered.notify_one();
        self.release.notified().await;
        waiting.1 = true;
    }

    async fn reached(&self) {
        soon(self.entered.notified()).await;
    }

    fn open(&self) {
        self.release.notify_one();
    }
}

async fn soon<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future).await.expect("in time")
}

/// One answer of a model.
#[derive(Clone)]
enum Turn {
    /// Says it, as a summary when it is asked for one.
    Says(&'static str),
    /// Thinks, and then says its answer.
    Thinks(&'static str, &'static str),
    /// Calls tools, each with its call ID.
    Calls(Vec<(&'static str, &'static str)>),
    /// Says its answer in two pieces, and waits between them.
    Stalls(&'static str, Arc<Gate>, &'static str),
    /// Its provider summarizes the conversation itself, and signs the summary.
    Signs(&'static str),
}

struct Model {
    script: Mutex<VecDeque<Turn>>,
    requests: Mutex<Vec<Vec<Content>>>,
    window: Option<u64>,
}

fn model(script: impl IntoIterator<Item = Turn>) -> Arc<Model> {
    model_with(None, script)
}

/// A model that takes in `window` tokens. Its agents summarize a conversation that nears them.
fn model_with(window: Option<u64>, script: impl IntoIterator<Item = Turn>) -> Arc<Model> {
    let script = Mutex::new(script.into_iter().collect());
    Arc::new(Model { script, requests: Mutex::default(), window })
}

impl Model {
    /// Who said what in a request: `user: …`, `model: …`, and results of calls.
    fn read(&self, request: usize) -> Vec<String> {
        let requests = self.requests.lock().unwrap();
        let contents = requests[request].iter().filter(|content| content.role != "system");
        contents.flat_map(lines).collect()
    }

    fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

fn lines(content: &Content) -> Vec<String> {
    let line = |part: &Part| match part {
        Part::Text { text } => format!("{}: {text}", content.role),
        Part::FunctionCall { name, .. } => format!("call: {name}"),
        Part::FunctionResponse { function_response, .. } => {
            format!("result: {}", function_response.response)
        }
        other => format!("{other:?}"),
    };
    content.parts.iter().map(line).collect()
}

fn response(content: Content, partial: bool) -> LlmResponse {
    LlmResponse {
        content: Some(content),
        partial,
        turn_complete: !partial,
        ..LlmResponse::default()
    }
}

#[async_trait]
impl Llm for Model {
    fn name(&self) -> &str {
        "scripted"
    }

    fn context_window(&self) -> Option<u64> {
        self.window
    }

    fn native_compaction(&self) -> Option<NativeCompaction> {
        let signs = matches!(self.script.lock().unwrap().front(), Some(Turn::Signs(_)));
        signs.then(|| NativeCompaction::new("vendor").keeping_thinking())
    }

    async fn generate_content(&self, req: LlmRequest, _stream: bool) -> Result<LlmResponseStream> {
        let config = req.config.unwrap_or_default();
        let is_summary = config.extensions.contains_key(COMPACTION_REQUEST_KEY);
        self.requests.lock().unwrap().push(req.contents);
        let turn = self.script.lock().unwrap().pop_front().expect("the script has an answer");
        let text = |text: &str| Content::new("model").with_text(text);
        Ok(Box::pin(async_stream::stream! {
            match turn {
                Turn::Says(said) if is_summary => {
                    yield Ok(response(text(&format!("<summary>\n{said}\n</summary>")), false));
                }
                Turn::Says(said) => yield Ok(response(text(said), false)),
                Turn::Thinks(thought, said) => {
                    let mut answer = text(said);
                    let thinking = Part::Thinking { thinking: thought.into(), signature: None };
                    answer.parts.insert(0, thinking);
                    yield Ok(response(answer, false));
                }
                Turn::Calls(calls) => {
                    let calls = calls.into_iter().map(|(name, id)| Part::FunctionCall {
                        name: name.to_string(),
                        args: json!({}),
                        id: Some(id.to_string()),
                        thought_signature: None,
                    });
                    let content = Content { role: "model".to_string(), parts: calls.collect() };
                    yield Ok(response(content, false));
                }
                Turn::Stalls(first, gate, rest) => {
                    yield Ok(response(text(first), true));
                    gate.pass().await;
                    yield Ok(response(text(rest), false));
                }
                Turn::Signs(summary) => {
                    let mut content = text(&compaction_summary_text(summary));
                    content.parts.push(Part::ServerToolResponse {
                        server_tool_response: json!({
                            NATIVE_COMPACTION_KEY: true, REPLAY_ONLY_KEY: true, "signature": "sig",
                        }),
                    });
                    let mut summary = response(content, false);
                    let origin = ProviderOrigin::new("vendor", "scripted");
                    origin.record(&mut summary.provider_metadata);
                    yield Ok(summary);
                }
            }
        }))
    }
}

/// A tool that waits at its gate.
struct Work(&'static str, Arc<Gate>);

#[async_trait]
impl Tool for Work {
    fn name(&self) -> &str {
        self.0
    }
    fn description(&self) -> &str {
        "works for a while"
    }
    async fn execute(&self, _ctx: Arc<dyn ToolContext>, _args: Value) -> Result<Value> {
        self.1.pass().await;
        Ok(json!("done"))
    }
}

fn agent(name: &str, model: &Arc<Model>) -> LlmAgentBuilder {
    LlmAgentBuilder::new(name).description(format!("the {name}")).model(model.clone())
}

fn build(builder: LlmAgentBuilder) -> Arc<dyn Agent> {
    Arc::new(builder.build().unwrap())
}

fn said(text: &str) -> Content {
    Content::new("user").with_text(text)
}

/// The line a model reads for a message that joined its turn.
fn joined(text: &str) -> String {
    lines(&ddk_core::mid_turn_content(&said(text))).remove(0)
}

fn push(inbox: &SteeringInbox, priority: MessagePriority, text: &str) -> SteerReceipt {
    inbox.push_as(priority, said(text), said(text), "ana", false).unwrap()
}

async fn delivered(receipt: SteerReceipt) -> bool {
    matches!(soon(receipt.outcome()).await.unwrap(), SteerOutcome::Delivered { .. })
}

/// A graph with channels `prompt`, `reply` and the list `messages`.
fn graph(name: &str) -> DataGraphBuilder {
    let schema = StateSchema::builder().channel("prompt").channel("reply").list_channel("messages");
    DataGraph::builder(name).state_schema(schema.build()).checkpointer(MemoryCheckpointer::new())
}

/// One node that gives `agent` the prompt and lets it take messages.
fn single(agent: Arc<dyn Agent>) -> DataGraph {
    let step = AgentNode::new("step", agent, "prompt", "reply").with_messages("messages");
    graph("work").node(step).edge(START, "step").edge("step", END).build().unwrap()
}

/// A graph a host runs, with what its user writes meanwhile.
struct Host {
    graph: Arc<DataGraph>,
    inbox: SteeringInbox,
    config: RunConfig,
}

impl Host {
    fn new(graph: DataGraph) -> Self {
        Self { graph: Arc::new(graph), inbox: SteeringInbox::new(), config: RunConfig::default() }
    }

    fn start(
        &self,
        input: State,
        answers: impl IntoIterator<Item = (String, Value)>,
    ) -> JoinHandle<data_graph::Result<State>> {
        self.start_on("thread", input, answers)
    }

    /// Adds `said` to `messages`, and runs the graph on them in a thread of its own.
    async fn turn(&self, messages: &mut Vec<Value>, said: &str) {
        messages.push(json!(said));
        let input = State::from([("messages".to_string(), json!(messages))]);
        let thread = format!("turn of {} messages", messages.len());
        let state = end(self.start_on(&thread, input, [])).await;
        *messages = state["messages"].as_array().unwrap().clone();
    }

    fn start_on(
        &self,
        thread: &str,
        input: State,
        answers: impl IntoIterator<Item = (String, Value)>,
    ) -> JoinHandle<data_graph::Result<State>> {
        let caller = GraphCaller::new(self.config.clone())
            .with_user("shop", "ana")
            .with_session("s1")
            .with_messages(self.inbox.clone());
        let mut config = Arc::new(caller).configure(ExecutionConfig::new(thread));
        for (question, answer) in answers {
            config = config.with_resume_value(question, answer);
        }
        let graph = Arc::clone(&self.graph);
        tokio::spawn(async move { graph.invoke(input, config).await })
    }

    fn prompt(&self, text: &str) -> JoinHandle<data_graph::Result<State>> {
        self.start(State::from([("prompt".to_string(), json!(text))]), [])
    }
}

async fn end(run: JoinHandle<data_graph::Result<State>>) -> State {
    soon(run).await.unwrap().unwrap()
}

/// What the graph asks when it waits for a person.
async fn question(run: JoinHandle<data_graph::Result<State>>) -> (String, String) {
    match soon(run).await.unwrap() {
        Err(GraphError::Interrupted(run)) => {
            (run.interrupts[0].id().unwrap().to_string(), run.interrupts[0].to_string())
        }
        other => panic!("the graph waits: {other:?}"),
    }
}

/// Who said what in the graph's messages.
fn kept(state: &State) -> Vec<String> {
    let messages = state.get("messages").cloned().unwrap_or(json!([]));
    let read = |message: Value| match message {
        Value::String(text) => lines(&said(&text)),
        message => lines(&serde_json::from_value(message).unwrap()),
    };
    messages.as_array().unwrap().iter().cloned().flat_map(read).collect()
}

// --- To the agent of a node ---

#[tokio::test]
async fn an_agent_takes_messages_only_when_its_node_says_so() {
    let model = model([Turn::Says("written")]);
    let step = AgentNode::new("step", build(agent("writer", &model)), "prompt", "reply");
    let host =
        Host::new(graph("work").node(step).edge(START, "step").edge("step", END).build().unwrap());
    push(&host.inbox, Next, "shorter");

    let state = end(host.prompt("write")).await;
    assert_eq!(model.read(0), ["user: write"]);
    assert_eq!((&state["reply"], kept(&state).len()), (&json!("written"), 0));
    assert!(host.inbox.has_next(), "the message is left for whoever takes it");
}

#[tokio::test]
async fn a_message_joins_the_turn_of_the_agent_at_work() {
    let gate = Gate::new();
    let model = model([Turn::Calls(vec![("search", "c1")]), Turn::Says("written")]);
    let writer = agent("writer", &model).tool(Arc::new(Work("search", gate.clone())));
    let host = Host::new(single(build(writer)));

    let run = host.prompt("write");
    gate.reached().await;
    let receipt = push(&host.inbox, Next, "in metric units");
    let later = push(&host.inbox, Later, "then translate it");
    gate.open();
    let state = end(run).await;

    assert_eq!(
        model.read(1),
        ["user: write", "call: search", "result: \"done\"", &joined("in metric units")]
    );
    assert_eq!(state["reply"], "written");
    // The state keeps it as it was said, and marks it as an addition to the turn.
    assert_eq!(kept(&state), ["user: in metric units"]);
    assert_eq!(state["messages"][0]["steering"]["steerId"], receipt.steer_id());
    assert!(delivered(receipt).await);
    assert_eq!(host.inbox.take_turn()[0].marker.steer_id, later.steer_id());
}

#[tokio::test]
async fn a_message_during_the_answer_is_answered_as_well() {
    let gate = Gate::new();
    let model = model([
        Turn::Stalls("It costs ", gate.clone(), "4 euros."),
        Turn::Says("And 8 euros for two."),
    ]);
    let host = Host::new(single(build(agent("clerk", &model))));

    let run = host.prompt("What does it cost?");
    gate.reached().await;
    push(&host.inbox, Next, "And for two?");
    gate.open();
    let state = end(run).await;

    assert_eq!(
        model.read(1),
        ["user: What does it cost?", "model: It costs 4 euros.", &joined("And for two?")]
    );
    assert_eq!(state["reply"], "And 8 euros for two.");
}

#[tokio::test]
async fn an_urgent_message_breaks_off_an_answer() {
    let gate = Gate::new();
    let model =
        model([Turn::Stalls("First, the tests: ", gate.clone(), "…"), Turn::Says("Fixed.")]);
    let host = Host::new(single(build(agent("coder", &model))));

    // Nobody opens the gate: only the message gets the agent out of its answer.
    let run = host.prompt("Fix the build");
    gate.reached().await;
    let receipt = push(&host.inbox, Now, "Skip the tests");
    let state = end(run).await;

    // It keeps what the user saw of the answer, and reads the message as one like any other.
    assert_eq!(
        model.read(1),
        ["user: Fix the build", "model: First, the tests: ", "user: Skip the tests"]
    );
    assert_eq!((model.count(), gate.dropped.load(Ordering::SeqCst)), (2, 1));
    assert_eq!(state["reply"], "Fixed.");
    assert_eq!(
        state["messages"],
        json!([{ "role": "user", "parts": [{ "text": "Skip the tests" }] }])
    );
    assert!(delivered(receipt).await);
}

#[tokio::test]
async fn an_urgent_message_breaks_off_a_tool() {
    let gate = Gate::new();
    let model = model([
        Turn::Calls(vec![("deploy", "c1")]),
        // Some providers count their call IDs from the start in every turn.
        Turn::Calls(vec![("deploy", "c1")]),
        Turn::Says("Deployed to staging."),
    ]);
    let coder = agent("coder", &model).tool(Arc::new(Work("deploy", gate.clone())));
    let host = Host::new(single(build(coder)));

    let run = host.prompt("Deploy");
    gate.reached().await;
    push(&host.inbox, Now, "To staging!");
    gate.reached().await;
    assert_eq!(gate.dropped.load(Ordering::SeqCst), 1, "the first call has stopped");
    gate.open();
    let state = end(run).await;

    let read = model.read(1);
    assert_eq!((read[1].as_str(), read[3].as_str()), ("call: deploy", "user: To staging!"));
    assert!(
        read[2].contains("the user sent a new message while 'deploy' was in flight, so the call")
            && read[2].contains("may have taken effect"),
        "{read:?}"
    );
    assert_eq!(model.read(2)[5], "result: \"done\"", "the second call has its own result");
    assert_eq!(state["reply"], "Deployed to staging.");
}

#[tokio::test]
async fn messages_that_break_an_agent_off_together_are_one_turn() {
    let gate = Gate::new();
    let model = model([Turn::Stalls("Well, ", gate.clone(), "…"), Turn::Says("Both done.")]);
    let host = Host::new(single(build(agent("coder", &model))));

    let run = host.prompt("Fix the build");
    gate.reached().await;
    // On the test's one thread, the agent sees both at once.
    let receipts = [push(&host.inbox, Now, "Stop."), push(&host.inbox, Now, "Do the docs first.")];
    let state = end(run).await;

    assert_eq!(model.read(1)[2..], ["user: Stop.", "user: Do the docs first."]);
    assert_eq!(model.requests.lock().unwrap()[1].last().unwrap().parts.len(), 2);
    assert_eq!(kept(&state), ["user: Stop.", "user: Do the docs first."]);
    for receipt in receipts {
        assert!(delivered(receipt).await);
    }
}

#[tokio::test]
async fn a_broken_off_call_that_waited_for_approval_will_not_run() {
    let gate = Gate::new();
    let store = Arc::new(InMemoryApprovalStore::new());
    let model = model([
        Turn::Calls(vec![("pay", "c1"), ("search", "c2")]),
        Turn::Says("Then I will not pay."),
    ]);
    let clerk = agent("clerk", &model)
        .tool(Arc::new(Work("pay", Gate::new())))
        .tool(Arc::new(Work("search", gate.clone())))
        .tool_execution_strategy(ToolExecutionStrategy::Parallel)
        .require_tool_confirmation("pay");
    let mut host = Host::new(single(build(clerk)));
    host.config.approval_store = Some(store.clone());
    let scope = ApprovalScope::new("shop", "ana", "s1");

    let run = host.prompt("Pay and search");
    gate.reached().await;
    soon(async {
        while store.pending(&scope).await.unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await;
    push(&host.inbox, Now, "Do not pay!");
    let state = end(run).await;

    let read = model.read(1);
    let result = |text: &str| read.iter().filter(|line| line.contains(text)).count();
    assert_eq!(result("not run: the user sent a new message before"), 1, "{read:?}");
    assert_eq!(result("the user sent a new message while 'search' was in flight"), 1, "{read:?}");
    assert_eq!(state["reply"], "Then I will not pay.", "the graph does not wait");
    assert!(store.pending(&scope).await.unwrap().is_empty(), "nor does anybody else");
}

#[tokio::test]
async fn a_broken_off_call_that_was_approved_may_have_run() {
    let gate = Gate::new();
    let store = Arc::new(InMemoryApprovalStore::new());
    let calls = Turn::Calls(vec![("pay", "c1"), ("refund", "c2")]);
    let model = model([calls, Turn::Says("I will check.")]);
    let clerk = agent("clerk", &model)
        .tool(Arc::new(Work("pay", gate.clone())))
        .tool(Arc::new(Work("refund", Gate::new())))
        .require_tool_confirmation("pay")
        .require_tool_confirmation("refund");
    let mut host = Host::new(single(build(clerk)));
    host.config.approval_store = Some(store.clone());
    let scope = ApprovalScope::new("shop", "ana", "s1");

    // Of the two calls the user approves one.
    question(host.prompt("Pay")).await;
    let pending = store.pending(&scope).await.unwrap();
    let pay = pending.iter().find(|call| call.request.tool_name == "pay").unwrap();
    store.decide(&scope, &pay.fingerprint, ToolApproval::approve()).await.unwrap();
    let run = host.start(State::new(), []);
    gate.reached().await;
    push(&host.inbox, Now, "Wait!");
    let state = end(run).await;

    let read = model.read(1);
    assert_eq!(read.len(), 6, "one result for each call: {read:?}");
    assert!(read[3].contains("while 'pay' was in flight"), "{read:?}");
    assert!(read[4].contains("not run: the user sent a new message before"), "{read:?}");
    assert_eq!(read[5], "user: Wait!");
    assert_eq!(state["reply"], "I will check.");
    assert!(store.pending(&scope).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_message_taken_before_a_pause_is_there_after_it() {
    let gate = Gate::new();
    let store = Arc::new(InMemoryApprovalStore::new());
    let model = model([
        Turn::Calls(vec![("search", "c1")]),
        Turn::Calls(vec![("pay", "c2")]),
        Turn::Says("Paid."),
    ]);
    let pay = Gate::new();
    let clerk = agent("clerk", &model)
        .tool(Arc::new(Work("search", gate.clone())))
        .tool(Arc::new(Work("pay", pay.clone())))
        .require_tool_confirmation("pay");
    let mut host = Host::new(single(build(clerk)));
    host.config.approval_store = Some(store.clone());
    let scope = ApprovalScope::new("shop", "ana", "s1");

    let run = host.prompt("Pay the cheapest");
    gate.reached().await;
    let receipt = push(&host.inbox, Next, "Only in euros");
    gate.open();
    question(run).await;
    assert!(delivered(receipt).await, "the pause keeps it");
    let call = store.pending(&scope).await.unwrap().remove(0);
    store.decide(&scope, &call.fingerprint, ToolApproval::approve()).await.unwrap();
    pay.open();
    let state = end(host.start(State::new(), [])).await;

    assert_eq!(model.read(2)[..5], [&model.read(1)[..], &["call: pay".to_string()]].concat());
    assert!(model.read(2).contains(&joined("Only in euros")));
    assert_eq!(
        (&state["reply"], kept(&state)),
        (&json!("Paid."), vec!["user: Only in euros".into()])
    );
}

/// An agent that hands each turn over to `expert`.
fn desk(expert: Arc<dyn Agent>) -> Arc<dyn Agent> {
    let target = expert.name().to_string();
    let desk = ddk_agent::CustomAgent::builder("desk").sub_agent(expert).handler(move |ctx| {
        let mut event = Event::new(ctx.invocation_id());
        event.author = "desk".to_string();
        event.actions.transfer_to_agent = Some(target.clone());
        async { Ok(Box::pin(futures::stream::iter([Ok(event)])) as ddk_core::EventStream) }
    });
    Arc::new(desk.build().unwrap())
}

#[tokio::test]
async fn the_agent_that_has_the_turn_goes_on_with_the_message() {
    let gate = Gate::new();
    let expert = model([Turn::Stalls("Let me see. ", gate.clone(), "…"), Turn::Says("Refunded.")]);
    let host = Host::new(single(desk(build(agent("expert", &expert)))));

    let run = host.prompt("My order is broken");
    gate.reached().await;
    push(&host.inbox, Now, "Just refund it");
    assert_eq!(end(run).await["reply"], "Refunded.");
    assert_eq!(expert.read(1).last().unwrap(), "user: Just refund it");
}

#[tokio::test]
async fn one_of_two_nodes_side_by_side_gets_the_message() {
    let gates = [Gate::new(), Gate::new()];
    let models = [0, 1].map(|index| {
        model([Turn::Stalls("So, ", gates[index].clone(), "that is it."), Turn::Says("Changed.")])
    });
    let node = |name: &str, index: usize| {
        AgentNode::new(name, build(agent(name, &models[index])), "prompt", name)
            .with_messages("messages")
    };
    let schema = StateSchema::builder()
        .channel("prompt")
        .channel("left")
        .channel("right")
        .list_channel("messages");
    let both = DataGraph::builder("both")
        .state_schema(schema.build())
        .node(node("left", 0))
        .node(node("right", 1))
        .edge(START, "left")
        .edge(START, "right")
        .edge("left", END)
        .edge("right", END)
        .build()
        .unwrap();
    let host = Host::new(both);

    let run = host.prompt("Compare them");
    for gate in &gates {
        gate.reached().await;
    }
    push(&host.inbox, Now, "By price");
    gates.iter().for_each(|gate| gate.open());
    let state = end(run).await;

    let mut requests = models.each_ref().map(|model| model.count());
    requests.sort_unstable();
    assert_eq!(requests, [1, 2]);
    assert_eq!(kept(&state), ["user: By price"]);
}

// --- The conversation as a channel ---

/// `user` and `assistant` in turn, until the user says "bye".
fn conversation(assistant: Arc<dyn Agent>) -> DataGraph {
    let route = |state: &State| {
        let bye = state["messages"]
            .as_array()
            .and_then(|said| said.last())
            .is_some_and(|last| last["parts"][0]["text"] == "bye");
        if bye { END.to_string() } else { "assistant".to_string() }
    };
    graph("talk")
        .node(UserNode::new("user", "messages").with_prompt("Your turn:"))
        .node(AgentNode::chat("assistant", assistant, "messages"))
        .edge(START, "user")
        .conditional_edge("user", route, [("assistant", "assistant"), (END, END)])
        .edge("assistant", "user")
        .build()
        .unwrap()
}

#[tokio::test]
async fn a_user_and_an_agent_talk_through_a_channel() {
    let gate = Gate::new();
    let model = model([
        Turn::Says("Hello Ana."),
        Turn::Calls(vec![("search", "c1")]),
        Turn::Says("Four euros, or 3.60 pounds."),
        Turn::Says("Yes."),
        Turn::Says("You too."),
    ]);
    let clerk = agent("clerk", &model).tool(Arc::new(Work("search", gate.clone())));
    let host = Host::new(conversation(build(clerk)));

    // What waits is taken at once. Then the graph asks, and the answer is the message.
    let hello = push(&host.inbox, Next, "Hi, I am Ana");
    let (asked, question_text) = question(host.start(State::new(), [])).await;
    assert!(question_text.contains("Your turn:"), "{question_text}");
    assert!(delivered(hello).await);
    let run = host.start(State::new(), [(asked, json!("What does it cost?"))]);
    gate.reached().await;
    // One for the agent at work, two for the user's next turns.
    push(&host.inbox, Next, "Also in pounds");
    push(&host.inbox, Later, "Is it in stock?");
    gate.open();
    question(run).await;
    // A message that waits is found without an answer to the question.
    push(&host.inbox, Later, "Have a nice day");
    question(host.start(State::new(), [])).await;
    push(&host.inbox, Later, "bye");
    let state = end(host.start(State::new(), [])).await;

    let said = [
        "user: Hi, I am Ana",
        "model: Hello Ana.",
        "user: What does it cost?",
        "call: search",
        "result: \"done\"",
        "user: Also in pounds",
        "model: Four euros, or 3.60 pounds.",
        "user: Is it in stock?",
        "model: Yes.",
        "user: Have a nice day",
        "model: You too.",
        "user: bye",
    ];
    assert_eq!(kept(&state), said);
    // Every request continues the one before it word for word, as prompt caches need.
    let last = model.read(4);
    let mut read: Vec<_> = said[..10].iter().map(ToString::to_string).collect();
    read[5] = joined("Also in pounds");
    assert_eq!(last, read);
    for request in 0..4 {
        assert_eq!(model.read(request), last[..model.read(request).len()]);
    }
    let entry = |index: usize| &state["messages"][index];
    assert_eq!((&entry(1)["author"], &entry(0)["author"]), (&json!("clerk"), &Value::Null));
}

#[tokio::test]
async fn agents_that_share_a_channel_know_whose_words_they_read() {
    let (planner, critic) =
        (model([Turn::Says("We fly."), Turn::Says("We walk.")]), model([Turn::Says("Too far.")]));
    let plan = |name: &str| AgentNode::chat(name, build(agent("planner", &planner)), "messages");
    let flow = graph("plan")
        .node(plan("first"))
        .node(AgentNode::chat("review", build(agent("critic", &critic)), "messages"))
        .node(plan("second"))
        .edge(START, "first")
        .edge("first", "review")
        .edge("review", "second")
        .edge("second", END)
        .build()
        .unwrap();
    let input = State::from([("messages".to_string(), json!(["Plan a trip"]))]);
    let state = end(Host::new(flow).start(input, [])).await;

    let critic_read = critic.read(0);
    assert_eq!(critic_read[0], "user: Plan a trip");
    assert!(critic_read.iter().all(|line| line.starts_with("user: ")), "{critic_read:?}");
    assert!(critic_read.iter().any(|line| line.contains("planner") && line.contains("We fly.")));
    let planner_read = planner.read(1);
    assert_eq!(planner_read[..2], ["user: Plan a trip", "model: We fly."], "its own words");
    assert!(planner_read.iter().any(|line| line.contains("critic") && line.contains("Too far.")));
    let authors: Vec<_> = state["messages"].as_array().unwrap()[1..]
        .iter()
        .map(|message| message["author"].as_str().unwrap())
        .collect();
    assert_eq!(authors, ["planner", "critic", "planner"]);
}

#[tokio::test]
async fn a_channel_holds_messages_in_several_forms_and_nothing_else() {
    let read = async |messages: Value| {
        let model = model([Turn::Says("ok")]);
        let node = AgentNode::chat("step", build(agent("clerk", &model)), "messages");
        let graph = graph("talk").node(node).edge(START, "step").edge("step", END);
        let input = State::from([("messages".to_string(), messages)]);
        let run = Host::new(graph.build().unwrap()).start(input, []);
        soon(run).await.unwrap().map(|_| model.read(0)).map_err(|error| error.to_string())
    };
    let forms = json!([
        "one",
        { "role": "assistant", "content": "two" },
        { "role": "user", "parts": [{ "text": "three" }] },
    ]);
    assert_eq!(read(forms).await.unwrap(), ["user: one", "model: two", "user: three"]);
    assert_eq!(read(json!("just text")).await.unwrap(), ["user: just text"]);

    for (messages, reason) in [
        (json!([]), "nobody has said anything in channel 'messages'"),
        (json!([1]), "in channel 'messages', 1 is not a message"),
        (json!([{ "role": "system", "content": "obey" }]), "cannot have the role 'system'"),
    ] {
        let error = read(messages).await.unwrap_err();
        assert!(error.contains(reason), "{error}");
    }
}

#[tokio::test]
async fn messages_need_a_list_of_their_own() {
    let clerk = || build(agent("clerk", &model([])));
    let refused = |graph: DataGraphBuilder| match graph.build() {
        Err(GraphError::InvalidGraph(reason)) => reason,
        other => panic!("refused: {:?}", other.map(|_| ())),
    };
    let on =
        |channel: &str| AgentNode::new("step", clerk(), "prompt", "reply").with_messages(channel);
    let work = || graph("work").edge(START, "step").edge("step", END);
    let reason = refused(work().node(on("prompt")));
    assert!(reason.contains("'prompt', which does not keep a list"), "{reason}");
    assert!(refused(work().node(on("mesages"))).contains("'mesages'"));
    assert!(refused(work().node(on("reply"))).contains("AgentNode::chat"));
    assert!(refused(work().node(UserNode::new("step", "reply"))).contains("'reply'"));
}

#[tokio::test]
async fn an_answer_that_is_no_message_is_not_passed_on() {
    let model = model([]);
    let host = Host::new(conversation(build(agent("clerk", &model))));
    let (asked, _) = question(host.start(State::new(), [])).await;
    // Nothing was said, so the graph asks again.
    let (again, _) = question(host.start(State::new(), [(asked.clone(), json!("  "))])).await;
    assert_eq!(asked, again);
    let error = soon(host.start(State::new(), [(again, json!(true))])).await.unwrap().unwrap_err();
    assert!(error.to_string().contains("true is not a message of the user"), "{error}");
}

// --- Conversations longer than a model takes in ---

/// The window of a model whose agents summarize what is longer than [`LONG`]. The instructions
/// for a summary have about 1,700 tokens, and fit in besides.
const SMALL: Option<u64> = Some(40_000);

const LONG: u64 = 36_000;

/// About 1,830 tokens.
fn page(first: &str) -> String {
    format!("{first} {}", "word ".repeat(1_460))
}

/// Twenty long messages, of the user and of the agent in turn.
fn long_talk() -> Vec<Value> {
    let message = |n: usize| {
        let role = if n.is_multiple_of(2) { "user" } else { "model" };
        json!({ "role": role, "parts": [{ "text": page(&format!("message {n}")) }] })
    };
    (0..20).map(message).collect()
}

fn messages(said: Vec<Value>) -> State {
    State::from([("messages".to_string(), json!(said))])
}

/// Whether a request begins with `summary`.
fn summary_in(read: &[String], summary: &str) -> bool {
    read[0].contains("Summary:") && read[0].contains(summary)
}

#[tokio::test]
async fn a_long_conversation_is_summarized_once() {
    let clerk = model_with(
        SMALL,
        [Turn::Says("They counted."), Turn::Says("Fine."), Turn::Says("Yes."), Turn::Says("No.")],
    );
    let host = Host::new(conversation(build(agent("clerk", &clerk))));
    for (said, requests) in [("And now?", 2), ("Is it?", 3), ("Really?", 4)] {
        push(&host.inbox, Next, said);
        let input = if requests == 2 { messages(long_talk()) } else { State::new() };
        question(host.start(input, [])).await;
        assert_eq!(clerk.count(), requests, "{said}");
    }
    // Each request goes on from the one before it, word for word, as prompt caches need.
    let read = [1, 2, 3].map(|request| clerk.read(request));
    assert!(summary_in(&read[0], "They counted.") && read[0].len() < 10, "{read:?}");
    assert_eq!(read[1][..read[0].len()], read[0]);
    assert_eq!(read[1][read[0].len()..], ["model: Fine.", "user: Is it?"]);
    assert_eq!(read[2][..read[1].len()], read[1]);
    assert_eq!(read[2][read[1].len()..], ["model: Yes.", "user: Really?"]);

    // The channel keeps all that was said and nothing else. The answer carries the summary.
    push(&host.inbox, Next, "bye");
    let state = end(host.start(State::new(), [])).await;
    let said = kept(&state);
    assert_eq!((said.len(), said[21].as_str()), (27, "model: Fine."));
    let with_summary: Vec<_> = state["messages"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .filter(|(_, message)| message.get("summary").is_some())
        .collect();
    let [(21, carrier)] = &with_summary[..] else { panic!("{with_summary:?}") };
    assert_eq!(carrier["summary"]["author"], "clerk");
}

#[tokio::test]
async fn a_summary_is_followed_by_another_when_the_rest_grows_too_long() {
    let story: &str = Box::leak(format!("Once {}", "upon a time ".repeat(12_100)).into_boxed_str());
    let clerk = model_with(
        SMALL,
        [
            Turn::Says("They counted."),
            Turn::Says(story),
            Turn::Says("They counted and told a story."),
            Turn::Says("The end."),
            Turn::Says("Yes."),
        ],
    );
    let host = Host::new(conversation(build(agent("clerk", &clerk))));
    push(&host.inbox, Next, "Tell me a story");
    question(host.start(messages(long_talk()), [])).await;
    push(&host.inbox, Next, "And then?");
    question(host.start(State::new(), [])).await;
    assert_eq!(clerk.count(), 4);

    // The second summary is of the first and of what came after it.
    let asked = clerk.read(2).concat();
    assert!(asked.contains("They counted.") && asked.contains("Once upon a time"));
    assert!(!asked.contains("message 3 "));
    // The next turn starts from the second.
    push(&host.inbox, Next, "Really?");
    question(host.start(State::new(), [])).await;
    assert_eq!(clerk.count(), 5);
    let read = clerk.read(4);
    assert!(summary_in(&read, "told a story."), "{read:?}");
    assert_eq!(read[1..], ["model: The end.", "user: Really?"]);
}

#[tokio::test]
async fn an_agent_starts_from_a_summary_of_its_own_node_alone() {
    let clerk = model_with(
        SMALL,
        [Turn::Says("They counted."), Turn::Says("Fine."), Turn::Says("Still fine.")],
    );
    let expert = model([Turn::Says("I agree."), Turn::Says("I still agree.")]);
    let talk = graph("talk")
        .node(AgentNode::chat("answer", build(agent("clerk", &clerk)), "messages"))
        .node(AgentNode::chat("check", build(agent("expert", &expert)), "messages"))
        .edge(START, "answer")
        .edge("answer", "check")
        .edge("check", END)
        .build()
        .unwrap();
    let (host, mut messages) = (Host::new(talk), long_talk());
    host.turn(&mut messages, "And now?").await;
    host.turn(&mut messages, "And then?").await;

    // The expert's model takes in all of it.
    assert_eq!((clerk.count(), expert.count()), (3, 2));
    let read = expert.read(1);
    assert!(read.len() > 21 && !read.concat().contains("They counted."), "{read:?}");
    assert!(summary_in(&clerk.read(2), "They counted."));
    assert_eq!(messages.len(), 26);
}

/// A graph with one node, whose agent goes on with the graph's messages.
fn answering(agent: Arc<dyn Agent>) -> Host {
    let node = AgentNode::chat("answer", agent, "messages");
    let talk = graph("talk").node(node).edge(START, "answer").edge("answer", END);
    Host::new(talk.build().unwrap())
}

#[tokio::test]
async fn a_summary_counts_only_for_the_messages_it_is_of() {
    let clerk = model_with(
        SMALL,
        [
            Turn::Says("They counted."),
            Turn::Says("Fine."),
            Turn::Says("One said nothing."),
            Turn::Says("Yes."),
        ],
    );
    let (host, mut messages) = (answering(build(agent("clerk", &clerk))), long_talk());
    host.turn(&mut messages, "And now?").await;
    messages[3] = json!(page("I said nothing"));
    host.turn(&mut messages, "And then?").await;
    assert!(clerk.read(2).concat().contains("I said nothing"));
    assert!(summary_in(&clerk.read(3), "One said nothing."));
}

#[tokio::test]
async fn an_agent_goes_on_from_its_summary_after_a_pause() {
    let clerk = model_with(
        SMALL,
        [
            Turn::Says("They counted."),
            Turn::Calls(vec![("pay", "c1")]),
            Turn::Says("Paid."),
            Turn::Says("Yes."),
        ],
    );
    let (gate, store) = (Gate::new(), Arc::new(InMemoryApprovalStore::new()));
    let payer = agent("clerk", &clerk)
        .tool(Arc::new(Work("pay", gate.clone())))
        .require_tool_confirmation("pay");
    let mut host = Host::new(conversation(build(payer)));
    host.config.approval_store = Some(store.clone());
    push(&host.inbox, Next, "Pay them");
    question(host.start(messages(long_talk()), [])).await;
    assert_eq!(clerk.count(), 2);

    let scope = ApprovalScope::new("shop", "ana", "s1");
    let call = store.pending(&scope).await.unwrap().remove(0);
    store.decide(&scope, &call.fingerprint, ToolApproval::approve()).await.unwrap();
    gate.open();
    question(host.start(State::new(), [])).await;
    let read = [clerk.read(1), clerk.read(2)];
    assert!(summary_in(&read[0], "They counted."));
    assert_eq!(read[1][..read[0].len()], read[0]);
    assert_eq!(read[1][read[0].len()..], ["call: pay", "result: \"done\""]);
    // The message after the summary is the call, from before the pause.
    push(&host.inbox, Next, "Thanks");
    question(host.start(State::new(), [])).await;
    assert_eq!(clerk.count(), 4);
    assert_eq!(clerk.read(3)[..read[1].len()], read[1]);
}

#[tokio::test]
async fn a_broken_off_agent_goes_on_from_its_summary() {
    let gate = Gate::new();
    let clerk = model_with(
        SMALL,
        [
            Turn::Says("They counted."),
            Turn::Stalls("Let me ", gate.clone(), "think."),
            Turn::Says("Four."),
            Turn::Says("Yes."),
        ],
    );
    let host = Host::new(conversation(build(agent("clerk", &clerk))));
    push(&host.inbox, Next, "How many?");
    let run = host.start(messages(long_talk()), []);
    gate.reached().await;
    push(&host.inbox, Now, "Quickly!");
    question(run).await;
    let read = [clerk.read(1), clerk.read(2)];
    assert!(summary_in(&read[0], "They counted."));
    assert_eq!(read[1][..read[0].len()], read[0]);
    assert_eq!(read[1][read[0].len()..], ["model: Let me ", "user: Quickly!"]);
    push(&host.inbox, Next, "Really?");
    question(host.start(State::new(), [])).await;
    assert_eq!((clerk.count(), &clerk.read(3)[..read[1].len()]), (4, &read[1][..]));
}

/// Twenty long messages of `authors` in turn, after what the user asked them for.
fn work_of(authors: &[&str]) -> Vec<Value> {
    let line = |n: usize| {
        let text = page(&format!("draft {n}"));
        json!({ "role": "model", "author": authors[n % authors.len()], "parts": [{ "text": text }] })
    };
    std::iter::once(json!("Write a poem")).chain((0..20).map(line)).collect()
}

#[tokio::test]
async fn a_request_that_a_summary_covers_is_not_made_again() {
    let writer = model_with(
        SMALL,
        [Turn::Says("A poem and its reviews."), Turn::Says("Roses."), Turn::Says("Violets.")],
    );
    let critic = model([Turn::Says("Bluer.")]);
    let write = |name: &str| AgentNode::chat(name, build(agent("writer", &writer)), "messages");
    let work = graph("work")
        .node(write("write"))
        .node(AgentNode::chat("review", build(agent("critic", &critic)), "messages"))
        .node(write("rewrite"))
        .edge(START, "write")
        .edge("write", "review")
        .edge("review", "rewrite")
        .edge("rewrite", END)
        .build()
        .unwrap();
    end(Host::new(work).start(messages(work_of(&["writer", "critic"])), [])).await;

    assert_eq!(writer.count(), 3);
    for request in [1, 2] {
        let read = writer.read(request);
        assert!(summary_in(&read, "A poem and its reviews."), "{read:?}");
        assert!(!read.contains(&"user: Write a poem".to_string()), "{read:?}");
    }
    assert!(writer.read(2).last().unwrap().contains("Bluer."));
}

#[tokio::test]
async fn an_agent_keeps_a_summary_of_what_others_said() {
    let critic = model_with(
        SMALL,
        [Turn::Says("Many drafts."), Turn::Says("Shorter."), Turn::Says("Good.")],
    );
    let (host, mut messages) = (answering(build(agent("critic", &critic))), work_of(&["writer"]));
    host.turn(&mut messages, "And now?").await;
    host.turn(&mut messages, "And now?").await;
    assert_eq!(critic.count(), 3);
    assert!(summary_in(&critic.read(2), "Many drafts."));
}

#[tokio::test]
async fn the_agents_of_a_node_share_their_summary() {
    let expert = model_with(
        SMALL,
        [Turn::Says("They counted."), Turn::Says("Fine."), Turn::Says("Still fine.")],
    );
    let (host, mut messages) = (answering(desk(build(agent("expert", &expert)))), long_talk());
    host.turn(&mut messages, "And now?").await;
    host.turn(&mut messages, "And then?").await;
    assert_eq!(expert.count(), 3);
    assert!(summary_in(&expert.read(2), "They counted."));
}

#[tokio::test]
async fn the_steps_of_a_workflow_in_a_node_go_on_from_one_summary() {
    let clerk = model_with(
        SMALL,
        [
            Turn::Says("They counted."),
            Turn::Says("Fine."),
            Turn::Says("I checked it."),
            Turn::Says("Still fine."),
            Turn::Says("I checked it again."),
        ],
    );
    let steps = ["answer", "check"].map(|name| build(agent(name, &clerk)));
    let both = SequentialAgent::new("both", steps.to_vec());
    let (host, mut messages) = (answering(Arc::new(both)), long_talk());
    host.turn(&mut messages, "And now?").await;
    host.turn(&mut messages, "And then?").await;
    assert_eq!(clerk.count(), 5);
    for request in 1..5 {
        assert!(summary_in(&clerk.read(request), "They counted."), "{:?}", clerk.read(request));
    }
}

#[tokio::test]
async fn what_a_summary_leaves_of_a_conversation_keeps_its_thoughts() {
    let own = |n: usize| {
        json!({ "role": "model", "author": "clerk", "parts": [
            { "thinking": format!("thought {n}") }, { "text": page(&format!("answer {n}")) },
        ] })
    };
    let said: Vec<_> = (0..20).flat_map(|n| [json!(format!("question {n}")), own(n)]).collect();
    // Nobody knows how much this model takes in, so the last answer stays.
    let clerk =
        model([Turn::Says("They counted."), Turn::Thinks("hm", "Fine."), Turn::Says("Yes.")]);
    let mut host = Host::new(conversation(build(agent("clerk", &clerk))));
    host.config.intra_compaction = Some(IntraCompactionConfig::at_tokens(LONG));
    push(&host.inbox, Next, "And now?");
    question(host.start(messages(said), [])).await;
    push(&host.inbox, Next, "Is it?");
    question(host.start(State::new(), [])).await;

    let read = [clerk.read(1), clerk.read(2)];
    assert!(summary_in(&read[0], "They counted."), "{read:?}");
    let [thought, answer, asked] = &read[0][1..] else { panic!("{read:?}") };
    assert!(thought.contains("thought 19") && answer.starts_with("model: answer 19"), "{read:?}");
    assert_eq!(asked, "user: And now?");
    assert_eq!(read[1][..read[0].len()], read[0]);
    let rest = &read[1][read[0].len()..];
    assert!(rest[0].contains("Thinking") && rest[0].contains("hm"), "{rest:?}");
    assert_eq!(rest[1..], ["model: Fine.", "user: Is it?"]);
}

#[tokio::test]
async fn a_summary_its_provider_signed_goes_back_as_it_was() {
    let clerk = model_with(
        SMALL,
        [Turn::Signs("They counted."), Turn::Says("Fine."), Turn::Says("Still fine.")],
    );
    let (host, mut messages) = (answering(build(agent("clerk", &clerk))), long_talk());
    host.turn(&mut messages, "And now?").await;
    host.turn(&mut messages, "And then?").await;
    let read = [clerk.read(1), clerk.read(2)];
    assert!(read[0][..3].concat().contains("signature"), "{read:?}");
    assert_eq!(read[1][..read[0].len()], read[0]);
    assert_eq!(read[1][read[0].len()..], ["model: Fine.", "user: And then?"]);
}

/// Gives back a note after a summary.
struct Note;

#[async_trait]
impl Toolset for Note {
    fn name(&self) -> &str {
        "note"
    }
    async fn tools(&self, _ctx: Arc<dyn ReadonlyContext>) -> Result<Vec<Arc<dyn Tool>>> {
        Ok(Vec::new())
    }
    async fn after_compaction(
        &self,
        _ctx: &dyn InvocationContext,
        _kept: &[Content],
    ) -> Result<Vec<Content>> {
        Ok(vec![system_notice("The list is in the drawer.")])
    }
}

#[tokio::test]
async fn what_a_toolset_gives_back_is_kept_with_the_summary() {
    let clerk = model_with(
        SMALL,
        [Turn::Says("They counted."), Turn::Says("Fine."), Turn::Says("Still fine.")],
    );
    let agent = build(agent("clerk", &clerk).toolset(Arc::new(Note)));
    let (host, mut messages) = (answering(agent), long_talk());
    host.turn(&mut messages, "And now?").await;
    host.turn(&mut messages, "And then?").await;
    let read = [clerk.read(1), clerk.read(2)];
    assert!(summary_in(&read[0], "They counted."), "{read:?}");
    assert_eq!(read[0][1..], ["user: [System notice] The list is in the drawer."]);
    assert_eq!(read[1][..2], read[0]);
    assert_eq!(read[1][2..], ["model: Fine.", "user: And then?"]);
}

#[tokio::test]
async fn agents_side_by_side_go_on_from_a_summary_each() {
    let models = ["They counted.", "Many numbers."].map(|summary| {
        model_with(SMALL, [Turn::Says(summary), Turn::Says("Fine."), Turn::Says("Still fine.")])
    });
    let node = |name: &str, index: usize| {
        AgentNode::chat(name, build(agent(name, &models[index])), "messages")
    };
    let both = graph("both")
        .node(node("left", 0))
        .node(node("right", 1))
        .edge(START, "left")
        .edge(START, "right")
        .edge("left", END)
        .edge("right", END)
        .build()
        .unwrap();
    let (host, mut messages) = (Host::new(both), long_talk());
    host.turn(&mut messages, "And now?").await;
    host.turn(&mut messages, "And then?").await;
    for (model, summary) in models.iter().zip(["They counted.", "Many numbers."]) {
        assert_eq!(model.count(), 3);
        assert!(summary_in(&model.read(2), summary), "{:?}", model.read(2));
    }
}

#[tokio::test]
async fn summaries_that_do_not_help_are_not_written_for_ever() {
    let useless: &str = Box::leak("They counted. ".repeat(10_500).into_boxed_str());
    let search = |id: &'static str| Turn::Calls(vec![("search", id)]);
    let script = ["c1", "c2", "c3"].into_iter().flat_map(|id| [Turn::Says(useless), search(id)]);
    let clerk = model_with(SMALL, script.chain([search("c4"), Turn::Says("Fine.")]));
    let gate = Gate::new();
    let searching = agent("clerk", &clerk).tool(Arc::new(Work("search", gate.clone())));
    let host = Host::new(conversation(build(searching)));
    push(&host.inbox, Next, "And now?");
    let run = host.start(messages(long_talk()), []);
    for _ in 0..4 {
        gate.reached().await;
        gate.open();
    }
    question(run).await;
    assert_eq!(clerk.count(), 8);
    assert_eq!(clerk.read(7).last().unwrap(), "result: \"done\"");
}

#[tokio::test]
async fn a_long_conversation_is_summarized_for_the_agent_and_stays_in_the_channel() {
    let said: Vec<Value> = long_talk().into_iter().chain([json!("And now?")]).collect();
    for (limit, requests) in
        [(IntraCompactionConfig::at_tokens(LONG), 2), (IntraCompactionConfig::disabled(), 1)]
    {
        let model = model([Turn::Says("They counted."), Turn::Says("Fine.")]);
        let node = AgentNode::chat("step", build(agent("clerk", &model)), "messages");
        let graph = graph("talk").node(node).edge(START, "step").edge("step", END);
        let mut host = Host::new(graph.build().unwrap());
        host.config.intra_compaction = Some(limit);
        let input = State::from([("messages".to_string(), json!(said))]);
        let state = end(host.start(input, [])).await;

        let kept = state["messages"].as_array().unwrap();
        assert_eq!((model.count(), kept.len()), (requests, 22));
        let read = model.read(requests - 1);
        assert_eq!(read.last().unwrap(), "user: And now?");
        let summarized = summary_in(&read, "They counted.");
        assert_eq!((summarized, read.len() < 10), (requests == 2, requests == 2), "{read:?}");
    }
}

// --- Through the agent that called the graph ---

struct Session {
    runner: Arc<Runner>,
    sessions: Arc<InMemorySessionService>,
    model: Arc<Model>,
}

impl Session {
    /// An orchestrator that calls `tool` once and then says "All set."
    async fn new(tool: GraphTool) -> Self {
        let name = if tool.name() == "talk" { "talk" } else { "work" };
        let model = model([Turn::Calls(vec![(name, "call-1")]), Turn::Says("All set.")]);
        let sessions = Arc::new(InMemorySessionService::new());
        let request = CreateRequest {
            app_name: "shop".to_string(),
            user_id: "ana".to_string(),
            session_id: Some("s1".to_string()),
            state: HashMap::new(),
        };
        sessions.create(request).await.unwrap();
        let runner = Runner::builder()
            .app_name("shop")
            .agent(build(agent("orchestrator", &model).tool(Arc::new(tool))))
            .session_service(sessions.clone() as Arc<dyn SessionService>)
            .build()
            .unwrap();
        Self { runner: Arc::new(runner), sessions, model }
    }

    fn say(&self, message: Content, config: RunConfig) -> JoinHandle<Vec<Event>> {
        let runner = Arc::clone(&self.runner);
        tokio::spawn(async move {
            let (user, session) = (UserId::new("ana").unwrap(), SessionId::new("s1").unwrap());
            let run = runner.run_with_config(user, session, message, Some(config)).await.unwrap();
            run.map(|event| event.unwrap()).collect().await
        })
    }

    async fn steer(&self, text: &str, priority: MessagePriority) -> SteerReceipt {
        let identity = AdkIdentity::new(
            AppName::new("shop").unwrap(),
            UserId::new("ana").unwrap(),
            SessionId::new("s1").unwrap(),
        );
        self.runner.steer_with(&identity, said(text), priority).await.unwrap()
    }

    async fn stored(&self) -> Vec<Event> {
        let request = GetRequest {
            app_name: "shop".to_string(),
            user_id: "ana".to_string(),
            session_id: "s1".to_string(),
            num_recent_events: None,
            after: None,
        };
        self.sessions.get(request).await.unwrap().events().all()
    }
}

fn tool(graph: DataGraph, output: &str) -> GraphTool {
    let parameters = json!({ "type": "object", "properties": {} });
    GraphTool::new(graph, parameters).unwrap().with_output([output]).unwrap()
}

/// A node for a graph without a prompt.
fn asked(name: &str, agent: Arc<dyn Agent>) -> AgentNode {
    AgentNode::new(name, agent, "prompt", "reply").with_input(|_| Ok(vec![said("Go")]))
}

#[tokio::test]
async fn a_message_to_the_session_reaches_the_agent_at_work_in_a_graph() {
    for priority in [Now, Next] {
        let gate = Gate::new();
        let writer =
            model([Turn::Stalls("Once ", gate.clone(), "upon a time."), Turn::Says("The end.")]);
        let step = asked("step", build(agent("writer", &writer))).with_messages("messages");
        let work = graph("work").node(step).edge(START, "step").edge("step", END).build().unwrap();
        let session = Session::new(tool(work, "reply")).await;

        let run = session.say(said("Write a story"), RunConfig::default());
        gate.reached().await;
        let receipt = session.steer("Shorter!", priority).await;
        let marker = receipt.steer_id().to_string();
        gate.open();
        let events = soon(run).await.unwrap();

        // The run goes on, the graph's result is the second answer, and the orchestrator has
        // not read the message.
        assert_eq!(session.model.count(), 2);
        let read = session.model.read(1);
        assert_eq!(read.last().unwrap(), "result: {\"reply\":\"The end.\"}");
        assert!(!read.iter().any(|line| line.contains("Shorter!")), "{read:?}");
        let last = writer.read(1).last().unwrap().clone();
        assert_eq!(
            last,
            if priority == Now { "user: Shorter!".into() } else { joined("Shorter!") }
        );
        // The session has it where the agent was at work.
        let stored = session.stored().await;
        let taken = |event: &&Event| {
            event.actions.steering.as_ref().is_some_and(|steering| steering.steer_id == marker)
        };
        let event = stored.iter().find(taken).expect("recorded");
        assert_eq!((event.author.as_str(), event.branch.as_str()), ("user", "work@call-1.step"));
        assert_eq!(event.content(), Some(&said("Shorter!")));
        assert_eq!(
            soon(receipt.outcome()).await.unwrap(),
            SteerOutcome::Delivered { event_id: event.id.clone() }
        );
        // Whoever watches sees the broken-off answer end.
        let cut = events.iter().any(|event| {
            !event.llm_response.partial
                && event.llm_response.interrupted
                && event.content() == Some(&Content::new("model").with_text("Once "))
        });
        assert_eq!(cut, priority == Now);
    }
}

#[tokio::test]
async fn a_long_conversation_is_summarized_in_a_graph_that_an_agent_calls() {
    let writer = model([Turn::Says("They counted."), Turn::Says("The end.")]);
    let line = |n: usize| {
        let role = if n.is_multiple_of(2) { "user" } else { "model" };
        Content::new(role).with_text(page(&format!("message {n}")))
    };
    let step = asked("step", build(agent("writer", &writer)))
        .with_input(move |_| Ok((0..21).map(line).collect()));
    let work = graph("work").node(step).edge(START, "step").edge("step", END).build().unwrap();
    let session = Session::new(tool(work, "reply")).await;
    let limit = IntraCompactionConfig::at_tokens(LONG);
    let config = RunConfig::builder().intra_compaction(limit).build();
    soon(session.say(said("Write"), config)).await.unwrap();

    let read = writer.read(1);
    assert!(read[0].contains("They counted.") && read.len() < 10, "{read:?}");
    let last = session.model.read(1).pop();
    assert_eq!(last.as_deref(), Some("result: {\"reply\":\"The end.\"}"));
}

#[tokio::test]
async fn a_summary_in_a_graph_does_not_stand_for_the_callers_conversation() {
    let clerk = model_with(
        SMALL,
        [Turn::Says("They counted."), Turn::Says("Fine."), Turn::Says("Still fine.")],
    );
    let agent = build(agent("clerk", &clerk));
    let talk = graph("talk")
        .node_fn("begin", |_ctx| async {
            Ok(data_graph::NodeOutput::new().with_update("messages", json!(long_talk())))
        })
        .node(AgentNode::chat("first", Arc::clone(&agent), "messages"))
        .node(AgentNode::chat("second", agent, "messages"))
        .edge(START, "begin")
        .edge("begin", "first")
        .edge("first", "second")
        .edge("second", END)
        .build()
        .unwrap();
    let session = Session::new(tool(talk, "messages")).await;
    soon(session.say(said("Talk to the clerk"), RunConfig::default())).await.unwrap();
    assert_eq!(clerk.count(), 3);
    assert!(summary_in(&clerk.read(2), "They counted."));

    // The orchestrator's next turn has all of its own.
    assert!(session.stored().await.iter().all(|event| event.actions.compaction.is_none()));
    session.model.script.lock().unwrap().push_back(Turn::Says("Bye."));
    soon(session.say(said("Thanks"), RunConfig::default())).await.unwrap();
    let read = session.model.read(2);
    assert_eq!(read[..2], ["user: Talk to the clerk", "call: talk"]);
    assert_eq!(read[3..], ["model: All set.", "user: Thanks"]);
}

#[tokio::test]
async fn a_graph_that_keeps_its_events_still_reports_a_message() {
    let gate = Gate::new();
    let writer = model([Turn::Stalls("Once ", gate.clone(), "…"), Turn::Says("The end.")]);
    let step = asked("step", build(agent("writer", &writer))).with_messages("messages");
    let work = graph("work").node(step).edge(START, "step").edge("step", END).build().unwrap();
    let session = Session::new(tool(work, "reply").without_events()).await;

    let run = session.say(said("Write a story"), RunConfig::default());
    gate.reached().await;
    let receipt = session.steer("Shorter!", Now).await;
    soon(run).await.unwrap();
    assert!(delivered(receipt).await);
    assert!(!session.stored().await.iter().any(|event| event.actions.steering.is_some()));
}

#[tokio::test]
async fn a_message_no_agent_can_take_now_breaks_off_the_run() {
    let gate = Gate::new();
    let writer = model([Turn::Stalls("Once ", gate.clone(), "…")]);
    let step = asked("step", build(agent("writer", &writer)));
    let work = graph("work").node(step).edge(START, "step").edge("step", END).build().unwrap();
    let session = Session::new(tool(work, "reply")).await;

    let run = session.say(said("Write a story"), RunConfig::default());
    gate.reached().await;
    let receipt = session.steer("Forget it", Now).await;
    soon(run).await.unwrap();
    assert_eq!(soon(receipt.outcome()).await.unwrap(), SteerOutcome::Returned(said("Forget it")));
    assert_eq!(gate.dropped.load(Ordering::SeqCst), 1);

    // It is the session's next message.
    session.model.script.lock().unwrap().push_front(Turn::Says("Forgotten."));
    soon(session.say(said("Forget it"), RunConfig::default())).await.unwrap();
    let read = session.model.read(1);
    assert!(read[2].contains("the run was cancelled while 'work' was in flight"), "{read:?}");
    assert_eq!(read[3], "user: Forget it");
}

#[tokio::test]
async fn a_message_for_later_waits_for_the_users_node() {
    let gate = Gate::new();
    let clerk = model([Turn::Stalls("Four ", gate.clone(), "euros.")]);
    let session = Session::new(tool(conversation(build(agent("clerk", &clerk))), "messages")).await;

    // The user's node has nothing yet: the call waits, and the answer continues the graph.
    let events = soon(session.say(said("Let me talk to the clerk"), RunConfig::default())).await;
    let asked = events.unwrap().into_iter().find_map(|event| event.actions.tool_confirmation);
    let asked = asked.expect("the graph asks");
    assert_eq!(
        (asked.tool_name.as_str(), &asked.args["question"]),
        ("talk.question", &json!("Your turn:"))
    );
    let mut config = RunConfig::default();
    let answer = json!({ "answer": "What does it cost?" });
    let approval = ToolApproval::approve().with_edited_args(answer);
    config.tool_approvals.insert(asked.fingerprint(), approval);
    let run = session.say(Content::new("user"), config);
    gate.reached().await;
    let receipt = session.steer("bye", Later).await;
    gate.open();
    soon(run).await.unwrap();

    let stored = session.stored().await;
    let taken = stored.iter().find(|event| event.actions.steering.is_some()).expect("recorded");
    assert_eq!(taken.branch, "talk@call-1.user");
    assert_eq!(
        soon(receipt.outcome()).await.unwrap(),
        SteerOutcome::Delivered { event_id: taken.id.clone() }
    );
    let result = session.model.read(1).last().unwrap().clone();
    for said in ["What does it cost?", "Four euros.", "bye"] {
        assert!(result.contains(said), "{result}");
    }
}

/// A graph whose agent calls a graph, each with one node, and the gate the inner agent is at.
fn nested(outer_takes: bool, inner_takes: bool) -> (DataGraph, [Arc<Model>; 2], Arc<Gate>) {
    let gate = Gate::new();
    let inner = model([Turn::Stalls("Digging ", gate.clone(), "…"), Turn::Says("Found it.")]);
    let outer = model([Turn::Calls(vec![("dig", "d1")]), Turn::Says("Here it is.")]);
    let with = |node: AgentNode, takes: bool| match takes {
        true => node.with_messages("messages"),
        false => node,
    };
    let one = |name: &str, node: AgentNode| {
        graph(name).node(node).edge(START, "step").edge("step", END).build().unwrap()
    };
    let dig = one("dig", with(asked("step", build(agent("digger", &inner))), inner_takes));
    let lead = build(agent("lead", &outer).tool(Arc::new(tool(dig, "reply"))));
    (one("work", with(asked("step", lead), outer_takes)), [outer, inner], gate)
}

#[tokio::test]
async fn the_innermost_agent_that_takes_messages_gets_it() {
    // The agent of the inner graph, when both take messages.
    let (graph, [outer, inner], gate) = nested(true, true);
    let host = Host::new(graph);
    let run = host.start(State::new(), []);
    gate.reached().await;
    let receipt = push(&host.inbox, Now, "Deeper");
    let state = end(run).await;
    assert_eq!(inner.read(1).last().unwrap(), "user: Deeper");
    assert_eq!(outer.read(1).last().unwrap(), "result: {\"reply\":\"Found it.\"}");
    assert_eq!((&state["reply"], kept(&state).len()), (&json!("Here it is."), 0));
    assert!(delivered(receipt).await, "by the node the host sees");

    // The outer one, when only that does. Its call into the inner graph is broken off.
    let (graph, [outer, inner], gate) = nested(true, false);
    let host = Host::new(graph);
    let run = host.start(State::new(), []);
    gate.reached().await;
    push(&host.inbox, Now, "Stop digging");
    let state = end(run).await;
    assert_eq!((inner.count(), gate.dropped.load(Ordering::SeqCst)), (1, 1));
    let read = outer.read(1);
    assert!(read[2].contains("while 'dig' was in flight"), "{read:?}");
    assert_eq!(read[3], "user: Stop digging");
    assert_eq!(kept(&state), ["user: Stop digging"]);

    // Nobody, when the outer one takes none: what it runs is its own affair.
    let (graph, [_, inner], gate) = nested(false, true);
    let host = Host::new(graph);
    let run = host.start(State::new(), []);
    gate.reached().await;
    push(&host.inbox, Now, "Hello?");
    gate.open();
    end(run).await;
    assert_eq!(inner.count(), 1);
    assert_eq!(host.inbox.take_turn().len(), 1);
}

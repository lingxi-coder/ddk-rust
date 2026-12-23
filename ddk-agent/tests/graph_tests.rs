//! Agents as steps of a data graph, and data graphs as tools of an agent.
//!
//! The tests drive real `LlmAgent`s with scripted models. A graph run on its own checks the
//! node; a graph called by an agent in a `Runner` checks the tool.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use data_graph::checkpoint::RetentionPolicy;
use data_graph::state::Checkpoint;
use data_graph::subgraph::SubgraphNode;
use data_graph::timeout::{OnTimeout, TimeoutPolicy};
use data_graph::{
    ApprovalDecision, ApprovalRequest, Checkpointer, DataGraph, DataGraphBuilder, END,
    ExecutionConfig, GovernedNode, GraphError, MemoryCheckpointer, NodeApproval, NodeOutput, START,
    State, StateGraph, StreamEvent, StreamMode,
};
use ddk_agent::{AgentNode, CustomAgent, GraphCaller, GraphTool, LlmAgentBuilder};
use ddk_core::{
    ActionLedger, ActionOutcome, ActionRecord, AdkError, Agent, ApprovalScope, ApprovalStore,
    CallbackContext, Content, DeclarativePolicy, ErrorCategory, ErrorComponent, Event, EventStream,
    InMemoryActionLedger, InMemoryApprovalStore, InvocationHooks, Llm, LlmRequest, LlmResponse,
    LlmResponseStream, Part, Result, RunBudget, RunConfig, SessionId, StreamingMode, Tool,
    ToolApproval, ToolConfirmationDecision, ToolConfirmationHandler, ToolConfirmationRequest,
    ToolContext, UserId,
};
use ddk_model::{ScriptedLlm, ScriptedResponse};
use ddk_runner::Runner;
use ddk_session::{CreateRequest, GetRequest, InMemorySessionService, SessionService};
use ddk_tool::SimpleToolContext;
use futures::StreamExt;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

// --- Harness ---

/// Counts its calls, and returns how often it ran.
#[derive(Default)]
struct Transfer(AtomicUsize);

impl Transfer {
    fn runs(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl Tool for Transfer {
    fn name(&self) -> &str {
        "transfer"
    }
    fn description(&self) -> &str {
        "moves money"
    }
    async fn execute(&self, _ctx: Arc<dyn ToolContext>, args: Value) -> Result<Value> {
        let run = self.0.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(json!({ "run": run, "amount": args["amount"] }))
    }
}

fn model(script: impl IntoIterator<Item = ScriptedResponse>) -> Arc<ScriptedLlm> {
    Arc::new(ScriptedLlm::new("scripted", script))
}

fn says(text: &str) -> ScriptedResponse {
    ScriptedResponse::text(text)
}

fn calls(tool: &str, args: Value) -> ScriptedResponse {
    ScriptedResponse::function_call(tool, args)
}

fn agent(name: &str, model: Arc<ScriptedLlm>) -> LlmAgentBuilder {
    LlmAgentBuilder::new(name).description(format!("the {name}")).model(model)
}

fn build(builder: LlmAgentBuilder) -> Arc<dyn Agent> {
    Arc::new(builder.build().unwrap())
}

/// An agent whose whole run is one event, as `edit` leaves it.
fn custom(name: &'static str, edit: impl Fn(&mut Event) + Send + Sync + 'static) -> Arc<dyn Agent> {
    let agent = CustomAgent::builder(name).handler(move |ctx| {
        let mut event = Event::new(ctx.invocation_id());
        event.author = name.to_string();
        edit(&mut event);
        async move { Ok(Box::pin(futures::stream::iter([Ok(event)])) as EventStream) }
    });
    Arc::new(agent.build().unwrap())
}

/// A teller whose transfers need approval.
fn teller(model: Arc<ScriptedLlm>, transfer: Arc<Transfer>) -> LlmAgentBuilder {
    agent("teller", model).tool(transfer).require_tool_confirmation("transfer")
}

/// A graph of one node, `step`, from channel `prompt` to channel `reply`.
fn single(agent: Arc<dyn Agent>) -> DataGraphBuilder {
    DataGraph::builder("bank")
        .description("Moves money between accounts.")
        .channels(&["prompt", "reply"])
        .node(AgentNode::new("step", agent, "prompt", "reply"))
        .checkpointer(MemoryCheckpointer::new())
        .edge(START, "step")
        .edge("step", END)
}

fn prompt(text: &str) -> State {
    State::from([("prompt".to_string(), json!(text))])
}

/// The text of a request's messages, and the tool results in it.
fn sent(model: &ScriptedLlm, request: usize) -> (Vec<String>, Vec<Value>) {
    let requests = model.requests();
    let parts = || requests[request].contents.iter().flat_map(|content| &content.parts);
    let texts = parts().filter_map(|part| part.text().map(str::to_string)).collect();
    let results = parts()
        .filter_map(|part| match part {
            Part::FunctionResponse { function_response, .. } => {
                Some(function_response.response.clone())
            }
            _ => None,
        })
        .collect();
    (texts, results)
}

fn caller(config: RunConfig) -> Arc<GraphCaller> {
    Arc::new(GraphCaller::new(config).with_user("bank", "ana").with_session("s1"))
}

/// Answers every request as told, and records what it was asked.
#[derive(Debug)]
struct Person {
    approval: ToolApproval,
    asked: Mutex<Vec<ToolConfirmationRequest>>,
}

impl Person {
    fn new(approval: ToolApproval) -> Arc<Self> {
        Arc::new(Self { approval, asked: Mutex::default() })
    }

    fn asked(&self) -> Vec<ToolConfirmationRequest> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait]
impl ToolConfirmationHandler for Person {
    async fn decide(&self, _request: &ToolConfirmationRequest) -> Result<ToolConfirmationDecision> {
        Ok(self.approval.decision)
    }
    async fn decide_approval(&self, request: &ToolConfirmationRequest) -> Result<ToolApproval> {
        self.asked.lock().unwrap().push(request.clone());
        Ok(self.approval.clone())
    }
}

// --- An agent as a node ---

#[tokio::test]
async fn graph_sequences_agent_replies_and_rejects_non_text_input() {
    let (drafts, reviews) = (model([says("a draft")]), model([says("reviewed")]));
    let graph = DataGraph::builder("draft-and-review")
        .channels(&["prompt", "draft", "reply"])
        .node(AgentNode::new("draft", build(agent("writer", drafts.clone())), "prompt", "draft"))
        .node(AgentNode::new("review", build(agent("editor", reviews.clone())), "draft", "reply"))
        .edge(START, "draft")
        .edge("draft", "review")
        .edge("review", END)
        .build()
        .unwrap();

    let result = graph.invoke(prompt("tea"), ExecutionConfig::new("w1")).await.unwrap();
    assert_eq!(result["reply"], json!("reviewed"));
    assert_eq!(sent(&drafts, 0).0, ["tea"]);
    assert_eq!(sent(&reviews, 0).0, ["a draft"], "each node is a conversation of its own");

    let state = State::from([("prompt".to_string(), json!(7))]);
    let failure = graph.invoke(state, ExecutionConfig::new("w2")).await.unwrap_err();
    assert!(failure.to_string().contains("expected text in input channel 'prompt'"), "{failure}");
    assert_eq!(drafts.requests().len(), 1);
}

#[tokio::test]
async fn an_agent_that_says_nothing_writes_null() {
    let quiet = custom("quiet", |_| {});
    let graph = single(quiet).build().unwrap();
    let state = graph.invoke(prompt("anything?"), ExecutionConfig::new("t")).await.unwrap();
    assert_eq!(state["reply"], Value::Null);
}

#[tokio::test]
async fn mappers_read_state_and_choose_the_next_node() {
    let triage = model([says("refund")]);
    let node = AgentNode::new("triage", build(agent("triage", triage.clone())), "", "")
        .with_input(|state| {
            Ok(vec![
                Content::new("user").with_text("Classify the message."),
                Content::new("model").with_text("Send it."),
                Content::new("user").with_text(state["message"].as_str().unwrap_or_default()),
            ])
        })
        .with_output(|events| {
            let kind = events.last().and_then(Event::content).unwrap().parts[0].text();
            Ok(HashMap::from([("kind".to_string(), json!(kind))]))
        })
        .with_goto(|updates| Some(vec![format!("{}_desk", updates["kind"].as_str()?)]));
    let desk = |name: &'static str| {
        move |_ctx| async move { Ok(NodeOutput::new().with_update("desk", json!(name))) }
    };
    let graph = DataGraph::builder("support")
        .channels(&["message", "kind", "desk"])
        .node(node)
        .node_fn("refund_desk", desk("refunds"))
        .node_fn("general_desk", desk("general"))
        .edge(START, "triage")
        .edge("triage", "general_desk")
        .edge("general_desk", END)
        .edge("refund_desk", END)
        .build()
        .unwrap();

    let state = State::from([("message".to_string(), json!("I want my money back"))]);
    let result = graph.invoke(state, ExecutionConfig::new("t")).await.unwrap();
    assert_eq!((&result["kind"], &result["desk"]), (&json!("refund"), &json!("refunds")));
    assert_eq!(sent(&triage, 0).0, ["Classify the message.", "Send it.", "I want my money back"]);
}

#[tokio::test]
async fn an_instruction_reads_the_graphs_state() {
    let writer = model([says("ok")]);
    let graph = DataGraph::builder("styled")
        .channels(&["prompt", "tone", "reply"])
        .node(AgentNode::new(
            "step",
            build(agent("writer", writer.clone()).instruction("Write in a {tone} tone.")),
            "prompt",
            "reply",
        ))
        .edge(START, "step")
        .edge("step", END)
        .build()
        .unwrap();
    let mut state = prompt("tea");
    state.insert("tone".to_string(), json!("dry"));
    graph.invoke(state, ExecutionConfig::new("t")).await.unwrap();
    assert!(sent(&writer, 0).0.iter().any(|text| text.contains("Write in a dry tone.")));
}

/// Approves every governed call with another prompt.
struct HostApproval;

#[async_trait]
impl NodeApproval for HostApproval {
    async fn decide(
        &self,
        request: &ApprovalRequest,
        _answer: Option<&Value>,
    ) -> data_graph::Result<ApprovalDecision> {
        assert_eq!(request.args, json!("proposed prompt"));
        Ok(ApprovalDecision::Execute { args: json!("approved prompt") })
    }
}

#[tokio::test]
async fn governed_agent_node_submits_the_prompt_the_host_approved() {
    let reviewer = model([says("fine")]);
    let graph = single(build(agent("reviewer", reviewer.clone())))
        .governed_node("step", GovernedNode::new().with_approval())
        .build()
        .unwrap();
    let config = ExecutionConfig::new("t")
        .with_action_ledger(Arc::new(data_graph::InMemoryActionLedger::new()))
        .with_approval(Arc::new(HostApproval));
    let result = graph.invoke(prompt("proposed prompt"), config).await.unwrap();
    assert_eq!(result["reply"], json!("fine"));
    assert_eq!(sent(&reviewer, 0).0, ["approved prompt"]);
}

/// Streams `chunks` words, `pause` apart, or never answers without any.
struct SlowModel {
    chunks: usize,
    pause: Duration,
    dropped: Arc<AtomicUsize>,
}

struct CountDrop(Arc<AtomicUsize>);

impl Drop for CountDrop {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl Llm for SlowModel {
    fn name(&self) -> &str {
        "slow"
    }
    async fn generate_content(&self, _req: LlmRequest, stream: bool) -> Result<LlmResponseStream> {
        assert!(stream, "an agent node streams, so its node sees the model at work");
        let (chunks, pause) = (self.chunks, self.pause);
        let guard = CountDrop(Arc::clone(&self.dropped));
        Ok(Box::pin(async_stream::stream! {
            let _guard = guard;
            if chunks == 0 {
                std::future::pending::<()>().await;
            }
            for index in 0..chunks {
                tokio::time::sleep(pause).await;
                yield Ok(LlmResponse {
                    content: Some(Content::new("model").with_text(format!("{index} "))),
                    partial: true,
                    ..Default::default()
                });
            }
            yield Ok(LlmResponse { turn_complete: true, ..Default::default() });
        }))
    }
}

fn slow(chunks: usize, pause: Duration) -> (Arc<dyn Agent>, Arc<AtomicUsize>) {
    let dropped = Arc::new(AtomicUsize::new(0));
    let model = SlowModel { chunks, pause, dropped: Arc::clone(&dropped) };
    (build(LlmAgentBuilder::new("slow").model(Arc::new(model))), dropped)
}

#[tokio::test]
async fn graph_idle_timeout_counts_model_activity() {
    let (worker, _) = slow(12, Duration::from_millis(40));
    let policy =
        TimeoutPolicy { idle_timeout: Some(Duration::from_millis(170)), ..Default::default() };
    let graph = single(worker).node_timeout("step", policy).build().unwrap();
    let state = graph.invoke(prompt("count"), ExecutionConfig::new("t")).await.unwrap();
    assert_eq!(state["reply"], json!("0 1 2 3 4 5 6 7 8 9 10 11 "));
}

/// Never returns, as a call to a service that hangs.
struct Hang(Arc<AtomicUsize>);

#[async_trait]
impl Tool for Hang {
    fn name(&self) -> &str {
        "transfer"
    }
    fn description(&self) -> &str {
        "moves money"
    }
    async fn execute(&self, _ctx: Arc<dyn ToolContext>, _args: Value) -> Result<Value> {
        self.0.fetch_add(1, Ordering::SeqCst);
        std::future::pending().await
    }
}

#[tokio::test]
async fn graph_timeout_and_resume_keep_the_tool_to_one_execution() {
    for governed in [false, true] {
        for mode in [StreamMode::Values, StreamMode::Messages] {
            let runs = Arc::new(AtomicUsize::new(0));
            let worker = model([
                calls("transfer", json!({ "amount": 40 })),
                calls("transfer", json!({ "amount": 40 })),
            ]);
            let mut builder =
                single(build(agent("worker", worker).tool(Arc::new(Hang(Arc::clone(&runs))))))
                    .node_timeout(
                        "step",
                        TimeoutPolicy {
                            run_timeout: Some(Duration::from_millis(100)),
                            on_timeout: OnTimeout::Retry { max_attempts: 3 },
                            ..Default::default()
                        },
                    );
            if governed {
                builder = builder.governed_node("step", GovernedNode::new());
            }
            let graph = builder.build().unwrap();
            let ledger = Arc::new(data_graph::InMemoryActionLedger::new());
            let run = async || {
                let config = ExecutionConfig::new("t").with_action_ledger(ledger.clone());
                let events: Vec<_> = graph.stream(prompt("pay"), config, mode).collect().await;
                events.into_iter().find_map(data_graph::Result::err).expect("the run fails")
            };

            let first = run().await;
            assert!(matches!(first, GraphError::NodeTimedOut { .. }), "{mode:?}: {first}");
            let second = run().await.to_string();
            let reason = if governed { "graph.outcome_unknown" } else { "may have taken effect" };
            assert!(second.contains(reason), "{mode:?}: {second}");
            assert_eq!(runs.load(Ordering::SeqCst), 1, "{mode:?} governed {governed}");
        }
    }
}

#[tokio::test]
async fn cancelling_the_graph_stops_its_agent() {
    let (worker, dropped) = slow(0, Duration::ZERO);
    let graph = single(worker).build().unwrap();
    let token = CancellationToken::new();
    let config = ExecutionConfig::new("t").with_cancellation_token(token.clone());
    let run = graph.invoke(prompt("wait"), config);
    let cancel = async {
        tokio::time::sleep(Duration::from_millis(30)).await;
        token.cancel();
    };
    let (outcome, ()) =
        tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(run, cancel) })
            .await
            .expect("the run stops");
    assert!(matches!(outcome, Err(GraphError::Cancelled)), "{outcome:?}");
    assert_eq!(dropped.load(Ordering::SeqCst), 1, "the model call is abandoned");
}

#[tokio::test]
async fn messages_mode_streams_what_the_agent_says_and_nothing_else() {
    let graph = single(slow(3, Duration::ZERO).0).build().unwrap();
    let events: Vec<_> = graph
        .stream(prompt("count"), ExecutionConfig::new("t"), StreamMode::Messages)
        .collect()
        .await;
    let text: String = events
        .iter()
        .filter_map(|event| match event {
            Ok(StreamEvent::Message { node, content, .. }) if node == "step" => {
                Some(content.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(text, "0 1 2 ", "{events:?}");
}

// --- A call that waits for approval, in a graph a host runs ---

#[tokio::test]
async fn a_held_call_resumes_as_the_same_call_without_asking_the_model_again() {
    for mode in [StreamMode::Values, StreamMode::Messages] {
        for approve in [true, false] {
            let transfer = Arc::new(Transfer::default());
            let bank = model([calls("transfer", json!({ "amount": 40 })), says("done")]);
            let graph = single(build(teller(bank.clone(), Arc::clone(&transfer)))).build().unwrap();
            let run = async |state: State, config: RunConfig| {
                let caller = caller(config);
                let events: Vec<_> = graph
                    .stream(state, caller.configure(ExecutionConfig::new("t")), mode)
                    .collect()
                    .await;
                let done = events.into_iter().find_map(|event| match event {
                    Ok(StreamEvent::Done { state, .. }) => Some(state),
                    Err(error) => panic!("{mode:?}: {error}"),
                    _ => None,
                });
                (done, caller.held_calls())
            };

            let (done, held) = run(prompt("send 40"), RunConfig::default()).await;
            assert!(done.is_none());
            assert_eq!(held.len(), 1);
            assert_eq!(
                (held[0].tool_name.as_str(), &held[0].args["amount"]),
                ("transfer", &json!(40))
            );

            // Nothing decided: the node keeps waiting, and its model is not asked.
            let (done, again) = run(State::new(), RunConfig::default()).await;
            assert!(done.is_none());
            assert_eq!(again, held);
            assert_eq!((transfer.runs(), bank.requests().len()), (0, 1));

            let approval = if approve { ToolApproval::approve() } else { ToolApproval::deny() };
            let decided =
                RunConfig::builder().tool_approval(held[0].fingerprint(), approval).build();
            let (done, held) = run(State::new(), decided).await;
            assert_eq!(done.expect("the graph finishes")["reply"], json!("done"));
            assert!(held.is_empty());
            assert_eq!(transfer.runs(), usize::from(approve));
            assert_eq!(bank.requests().len(), 2);
            let (texts, results) = sent(&bank, 1);
            assert!(texts.contains(&"send 40".to_string()), "{texts:?}");
            assert_eq!(results.len(), 1, "the call has one result: {results:?}");
            assert_eq!(results[0]["run"] == json!(1), approve, "{results:?}");
        }
    }
}

#[tokio::test]
async fn an_agent_the_node_transferred_to_resumes_its_own_call() {
    let transfer = Arc::new(Transfer::default());
    let desk = model([calls("transfer_to_agent", json!({ "agent_name": "teller" }))]);
    let bank = model([calls("transfer", json!({ "amount": 40 })), says("sent")]);
    let root =
        agent("desk", desk.clone()).sub_agent(build(teller(bank.clone(), Arc::clone(&transfer))));
    let graph = single(build(root)).build().unwrap();

    let first = caller(RunConfig::default());
    let paused = graph.invoke(prompt("send 40"), first.configure(ExecutionConfig::new("t"))).await;
    assert!(matches!(paused, Err(GraphError::Interrupted(_))), "{paused:?}");
    let held = first.held_calls();
    assert_eq!(held.len(), 1);

    let approved =
        RunConfig::builder().tool_approval(held[0].fingerprint(), ToolApproval::approve()).build();
    let state = graph
        .invoke(State::new(), caller(approved).configure(ExecutionConfig::new("t")))
        .await
        .unwrap();
    assert_eq!(state["reply"], json!("sent"));
    assert_eq!((desk.requests().len(), bank.requests().len(), transfer.runs()), (1, 2, 1));
}

#[tokio::test]
async fn a_transfer_to_an_agent_the_node_does_not_have_fails_the_node() {
    let lost = custom("lost", |event| event.actions.transfer_to_agent = Some("nobody".to_string()));
    let graph = single(lost).build().unwrap();
    let error = graph.invoke(prompt("hi"), ExecutionConfig::new("t")).await.unwrap_err();
    assert!(error.to_string().contains("unknown agent 'nobody'"), "{error}");
}

/// Answers every call of the tool `transfer` itself.
#[derive(Debug)]
struct NoTransfers;

#[async_trait]
impl InvocationHooks for NoTransfers {
    async fn before_tool(&self, ctx: Arc<dyn CallbackContext>) -> Result<Option<Content>> {
        Ok((ctx.tool_name() == Some("transfer"))
            .then(|| Content::new("tool").with_text("no transfers today")))
    }
}

#[tokio::test]
async fn the_callers_hooks_and_policy_govern_the_nodes_agent() {
    let hooked = RunConfig::builder().invocation_hook(Arc::new(NoTransfers)).build();
    let denied = RunConfig::builder()
        .tool_policy(Arc::new(DeclarativePolicy::builder().deny("transfer", "frozen").build()))
        .build();
    for (config, reason) in [(hooked, "no transfers today"), (denied, "frozen")] {
        let transfer = Arc::new(Transfer::default());
        let bank = model([calls("transfer", json!({ "amount": 40 })), says("could not")]);
        let graph =
            single(build(agent("teller", bank.clone()).tool(transfer.clone()))).build().unwrap();
        let config = caller(config).configure(ExecutionConfig::new("t"));
        let state = graph.invoke(prompt("send 40"), config).await.unwrap();
        assert_eq!(state["reply"], json!("could not"));
        assert_eq!(transfer.runs(), 0);
        let results = sent(&bank, 1).1;
        assert!(results[0].to_string().contains(reason), "{results:?}");
    }
}

// --- A graph as a tool ---

struct Conversation {
    runner: Runner,
    sessions: Arc<InMemorySessionService>,
    model: Arc<ScriptedLlm>,
}

impl Conversation {
    /// An orchestrator that answers from `script` and can call `tool`.
    async fn new(tool: GraphTool, script: impl IntoIterator<Item = ScriptedResponse>) -> Self {
        let model = model(script);
        let sessions = Arc::new(InMemorySessionService::new());
        sessions
            .create(CreateRequest {
                app_name: "bank".to_string(),
                user_id: "ana".to_string(),
                session_id: Some("s1".to_string()),
                state: HashMap::new(),
            })
            .await
            .unwrap();
        let runner = Runner::builder()
            .app_name("bank")
            .agent(build(agent("orchestrator", model.clone()).tool(Arc::new(tool))))
            .session_service(sessions.clone() as Arc<dyn SessionService>)
            .build()
            .unwrap();
        Self { runner, sessions, model }
    }

    async fn send(&self, text: &str, config: RunConfig) -> Vec<Event> {
        self.try_send(text, config).await.into_iter().collect::<Result<Vec<_>>>().unwrap()
    }

    async fn try_send(&self, text: &str, config: RunConfig) -> Vec<Result<Event>> {
        let content = match text {
            "" => Content::new("user"),
            text => Content::new("user").with_text(text),
        };
        let events = self
            .runner
            .run_with_config(
                UserId::new("ana").unwrap(),
                SessionId::new("s1").unwrap(),
                content,
                Some(config),
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), events.collect::<Vec<_>>())
            .await
            .expect("the run finishes")
    }

    async fn stored_events(&self) -> Vec<Event> {
        let request = GetRequest {
            app_name: "bank".to_string(),
            user_id: "ana".to_string(),
            session_id: "s1".to_string(),
            num_recent_events: None,
            after: None,
        };
        self.sessions.get(request).await.unwrap().events().all()
    }

    /// What the orchestrator's model was told the graph returned, in its last request.
    fn graph_result(&self) -> Value {
        let requests = self.model.requests();
        let results = sent(&self.model, requests.len() - 1).1;
        assert_eq!(results.len(), 1, "one result per call: {results:?}");
        results[0].clone()
    }
}

fn prompt_schema() -> Value {
    json!({
        "type": "object",
        "properties": { "prompt": { "type": "string" } },
        "required": ["prompt"]
    })
}

fn tool_of(builder: DataGraphBuilder) -> GraphTool {
    GraphTool::new(builder.build().unwrap(), prompt_schema())
        .unwrap()
        .with_output(["reply"])
        .unwrap()
}

fn requests_of(events: &[Event]) -> Vec<ToolConfirmationRequest> {
    events.iter().filter_map(|event| event.actions.tool_confirmation.clone()).collect()
}

fn last_text(events: &[Event]) -> String {
    let content = events.iter().rev().find_map(Event::content).expect("an answer");
    content.parts.iter().filter_map(Part::text).collect()
}

#[tokio::test]
async fn an_agent_runs_a_graph_and_reads_only_its_result() {
    let bank = model([says("moved 40")]);
    let tool = tool_of(single(build(agent("teller", bank.clone()))));
    assert_eq!((tool.name(), tool.description()), ("bank", "Moves money between accounts."));
    let conversation =
        Conversation::new(tool, [calls("bank", json!({ "prompt": "move 40" })), says("All set.")])
            .await;

    let events = conversation.send("please move 40", RunConfig::default()).await;
    assert_eq!(last_text(&events), "All set.");
    assert_eq!(sent(&bank, 0).0, ["move 40"]);
    assert_eq!(conversation.graph_result(), json!({ "reply": "moved 40" }));

    // The graph's agent is visible to whoever watches the run, and not to the orchestrator.
    let inner: Vec<_> = events.iter().filter(|event| event.author == "teller").collect();
    assert!(!inner.is_empty());
    assert!(inner.iter().all(|event| event.branch.starts_with("bank@")), "{inner:?}");
    assert!(inner.iter().all(|event| event.branch.ends_with(".step")), "{inner:?}");
    let seen = sent(&conversation.model, 1).0;
    assert!(!seen.iter().any(|text| text.contains("moved 40")), "{seen:?}");
    let stored = conversation.stored_events().await;
    assert!(stored.iter().any(|event| event.author == "teller"), "the session records it");
}

#[tokio::test]
async fn a_second_call_runs_the_graph_again() {
    let bank = model([says("first"), says("second")]);
    let tool = tool_of(single(build(agent("teller", bank.clone())))).without_events();
    let conversation = Conversation::new(
        tool,
        [
            calls("bank", json!({ "prompt": "one" })),
            calls("bank", json!({ "prompt": "two" })),
            says("Both done."),
        ],
    )
    .await;
    let events = conversation.send("two transfers", RunConfig::default()).await;
    assert!(events.iter().all(|event| event.author != "teller"), "its events are kept out");
    let results = sent(&conversation.model, 2).1;
    assert_eq!(results, [json!({ "reply": "first" }), json!({ "reply": "second" })]);
}

#[tokio::test]
async fn a_tool_takes_only_the_channels_it_was_given() {
    let graph = || {
        DataGraph::builder("refund")
            .channels(&["order", "approved", "reply"])
            .node_fn("pay", |ctx| async move {
                Ok(NodeOutput::new().with_update("reply", json!({ "paid": ctx.get("approved") })))
            })
            .edge(START, "pay")
            .edge("pay", END)
            .build()
            .unwrap()
    };
    let schema =
        |name: &str| json!({ "type": "object", "properties": { name: { "type": "string" } } });
    let Err(error) = GraphTool::new(graph(), schema("invoice")) else { panic!("not a channel") };
    assert!(error.to_string().contains("'invoice' is not one of its channels"), "{error}");
    let tool = GraphTool::new(graph(), schema("order")).unwrap();
    assert!(tool.with_output(["total"]).is_err());

    let tool = GraphTool::new(graph(), schema("order")).unwrap();
    let conversation = Conversation::new(
        tool,
        [calls("refund", json!({ "order": "42", "approved": true })), says("It was refused.")],
    )
    .await;
    conversation.send("refund 42", RunConfig::default()).await;
    let result = conversation.graph_result().to_string();
    assert!(!result.contains("paid"), "the graph did not run: {result}");
}

#[tokio::test]
async fn a_call_inside_a_graph_waits_and_resumes_through_the_orchestrator() {
    // The decision names the orchestrator's call, or the inner call's fingerprint.
    for by_call_id in [true, false] {
        for approve in [true, false] {
            let transfer = Arc::new(Transfer::default());
            let bank = model([calls("transfer", json!({ "amount": 40 })), says("handled")]);
            let tool = tool_of(single(build(teller(bank.clone(), Arc::clone(&transfer)))));
            let conversation = Conversation::new(
                tool,
                [calls("bank", json!({ "prompt": "move 40" })), says("Finished.")],
            )
            .await;

            let events = conversation.send("please move 40", RunConfig::default()).await;
            let requests = requests_of(&events);
            assert_eq!(requests.len(), 1, "{requests:?}");
            assert_eq!(requests[0].tool_name, "transfer");
            let call_id = requests[0].function_call_id.clone().unwrap();
            assert_eq!(conversation.model.requests().len(), 1, "the run ends on the hold");

            let approval = if approve { ToolApproval::approve() } else { ToolApproval::deny() };
            let config = if by_call_id {
                RunConfig::builder()
                    .tool_confirmation_decisions(HashMap::from([(call_id, approval.decision)]))
                    .build()
            } else {
                RunConfig::builder().tool_approval(requests[0].fingerprint(), approval).build()
            };
            let events = conversation.send("", config).await;
            assert_eq!(last_text(&events), "Finished.");
            assert!(requests_of(&events).is_empty());
            assert_eq!(transfer.runs(), usize::from(approve));
            assert_eq!(bank.requests().len(), 2, "the inner model is not asked twice");
            assert_eq!(conversation.graph_result(), json!({ "reply": "handled" }));
        }
    }
}

/// Pauses with a question until it is answered, then pays that much.
fn asking_graph(rounds: u64) -> DataGraphBuilder {
    DataGraph::builder("refund")
        .channels(&["prompt", "round", "reply"])
        .node_fn("review", move |ctx| async move {
            let round = ctx.get("round").and_then(Value::as_u64).unwrap_or(0);
            match ctx.resume_value() {
                Some(answer) => Ok(NodeOutput::new()
                    .with_update("round", json!(round + 1))
                    .with_update("reply", json!({ "round": round + 1, "answer": answer }))),
                None => Ok(NodeOutput::interrupt_with_data("How much?", json!({ "order": "42" }))),
            }
        })
        .checkpointer(MemoryCheckpointer::new())
        .edge(START, "review")
        .conditional_edge(
            "review",
            move |state: &State| {
                let done = state["round"].as_u64() >= Some(rounds);
                if done { END.to_string() } else { "review".to_string() }
            },
            [("review", "review"), (END, END)],
        )
}

#[tokio::test]
async fn a_question_is_answered_while_the_graph_waits() {
    let person = Person::new(ToolApproval::approve().with_edited_args(json!({ "answer": 30 })));
    let conversation = Conversation::new(
        tool_of(asking_graph(2)),
        [calls("refund", json!({ "prompt": "order 42" })), says("Refunded.")],
    )
    .await;
    let config = RunConfig::builder().tool_confirmation_handler(person.clone()).build();
    let events = conversation.send("refund it", config).await;
    assert_eq!(last_text(&events), "Refunded.");
    assert_eq!(conversation.graph_result(), json!({ "reply": { "round": 2, "answer": 30 } }));
    let asked = person.asked();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0].tool_name, "refund.question");
    assert_eq!(asked[0].args["question"], json!("How much?"));
    assert_eq!(asked[0].args["data"], json!({ "order": "42" }));
}

#[tokio::test]
async fn an_answer_in_a_later_run_answers_one_question_only() {
    let conversation = Conversation::new(
        tool_of(asking_graph(2)),
        [calls("refund", json!({ "prompt": "order 42" })), says("Refunded.")],
    )
    .await;
    let events = conversation.send("refund it", RunConfig::default()).await;
    let first = requests_of(&events);
    assert_eq!(first.len(), 1);

    let answer = |request: &ToolConfirmationRequest, value: Value| {
        let approval = ToolApproval::approve().with_edited_args(json!({ "answer": value }));
        RunConfig::builder().tool_approval(request.fingerprint(), approval).build()
    };
    let events = conversation.send("", answer(&first[0], json!(10))).await;
    let second = requests_of(&events);
    assert_eq!(second.len(), 1, "the next round asks again");
    assert_ne!(second[0].fingerprint(), first[0].fingerprint());
    assert_eq!(conversation.model.requests().len(), 1);

    let events = conversation.send("", answer(&second[0], json!(20))).await;
    assert_eq!(last_text(&events), "Refunded.");
    assert_eq!(conversation.graph_result(), json!({ "reply": { "round": 2, "answer": 20 } }));
}

#[tokio::test]
async fn a_decision_by_call_id_is_not_carried_to_the_next_question() {
    let conversation = Conversation::new(
        tool_of(asking_graph(2)),
        [calls("refund", json!({ "prompt": "order 42" })), says("Refunded.")],
    )
    .await;
    let first = requests_of(&conversation.send("refund it", RunConfig::default()).await);
    let call_id = first[0].function_call_id.clone().unwrap();
    let config = RunConfig::builder()
        .tool_confirmation_decisions(HashMap::from([(call_id, ToolConfirmationDecision::Approve)]))
        .build();
    let second = requests_of(&conversation.send("", config).await);
    assert_eq!(second.len(), 1, "one approval answers one question");
}

#[tokio::test]
async fn a_declined_question_ends_the_call() {
    let conversation = Conversation::new(
        tool_of(asking_graph(1)),
        [calls("refund", json!({ "prompt": "order 42" })), says("Then I will leave it.")],
    )
    .await;
    let request = requests_of(&conversation.send("refund it", RunConfig::default()).await);
    let config = RunConfig::builder()
        .tool_approval(
            request[0].fingerprint(),
            ToolApproval::deny().with_message("ask the manager"),
        )
        .build();
    let events = conversation.send("", config).await;
    assert_eq!(last_text(&events), "Then I will leave it.");
    assert_eq!(
        conversation.graph_result(),
        json!({ "status": "declined", "question": "How much?", "message": "ask the manager" })
    );
}

/// Knows which threads it holds checkpoints of.
#[derive(Default)]
struct Kept {
    store: MemoryCheckpointer,
    threads: Mutex<BTreeSet<String>>,
}

impl Kept {
    fn threads(&self) -> usize {
        self.threads.lock().unwrap().len()
    }
}

#[async_trait]
impl Checkpointer for Kept {
    async fn save(&self, checkpoint: &Checkpoint) -> data_graph::Result<String> {
        self.threads.lock().unwrap().insert(checkpoint.thread_id.clone());
        self.store.save(checkpoint).await
    }
    async fn load(&self, thread: &str) -> data_graph::Result<Option<Checkpoint>> {
        self.store.load(thread).await
    }
    async fn load_by_id(&self, id: &str) -> data_graph::Result<Option<Checkpoint>> {
        self.store.load_by_id(id).await
    }
    async fn list(&self, thread: &str) -> data_graph::Result<Vec<Checkpoint>> {
        self.store.list(thread).await
    }
    async fn delete(&self, thread: &str) -> data_graph::Result<()> {
        self.threads.lock().unwrap().remove(thread);
        self.store.delete(thread).await
    }
    async fn delete_tree(&self, thread: &str) -> data_graph::Result<()> {
        self.threads.lock().unwrap().retain(|kept| !kept.starts_with(thread));
        self.store.delete_tree(thread).await
    }
    async fn prune(&self, thread: &str, policy: &RetentionPolicy) -> data_graph::Result<usize> {
        self.store.prune(thread, policy).await
    }
}

#[tokio::test]
async fn a_call_keeps_checkpoints_only_while_it_waits() {
    let answer = ToolApproval::approve().with_edited_args(json!({ "answer": 30 }));
    for (rounds, decision) in [(1, answer), (1, ToolApproval::deny())] {
        let kept = Arc::new(Kept::default());
        let conversation = Conversation::new(
            tool_of(asking_graph(rounds).checkpointer_arc(kept.clone())),
            [calls("refund", json!({ "prompt": "order 42" })), says("Done.")],
        )
        .await;
        let asked = requests_of(&conversation.send("refund it", RunConfig::default()).await);
        assert_eq!(kept.threads(), 1, "it continues from there");
        let config = RunConfig::builder().tool_approval(asked[0].fingerprint(), decision).build();
        assert_eq!(last_text(&conversation.send("", config).await), "Done.");
        assert_eq!(kept.threads(), 0);
    }

    // Without a pause, and with an error, in a graph with a subgraph.
    let refused = AdkError::new(ErrorComponent::Model, ErrorCategory::RateLimited, "busy", "later");
    for reply in [says("moved"), ScriptedResponse::error(refused)] {
        let kept = Arc::new(Kept::default());
        let desk = StateGraph::with_channels(&["prompt", "reply"])
            .add_node(AgentNode::new(
                "step",
                build(agent("teller", model([reply]))),
                "prompt",
                "reply",
            ))
            .add_edge(START, "step")
            .add_edge("step", END)
            .compile()
            .unwrap()
            .with_checkpointer_arc(kept.clone());
        let office = DataGraph::builder("office")
            .channels(&["prompt", "reply"])
            .node_fn("open", {
                let kept = Arc::clone(&kept);
                move |_ctx| {
                    let kept = Arc::clone(&kept);
                    async move {
                        assert_eq!(kept.threads(), 0);
                        Ok(NodeOutput::new())
                    }
                }
            })
            .node(SubgraphNode::new("desk", Arc::new(desk)))
            .checkpointer_arc(kept.clone())
            .edge(START, "open")
            .edge("open", "desk")
            .edge("desk", END);
        let ctx = Arc::new(SimpleToolContext::new("orchestrator"));
        let _ = tool_of(office).execute(ctx, json!({ "prompt": "move" })).await;
        assert_eq!(kept.threads(), 0);
    }
}

#[tokio::test]
async fn a_held_call_without_its_checkpoint_does_not_start_over() {
    let kept = Arc::new(Kept::default());
    let conversation = Conversation::new(
        tool_of(asking_graph(1).checkpointer_arc(kept.clone())),
        [calls("refund", json!({ "prompt": "order 42" })), says("I will look into it.")],
    )
    .await;
    let asked = requests_of(&conversation.send("refund it", RunConfig::default()).await);
    let thread = kept.threads.lock().unwrap().first().unwrap().clone();
    kept.delete_tree(&thread).await.unwrap();

    let config =
        RunConfig::builder().tool_approval(asked[0].fingerprint(), ToolApproval::approve()).build();
    let events = conversation.send("", config).await;
    assert!(requests_of(&events).is_empty(), "it does not ask again");
    assert_eq!(last_text(&events), "I will look into it.");
    let result = conversation.graph_result().to_string();
    assert!(result.contains("its checkpoint is gone"), "{result}");
}

#[tokio::test]
async fn a_call_that_is_broken_off_keeps_no_checkpoints() {
    let kept = Arc::new(Kept::default());
    let (worker, _) = slow(0, Duration::ZERO);
    let graph = DataGraph::builder("bank")
        .channels(&["prompt", "reply"])
        .node_fn("open", |_ctx| async { Ok(NodeOutput::new()) })
        .node(AgentNode::new("step", worker, "prompt", "reply"))
        .checkpointer_arc(kept.clone())
        .edge(START, "open")
        .edge("open", "step")
        .edge("step", END);
    let tool = tool_of(graph).with_timeout(Duration::from_millis(100));
    let conversation =
        Conversation::new(tool, [calls("bank", json!({ "prompt": "wait" })), says("Too slow.")])
            .await;
    let run = conversation.send("wait", RunConfig::default());
    let saved = async {
        while kept.threads() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let (events, ()) = tokio::join!(run, saved);
    assert_eq!(last_text(&events), "Too slow.");
    let gone = async {
        while kept.threads() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(2), gone).await.expect("they are deleted");
}

#[tokio::test]
async fn a_static_gate_asks_before_its_node_runs() {
    let paid = Arc::new(AtomicUsize::new(0));
    let runs = Arc::clone(&paid);
    let graph = DataGraph::builder("deploy")
        .channels(&["prompt", "reply"])
        .node_fn("ship", move |_ctx| {
            let runs = Arc::clone(&runs);
            async move {
                runs.fetch_add(1, Ordering::SeqCst);
                Ok(NodeOutput::new().with_update("reply", json!("shipped")))
            }
        })
        .edge(START, "ship")
        .edge("ship", END)
        .interrupt_before(&["ship"]);
    let Err(error) = GraphTool::new(
        DataGraph::builder("deploy")
            .channels(&["prompt"])
            .node_fn("ship", |_ctx| async { Ok(NodeOutput::new()) })
            .edge(START, "ship")
            .edge("ship", END)
            .interrupt_before(&["ship"])
            .build()
            .unwrap(),
        prompt_schema(),
    ) else {
        panic!("a graph that can wait needs somewhere to wait")
    };
    assert!(error.to_string().contains("has no checkpointer"), "{error}");

    let conversation = Conversation::new(
        tool_of(graph.checkpointer(MemoryCheckpointer::new())),
        [calls("deploy", json!({ "prompt": "v2" })), says("Shipped.")],
    )
    .await;
    let request = requests_of(&conversation.send("ship v2", RunConfig::default()).await);
    assert_eq!(request[0].args["question"], json!("Run 'ship'?"));
    assert_eq!(paid.load(Ordering::SeqCst), 0);
    let config = RunConfig::builder()
        .tool_approval(request[0].fingerprint(), ToolApproval::approve())
        .build();
    let events = conversation.send("", config).await;
    assert_eq!(last_text(&events), "Shipped.");
    assert_eq!(paid.load(Ordering::SeqCst), 1);
}

/// A graph whose node `pay` is governed and needs approval.
fn governed_graph(paid: Arc<Mutex<Vec<Value>>>) -> DataGraphBuilder {
    struct Pay(Arc<Mutex<Vec<Value>>>);
    #[async_trait]
    impl data_graph::Node for Pay {
        fn name(&self) -> &str {
            "pay"
        }
        fn call_args(&self, ctx: &data_graph::NodeContext) -> Option<Value> {
            Some(json!({ "to": ctx.get("prompt") }))
        }
        async fn execute(&self, ctx: &data_graph::NodeContext) -> data_graph::Result<NodeOutput> {
            self.run_call(ctx, self.call_args(ctx).unwrap()).await
        }
        async fn run_call(
            &self,
            _ctx: &data_graph::NodeContext,
            args: Value,
        ) -> data_graph::Result<NodeOutput> {
            self.0.lock().unwrap().push(args.clone());
            Ok(NodeOutput::new().with_update("reply", args))
        }
    }
    DataGraph::builder("payout")
        .channels(&["prompt", "reply"])
        .node(Pay(paid))
        .governed_node("pay", GovernedNode::new().with_approval().spending_money())
        .checkpointer(MemoryCheckpointer::new())
        .edge(START, "pay")
        .edge("pay", END)
}

/// Remembers what was begun and completed.
#[derive(Debug, Default)]
struct Ledger {
    records: InMemoryActionLedger,
    begun: Mutex<Vec<String>>,
    completed: Mutex<Vec<String>>,
}

#[async_trait]
impl ActionLedger for Ledger {
    async fn begin(&self, record: &ActionRecord) -> Result<()> {
        self.records.begin(record).await?;
        self.begun.lock().unwrap().push(record.tool_name.clone());
        Ok(())
    }
    async fn complete(&self, key: &str, outcome: ActionOutcome) -> Result<()> {
        self.records.complete(key, outcome).await?;
        let record = self.records.get(key).await?.unwrap();
        self.completed.lock().unwrap().push(record.tool_name);
        Ok(())
    }
    async fn get(&self, key: &str) -> Result<Option<ActionRecord>> {
        self.records.get(key).await
    }
}

#[tokio::test]
async fn a_governed_node_is_decided_and_recorded_with_the_callers_tools() {
    let paid = Arc::new(Mutex::new(Vec::new()));
    let ledger = Arc::new(Ledger::default());
    let conversation = Conversation::new(
        tool_of(governed_graph(Arc::clone(&paid))),
        [calls("payout", json!({ "prompt": "bob" })), says("Paid.")],
    )
    .await;
    let config = |approval: Option<(String, ToolApproval)>| {
        let mut builder = RunConfig::builder().action_ledger(ledger.clone());
        if let Some((fingerprint, approval)) = approval {
            builder = builder.tool_approval(fingerprint, approval);
        }
        builder.build()
    };
    let request = requests_of(&conversation.send("pay bob", config(None)).await);
    assert_eq!(request.len(), 1);
    assert_eq!((request[0].tool_name.as_str(), &request[0].args), ("pay", &json!({ "to": "bob" })));
    assert!(paid.lock().unwrap().is_empty());

    // The approver sends it to someone else.
    let edited = ToolApproval::approve().with_edited_args(json!({ "to": "bea" }));
    let events = conversation.send("", config(Some((request[0].fingerprint(), edited)))).await;
    assert_eq!(last_text(&events), "Paid.");
    assert_eq!(*paid.lock().unwrap(), [json!({ "to": "bea" })]);

    // The run's ledger holds the node's call next to the agent's.
    let mut begun = ledger.begun.lock().unwrap().clone();
    let mut completed = ledger.completed.lock().unwrap().clone();
    begun.sort();
    completed.sort();
    assert_eq!(begun, completed);
    assert!(
        begun.contains(&"pay".to_string()) && begun.contains(&"payout".to_string()),
        "{begun:?}"
    );
}

#[tokio::test]
async fn several_waiting_calls_are_decided_one_by_one() {
    let (left, right) = (Arc::new(Transfer::default()), Arc::new(Transfer::default()));
    let script = || model([calls("transfer", json!({ "amount": 1 })), says("ok")]);
    let (left_model, right_model) = (script(), script());
    let graph = DataGraph::builder("both")
        .channels(&["prompt", "left", "reply"])
        .node(AgentNode::new(
            "left",
            build(teller(left_model.clone(), left.clone())),
            "prompt",
            "left",
        ))
        .node(AgentNode::new(
            "right",
            build(
                agent("cashier", right_model.clone())
                    .tool(right.clone())
                    .require_tool_confirmation("transfer"),
            ),
            "prompt",
            "reply",
        ))
        .checkpointer(MemoryCheckpointer::new())
        .edge(START, "left")
        .edge(START, "right")
        .edge("left", END)
        .edge("right", END);
    let conversation = Conversation::new(
        tool_of(graph),
        [calls("both", json!({ "prompt": "go" })), says("Both.")],
    )
    .await;
    let requests = requests_of(&conversation.send("go", RunConfig::default()).await);
    assert_eq!(requests.len(), 2);

    // A decision by call ID that names neither call decides neither.
    let call_id = requests[0].function_call_id.clone().unwrap();
    let decisions = HashMap::from([(call_id.clone(), ToolConfirmationDecision::Approve)]);
    let unbound = RunConfig::builder().tool_confirmation_decisions(decisions.clone()).build();
    let again = requests_of(&conversation.send("", unbound).await);
    assert_eq!(again.len(), 2);
    assert_eq!((left.runs(), right.runs()), (0, 0));

    let bound = RunConfig::builder()
        .tool_confirmation_decisions(decisions)
        .tool_confirmation_fingerprints(HashMap::from([(call_id, requests[0].fingerprint())]))
        .build();
    let remaining = requests_of(&conversation.send("", bound).await);
    assert_eq!(remaining.len(), 1);
    assert_eq!(left.runs() + right.runs(), 1);

    let config = RunConfig::builder()
        .tool_approval(remaining[0].fingerprint(), ToolApproval::approve())
        .build();
    let events = conversation.send("", config).await;
    assert_eq!(last_text(&events), "Both.");
    assert_eq!((left.runs(), right.runs()), (1, 1));
    assert_eq!((left_model.requests().len(), right_model.requests().len()), (2, 2));
}

#[tokio::test]
async fn an_agents_error_keeps_its_category_and_code() {
    let refused = AdkError::new(
        ErrorComponent::Model,
        ErrorCategory::RateLimited,
        "model.busy",
        "try again later",
    );
    let bank = model([ScriptedResponse::error(refused)]);
    let tool = tool_of(single(build(agent("teller", bank))));
    let ctx = Arc::new(SimpleToolContext::new("orchestrator"));
    let error = tool.execute(ctx, json!({ "prompt": "move 40" })).await.unwrap_err();
    assert_eq!((error.category, error.code), (ErrorCategory::RateLimited, "model.busy"));
    assert_eq!(error.message, "graph 'bank' failed: try again later");
}

// --- What a graph's agents share with their caller ---

/// Records who calls it.
#[derive(Default)]
struct WhoAmI(Mutex<Vec<Value>>);

#[async_trait]
impl Tool for WhoAmI {
    fn name(&self) -> &str {
        "whoami"
    }
    fn description(&self) -> &str {
        "tells who calls"
    }
    async fn execute(&self, ctx: Arc<dyn ToolContext>, _args: Value) -> Result<Value> {
        let acting = ctx.acting_context();
        self.0.lock().unwrap().push(json!({
            "caller": [ctx.app_name(), ctx.user_id(), ctx.session_id(), ctx.agent_name()],
            "agent": acting.agent.id.as_str(),
            "chain": acting.delegation_chain.len(),
            "tenant": ctx.request_metadata()["tenant"],
            "depth": ctx.delegation_depth(),
            "mood": ctx.session().unwrap().state().get("mood"),
        }));
        Ok(json!("noted"))
    }
}

#[tokio::test]
async fn a_graphs_agents_act_for_the_caller() {
    let who = Arc::new(WhoAmI::default());
    let bank = model([calls("whoami", json!({})), says("done")]);
    let teller = agent("teller", bank).tool(who.clone()).output_key("teller_said");
    let conversation = Conversation::new(
        tool_of(single(build(teller))),
        [calls("bank", json!({ "prompt": "hello" })), says("ok")],
    )
    .await;
    let config = RunConfig::builder().request_metadata("tenant", "acme").build();
    conversation.send("hello", config).await;

    let seen = who.0.lock().unwrap()[0].clone();
    assert_eq!(seen["caller"], json!(["bank", "ana", "s1", "teller"]));
    assert!(seen["agent"].as_str().unwrap().ends_with("teller"), "{seen}");
    assert_eq!((&seen["tenant"], &seen["depth"]), (&json!("acme"), &json!(1)));
    assert_ne!(seen["chain"], json!(0), "the caller is in the delegation chain: {seen}");

    // What the agent wrote to its session is written to the caller's.
    let request = GetRequest {
        app_name: "bank".to_string(),
        user_id: "ana".to_string(),
        session_id: "s1".to_string(),
        num_recent_events: None,
        after: None,
    };
    let session = conversation.sessions.get(request).await.unwrap();
    assert_eq!(session.state().get("teller_said"), Some(json!("done")));
}

#[tokio::test]
async fn a_graphs_model_calls_count_against_the_callers_budget() {
    let bank = model([says("moved")]);
    let conversation = Conversation::new(
        tool_of(single(build(agent("teller", bank.clone())))),
        [calls("bank", json!({ "prompt": "move" })), says("ok")],
    )
    .await;
    let config = RunConfig::builder().budget(RunBudget::new().max_model_calls(2)).build();
    let events = conversation.try_send("move", config).await;
    assert_eq!((conversation.model.requests().len(), bank.requests().len()), (1, 1));
    let stopped = events.iter().any(|event| match event {
        Err(error) => error.to_string().contains("budget"),
        Ok(event) => event.llm_response.error_message.is_some(),
    });
    assert!(stopped, "the third model call is refused: {events:?}");
}

#[tokio::test]
async fn interrupting_the_run_stops_the_graphs_agent() {
    let (worker, dropped) = slow(0, Duration::ZERO);
    let conversation = Conversation::new(
        tool_of(single(worker)),
        [calls("bank", json!({ "prompt": "wait" })), says("never")],
    )
    .await;
    let stop = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(conversation.runner.interrupt("s1"));
    };
    let (_, ()) = tokio::join!(conversation.try_send("wait", RunConfig::default()), stop);
    // The runner's tool task is aborted, which takes effect on its next turn.
    let abandoned = async {
        while dropped.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(2), abandoned)
        .await
        .expect("the model call is dropped");
    assert_eq!(conversation.model.requests().len(), 1);
}

#[tokio::test]
async fn the_callers_stream_shows_the_graphs_agent_at_work() {
    for (mode, chunks) in [(StreamingMode::SSE, 3), (StreamingMode::None, 0)] {
        let conversation = Conversation::new(
            tool_of(single(slow(3, Duration::ZERO).0)),
            [calls("bank", json!({ "prompt": "count" })), says("ok")],
        )
        .await;
        let config = RunConfig::builder().streaming_mode(mode).build();
        let events = conversation.send("count", config).await;
        let partial = events.iter().filter(|event| {
            event.author == "slow" && event.llm_response.partial && !last_of(event).is_empty()
        });
        assert_eq!(partial.count(), chunks, "{mode:?}");
        assert_eq!(conversation.graph_result(), json!({ "reply": "0 1 2 " }));
    }
}

fn last_of(event: &Event) -> &str {
    event.content().and_then(|content| content.parts.last()?.text()).unwrap_or_default()
}

// --- Graphs inside graphs ---

/// A graph whose one node, `desk`, is the graph `desk`.
fn office(desk: StateGraph) -> DataGraphBuilder {
    DataGraph::builder("office")
        .channels(&["prompt", "reply"])
        .node(SubgraphNode::new(
            "desk",
            Arc::new(desk.compile().unwrap().with_checkpointer(MemoryCheckpointer::new())),
        ))
        .checkpointer(MemoryCheckpointer::new())
        .edge(START, "desk")
        .edge("desk", END)
}

#[tokio::test]
async fn a_call_and_a_question_in_a_subgraph_reach_the_orchestrator() {
    let transfer = Arc::new(Transfer::default());
    let bank = model([calls("transfer", json!({ "amount": 40 })), says("handled")]);
    let desk = StateGraph::with_channels(&["prompt", "reply"])
        .add_node(AgentNode::new(
            "step",
            build(teller(bank.clone(), Arc::clone(&transfer))),
            "prompt",
            "reply",
        ))
        .add_node_fn("sign", |ctx| async move {
            Ok(match ctx.resume_value() {
                Some(name) => NodeOutput::new().with_update("reply", name.clone()),
                None => NodeOutput::interrupt("Who signs?"),
            })
        })
        .add_edge(START, "step")
        .add_edge("step", "sign")
        .add_edge("sign", END);
    let outer = office(desk);
    let conversation = Conversation::new(
        tool_of(outer),
        [calls("office", json!({ "prompt": "move 40" })), says("Signed.")],
    )
    .await;

    let held = requests_of(&conversation.send("move 40", RunConfig::default()).await);
    assert_eq!(held.iter().map(|call| call.tool_name.as_str()).collect::<Vec<_>>(), ["transfer"]);
    let config =
        RunConfig::builder().tool_approval(held[0].fingerprint(), ToolApproval::approve()).build();
    let asked = requests_of(&conversation.send("", config).await);
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].tool_name, "office.question");
    assert!(asked[0].args["question"].as_str().unwrap().contains("Who signs?"), "{asked:?}");
    let answer = ToolApproval::approve().with_edited_args(json!({ "answer": "Bea" }));
    let config = RunConfig::builder().tool_approval(asked[0].fingerprint(), answer).build();
    let events = conversation.send("", config).await;
    assert_eq!(last_text(&events), "Signed.");
    assert_eq!(conversation.graph_result(), json!({ "reply": "Bea" }));
    assert_eq!((transfer.runs(), bank.requests().len()), (1, 2));
}

#[tokio::test]
async fn an_error_in_a_subgraph_keeps_its_category_and_code() {
    let refused =
        AdkError::new(ErrorComponent::Model, ErrorCategory::RateLimited, "model.busy", "later");
    let teller = build(agent("teller", model([ScriptedResponse::error(refused)])));
    let desk = StateGraph::with_channels(&["prompt", "reply"])
        .add_node(AgentNode::new("step", teller, "prompt", "reply"))
        .add_edge(START, "step")
        .add_edge("step", END);
    let outer = office(desk);
    let ctx = Arc::new(SimpleToolContext::new("orchestrator"));
    let error = tool_of(outer).execute(ctx, json!({ "prompt": "move" })).await.unwrap_err();
    assert_eq!((error.category, error.code), (ErrorCategory::RateLimited, "model.busy"));
}

#[tokio::test]
async fn a_graph_called_by_a_graphs_agent_waits_through_both() {
    for by_call_id in [true, false] {
        let transfer = Arc::new(Transfer::default());
        let bank = model([calls("transfer", json!({ "amount": 40 })), says("handled")]);
        let inner = tool_of(single(build(teller(bank.clone(), Arc::clone(&transfer)))));
        let clerk = model([calls("bank", json!({ "prompt": "move 40" })), says("the bank did it")]);
        let outer = DataGraph::builder("office")
            .channels(&["prompt", "reply"])
            .node(AgentNode::new(
                "clerk",
                build(agent("clerk", clerk.clone()).tool(Arc::new(inner))),
                "prompt",
                "reply",
            ))
            .checkpointer(MemoryCheckpointer::new())
            .edge(START, "clerk")
            .edge("clerk", END);
        let conversation = Conversation::new(
            tool_of(outer),
            [calls("office", json!({ "prompt": "move 40" })), says("Finished.")],
        )
        .await;

        let held = requests_of(&conversation.send("move 40", RunConfig::default()).await);
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].tool_name, "transfer");
        let config = if by_call_id {
            let call_id = held[0].function_call_id.clone().unwrap();
            RunConfig::builder().tool_confirmation_decisions(HashMap::from([(
                call_id,
                ToolConfirmationDecision::Approve,
            )]))
        } else {
            RunConfig::builder().tool_approval(held[0].fingerprint(), ToolApproval::approve())
        };
        let events = conversation.send("", config.build()).await;
        assert_eq!(last_text(&events), "Finished.");
        assert_eq!(conversation.graph_result(), json!({ "reply": "the bank did it" }));
        assert_eq!(transfer.runs(), 1);
        assert_eq!((bank.requests().len(), clerk.requests().len()), (2, 2));
    }
}

/// A call under an ID the test chooses, as a provider that numbers the calls of each answer.
fn calls_as(id: &str, tool: &str, args: Value) -> ScriptedResponse {
    let mut response = LlmResponse::new(Content {
        role: "model".to_string(),
        parts: vec![Part::FunctionCall {
            name: tool.to_string(),
            args,
            id: Some(id.to_string()),
            thought_signature: None,
        }],
    });
    response.turn_complete = true;
    ScriptedResponse::response(response)
}

#[tokio::test]
async fn calls_that_share_an_id_are_recorded_apart() {
    // The orchestrator's call, and the calls of both passes of the loop, have one ID, and the
    // two transfers the same arguments. Each approval moves the money once.
    let transfer = Arc::new(Transfer::default());
    let pay = || calls_as("call_0", "transfer", json!({ "amount": 40 }));
    let bank = model([pay(), says("one"), pay(), says("two")]);
    let graph = DataGraph::builder("bank")
        .channels(&["prompt", "reply"])
        .node(AgentNode::new(
            "step",
            build(teller(bank.clone(), Arc::clone(&transfer))),
            "prompt",
            "reply",
        ))
        .checkpointer(MemoryCheckpointer::new())
        .edge(START, "step")
        .conditional_edge(
            "step",
            |state: &State| if state["reply"] == json!("two") { END } else { "step" }.to_string(),
            [("step", "step"), (END, END)],
        );
    let conversation = Conversation::new(
        tool_of(graph),
        [calls_as("call_0", "bank", json!({ "prompt": "move 40, twice" })), says("Done.")],
    )
    .await;
    let approvals = Arc::new(InMemoryApprovalStore::new());
    let config = RunConfig::builder()
        .approval_store(approvals.clone())
        .action_ledger(Arc::new(InMemoryActionLedger::new()))
        .build();
    let scope = ApprovalScope::new("bank", "ana", "s1");

    let mut events = conversation.send("move 40, twice", config.clone()).await;
    for round in 1..=2 {
        assert_eq!(requests_of(&events).len(), 1, "round {round}");
        let pending = approvals.pending(&scope).await.unwrap();
        assert_eq!(pending.len(), 1, "round {round}");
        let fingerprint = &pending[0].fingerprint;
        approvals.decide(&scope, fingerprint, ToolApproval::approve()).await.unwrap();
        events = conversation.send("", config.clone()).await;
        assert_eq!(transfer.runs(), round);
    }
    assert_eq!(last_text(&events), "Done.");
    assert_eq!(conversation.graph_result(), json!({ "reply": "two" }));
}

#[tokio::test]
async fn two_calls_of_one_turn_wait_and_resume_side_by_side() {
    let transfer = Arc::new(Transfer::default());
    let bank = model([
        calls("transfer", json!({ "amount": 1 })),
        calls("transfer", json!({ "amount": 2 })),
        says("handled"),
        says("handled"),
    ]);
    let conversation = Conversation::new(
        tool_of(single(build(teller(bank.clone(), Arc::clone(&transfer))))),
        [
            ScriptedResponse::function_calls([
                ("bank", json!({ "prompt": "move 1" })),
                ("bank", json!({ "prompt": "move 2" })),
            ]),
            says("One moved."),
            says("Both moved."),
        ],
    )
    .await;
    let held = requests_of(&conversation.send("move 1 and 2", RunConfig::default()).await);
    assert_eq!(held.len(), 2, "{held:?}");
    let approve = |calls: &[ToolConfirmationRequest]| {
        let builder = calls.iter().fold(RunConfig::builder(), |builder, call| {
            builder.tool_approval(call.fingerprint(), ToolApproval::approve())
        });
        builder.build()
    };
    let handled = json!({ "reply": "handled" });

    // One decision resumes one call. The model is told that the other still waits.
    let events = conversation.send("", approve(&held[..1])).await;
    assert_eq!(last_text(&events), "One moved.");
    assert_eq!((transfer.runs(), bank.requests().len()), (1, 3));
    let results = sent(&conversation.model, 1).1;
    assert_eq!((results.len(), &results[0]), (2, &handled));
    assert!(ddk_core::is_confirmation_pending(&results[1]), "{results:?}");

    let events = conversation.send("", approve(&held[1..])).await;
    assert_eq!(last_text(&events), "Both moved.");
    assert_eq!((transfer.runs(), bank.requests().len()), (2, 4));
    assert_eq!(sent(&conversation.model, 2).1, [handled.clone(), handled]);
}

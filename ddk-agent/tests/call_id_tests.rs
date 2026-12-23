//! Each call of a session has an ID of its own, also when its provider repeats them or sends
//! none. The action ledger would otherwise answer a new call with the outcome of an earlier one.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use ddk_agent::{LlmAgentBuilder, SequentialAgent};
use ddk_core::{
    Agent, ApprovalScope, ApprovalStore, Content, Event, InMemoryActionLedger,
    InMemoryApprovalStore, Llm, LlmRequest, LlmResponse, LlmResponseStream, Part, Result,
    RunConfig, Tool, ToolApproval, ToolContext, ToolExecutionStrategy,
};
use ddk_runner::Runner;
use ddk_session::{CreateRequest, InMemorySessionService, SessionService};
use futures::TryStreamExt;
use serde_json::{Value, json};

/// Answers each request with the next of its turns, a list of chunks each, then with "done".
#[derive(Default)]
struct Scripted {
    turns: Mutex<VecDeque<Vec<LlmResponse>>>,
    requests: Mutex<Vec<LlmRequest>>,
}

type ById<T> = Vec<(String, T)>;

impl Scripted {
    fn new(turns: impl IntoIterator<Item = Vec<LlmResponse>>) -> Arc<Self> {
        Arc::new(Self { turns: Mutex::new(turns.into_iter().collect()), ..Self::default() })
    }

    /// The calls and the results of the latest request, each with its ID.
    fn sent(&self) -> (ById<i64>, ById<Value>) {
        let requests = self.requests.lock().unwrap();
        let parts = requests.last().unwrap().contents.iter().flat_map(|content| &content.parts);
        let (mut calls, mut results) = (Vec::new(), Vec::new());
        for part in parts {
            match part {
                Part::FunctionCall { id: Some(id), args, .. } => {
                    calls.push((id.clone(), args["amount"].as_i64().unwrap()));
                }
                Part::FunctionResponse { id: Some(id), function_response, .. } => {
                    results.push((id.clone(), function_response.response.clone()));
                }
                _ => {}
            }
        }
        (calls, results)
    }
}

#[async_trait]
impl Llm for Scripted {
    fn name(&self) -> &str {
        "scripted"
    }

    async fn generate_content(&self, request: LlmRequest, _: bool) -> Result<LlmResponseStream> {
        self.requests.lock().unwrap().push(request);
        let turn = self.turns.lock().unwrap().pop_front();
        let turn = turn.unwrap_or_else(done);
        Ok(Box::pin(futures::stream::iter(turn.into_iter().map(Ok))))
    }
}

fn done() -> Vec<LlmResponse> {
    let content = Content::new("model").with_text("done");
    vec![LlmResponse { turn_complete: true, ..LlmResponse::new(content) }]
}

/// A chunk that calls `transfer` once for each ID and amount.
fn transfers(calls: &[(&str, i64)]) -> LlmResponse {
    let parts = calls.iter().map(|(id, amount)| Part::FunctionCall {
        name: "transfer".into(),
        args: json!({ "amount": amount }),
        id: Some((*id).into()),
        thought_signature: None,
    });
    let content = Content { role: "model".into(), parts: parts.collect() };
    LlmResponse { turn_complete: true, ..LlmResponse::new(content) }
}

/// Keeps the amounts it was asked to move. The larger one is, the longer it takes.
#[derive(Clone, Default)]
struct Transfer(Arc<Mutex<Vec<i64>>>);

impl Transfer {
    fn moved(&self) -> Vec<i64> {
        self.0.lock().unwrap().clone()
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

    async fn execute(&self, _: Arc<dyn ToolContext>, args: Value) -> Result<Value> {
        let amount = args["amount"].as_i64().unwrap();
        self.0.lock().unwrap().push(amount);
        tokio::time::sleep(Duration::from_millis(amount.unsigned_abs())).await;
        Ok(json!({ "moved": amount }))
    }
}

fn agent(name: &str, model: Arc<Scripted>, tool: &Transfer) -> LlmAgentBuilder {
    LlmAgentBuilder::new(name).model(model).tool(Arc::new(tool.clone()))
}

async fn runner(agent: Arc<dyn Agent>, config: RunConfig) -> Runner {
    let sessions = InMemorySessionService::new();
    let session = CreateRequest {
        app_name: "bank".into(),
        user_id: "ana".into(),
        session_id: Some("monday".into()),
        state: HashMap::new(),
    };
    sessions.create(session).await.unwrap();
    let ledger = Arc::new(InMemoryActionLedger::new());
    Runner::builder()
        .app_name("bank")
        .agent(agent)
        .session_service(Arc::new(sessions))
        .run_config(RunConfig { action_ledger: Some(ledger), ..config })
        .build()
        .unwrap()
}

async fn say(runner: &Runner, text: &str) -> Vec<Event> {
    let message = Content::new("user").with_text(text);
    runner.run_str("ana", "monday", message).await.unwrap().try_collect().await.unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_call_runs_although_an_earlier_one_of_its_run_had_its_id() {
    let model = Scripted::new([
        vec![transfers(&[("call_0", 10)])],
        vec![transfers(&[("call_0", 20)])],
        vec![transfers(&[("call_0", 20)])],
    ]);
    let tool = Transfer::default();
    let agent = agent("clerk", model.clone(), &tool).build().unwrap();
    say(&runner(Arc::new(agent), RunConfig::default()).await, "move 10, then 20 twice").await;

    assert_eq!(tool.moved(), [10, 20, 20]);
    let (calls, results) = model.sent();
    let ids = ["call_0", "call_0_2", "call_0_3"].map(String::from);
    assert_eq!(calls, ids.iter().cloned().zip([10, 20, 20]).collect::<Vec<_>>());
    let moved = [10, 20, 20].map(|amount| json!({ "moved": amount }));
    assert_eq!(results, ids.into_iter().zip(moved).collect::<Vec<_>>());
}

#[tokio::test(start_paused = true)]
async fn calls_of_one_answer_all_run_when_they_share_an_id() {
    let model = Scripted::new([vec![transfers(&[("x", 10), ("x", 20), ("x_2", 30)])]]);
    let tool = Transfer::default();
    let agent = agent("clerk", model.clone(), &tool).build().unwrap();
    say(&runner(Arc::new(agent), RunConfig::default()).await, "move 10, 20 and 30").await;

    assert_eq!(tool.moved(), [10, 20, 30]);
    let (calls, results) = model.sent();
    let mut ids: Vec<_> = calls.iter().map(|(id, _)| id).collect();
    assert_eq!(ids, results.iter().map(|(id, _)| id).collect::<Vec<_>>());
    ids.dedup();
    assert_eq!(ids.len(), 3, "{calls:?}");
}

#[tokio::test(start_paused = true)]
async fn a_streamed_call_goes_by_one_id_in_its_chunk_and_in_the_whole_answer() {
    let chunk = LlmResponse { partial: true, turn_complete: false, ..transfers(&[("call_0", 20)]) };
    let whole = LlmResponse {
        provider_metadata: Some(json!({ "content_complete": true })),
        ..transfers(&[("call_0", 20)])
    };
    let model = Scripted::new([vec![transfers(&[("call_0", 10)])], vec![chunk, whole]]);
    let tool = Transfer::default();
    let agent = agent("clerk", model, &tool).build().unwrap();
    let events = say(&runner(Arc::new(agent), RunConfig::default()).await, "move 10 and 20").await;

    assert_eq!(tool.moved(), [10, 20]);
    let ids: Vec<_> =
        events.iter().flat_map(Event::tool_calls).filter_map(|call| call.call_id).collect();
    assert_eq!(ids, ["call_0", "call_0_2", "call_0_2"]);
}

#[tokio::test(start_paused = true)]
async fn the_agents_of_a_run_do_not_answer_each_others_calls() {
    let tool = Transfer::default();
    let one = |name, amount| {
        let model = Scripted::new([vec![transfers(&[("call_0", amount)])]]);
        Arc::new(agent(name, model, &tool).build().unwrap()) as Arc<dyn Agent>
    };
    let both = SequentialAgent::new("both", vec![one("first", 10), one("second", 20)]);
    say(&runner(Arc::new(both), RunConfig::default()).await, "each move something").await;
    assert_eq!(tool.moved(), [10, 20]);
}

#[tokio::test(start_paused = true)]
async fn an_approved_call_runs_although_the_same_one_was_approved_before_under_its_id() {
    let model = Scripted::new([
        vec![transfers(&[("call_0", 40)])],
        done(),
        vec![transfers(&[("call_0", 40)])],
    ]);
    let tool = Transfer::default();
    let agent = agent("clerk", model, &tool).require_tool_confirmation("transfer");
    let approvals = Arc::new(InMemoryApprovalStore::new());
    let config = RunConfig::builder().approval_store(approvals.clone()).build();
    let runner = runner(Arc::new(agent.build().unwrap()), config).await;
    let scope = ApprovalScope::new("bank", "ana", "monday");
    for month in 1..=2 {
        let events = say(&runner, "move this month's 40").await;
        let held = events.iter().find_map(|event| event.actions.tool_confirmation.clone());
        let call = held.expect("the call waits").fingerprint();
        approvals.decide(&scope, &call, ToolApproval::approve()).await.unwrap();
        say(&runner, "").await;
        assert_eq!(tool.moved(), vec![40; month]);
    }
}

#[tokio::test(start_paused = true)]
async fn the_answers_to_calls_without_ids_stay_with_their_calls() {
    let call = |amount| {
        format!(
            "<tool_call>\ntransfer\n<arg_key>amount</arg_key>\n<arg_value>{amount}</arg_value>\n\
             </tool_call>"
        )
    };
    let text = Content::new("model").with_text(call(20) + &call(10));
    let turn = LlmResponse { turn_complete: true, ..LlmResponse::new(text) };
    let model = Scripted::new([vec![turn]]);
    let agent = agent("clerk", model.clone(), &Transfer::default())
        .tool_execution_strategy(ToolExecutionStrategy::Parallel);
    let runner = runner(Arc::new(agent.build().unwrap()), RunConfig::default()).await;
    // In the run itself, then from the session, which has the shorter call's answer first.
    for text in ["move 20 and 10", "thanks"] {
        say(&runner, text).await;
        let requests = model.requests.lock().unwrap();
        let parts = requests.last().unwrap().contents.iter().flat_map(|content| &content.parts);
        let moved: Vec<_> = parts
            .filter_map(|part| match part {
                Part::FunctionResponse { id: None, function_response, .. } => {
                    function_response.response["moved"].as_i64()
                }
                _ => None,
            })
            .collect();
        assert_eq!(moved, [20, 10], "{text}");
    }
}

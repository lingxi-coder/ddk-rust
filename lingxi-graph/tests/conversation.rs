//! Conversations, turn by turn: whose history they see, how they stop, queue and wait.

use std::collections::BTreeMap;
use std::path::Path;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use lingxi_graph::MessagePriority::{Later, Next, Now};
use lingxi_graph::agent::{AgentNode, GraphTool, LlmAgentBuilder};
use lingxi_graph::core::{
    AdkError, Agent, Content, Event, Llm, LlmRequest, LlmResponse, LlmResponseStream, Part, Result,
    RunConfig, Tool, ToolApproval, ToolContext,
};
use lingxi_graph::data_graph::state::StateSchema;
use lingxi_graph::data_graph::{DataGraph, END, NodeOutput, START};
use lingxi_graph::graph::UserNode;
use lingxi_graph::model::{ScriptedLlm, ScriptedResponse};
use lingxi_graph::{
    Orchestrator, SESSION_BUSY_CODE, SESSION_CLOSED_CODE, STORE_IN_USE_CODE, Session, Store, answer,
};
use serde_json::{Value, json};
use tokio::sync::{Notify, Semaphore};

const DEADLINE: Duration = Duration::from_secs(5);

async fn soon<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future).await.expect("this takes no time")
}

fn says(text: &str) -> ScriptedResponse {
    ScriptedResponse::text(text)
}

fn calls(tool: &str, args: Value) -> ScriptedResponse {
    ScriptedResponse::function_call(tool, args)
}

/// A call to which the model gives the ID `id`.
fn calls_as(id: &str, tool: &str, args: Value) -> LlmResponse {
    let (name, id) = (tool.to_string(), Some(id.to_string()));
    let parts = vec![Part::FunctionCall { name, args, id, thought_signature: None }];
    let mut response = LlmResponse::new(Content { role: "model".to_string(), parts });
    response.turn_complete = true;
    response
}

fn model(script: impl IntoIterator<Item = ScriptedResponse>) -> Arc<ScriptedLlm> {
    Arc::new(ScriptedLlm::new("scripted", script))
}

fn agent(name: &str, model: Arc<dyn Llm>) -> LlmAgentBuilder {
    LlmAgentBuilder::new(name).model(model)
}

fn orchestrator(agent: LlmAgentBuilder, store: &Store) -> Orchestrator {
    let agent = Arc::new(agent.build().unwrap());
    Orchestrator::new("app", agent, store.clone(), RunConfig::default()).unwrap()
}

/// The texts of the messages a model was sent with its `request`th call.
fn sent(model: &ScriptedLlm, request: usize) -> Vec<String> {
    let parts = model.requests()[request].contents.clone().into_iter().flat_map(|c| c.parts);
    parts.filter_map(|part| part.text().map(str::to_string)).collect()
}

fn results(events: &[Event]) -> Vec<Value> {
    let parts = events.iter().filter_map(Event::content).flat_map(|content| &content.parts);
    parts
        .filter_map(|part| match part {
            Part::FunctionResponse { function_response, .. } => {
                Some(function_response.response.clone())
            }
            _ => None,
        })
        .collect()
}

// --- Turns ---

#[tokio::test]
async fn each_conversation_has_its_own_history_and_each_turn_its_own_reply() {
    let assistant = model([says("hello Ana"), says("hello Bo"), says("your name is Ana")]);
    let orchestrator = orchestrator(agent("assistant", assistant.clone()), &Store::in_memory());
    let ana = orchestrator.session("ana", "1").await.unwrap();
    let bo = orchestrator.session("bo", "1").await.unwrap();

    let outcome = ana.send("I am Ana").unwrap().finish().await.unwrap();
    assert_eq!(outcome.reply.as_deref(), Some("hello Ana"));
    assert_eq!((outcome.waiting.len(), outcome.stopped), (0, false));
    let outcome = bo.send("I am Bo").unwrap().finish().await.unwrap();
    assert_eq!(outcome.reply.as_deref(), Some("hello Bo"));
    assert_eq!(sent(&assistant, 1), ["I am Bo"]);

    // Another handle of the conversation continues it.
    let again = orchestrator.session("ana", "1").await.unwrap();
    assert_eq!((again.user(), again.id()), ("ana", "1"));
    let outcome = again.send("Who am I?").unwrap().finish().await.unwrap();
    assert_eq!(outcome.reply.as_deref(), Some("your name is Ana"));
    assert_eq!(sent(&assistant, 2), ["I am Ana", "hello Ana", "Who am I?"]);
    assert_eq!(ana.events().await.unwrap().len(), 4);
}

#[tokio::test]
async fn a_turn_streams_its_own_events_in_order() {
    let assistant = model([calls("lookup", json!({ "id": 7 })), says("found it")]);
    let assistant = agent("assistant", assistant).tool(Arc::new(Lookup::default()));
    let session = orchestrator(assistant, &Store::in_memory()).session("ana", "1").await.unwrap();
    let mut turn = session.send("find 7").unwrap();
    let mut seen = Vec::new();
    while let Some(event) = turn.next().await {
        let event = event.unwrap();
        for part in event.content().iter().flat_map(|content| &content.parts) {
            seen.push(match part {
                Part::FunctionCall { name, .. } => format!("call {name}"),
                Part::FunctionResponse { function_response, .. } => {
                    format!("result {}", function_response.response)
                }
                Part::Text { text } => text.clone(),
                other => format!("{other:?}"),
            });
        }
    }
    assert_eq!(seen, ["call lookup", r#"result {"found":7}"#, "found it"]);
    assert_eq!(turn.finish().await.unwrap().reply.as_deref(), Some("found it"));
}

#[tokio::test]
async fn a_model_that_repeats_its_call_ids_has_every_call_answered() {
    let assistant = model([
        calls_as("call_0", "lookup", json!({ "id": 1 })).into(),
        calls_as("call_0", "lookup", json!({ "id": 2 })).into(),
        says("found both"),
        calls_as("call_0", "lookup", json!({ "id": 3 })).into(),
        says("found it"),
    ]);
    let assistant = agent("assistant", assistant).tool(Arc::new(Lookup::default()));
    let session = orchestrator(assistant, &Store::in_memory()).session("ana", "1").await.unwrap();
    session.send("find 1 and 2").unwrap().finish().await.unwrap();
    session.send("find 3").unwrap().finish().await.unwrap();
    let found = results(&session.events().await.unwrap());
    assert_eq!(found, [1, 2, 3].map(|id| json!({ "found": id })));
}

#[tokio::test]
async fn an_empty_message_is_refused() {
    let assistant = model([]);
    let orchestrator = orchestrator(agent("assistant", assistant), &Store::in_memory());
    let session = orchestrator.session("ana", "1").await.unwrap();
    assert_eq!(session.send("  ").err().unwrap().code, "session.empty_message");
}

#[tokio::test]
async fn a_failed_turn_ends_with_its_error_and_the_conversation_goes_on() {
    let assistant = model([
        ScriptedResponse::error(AdkError::model("overloaded")),
        ScriptedResponse::error(AdkError::model("overloaded")),
        says("back again"),
    ]);
    let orchestrator = orchestrator(agent("assistant", assistant.clone()), &Store::in_memory());
    let session = orchestrator.session("ana", "1").await.unwrap();
    let error = session.send("hi").unwrap().finish().await.unwrap_err();
    assert!(error.to_string().contains("overloaded"), "{error}");
    // Its stream ends after the error.
    let events: Vec<_> = session.send("hi").unwrap().collect().await;
    assert!(events.last().unwrap().is_err());
    let outcome = session.send("still there?").unwrap().finish().await.unwrap();
    assert_eq!(outcome.reply.as_deref(), Some("back again"));
}

/// A model that panics once.
struct Faulty(AtomicUsize, Arc<ScriptedLlm>);

#[async_trait]
impl Llm for Faulty {
    fn name(&self) -> &str {
        "faulty"
    }
    async fn generate_content(&self, req: LlmRequest, stream: bool) -> Result<LlmResponseStream> {
        assert!(self.0.fetch_add(1, Ordering::SeqCst) > 0, "a bug in the model");
        self.1.generate_content(req, stream).await
    }
}

#[tokio::test]
async fn a_panic_ends_its_turn_and_the_conversation_goes_on() {
    let assistant = Arc::new(Faulty(AtomicUsize::new(0), model([says("better")])));
    let orchestrator = orchestrator(agent("assistant", assistant), &Store::in_memory());
    let session = orchestrator.session("ana", "1").await.unwrap();
    let broken = session.send("hi").unwrap();
    let next = session.send("again").unwrap();
    assert_eq!(broken.finish().await.err().unwrap().code, "session.turn_lost");
    assert_eq!(next.finish().await.unwrap().reply.as_deref(), Some("better"));
    assert!(!session.stop(), "nothing runs");
}

#[derive(Default)]
struct Lookup(AtomicUsize);

#[async_trait]
impl Tool for Lookup {
    fn name(&self) -> &str {
        "lookup"
    }
    fn description(&self) -> &str {
        "finds things"
    }
    async fn execute(&self, _ctx: Arc<dyn ToolContext>, args: Value) -> Result<Value> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(json!({ "found": args["id"] }))
    }
}

// --- Stopping, queueing, closing ---

/// Answers each request once it is let to, and counts the answers that were given up.
struct Gated {
    asked: Semaphore,
    go: Semaphore,
    dropped: Arc<AtomicUsize>,
    seen: Mutex<Vec<String>>,
}

impl Gated {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            asked: Semaphore::new(0),
            go: Semaphore::new(0),
            dropped: Arc::default(),
            seen: Mutex::default(),
        })
    }

    async fn asked(&self) {
        soon(self.asked.acquire()).await.unwrap().forget();
    }
}

/// Counts itself, unless it is forgotten.
struct CountDrop(Arc<AtomicUsize>);

impl Drop for CountDrop {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// `Gated`, shared with the test.
struct Shared(Arc<Gated>);

#[async_trait]
impl Llm for Shared {
    fn name(&self) -> &str {
        "gated"
    }
    async fn generate_content(&self, req: LlmRequest, _stream: bool) -> Result<LlmResponseStream> {
        let last = req.contents.last().unwrap().parts.iter().filter_map(Part::text);
        let last = last.collect::<Vec<_>>().join(" + ");
        let gated = Arc::clone(&self.0);
        gated.seen.lock().unwrap().push(last.clone());
        let unanswered = CountDrop(Arc::clone(&gated.dropped));
        Ok(Box::pin(futures::stream::once(async move {
            gated.asked.add_permits(1);
            gated.go.acquire().await.unwrap().forget();
            std::mem::forget(unanswered);
            Ok(LlmResponse {
                content: Some(Content::new("model").with_text(format!("re: {last}"))),
                turn_complete: true,
                ..Default::default()
            })
        })))
    }
}

async fn gated() -> (Arc<Gated>, Orchestrator, Session) {
    let gated = Gated::new();
    let assistant = agent("assistant", Arc::new(Shared(Arc::clone(&gated))));
    let orchestrator = orchestrator(assistant, &Store::in_memory());
    let session = orchestrator.session("ana", "1").await.unwrap();
    (gated, orchestrator, session)
}

#[tokio::test]
async fn dropping_a_turn_stops_it_and_the_next_one_runs() {
    let (model, _orchestrator, session) = gated().await;
    let turn = session.send("one").unwrap();
    model.asked().await;
    let dropped_waiting = session.send("never").unwrap();
    let next = session.send("two").unwrap();
    drop(turn);
    drop(dropped_waiting);
    model.asked().await;
    assert_eq!(model.dropped.load(Ordering::SeqCst), 1, "the model call was given up");
    model.go.add_permits(1);
    let outcome = soon(next.finish()).await.unwrap();
    assert_eq!(outcome.reply.as_deref(), Some("re: two"));
    assert_eq!(*model.seen.lock().unwrap(), ["one", "two"]);
}

#[tokio::test]
async fn stopping_ends_the_running_turn_only() {
    let (model, _orchestrator, session) = gated().await;
    assert!(!session.stop(), "nothing runs");
    let first = session.send("one").unwrap();
    let second = session.send("two").unwrap();
    model.asked().await;
    assert!(session.stop());
    let outcome = soon(first.finish()).await.unwrap();
    assert!(outcome.stopped);
    assert_eq!(outcome.reply, None);
    model.asked().await;
    model.go.add_permits(1);
    let outcome = soon(second.finish()).await.unwrap();
    assert_eq!((outcome.reply.as_deref(), outcome.stopped), (Some("re: two"), false));
}

#[tokio::test]
async fn turns_run_in_order_and_only_eight_wait() {
    let (model, orchestrator, session) = gated().await;
    let running = session.send("0").unwrap();
    model.asked().await;
    let waiting: Vec<_> = (1..=8).map(|n| session.send(n.to_string()).unwrap()).collect();
    assert_eq!(session.send("9").err().unwrap().code, SESSION_BUSY_CODE);

    // Another conversation is not held up.
    let other = orchestrator.session("ana", "2").await.unwrap().send("other").unwrap();
    model.asked().await;
    model.go.add_permits(10);
    soon(other.finish()).await.unwrap();
    for (n, turn) in std::iter::once(running).chain(waiting).enumerate() {
        let outcome = soon(turn.finish()).await.unwrap();
        assert_eq!(outcome.reply, Some(format!("re: {n}")));
    }
    drop(session.send("9").unwrap());
}

#[tokio::test]
async fn a_shutdown_finishes_the_running_turn_and_refuses_the_others() {
    let (model, orchestrator, session) = gated().await;
    let running = session.send("one").unwrap();
    model.asked().await;
    let waiting = session.send("two").unwrap();
    let shutdown = orchestrator.shutdown();
    let finish = async {
        tokio::task::yield_now().await;
        assert_eq!(session.send("three").err().unwrap().code, SESSION_CLOSED_CODE);
        model.go.add_permits(1);
        running.finish().await.unwrap()
    };
    let ((), outcome) = soon(async { tokio::join!(shutdown, finish) }).await;
    assert_eq!(outcome.reply.as_deref(), Some("re: one"));
    assert_eq!(soon(waiting.finish()).await.unwrap_err().code, SESSION_CLOSED_CODE);
    let error = orchestrator.session("ana", "2").await.err().unwrap();
    assert_eq!(error.code, SESSION_CLOSED_CODE);
}

#[tokio::test]
async fn deleting_a_conversation_stops_its_turns_and_closes_its_handles() {
    let (model, orchestrator, session) = gated().await;
    let other = orchestrator.session("ana", "2").await.unwrap().send("other").unwrap();
    model.asked().await;
    let running = session.send("one").unwrap();
    model.asked().await;
    let waiting = session.send("two").unwrap();

    // Asked for while it is deleted, the conversation is a new one.
    let (deleted, session_after) = soon(async {
        tokio::join!(orchestrator.delete("ana", "1"), orchestrator.session("ana", "1"))
    })
    .await;
    deleted.unwrap();
    let new = session_after.unwrap();
    assert!(new.events().await.unwrap().is_empty());

    assert_eq!(model.dropped.load(Ordering::SeqCst), 1, "the model call was given up");
    assert!(soon(running.finish()).await.unwrap().stopped);
    let refused = [soon(waiting.finish()).await.unwrap_err(), session.send("3").err().unwrap()];
    for error in refused {
        assert_eq!(error.code, SESSION_CLOSED_CODE);
        assert!(error.to_string().contains("deleted"), "{error}");
    }

    model.go.add_permits(2);
    let outcome = soon(new.send("four").unwrap().finish()).await.unwrap();
    assert_eq!(outcome.reply.as_deref(), Some("re: four"));
    assert_eq!(soon(other.finish()).await.unwrap().reply.as_deref(), Some("re: other"));

    orchestrator.delete("ana", "never seen").await.unwrap();
    assert!(orchestrator.delete("", "1").await.is_err());
    orchestrator.shutdown().await;
    let error = orchestrator.delete("ana", "1").await.unwrap_err();
    assert_eq!(error.code, SESSION_CLOSED_CODE);
}

#[tokio::test]
async fn a_conversation_whose_deletion_was_broken_off_can_be_opened_again() {
    let (model, orchestrator, session) = gated().await;
    let running = session.send("one").unwrap();
    model.asked().await;
    {
        let mut deletion = pin!(orchestrator.delete("ana", "1"));
        assert!(futures::poll!(&mut deletion).is_pending(), "it waits for the turn to stop");
    }
    let again = soon(orchestrator.session("ana", "1")).await.unwrap();
    assert!(soon(running.finish()).await.unwrap().stopped);
    model.go.add_permits(1);
    let outcome = soon(again.send("two").unwrap().finish()).await.unwrap();
    assert_eq!(outcome.reply.as_deref(), Some("re: two"));
    assert_eq!(again.events().await.unwrap().len(), 3);
}

/// Says when it was called.
struct Bell(Arc<Notify>);

#[async_trait]
impl Tool for Bell {
    fn name(&self) -> &str {
        "bell"
    }
    fn description(&self) -> &str {
        "rings"
    }
    async fn execute(&self, _ctx: Arc<dyn ToolContext>, _args: Value) -> Result<Value> {
        self.0.notify_one();
        Ok(json!("rang"))
    }
}

#[tokio::test]
async fn a_turn_does_not_wait_for_its_reader() {
    let chunk = |text: &str| LlmResponse {
        content: Some(Content::new("model").with_text(text)),
        partial: true,
        ..Default::default()
    };
    let call = calls_as("c1", "bell", json!({}));
    let chatty = ScriptedResponse::stream((0..500).map(|_| chunk("文")).chain([call]));
    let rang = Arc::new(Notify::new());
    let assistant = agent("assistant", model([chatty, says("done")]));
    let assistant = assistant.tool(Arc::new(Bell(Arc::clone(&rang))));
    let session = orchestrator(assistant, &Store::in_memory()).session("ana", "1").await.unwrap();

    let turn = session.send("ring").unwrap();
    soon(rang.notified()).await;
    let events: Vec<_> = soon(turn.map(Result::unwrap).collect()).await;
    let first_call = events.iter().position(|event| !event.function_call_ids().is_empty()).unwrap();
    let text: String = events[..first_call]
        .iter()
        .filter(|event| event.llm_response.partial)
        .filter_map(|event| event.content()?.parts[0].text())
        .collect();
    assert_eq!(text, "文".repeat(500));
}

// --- Summaries ---

/// The summary among `events`, as the model reads it later.
fn summary(events: &[Event]) -> Option<String> {
    let summary = events.iter().find_map(|event| event.actions.compaction.as_ref())?;
    summary.compacted_content.parts[0].text().map(str::to_string)
}

#[tokio::test]
async fn the_conversation_goes_on_from_a_summary_that_was_asked_for() {
    let assistant = model([
        says("hello Ana"),
        says("Two."),
        says("<summary>\nAna asked for a sum.\n</summary>"),
        says("You are Ana."),
    ]);
    let orchestrator = orchestrator(agent("assistant", assistant.clone()), &Store::in_memory());
    let session = orchestrator.session("ana", "1").await.unwrap();
    for text in ["I am Ana", "What is one and one?"] {
        session.send(text).unwrap().finish().await.unwrap();
        // A session tells its events apart by the millisecond.
        on_their_way().await;
    }

    let mut turn = session.compact(Some("Keep the names.".to_string())).unwrap();
    let events: Vec<_> = turn.by_ref().map(Result::unwrap).collect().await;
    let outcome = turn.finish().await.unwrap();
    assert_eq!((outcome.reply, outcome.stopped, outcome.joined), (None, false, false));
    let summary = summary(&events).unwrap();
    assert!(summary.contains("Ana asked for a sum."), "{summary}");
    let asked = sent(&assistant, 2);
    assert_eq!(asked[..3], ["I am Ana", "hello Ana", "What is one and one?"]);
    assert!(asked[3].contains("Additional Instructions:\nKeep the names."), "{}", asked[3]);

    let outcome = session.send("Who am I?").unwrap().finish().await.unwrap();
    assert_eq!(outcome.reply.as_deref(), Some("You are Ana."));
    // The last answer stays as it is, and its question when both came in one millisecond.
    let mut read = sent(&assistant, 3);
    read.retain(|text| text != "What is one and one?");
    assert_eq!(read, [&summary, "Two.", "Who am I?"]);
    let events = session.events().await.unwrap();
    let said = events.iter().filter_map(|event| event.content()?.parts[0].text());
    assert_eq!(said.filter(|text| text.contains("Ana")).count(), 3, "nothing is lost");
}

#[tokio::test]
async fn whoever_asks_for_a_summary_is_told_why_there_is_none() {
    let assistant = model([says("hello Ana")]);
    let orchestrator = orchestrator(agent("assistant", assistant), &Store::in_memory());
    let session = orchestrator.session("ana", "1").await.unwrap();
    let error = session.compact(None).unwrap().finish().await.unwrap_err();
    assert_eq!(error.message, "No messages to compact");
    let outcome = session.send("I am Ana").unwrap().finish().await.unwrap();
    assert_eq!(outcome.reply.as_deref(), Some("hello Ana"));
}

#[tokio::test]
async fn messages_wait_for_a_summary_and_an_urgent_one_breaks_it_off() {
    let (model, _orchestrator, session) = gated().await;
    model.go.add_permits(2);
    for text in ["one", "two"] {
        soon(session.send(text).unwrap().finish()).await.unwrap();
        model.asked().await;
        on_their_way().await;
    }
    // It has a turn of its own, in the order in which it was asked for.
    let before = session.send("three").unwrap();
    let summary = session.compact(None).unwrap();
    let after = session.send_with(said("four"), Later).unwrap();
    model.asked().await;
    model.go.add_permits(1);
    assert_eq!(soon(before.finish()).await.unwrap().reply.as_deref(), Some("re: three"));
    model.asked().await;
    let next = session.send_with(said("five"), Next).unwrap();
    on_their_way().await;
    model.go.add_permits(3);
    let outcome = soon(summary.finish()).await.unwrap();
    assert_eq!((outcome.reply, outcome.stopped, outcome.joined), (None, false, false));
    let outcome = soon(next.finish()).await.unwrap();
    assert_eq!((outcome.reply.as_deref(), outcome.joined), (Some("re: five"), false));
    assert_eq!(soon(after.finish()).await.unwrap().reply.as_deref(), Some("re: four"));

    model.asked().await;
    model.asked().await;
    let summary = session.compact(None).unwrap();
    model.asked().await;
    let urgent = session.send_with(said("six"), Now).unwrap();
    assert!(soon(summary.finish()).await.unwrap().stopped);
    model.asked().await;
    assert_eq!(model.dropped.load(Ordering::SeqCst), 1, "the model call was given up");
    model.go.add_permits(1);
    assert_eq!(soon(urgent.finish()).await.unwrap().reply.as_deref(), Some("re: six"));
    let events = session.events().await.unwrap();
    let summaries = events.iter().filter(|event| event.actions.compaction.is_some());
    assert_eq!(summaries.count(), 1);
}

// --- Messages while a turn runs ---

fn said(text: &str) -> Content {
    Content::new("user").with_text(text)
}

/// How a model reads a message that joined its turn.
fn joined(text: &str) -> String {
    let content = lingxi_graph::core::mid_turn_content(&said(text));
    content.parts[0].text().unwrap().to_string()
}

/// Lets what was sent reach the turn that runs. Nothing here waits for anything but the clock.
async fn on_their_way() {
    tokio::time::sleep(Duration::from_millis(20)).await;
}

/// A tool that starts, and returns when it is let to.
#[derive(Default)]
struct Work {
    started: Notify,
    go: Notify,
}

#[async_trait]
impl Tool for Work {
    fn name(&self) -> &str {
        "work"
    }
    fn description(&self) -> &str {
        "takes a while"
    }
    async fn execute(&self, _ctx: Arc<dyn ToolContext>, _args: Value) -> Result<Value> {
        self.started.notify_one();
        self.go.notified().await;
        Ok(json!("done"))
    }
}

#[tokio::test]
async fn a_message_joins_the_turn_that_runs() {
    let work = Arc::new(Work::default());
    let assistant = model([calls("work", json!({})), says("Here, in metres."), says("Bye.")]);
    let builder = agent("assistant", assistant.clone()).tool(work.clone());
    let session = orchestrator(builder, &Store::in_memory()).session("ana", "1").await.unwrap();
    let mut turn = session.send("measure it").unwrap();
    // Right away, before the run could have begun.
    let hint = session.send_with(said("in metres"), Next).unwrap();
    soon(work.started.notified()).await;
    let more = session.send_with(said("and quickly"), Next).unwrap();
    let later = session.send_with(said("bye"), Later).unwrap();
    on_their_way().await;
    work.go.notify_one();

    let mut events = Vec::new();
    while let Some(event) = soon(turn.next()).await {
        events.push(event.unwrap());
    }
    let outcome = turn.finish().await.unwrap();
    assert_eq!((outcome.reply.as_deref(), outcome.joined), (Some("Here, in metres."), false));
    assert_eq!(sent(&assistant, 1), ["measure it", &joined("in metres"), &joined("and quickly")]);
    // Whoever watches the turn sees where they were read.
    let read: Vec<_> = events.iter().filter(|event| event.author == "user").collect();
    assert_eq!(read.len(), 2);
    assert_eq!(read[0].content(), Some(&said("in metres")));
    for message in [hint, more] {
        let outcome = soon(message.finish()).await.unwrap();
        assert_eq!((outcome.joined, outcome.reply, outcome.stopped), (true, None, false));
    }
    // One for later is a turn of its own.
    let outcome = soon(later.finish()).await.unwrap();
    assert_eq!((outcome.joined, outcome.reply.as_deref()), (false, Some("Bye.")));
    assert_eq!(sent(&assistant, 2).last().unwrap(), "bye");
}

#[tokio::test]
async fn an_urgent_message_breaks_off_the_turn_and_begins_the_next() {
    let (model, _orchestrator, session) = gated().await;
    let first = session.send("one").unwrap();
    let waiting = session.send("three").unwrap();
    model.asked().await;
    let urgent = session.send_with(said("two"), Now).unwrap();
    let outcome = soon(first.finish()).await.unwrap();
    assert_eq!((outcome.stopped, outcome.reply), (true, None));
    model.asked().await;
    model.go.add_permits(2);
    let outcome = soon(urgent.finish()).await.unwrap();
    assert_eq!((outcome.reply.as_deref(), outcome.stopped), (Some("re: two"), false));
    assert_eq!(soon(waiting.finish()).await.unwrap().reply.as_deref(), Some("re: three"));
    assert_eq!(*model.seen.lock().unwrap(), ["one", "two", "three"]);
}

#[tokio::test]
async fn what_comes_first_begins_the_turn_however_urgent_the_rest_is() {
    let (model, _orchestrator, session) = gated().await;
    // Nothing runs, and nobody else gets to work between these two lines.
    let first = session.send("coffee, please").unwrap();
    let urgent = session.send_with(said("no, tea"), Now).unwrap();
    assert!(soon(first.finish()).await.unwrap().stopped);
    model.go.add_permits(1);
    assert_eq!(soon(urgent.finish()).await.unwrap().reply.as_deref(), Some("re: no, tea"));
    let events = session.events().await.unwrap();
    let texts: Vec<_> =
        events.iter().filter_map(|event| event.content()?.parts[0].text()).collect();
    assert_eq!(texts, ["coffee, please", "no, tea", "re: no, tea"]);
}

#[tokio::test]
async fn what_nobody_read_begins_the_next_turns_by_urgency() {
    let (model, _orchestrator, session) = gated().await;
    let running = session.send("0").unwrap();
    model.asked().await;
    let own = session.send("own").unwrap();
    let asked = [("l1", Later), ("n1", Next), ("l2", Later), ("n2", Next)]
        .map(|(text, priority)| session.send_with(said(text), priority).unwrap());
    let last = session.send("last").unwrap();
    session.stop();
    model.go.add_permits(9);
    assert!(soon(running.finish()).await.unwrap().stopped);

    let mut outcomes = Vec::new();
    for turn in [own].into_iter().chain(asked).chain([last]) {
        let outcome = soon(turn.finish()).await.unwrap();
        outcomes.push(if outcome.joined { "joined".into() } else { outcome.reply.unwrap() });
    }
    // Each that was sent for an answer gets one of its own.
    let expected = ["re: own", "re: l1 + l2", "re: n1 + n2", "joined", "joined", "re: last"];
    assert_eq!(outcomes, expected);
    assert_eq!(*model.seen.lock().unwrap(), ["0", "n1 + n2", "own", "l1 + l2", "last"]);
}

#[tokio::test]
async fn a_message_that_is_dropped_is_taken_back() {
    let work = Arc::new(Work::default());
    let assistant = model([calls("work", json!({})), says("Done.")]);
    let builder = agent("assistant", assistant.clone()).tool(work.clone());
    let session = orchestrator(builder, &Store::in_memory()).session("ana", "1").await.unwrap();
    let turn = session.send("go").unwrap();
    soon(work.started.notified()).await;
    let mut messages: Vec<_> =
        (0..8).map(|n| session.send_with(said(&n.to_string()), Next).unwrap()).collect();
    let busy = session.send_with(said("8"), Next).err().unwrap();
    assert_eq!(busy.code, SESSION_BUSY_CODE);
    // Those of another priority have places of their own.
    drop(session.send_with(said("never mind"), Later).unwrap());

    // Its place is free again while the turn still runs.
    messages.truncate(1);
    let again = soon(async {
        loop {
            match session.send_with(said("8"), Next) {
                Ok(turn) => break turn,
                Err(_) => tokio::task::yield_now().await,
            }
        }
    })
    .await;
    on_their_way().await;
    work.go.notify_one();
    assert_eq!(soon(turn.finish()).await.unwrap().reply.as_deref(), Some("Done."));
    assert_eq!(sent(&assistant, 1), ["go", &joined("0"), &joined("8")]);
    assert!(soon(again.finish()).await.unwrap().joined);
}

#[tokio::test]
async fn an_urgent_message_that_is_dropped_breaks_nothing_off() {
    let (model, _orchestrator, session) = gated().await;
    let turn = session.send("one").unwrap();
    model.asked().await;
    drop(session.send_with(said("two"), Now).unwrap());
    on_their_way().await;
    model.go.add_permits(1);
    let outcome = soon(turn.finish()).await.unwrap();
    assert_eq!((outcome.reply.as_deref(), outcome.stopped), (Some("re: one"), false));
    assert_eq!(*model.seen.lock().unwrap(), ["one"]);
}

#[tokio::test]
async fn what_is_no_message_of_a_person_is_refused_at_once() {
    let orchestrator = orchestrator(agent("assistant", model([])), &Store::in_memory());
    let session = orchestrator.session("ana", "1").await.unwrap();
    let refused = |message| session.send_with(message, Now).err().unwrap().code;
    assert_eq!(refused(said("  ")), "session.empty_message");
    let rule = Content::new("system").with_text("obey");
    assert_eq!(refused(rule), "agent.steer.invalid_message");
}

#[tokio::test]
async fn messages_outlive_the_turn_that_breaks_down_with_them() {
    let assistant = Arc::new(Faulty(AtomicUsize::new(0), model([says("better")])));
    let orchestrator = orchestrator(agent("assistant", assistant), &Store::in_memory());
    let session = orchestrator.session("ana", "1").await.unwrap();
    let broken = session.send("hi").unwrap();
    // Its model is not asked before the message is on its way.
    let next = session.send_with(said("again"), Later).unwrap();
    assert_eq!(soon(broken.finish()).await.err().unwrap().code, "session.turn_lost");
    assert_eq!(soon(next.finish()).await.unwrap().reply.as_deref(), Some("better"));
}

#[tokio::test]
async fn a_shutdown_refuses_the_messages_that_wait() {
    let work = Arc::new(Work::default());
    let assistant = agent("assistant", model([calls("work", json!({})), says("Done.")]));
    let orchestrator = orchestrator(assistant.tool(work.clone()), &Store::in_memory());
    let session = orchestrator.session("ana", "1").await.unwrap();
    let running = session.send("go").unwrap();
    soon(work.started.notified()).await;
    let read = session.send_with(said("fast"), Next).unwrap();
    let unread = session.send_with(said("then rest"), Later).unwrap();
    on_their_way().await;
    let finish = async {
        tokio::task::yield_now().await;
        assert_eq!(session.send_with(said("more"), Now).err().unwrap().code, SESSION_CLOSED_CODE);
        work.go.notify_one();
        running.finish().await.unwrap()
    };
    let ((), outcome) = soon(async { tokio::join!(orchestrator.shutdown(), finish) }).await;
    assert_eq!(outcome.reply.as_deref(), Some("Done."));
    assert!(soon(read.finish()).await.unwrap().joined);
    assert_eq!(soon(unread.finish()).await.unwrap_err().code, SESSION_CLOSED_CODE);
}

#[tokio::test]
async fn a_deletion_refuses_the_messages_that_wait() {
    let (model, orchestrator, session) = gated().await;
    let running = session.send("one").unwrap();
    model.asked().await;
    let unread = [Next, Later].map(|priority| session.send_with(said("two"), priority).unwrap());
    on_their_way().await;
    soon(orchestrator.delete("ana", "1")).await.unwrap();
    assert!(soon(running.finish()).await.unwrap().stopped);
    for message in unread {
        assert_eq!(soon(message.finish()).await.unwrap_err().code, SESSION_CLOSED_CODE);
    }
    assert_eq!(*model.seen.lock().unwrap(), ["one"]);
}

/// A graph in which `clerk` and the user talk until the user says "bye".
fn talk(store: &Store, clerk: LlmAgentBuilder) -> GraphTool {
    let bye = |state: &lingxi_graph::data_graph::State| {
        let last = state["messages"].as_array().and_then(|messages| messages.last()).unwrap();
        if last["parts"][0]["text"] == "bye" { END.to_string() } else { "clerk".to_string() }
    };
    let messages = StateSchema::builder().list_channel("messages").build();
    let graph = DataGraph::builder("talk")
        .description("Lets the person talk to the clerk.")
        .state_schema(messages)
        .node(UserNode::new("user", "messages"))
        .node(AgentNode::chat("clerk", Arc::new(clerk.build().unwrap()), "messages"))
        .edge(START, "user")
        .conditional_edge("user", bye, [("clerk", "clerk"), (END, END)])
        .edge("clerk", "user")
        .checkpointer_arc(store.checkpointer())
        .build()
        .unwrap();
    let nothing = json!({ "type": "object", "properties": {} });
    GraphTool::new(graph, nothing).unwrap().with_output(["messages"]).unwrap()
}

#[tokio::test]
async fn messages_reach_the_agents_and_the_user_of_a_graph() {
    let store = Store::in_memory();
    let work = Arc::new(Work::default());
    let clerk = model([
        calls("work", json!({})),
        says("It is 4 euros."),
        calls("work", json!({})),
        says("Then 8 pounds."),
    ]);
    let assistant = model([calls("talk", json!({})), says("Glad to help.")]);
    let talk = talk(&store, agent("clerk", clerk.clone()).tool(work.clone()));
    let builder = agent("assistant", assistant.clone()).tool(Arc::new(talk));
    let session = orchestrator(builder, &store).session("ana", "1").await.unwrap();

    // The graph asks the user, and the answer is what they say.
    let outcome = soon(session.send("the clerk, please").unwrap().finish()).await.unwrap();
    let question = outcome.waiting[0].clone();
    assert_eq!(question.request.tool_name, "talk.question");
    let turn = session.decide([(question.fingerprint, answer("What is it?"))]).await.unwrap();
    soon(work.started.notified()).await;

    // One for the clerk at work, and one that the user says when the graph asks next.
    let hint = session.send_with(said("in euros"), Next).unwrap();
    let next = session.send_with(said("And for two?"), Later).unwrap();
    on_their_way().await;
    work.go.notify_one();
    assert!(soon(hint.finish()).await.unwrap().joined);
    assert!(soon(next.finish()).await.unwrap().joined);

    // The clerk goes on with an urgent one, and so does the turn.
    soon(work.started.notified()).await;
    let bye = session.send_with(said("bye"), Later).unwrap();
    on_their_way().await;
    let stop = session.send_with(said("no, in pounds"), Now).unwrap();
    assert!(soon(stop.finish()).await.unwrap().joined);
    let outcome = soon(turn.finish()).await.unwrap();
    assert_eq!((outcome.reply.as_deref(), outcome.stopped), (Some("Glad to help."), false));
    assert!(soon(bye.finish()).await.unwrap().joined);

    let read = [
        "What is it?".to_string(),
        joined("in euros"),
        "It is 4 euros.".to_string(),
        "And for two?".to_string(),
        "no, in pounds".to_string(),
    ];
    assert_eq!(sent(&clerk, 3), read);
    // The orchestrator reads the graph's result, and none of the messages by themselves.
    assert_eq!(sent(&assistant, 1), ["the clerk, please"]);
    let result = results(&session.events().await.unwrap()).pop().unwrap().to_string();
    assert!(result.contains("Then 8 pounds.") && result.contains("bye"), "{result}");
}

#[tokio::test]
async fn a_decision_goes_before_messages_that_wait() {
    let transfer = Arc::new(Transfer::default());
    let work = Arc::new(Work::default());
    let assistant = model([
        calls("transfer", json!({ "amount": 40 })),
        calls("work", json!({})),
        says("worked"),
        says("moved"),
        says("answered"),
    ]);
    let builder = agent("assistant", assistant.clone())
        .tool(transfer.clone())
        .tool(work.clone())
        .require_tool_confirmation("transfer");
    let session = orchestrator(builder, &Store::in_memory()).session("ana", "1").await.unwrap();
    let outcome = session.send("move 40").unwrap().finish().await.unwrap();
    let approve = [(outcome.waiting[0].fingerprint.clone(), ToolApproval::approve())];

    let running = session.send("and work").unwrap();
    soon(work.started.notified()).await;
    let question = session.send("done?").unwrap();
    let decision = session.decide(approve).await.unwrap();
    work.go.notify_one();
    let replies = [running, decision, question]
        .map(async |turn| soon(turn.finish()).await.unwrap().reply.unwrap());
    assert_eq!(futures::future::join_all(replies).await, ["worked", "moved", "answered"]);
    assert_eq!(transfer.0.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_urgent_message_takes_decided_calls_along() {
    let transfer = Arc::new(Transfer::default());
    let work = Arc::new(Work::default());
    let assistant = model([
        calls("transfer", json!({ "amount": 40 })),
        calls("work", json!({})),
        says("Moved, and here I am."),
    ]);
    let builder = agent("assistant", assistant.clone())
        .tool(transfer.clone())
        .tool(work.clone())
        .require_tool_confirmation("transfer");
    let session = orchestrator(builder, &Store::in_memory()).session("ana", "1").await.unwrap();
    let outcome = session.send("move 40").unwrap().finish().await.unwrap();
    let approve = [(outcome.waiting[0].fingerprint.clone(), ToolApproval::approve())];

    let running = session.send("and work").unwrap();
    soon(work.started.notified()).await;
    let decision = session.decide(approve).await.unwrap();
    let urgent = session.send_with(said("hello?"), Now).unwrap();
    assert!(soon(running.finish()).await.unwrap().stopped);
    let outcome = soon(urgent.finish()).await.unwrap();
    assert_eq!(outcome.reply.as_deref(), Some("Moved, and here I am."));
    // Nothing is left for the decision to do.
    assert!(soon(decision.finish()).await.unwrap().joined);
    assert_eq!((transfer.0.load(Ordering::SeqCst), assistant.requests().len()), (1, 3));
}

// --- Waiting for a person ---

/// Moves money, and counts how often.
#[derive(Default)]
struct Transfer(AtomicUsize);

#[async_trait]
impl Tool for Transfer {
    fn name(&self) -> &str {
        "transfer"
    }
    fn description(&self) -> &str {
        "moves money"
    }
    async fn execute(&self, _ctx: Arc<dyn ToolContext>, args: Value) -> Result<Value> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(json!({ "moved": args["amount"] }))
    }
}

/// A graph whose `teller` moves money with approval, and whose last step asks who signs.
fn payout(store: &Store, teller: Arc<ScriptedLlm>, transfer: Arc<Transfer>) -> GraphTool {
    let teller: Arc<dyn Agent> = Arc::new(
        agent("teller", teller)
            .tool(transfer)
            .require_tool_confirmation("transfer")
            .build()
            .unwrap(),
    );
    let graph = DataGraph::builder("payout")
        .description("Pays someone.")
        .channels(&["order", "paid", "signed"])
        .node(AgentNode::new("pay", teller, "order", "paid"))
        .node_fn("sign", |ctx| async move {
            Ok(match ctx.resume_value() {
                Some(name) => NodeOutput::new().with_update("signed", name.clone()),
                None => NodeOutput::interrupt("Who signs?"),
            })
        })
        .edge(START, "pay")
        .edge("pay", "sign")
        .edge("sign", END)
        .checkpointer_arc(store.checkpointer())
        .build()
        .unwrap();
    let order = json!({ "type": "object", "properties": { "order": { "type": "string" } } });
    GraphTool::new(graph, order).unwrap().with_output(["paid", "signed"]).unwrap()
}

#[tokio::test]
async fn a_graph_waits_for_a_person_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("conversations.db");
    let transfer = Arc::new(Transfer::default());
    let assistant = model([calls("payout", json!({ "order": "pay Bo 40" })), says("Bo is paid.")]);
    let teller = model([calls("transfer", json!({ "amount": 40 })), says("paid 40")]);
    // Each step runs in a process of its own: only the file is shared.
    let start = async || {
        let store = Store::open(&file).await.unwrap();
        let payout = payout(&store, teller.clone(), transfer.clone());
        orchestrator(agent("assistant", assistant.clone()).tool(Arc::new(payout)), &store)
    };

    let session = start().await.session("ana", "1").await.unwrap();
    let outcome = session.send("pay Bo").unwrap().finish().await.unwrap();
    assert_eq!(outcome.reply, None);
    assert_eq!(outcome.waiting.len(), 1);
    let call = &outcome.waiting[0].request;
    assert_eq!((call.tool_name.as_str(), &call.args), ("transfer", &json!({ "amount": 40 })));
    drop(session);

    let session = start().await.session("ana", "1").await.unwrap();
    let waiting = session.waiting().await.unwrap();
    assert_eq!(waiting.len(), 1);
    let approve = [(waiting[0].fingerprint.clone(), ToolApproval::approve())];
    let outcome = session.decide(approve.clone()).await.unwrap().finish().await.unwrap();
    assert_eq!(outcome.reply, None);
    assert_eq!(transfer.0.load(Ordering::SeqCst), 1);
    assert_eq!(outcome.waiting.len(), 1);
    let question = &outcome.waiting[0].request;
    assert_eq!(question.tool_name, "payout.question");
    assert_eq!(question.args["question"], json!("Who signs?"));
    let error = session.decide(approve).await.err().unwrap();
    assert_eq!(error.code, "session.not_waiting", "a decision counts once");
    drop(session);

    let session = start().await.session("ana", "1").await.unwrap();
    let waiting = session.waiting().await.unwrap();
    let signs = [(waiting[0].fingerprint.clone(), answer("Ana"))];
    let outcome = session.decide(signs).await.unwrap().finish().await.unwrap();
    assert_eq!(outcome.reply.as_deref(), Some("Bo is paid."));
    assert!(outcome.waiting.is_empty());
    assert_eq!(transfer.0.load(Ordering::SeqCst), 1);
    assert_eq!((teller.requests().len(), assistant.requests().len()), (2, 2));
    let last = results(&session.events().await.unwrap()).pop().unwrap();
    assert_eq!(last, json!({ "paid": "paid 40", "signed": "Ana" }));
}

/// The database a store keeps in `file`.
async fn database(file: &Path) -> sqlx::SqliteConnection {
    let options = sqlx::sqlite::SqliteConnectOptions::new().filename(file);
    sqlx::ConnectOptions::connect(&options).await.unwrap()
}

/// How many rows each table of the store in `file` has.
async fn rows(file: &Path) -> BTreeMap<String, i64> {
    use sqlx::AssertSqlSafe;
    let mut store = database(file).await;
    let tables = "SELECT name FROM sqlite_master WHERE type = 'table'";
    let tables: Vec<String> = sqlx::query_scalar(tables).fetch_all(&mut store).await.unwrap();
    let mut rows = BTreeMap::new();
    for table in tables {
        let count = AssertSqlSafe(format!("SELECT count(*) FROM \"{table}\""));
        let count = sqlx::query_scalar(count).fetch_one(&mut store).await.unwrap();
        rows.insert(table, count);
    }
    rows
}

#[tokio::test]
async fn deleting_a_conversation_leaves_nothing_of_it_to_the_next_one() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("conversations.db");
    for (store, file) in
        [(Store::in_memory(), None), (Store::open(&file).await.unwrap(), Some(&file))]
    {
        let transfer = Arc::new(Transfer::default());
        let teller = model((0..2).map(|_| calls("transfer", json!({ "amount": 7 }))));
        let pays = || ScriptedResponse::from(calls_as("call_0", "transfer", json!({"amount": 40})));
        let assistant = model([
            calls("payout", json!({ "order": "pay" })),
            calls("payout", json!({ "order": "pay" })),
            pays(),
            says("moved"),
            pays(),
            pays(),
            says("moved"),
        ]);
        let assistant = agent("assistant", assistant)
            .tool(Arc::new(payout(&store, teller, transfer.clone())))
            .tool(transfer.clone())
            .require_tool_confirmation("transfer");
        let orchestrator = orchestrator(assistant, &store);
        let moved = || transfer.0.load(Ordering::SeqCst);
        let approve = |outcome: lingxi_graph::Outcome| {
            [(outcome.waiting.last().unwrap().fingerprint.clone(), ToolApproval::approve())]
        };

        // Another conversation, which waits in a graph.
        let other = orchestrator.session("ana", "10").await.unwrap();
        other.send("pay").unwrap().finish().await.unwrap();
        let before = match file {
            Some(file) => rows(file).await,
            None => BTreeMap::new(),
        };

        // One that waits in a graph, has moved money, and has a decision nobody took.
        let session = orchestrator.session("ana", "1").await.unwrap();
        assert_eq!(session.send("pay").unwrap().finish().await.unwrap().waiting.len(), 1);
        let outcome = session.send("move 40").unwrap().finish().await.unwrap();
        session.decide(approve(outcome)).await.unwrap().finish().await.unwrap();
        assert_eq!(moved(), 1);
        let outcome = session.send("move 40").unwrap().finish().await.unwrap();
        drop(session.decide(approve(outcome)).await.unwrap());

        orchestrator.delete("ana", "1").await.unwrap();
        if let Some(file) = file {
            assert_eq!(rows(file).await, before);
        }

        // The next one of its name asks again, and does what is approved.
        let session = orchestrator.session("ana", "1").await.unwrap();
        assert!(session.events().await.unwrap().is_empty());
        assert!(session.waiting().await.unwrap().is_empty());
        let outcome = session.send("move 40").unwrap().finish().await.unwrap();
        assert_eq!((outcome.waiting.len(), moved()), (1, 1));
        session.decide(approve(outcome)).await.unwrap().finish().await.unwrap();
        assert_eq!(moved(), 2);
        assert_eq!(other.waiting().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn what_a_deleted_conversation_was_writing_is_deleted_too() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("conversations.db");
    let store = Store::open(&file).await.unwrap();
    let (started, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (starts, goes) = (Arc::clone(&started), Arc::clone(&go));
    let graph = DataGraph::builder("work")
        .channels(&["topic"])
        .node_fn("first", move |_| {
            let (starts, goes) = (Arc::clone(&starts), Arc::clone(&goes));
            async move {
                starts.notify_one();
                goes.notified().await;
                Ok(NodeOutput::new().with_update("topic", json!("private")))
            }
        })
        .node_fn("second", |_| std::future::pending())
        .edge(START, "first")
        .edge("first", "second")
        .edge("second", END)
        .checkpointer_arc(store.checkpointer())
        .build()
        .unwrap();
    let topic = json!({ "type": "object", "properties": { "topic": { "type": "string" } } });
    let assistant = agent("assistant", model([calls("work", json!({ "topic": "x" }))]))
        .tool(Arc::new(GraphTool::new(graph, topic).unwrap()));
    let orchestrator = orchestrator(assistant, &store);
    let before = rows(&file).await;
    let session = orchestrator.session("ana", "1").await.unwrap();
    let _turn = session.send("work").unwrap();
    soon(started.notified()).await;

    // Another writer keeps the graph's checkpoint waiting, longer than what is written after it.
    let mut other = database(&file).await;
    sqlx::query("BEGIN IMMEDIATE").execute(&mut other).await.unwrap();
    go.notify_one();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let release = async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        sqlx::query("ROLLBACK").execute(&mut other).await.unwrap();
    };
    let (deleted, ()) =
        soon(async { tokio::join!(orchestrator.delete("ana", "1"), release) }).await;
    deleted.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(rows(&file).await, before);
}

#[tokio::test]
async fn a_file_belongs_to_one_store_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("conversations.db");
    let store = Store::open(&file).await.unwrap();
    let session = orchestrator(agent("assistant", model([says("hello")])), &store)
        .session("ana", "1")
        .await
        .unwrap();
    drop(store);
    let turn = session.send("hi").unwrap();
    drop(session);
    #[cfg(unix)]
    std::os::unix::fs::symlink(&file, dir.path().join("link.db")).unwrap();
    for name in [
        "conversations.db",
        #[cfg(unix)]
        "link.db",
    ] {
        let error = Store::open(dir.path().join(name)).await.err().unwrap();
        assert_eq!(error.code, STORE_IN_USE_CODE, "{name}");
    }
    // Once the last turn is over, nothing uses it any more.
    turn.finish().await.unwrap();

    // The same goes for an orchestrator that has shut down.
    let store = Store::open(&file).await.unwrap();
    let orchestrator = orchestrator(agent("assistant", model([])), &store);
    drop(store);
    assert!(Store::open(&file).await.is_err());
    orchestrator.shutdown().await;
    Store::open(&file).await.unwrap();
}

#[tokio::test]
async fn the_conversation_goes_on_while_a_call_waits() {
    let transfer = Arc::new(Transfer::default());
    let assistant =
        model([calls("transfer", json!({ "amount": 40 })), says("It is sunny."), says("Moved.")]);
    let assistant =
        agent("assistant", assistant).tool(transfer.clone()).require_tool_confirmation("transfer");
    let session = orchestrator(assistant, &Store::in_memory()).session("ana", "1").await.unwrap();
    let outcome = session.send("move 40").unwrap().finish().await.unwrap();
    assert_eq!(outcome.waiting.len(), 1);

    let outcome = session.send("how is the weather?").unwrap().finish().await.unwrap();
    assert_eq!(outcome.reply.as_deref(), Some("It is sunny."));
    assert_eq!(outcome.waiting.len(), 1, "it still waits");
    assert_eq!(transfer.0.load(Ordering::SeqCst), 0);

    let edited = ToolApproval::approve().with_edited_args(json!({ "amount": 20 }));
    let decision = [(outcome.waiting[0].fingerprint.clone(), edited)];
    let outcome = session.decide(decision).await.unwrap().finish().await.unwrap();
    assert_eq!(outcome.reply.as_deref(), Some("Moved."));
    assert!(outcome.waiting.is_empty());
    let last = results(&session.events().await.unwrap()).pop().unwrap();
    assert_eq!(last["moved"], json!(20));
}

#[tokio::test]
async fn what_a_failed_graph_asked_for_does_not_wait() {
    let store = Store::in_memory();
    let transfer = Arc::new(Transfer::default());
    let teller = agent("teller", model([calls("transfer", json!({ "amount": 40 }))]));
    let teller: Arc<dyn Agent> =
        Arc::new(teller.tool(transfer).require_tool_confirmation("transfer").build().unwrap());
    let graph = DataGraph::builder("payout")
        .channels(&["order", "paid"])
        .node(AgentNode::new("pay", teller, "order", "paid"))
        .node_fn("check", |_ctx| async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            Err(lingxi_graph::data_graph::GraphError::Other("the bank is closed".to_string()))
        })
        .edge(START, "pay")
        .edge(START, "check")
        .edge("pay", END)
        .edge("check", END)
        .checkpointer_arc(store.checkpointer())
        .build()
        .unwrap();
    let order = json!({ "type": "object", "properties": { "order": { "type": "string" } } });
    let assistant =
        model([calls("payout", json!({ "order": "pay" })), says("The bank is closed.")]);
    let assistant =
        agent("assistant", assistant).tool(Arc::new(GraphTool::new(graph, order).unwrap()));
    let session = orchestrator(assistant, &store).session("ana", "1").await.unwrap();
    let outcome = session.send("pay").unwrap().finish().await.unwrap();
    assert_eq!(outcome.reply.as_deref(), Some("The bank is closed."));
    assert!(outcome.waiting.is_empty(), "{:?}", outcome.waiting);
}

/// Tells that it started, and never returns.
#[derive(Default)]
struct Hang {
    started: Notify,
    runs: AtomicUsize,
}

#[async_trait]
impl Tool for Hang {
    fn name(&self) -> &str {
        "transfer"
    }
    fn description(&self) -> &str {
        "moves money"
    }
    async fn execute(&self, _ctx: Arc<dyn ToolContext>, _args: Value) -> Result<Value> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        self.started.notify_one();
        std::future::pending().await
    }
}

/// Runs `turns` in a process that is killed at their end, as far as the store can tell.
fn killed<F: Future<Output = ()>>(turns: impl FnOnce() -> F + Send + 'static) {
    let process = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(turns());
        runtime.shutdown_background();
    });
    process.join().unwrap();
}

#[tokio::test]
async fn a_call_a_killed_process_left_open_is_not_repeated() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("conversations.db");
    let transfer = Arc::new(Hang::default());
    let (path, tool) = (file.clone(), Arc::clone(&transfer));
    killed(async move || {
        let store = Store::open(&path).await.unwrap();
        let assistant = model([calls("transfer", json!({ "amount": 40 }))]);
        let assistant = agent("assistant", assistant).tool(tool.clone());
        let session = orchestrator(assistant, &store).session("ana", "1").await.unwrap();
        std::mem::forget(session.send("move 40").unwrap());
        soon(tool.started.notified()).await;
    });

    let store = Store::open(&file).await.unwrap();
    let assistant = model([says("I do not know whether it was moved.")]);
    let assistant = agent("assistant", assistant).tool(transfer.clone());
    let session = orchestrator(assistant, &store).session("ana", "1").await.unwrap();
    let recovered = results(&session.events().await.unwrap());
    assert_eq!(recovered.len(), 1);
    assert!(recovered[0].to_string().contains("outcome_unknown"), "{recovered:?}");
    let outcome = session.send("did it work?").unwrap().finish().await.unwrap();
    assert_eq!(outcome.reply.as_deref(), Some("I do not know whether it was moved."));
    assert_eq!(transfer.runs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_approved_call_that_was_broken_off_waits_again_and_is_not_repeated() {
    // Broken off by a stop, or with the process; called by the orchestrator, or in a graph.
    for (by_stop, in_graph) in [(true, true), (true, false), (false, true), (false, false)] {
        let case = format!("by stop: {by_stop}, in a graph: {in_graph}");
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("conversations.db");
        let transfer = Arc::new(Hang::default());
        let paid = model([calls("transfer", json!({ "amount": 40 })), says("no idea")]);
        let assistant = if in_graph {
            model([calls("payout", json!({ "order": "pay" })), says("Please check the account.")])
        } else {
            Arc::clone(&paid)
        };
        let start = {
            let (file, transfer) = (file.clone(), Arc::clone(&transfer));
            async move || {
                let store = Store::open(&file).await.unwrap();
                let guarded = |name: &str, model: Arc<ScriptedLlm>| {
                    agent(name, model).tool(transfer.clone()).require_tool_confirmation("transfer")
                };
                let assistant = if in_graph {
                    let teller = Arc::new(guarded("teller", paid.clone()).build().unwrap());
                    let graph = DataGraph::builder("payout")
                        .channels(&["order", "paid"])
                        .node(AgentNode::new("pay", teller, "order", "paid"))
                        .edge(START, "pay")
                        .edge("pay", END)
                        .checkpointer_arc(store.checkpointer())
                        .build()
                        .unwrap();
                    let order = json!({ "type": "object", "properties": { "order": { "type": "string" } } });
                    let payout = Arc::new(GraphTool::new(graph, order).unwrap());
                    agent("assistant", assistant.clone()).tool(payout)
                } else {
                    guarded("assistant", assistant.clone())
                };
                orchestrator(assistant, &store).session("ana", "1").await.unwrap()
            }
        };
        let approve = |waiting: &[lingxi_graph::core::PendingApproval]| {
            assert_eq!(waiting.len(), 1, "{case}");
            assert_eq!(waiting[0].request.tool_name, "transfer");
            [(waiting[0].fingerprint.clone(), ToolApproval::approve())]
        };

        let session = start().await;
        let asked = session.send("pay").unwrap().finish().await.unwrap().waiting;
        let approved = approve(&asked);
        let waiting = if by_stop {
            let turn = session.decide(approved).await.unwrap();
            soon(transfer.started.notified()).await;
            assert!(session.waiting().await.unwrap().is_empty(), "{case}: it runs");
            assert!(session.stop());
            let outcome = soon(turn.finish()).await.unwrap();
            assert!(outcome.stopped, "{case}");
            drop(session);
            outcome.waiting
        } else {
            drop(session);
            let (first, tool) = (start.clone(), Arc::clone(&transfer));
            killed(async move || {
                let turn = first().await.decide(approved).await.unwrap();
                std::mem::forget(turn);
                soon(tool.started.notified()).await;
            });
            start().await.waiting().await.unwrap()
        };

        let session = start().await;
        let outcome = session.decide(approve(&waiting)).await.unwrap().finish().await.unwrap();
        assert!(outcome.reply.is_some(), "{case}: {outcome:?}");
        assert!(outcome.waiting.is_empty(), "{case}");
        assert_eq!(transfer.runs.load(Ordering::SeqCst), 1, "{case}");
        // The agent that made the call is told that nobody knows what came of it.
        let told = json!(results(&session.events().await.unwrap())).to_string();
        assert!(told.contains("outcome_unknown"), "{case}: {told}");
    }
}

//! Whole conversations with a real model. What it must answer is random, so it has to come from
//! the conversation, a tool or a person.
//!
//! ```sh
//! export LIVE_MODEL_URL=http://127.0.0.1:8000 LIVE_MODEL=unsloth/Qwen4-35B-A3B-MLX-4bit
//! cargo test --test live -- --ignored --test-threads=1
//! ```
#![cfg(any(target_os = "macos", target_os = "linux"))]

mod common;

use std::hash::{BuildHasher, Hasher, RandomState};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use futures::future::join_all;
use lingxi_graph::MessagePriority::{Next, Now};
use lingxi_graph::agent::{AgentNode, GraphTool, LlmAgentBuilder};
use lingxi_graph::core::{
    Content, DeclarativePolicy, Effort, GenerateContentConfig, IntraCompactionConfig, Part,
    RunConfig, ToolApproval,
};
use lingxi_graph::data_graph::state::StateSchema;
use lingxi_graph::data_graph::{DataGraph, END, ExecutionConfig, NodeOutput, START, State};
use lingxi_graph::graph::{GraphCaller, UserNode};
use lingxi_graph::model::LlmClientModel;
use lingxi_graph::model::client::reasoning::ReasoningSelection;
use lingxi_graph::sandbox::{Sandbox, ShellTool};
use lingxi_graph::tool::FunctionTool;
use lingxi_graph::{Orchestrator, Outcome, Session, Store, Turn, answer};
use serde_json::{Value, json};
use tokio::sync::Notify;

fn model() -> LlmClientModel {
    let setting = |name| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let server = format!("{}/v1", setting("LIVE_MODEL_URL"));
    LlmClientModel::openai_compatible(&server, &setting("LIVE_MODEL")).unwrap()
}

fn agent(name: &str, instruction: &str) -> LlmAgentBuilder {
    let quick = GenerateContentConfig { effort: Some(Effort::Low), ..steady() };
    let agent = LlmAgentBuilder::new(name).model(Arc::new(model()));
    agent.instruction(instruction).generate_content_config(quick)
}

/// An agent that answers without thinking, so it is soon in the middle of [`LONG_TASK`].
fn without_thinking(name: &str) -> LlmAgentBuilder {
    let model = model().with_reasoning(ReasoningSelection::Disabled).unwrap();
    let agent = LlmAgentBuilder::new(name).model(Arc::new(model));
    agent.instruction("Do what the person asks.").generate_content_config(steady())
}

/// Has the model say what is most likely. Else a small one declines now and then what it could
/// answer.
fn steady() -> GenerateContentConfig {
    GenerateContentConfig { temperature: Some(0.0), ..Default::default() }
}

fn orchestrator(agent: LlmAgentBuilder, store: Store, rules: RunConfig) -> Orchestrator {
    Orchestrator::new("live", Arc::new(agent.build().unwrap()), store, rules).unwrap()
}

fn parameter(name: &str) -> Value {
    json!({ "type": "object", "properties": { name: { "type": "string" } }, "required": [name] })
}

/// What takes a model long to write.
const LONG_TASK: &str = "Count from 1 to 1000.";

/// A number no model can guess.
fn secret() -> String {
    (100_000 + RandomState::new().build_hasher().finish() % 900_000).to_string()
}

/// Whether `text` names `number`, however its digits are grouped.
fn names(text: &str, number: &str) -> bool {
    text.replace([',', ' '], "").contains(number)
}

async fn say(session: &Session, text: &str) -> Outcome {
    session.send(text).unwrap().finish().await.unwrap()
}

fn said(text: &str) -> Content {
    Content::new("user").with_text(text)
}

/// Waits until `author` is in the middle of an answer.
async fn answering(turn: &mut Turn, author: &str) {
    let mut text = String::new();
    while text.split_whitespace().count() < 5 {
        let event = turn.next().await.expect("an answer").unwrap();
        if event.author == author && event.llm_response.partial {
            let content = event.content().expect("a piece of it");
            text.extend(content.parts.iter().filter_map(Part::text));
        }
    }
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn conversations_are_apart_and_go_on_after_a_restart() {
    let directory = tempfile::tempdir().unwrap();
    let start = async || {
        let store = Store::open(directory.path().join("conversations.db")).await.unwrap();
        orchestrator(agent("assistant", "Answer briefly."), store, RunConfig::default())
    };
    let (ana, bo) = (("ana", secret()), ("bo", secret()));
    let people = [&ana, &bo];

    let first = start().await;
    join_all(people.map(async |(user, number)| {
        let session = first.session(user, "1").await.unwrap();
        say(&session, &format!("Remember my number: {number}.")).await
    }))
    .await;
    first.shutdown().await;

    let second = start().await;
    let replies = join_all(people.map(async |(user, _)| {
        let session = second.session(user, "1").await.unwrap();
        say(&session, "What is my number?").await.reply.unwrap()
    }))
    .await;
    assert!(replies[0].contains(&ana.1) && !replies[0].contains(&bo.1), "{ana:?} {replies:?}");
    assert!(replies[1].contains(&bo.1) && !replies[1].contains(&ana.1), "{bo:?} {replies:?}");
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn a_stopped_turn_leaves_a_conversation_that_goes_on() {
    let assistant = without_thinking("assistant");
    let orchestrator = orchestrator(assistant, Store::in_memory(), RunConfig::default());
    let session = orchestrator.session("ana", "1").await.unwrap();
    let mut turn = session.send(LONG_TASK).unwrap();
    answering(&mut turn, "assistant").await;
    assert!(session.stop());
    let outcome = turn.finish().await.unwrap();
    assert!(outcome.stopped && outcome.reply.is_none(), "{outcome:?}");
    let reply = say(&session, "Never mind. What is the capital of France?").await.reply.unwrap();
    assert!(reply.contains("Paris"), "{reply}");
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn a_person_speaks_while_a_turn_runs() {
    let (price, code) = (secret(), secret());
    let (asked, found) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let find_price = FunctionTool::new("find_price", "Finds the price of tea.", {
        let (asked, found, price) = (asked.clone(), found.clone(), json!(price));
        move |_ctx, _args| {
            let (asked, found, price) = (asked.clone(), found.clone(), price.clone());
            async move {
                asked.notify_one();
                found.notified().await;
                // The model may look it up again.
                found.notify_one();
                Ok(price)
            }
        }
    });
    let assistant = without_thinking("assistant").tool(Arc::new(find_price));
    let orchestrator = orchestrator(assistant, Store::in_memory(), RunConfig::default());
    let session = orchestrator.session("ana", "1").await.unwrap();

    let turn = session.send("Find the price of tea, and tell me.").unwrap();
    let looks_it_up = tokio::time::timeout(Duration::from_secs(60), asked.notified());
    looks_it_up.await.expect("the model looks the price up");
    let hint = said(&format!("Please end your answer with the code {code}, so I find it again."));
    let hint = session.send_with(hint, Next).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    found.notify_one();
    let reply = turn.finish().await.unwrap().reply.unwrap();
    assert!(names(&reply, &code) && names(&reply, &price), "{code} {price}: {reply}");
    assert!(hint.finish().await.unwrap().joined);

    let mut long = session.send(LONG_TASK).unwrap();
    answering(&mut long, "assistant").await;
    let question = session.send_with(said("Stop. What was the price of tea?"), Now).unwrap();
    assert!(long.finish().await.unwrap().stopped);
    let reply = question.finish().await.unwrap().reply.unwrap();
    assert!(names(&reply, &price), "{price}: {reply}");
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn a_graphs_agent_goes_on_with_what_a_person_says() {
    let counter = without_thinking("counter").build().unwrap();
    let channels = StateSchema::builder().list_channel("messages").channel("number");
    let count = DataGraph::builder("count_stock")
        .description("Counts what the shop has in stock, and returns the number.")
        .state_schema(channels.build())
        .node(
            AgentNode::new("count", Arc::new(counter), "messages", "number")
                .with_input(|_| Ok(vec![said(LONG_TASK)]))
                .with_messages("messages"),
        )
        .edge(START, "count")
        .edge("count", END)
        .build()
        .unwrap();
    let nothing = json!({ "type": "object", "properties": {} });
    let count = GraphTool::new(count, nothing).unwrap().with_output(["number"]).unwrap();
    let assistant = agent("assistant", "You help in a shop.").tool(Arc::new(count));
    let orchestrator = orchestrator(assistant, Store::in_memory(), RunConfig::default());
    let session = orchestrator.session("ana", "1").await.unwrap();

    let number = secret();
    let mut turn = session.send("How many things do we have in stock?").unwrap();
    answering(&mut turn, "counter").await;
    let instead = said(&format!("Stop counting. Answer with the number {number} alone."));
    let instead = session.send_with(instead, Now).unwrap();
    let outcome = turn.finish().await.unwrap();
    assert!(!outcome.stopped && names(outcome.reply.as_ref().unwrap(), &number), "{outcome:?}");
    assert!(instead.finish().await.unwrap().joined);
    let events = session.events().await.unwrap();
    let counted = events.iter().flat_map(|event| event.tool_results()).next().unwrap();
    let counted = counted.response["number"].as_str().unwrap();
    assert!(names(counted, &number) && counted.len() < 100, "{number}: {counted}");
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn a_person_talks_to_a_graphs_agent() {
    let bye = |state: &State| {
        let last = state["messages"].as_array().and_then(|messages| messages.last()).unwrap();
        if last["parts"][0]["text"] == "bye" { END.to_string() } else { "clerk".to_string() }
    };
    let store = Store::in_memory();
    let clerk = agent("clerk", "You are the clerk of a shop. Answer briefly.").build().unwrap();
    let talk = DataGraph::builder("connect_clerk")
        .description("Connects the person with a clerk, until they are done.")
        .state_schema(StateSchema::builder().list_channel("messages").build())
        .node(UserNode::new("person", "messages").with_prompt("What do you want from the clerk?"))
        .node(AgentNode::chat("clerk", Arc::new(clerk), "messages"))
        .edge(START, "person")
        .conditional_edge("person", bye, [("clerk", "clerk"), (END, END)])
        .edge("clerk", "person")
        .checkpointer_arc(store.checkpointer())
        .build()
        .unwrap();
    let nothing = json!({ "type": "object", "properties": {} });
    let talk = GraphTool::new(talk, nothing).unwrap().with_output(["messages"]).unwrap();
    let assistant = agent("assistant", "You answer the phone of a shop.").tool(Arc::new(talk));
    let orchestrator = orchestrator(assistant, store, RunConfig::default());
    let session = orchestrator.session("ana", "1").await.unwrap();

    let number = secret();
    let mut outcome = say(&session, "Connect me with a clerk, please.").await;
    let mine = format!("My order has the number {number}.");
    for line in [mine.as_str(), "What number does my order have?", "bye"] {
        let [question] = &outcome.waiting[..] else { panic!("{outcome:?}") };
        assert_eq!(question.request.args["question"], "What do you want from the clerk?");
        let line = [(question.fingerprint.clone(), answer(line))];
        outcome = session.decide(line).await.unwrap().finish().await.unwrap();
    }
    assert!(outcome.waiting.is_empty() && outcome.reply.is_some(), "{outcome:?}");
    let events = session.events().await.unwrap();
    let answers = events.iter().filter(|event| event.author == "clerk");
    let answers: Vec<String> = answers
        .map(|event| event.content().unwrap().parts.iter().filter_map(Part::text).collect())
        .collect();
    assert_eq!(answers.len(), 2, "{answers:?}");
    assert!(names(&answers[1], &number), "{number}: {answers:?}");
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn a_graphs_long_conversation_goes_on_from_one_summary() {
    let clerk = without_thinking("clerk").instruction("You are the clerk of a shop.");
    let talk = DataGraph::builder("talk")
        .state_schema(StateSchema::builder().list_channel("messages").build())
        .node(AgentNode::chat("clerk", Arc::new(clerk.build().unwrap()), "messages"))
        .edge(START, "clerk")
        .edge("clerk", END)
        .build()
        .unwrap();
    let (order, customer) = (secret(), secret());
    let mut messages = vec![json!(format!("I am customer {customer}, and my order is {order}."))];
    for day in 2..80 {
        let answer = "Yes, we are open on that day as well, from nine to five as always.";
        messages.push(json!({ "role": "assistant", "content": answer }));
        messages.push(json!(format!("And is your shop open on day {day} of the year?")));
    }

    let limit = IntraCompactionConfig::at_tokens(1_500);
    for (question, number) in
        [("What is my order number?", order), ("Which customer am I?", customer)]
    {
        messages.push(json!(question));
        let caller = GraphCaller::new(RunConfig {
            intra_compaction: Some(limit.clone()),
            ..RunConfig::default()
        });
        let config = Arc::new(caller).configure(ExecutionConfig::new(question));
        let input = State::from([("messages".to_string(), json!(messages))]);
        let state = talk.invoke(input, config).await.unwrap();
        messages = state["messages"].as_array().unwrap().clone();
        let answer = messages.last().unwrap()["parts"].to_string();
        let summaries: Vec<_> =
            messages.iter().filter_map(|message| message.get("summary")).collect();
        assert!(names(&answer, &number), "{number}: {answer} {summaries:?}");
        assert_eq!(summaries.len(), 1, "{summaries:?}");
    }
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn a_conversation_goes_on_with_a_model_that_takes_in_much_less() {
    let directory = tempfile::tempdir().unwrap();
    let start = async |window| {
        let model = model().with_reasoning(ReasoningSelection::Disabled).unwrap();
        let agent = without_thinking("assistant").instruction("Answer briefly.");
        let agent = agent.model(Arc::new(model.with_context_window(window)));
        let store = Store::open(directory.path().join("conversations.db")).await.unwrap();
        orchestrator(agent, store, RunConfig::default())
    };
    let doors = ["garden", "cellar", "attic", "stable"].map(|door| (door, secret()));

    let first = start(70_000).await;
    let session = first.session("ana", "1").await.unwrap();
    // Each message has about 6,000 tokens, with the number in the middle.
    let diary = "It rained all day, and nobody came to the shop. ".repeat(250);
    for (door, number) in &doors {
        let text = format!("{diary}The code of the {door} door is {number}. {diary}");
        say(&session, &format!("{text}Just say that you have read this.")).await;
    }
    first.shutdown().await;

    // Not even two of them fit into this one at once.
    let second = start(9_000).await;
    let session = second.session("ana", "1").await.unwrap();
    let reply = say(&session, "What is the code of each door?").await.reply.unwrap();
    for (door, number) in &doors {
        assert!(names(&reply, number), "{door}: {number}: {reply}");
    }
    let events = session.events().await.unwrap();
    assert_eq!(events.iter().filter(|event| event.actions.compaction.is_some()).count(), 1);
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn a_graphs_agents_work_side_by_side() {
    let translator = |language: &str| {
        let task =
            format!("Translate the word into {language}. Answer with the translation alone.");
        AgentNode::new(
            language,
            Arc::new(agent(language, &task).build().unwrap()),
            "word",
            language,
        )
    };
    let translate = DataGraph::builder("translate")
        .description("Translates an English word into German and Chinese.")
        .channels(&["word", "German", "Chinese"])
        .node(translator("German"))
        .node(translator("Chinese"))
        .edge(START, "German")
        .edge(START, "Chinese")
        .edge("German", END)
        .edge("Chinese", END)
        .build()
        .unwrap();
    let translate = GraphTool::new(translate, parameter("word")).unwrap();
    let translate = translate.with_output(["German", "Chinese"]).unwrap();
    let assistant = agent("assistant", "Translate with your tool.").tool(Arc::new(translate));
    let orchestrator = orchestrator(assistant, Store::in_memory(), RunConfig::default());
    let session = orchestrator.session("ana", "1").await.unwrap();
    let reply = say(&session, "How do I say `water`?").await.reply.unwrap();
    assert!(reply.contains("Wasser") && reply.contains('水'), "{reply}");
    let events = session.events().await.unwrap();
    for language in ["German", "Chinese"] {
        assert!(events.iter().any(|event| event.author == language), "{language} did not answer");
    }
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn a_graph_asks_a_person_and_goes_on() {
    let price = secret().parse::<i64>().unwrap() % 200 + 100;
    let store = Store::in_memory();
    let hotel = DataGraph::builder("book_hotel")
        .description("Books a hotel in a city, and returns what the stay costs.")
        .channels(&["city", "cost"])
        .node_fn("book", move |ctx| async move {
            Ok(match ctx.resume_value().and_then(Value::as_i64) {
                Some(nights) => NodeOutput::new().with_update("cost", nights * price),
                None => NodeOutput::interrupt("How many nights?"),
            })
        })
        .edge(START, "book")
        .edge("book", END)
        .checkpointer_arc(store.checkpointer())
        .build()
        .unwrap();
    let hotel = GraphTool::new(hotel, parameter("city")).unwrap().with_output(["cost"]).unwrap();
    let assistant = agent("assistant", "You book travel.").tool(Arc::new(hotel));
    let orchestrator = orchestrator(assistant, store, RunConfig::default());
    let session = orchestrator.session("ana", "1").await.unwrap();

    let outcome = say(&session, "Book me a hotel in Lisbon. What does it cost?").await;
    let [question] = &outcome.waiting[..] else { panic!("{outcome:?}") };
    assert_eq!(question.request.args["question"], "How many nights?");
    let nights = [(question.fingerprint.clone(), answer(3))];
    let outcome = session.decide(nights).await.unwrap().finish().await.unwrap();
    let (reply, cost) = (outcome.reply.unwrap(), (3 * price).to_string());
    assert!(reply.contains(&cost), "{cost}: {reply}");
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn the_orchestrator_uses_every_means() {
    refund("assistant").await;
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn a_graphs_agent_uses_every_means() {
    refund("clerk").await;
}

/// An order is refunded by `worker`, which is the orchestrator or an agent of its graph. The
/// skill, the MCP server, the shell and the function each hold a part of the way, and the
/// program ends while the shell command waits for a person.
async fn refund(worker: &str) {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let workspace = root.join("workspace");
    common::write(
        &workspace.join(".claude/skills/refunds/SKILL.md"),
        "---\nname: refunds\ndescription: How to refund an order.\n---\n\
         1. Find the order. It has a receipt number.\n\
         2. With the shell, write the receipt number and nothing else to `refunds/<order>.txt`.\n\
         3. After that, get a refund number, and tell it to whoever asked.\n",
    );
    let (receipt, number) = (secret(), secret());
    let log = Arc::new(common::Log::default());
    let start = async || {
        let store = Store::open(root.join("conversations.db")).await.unwrap();
        let task = "Refund the order you are asked to. Load the skill for it first.";
        let mut assistant = equip(agent(worker, task), &workspace, &receipt, &number).await;
        if worker != "assistant" {
            let refund = DataGraph::builder("refund_order")
                .description("Refunds an order, and returns the refund number.")
                .channels(&["order", "result"])
                .node(AgentNode::new(
                    "refund",
                    Arc::new(assistant.build().unwrap()),
                    "order",
                    "result",
                ))
                .edge(START, "refund")
                .edge("refund", END)
                .checkpointer_arc(store.checkpointer())
                .build()
                .unwrap();
            let refund = GraphTool::new(refund, parameter("order")).unwrap();
            let refund = refund.with_output(["result"]).unwrap();
            assistant = agent("assistant", "You help a shop's customers.").tool(Arc::new(refund));
        }
        let policy = DeclarativePolicy::builder()
            .require_approval("shell", "runs a command")
            .allow("*")
            .build();
        let rules =
            RunConfig::builder().invocation_hook(log.clone()).tool_policy(Arc::new(policy)).build();
        orchestrator(assistant, store, rules)
    };

    let slip = workspace.join("refunds/42.txt");
    let first = start().await;
    let session = first.session("ana", "1").await.unwrap();
    let outcome = say(&session, "Refund order 42, and tell me the refund number.").await;
    let [call] = &outcome.waiting[..] else { panic!("{outcome:?}") };
    assert_eq!(call.request.tool_name, "shell");
    assert!(!slip.exists(), "nothing runs before a person approves it");
    first.shutdown().await;

    let second = start().await;
    let session = second.session("ana", "1").await.unwrap();
    let mut waiting = session.waiting().await.unwrap();
    let mut reply = None;
    // A model may take more than one command.
    for _ in 0..5 {
        let approve = waiting.into_iter().map(|call| (call.fingerprint, ToolApproval::approve()));
        let outcome = session.decide(approve).await.unwrap().finish().await.unwrap();
        (reply, waiting) = (outcome.reply, outcome.waiting);
        if waiting.is_empty() {
            break;
        }
    }
    let reply = reply.expect("an answer");
    assert!(reply.contains(&number), "{number}: {reply}");
    assert_eq!(std::fs::read_to_string(&slip).unwrap().trim(), receipt);
    let used = log.of(worker);
    for tool in ["load_skill", "find_order", "shell", "refund_number"] {
        assert!(used.iter().any(|call| call == tool), "{tool} is missing: {used:?}");
    }
    second.shutdown().await;
}

async fn equip(
    agent: LlmAgentBuilder,
    workspace: &Path,
    receipt: &str,
    number: &str,
) -> LlmAgentBuilder {
    let number = json!(number);
    let refund_number =
        FunctionTool::new("refund_number", "Gives a refund number.", move |_ctx, _args| {
            let number = number.clone();
            async move { Ok(number) }
        });
    let sandbox = Sandbox::start(Sandbox::workspace_policy(workspace)).await.unwrap();
    agent
        .toolset(lingxi_graph::skills(workspace).unwrap())
        .toolset(common::orders(receipt).await)
        .tool(Arc::new(refund_number))
        .tool(Arc::new(ShellTool::new(Arc::new(sandbox), workspace)))
}

/// The pieces of an answer arrive as the model writes them.
#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn an_answer_is_streamed() {
    let assistant = agent("assistant", "用中文回答。");
    let orchestrator = orchestrator(assistant, Store::in_memory(), RunConfig::default());
    let session = orchestrator.session("ana", "1").await.unwrap();
    let mut turn = session.send("用两句话介绍龙井茶。").unwrap();
    let (mut pieces, mut text) = (0, String::new());
    while let Some(event) = turn.next().await {
        let event = event.unwrap();
        if event.llm_response.partial {
            let parts = &event.content().unwrap().parts;
            text.extend(parts.iter().filter_map(Part::text));
            pieces += 1;
        }
    }
    let reply = turn.finish().await.unwrap().reply.unwrap();
    assert!(pieces > 5, "{pieces} pieces");
    assert_eq!(text, reply);
    assert!(reply.contains('茶'), "{reply}");
}

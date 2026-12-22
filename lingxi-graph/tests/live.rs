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

use futures::StreamExt;
use futures::future::join_all;
use lingxi_graph::agent::{AgentNode, GraphTool, LlmAgentBuilder};
use lingxi_graph::core::{
    DeclarativePolicy, Effort, GenerateContentConfig, Llm, Part, RunConfig, ToolApproval,
};
use lingxi_graph::data_graph::{DataGraph, END, NodeOutput, START};
use lingxi_graph::model::LlmClientModel;
use lingxi_graph::sandbox::{Sandbox, ShellTool};
use lingxi_graph::tool::FunctionTool;
use lingxi_graph::{Orchestrator, Outcome, Session, Store, answer};
use serde_json::{Value, json};

fn model() -> Arc<dyn Llm> {
    let setting = |name| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let server = format!("{}/v1", setting("LIVE_MODEL_URL"));
    Arc::new(LlmClientModel::openai_compatible(&server, &setting("LIVE_MODEL")).unwrap())
}

fn agent(name: &str, instruction: &str) -> LlmAgentBuilder {
    let quick = GenerateContentConfig { effort: Some(Effort::Low), ..Default::default() };
    let agent = LlmAgentBuilder::new(name).model(model());
    agent.instruction(instruction).generate_content_config(quick)
}

fn orchestrator(agent: LlmAgentBuilder, store: Store, rules: RunConfig) -> Orchestrator {
    Orchestrator::new("live", Arc::new(agent.build().unwrap()), store, rules).unwrap()
}

fn parameter(name: &str) -> Value {
    json!({ "type": "object", "properties": { name: { "type": "string" } }, "required": [name] })
}

/// A number no model can guess.
fn secret() -> String {
    (100_000 + RandomState::new().build_hasher().finish() % 900_000).to_string()
}

async fn say(session: &Session, text: &str) -> Outcome {
    session.send(text).unwrap().finish().await.unwrap()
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
    let assistant = agent("assistant", "Do what the person asks.");
    let orchestrator = orchestrator(assistant, Store::in_memory(), RunConfig::default());
    let session = orchestrator.session("ana", "1").await.unwrap();
    let mut turn = session.send("Write a story of a thousand words about tea.").unwrap();
    while let Some(event) = turn.next().await {
        if event
            .unwrap()
            .content()
            .is_some_and(|said| said.parts.iter().any(|p| p.text().is_some()))
        {
            break;
        }
    }
    assert!(session.stop());
    let outcome = turn.finish().await.unwrap();
    assert!(outcome.stopped && outcome.reply.is_none(), "{outcome:?}");
    let reply = say(&session, "Never mind. What is the capital of France?").await.reply.unwrap();
    assert!(reply.contains("Paris"), "{reply}");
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

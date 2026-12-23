//! A conversation in the terminal, with a graph, a sandboxed shell, and the skills of the
//! current directory. It continues when it is started again: it is kept in `chat.db`.
//!
//! ```sh
//! # A provider llm-client knows, with its API key in the environment
//! ANTHROPIC_API_KEY=... cargo run --example chat -- anthropic claude-sonnet-5-6
//! DEEPSEEK_API_KEY=... cargo run --example chat -- deepseek deepseek-flash
//! # An OpenAI-compatible endpoint, and the context length it was started with
//! cargo run --example chat -- http://127.0.0.1:11434/v1 qwen3:4b 32768
//! ```

use std::error::Error;
use std::io::Write;
use std::sync::Arc;

use futures::StreamExt;
use lingxi_graph::agent::{AgentNode, GraphTool, LlmAgentBuilder};
use lingxi_graph::core::{
    Agent, DeclarativePolicy, Llm, Part, PendingApproval, RunConfig, ToolApproval,
};
use lingxi_graph::data_graph::{DataGraph, END, START};
use lingxi_graph::model::LlmClientModel;
use lingxi_graph::model::client::{LlmClientBuilder, builtin_providers};
use lingxi_graph::sandbox::{Sandbox, ShellTool};
use lingxi_graph::{Orchestrator, Store, Turn, answer};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, BufReader, Lines, Stdin};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut arguments = std::env::args().skip(1);
    let (Some(provider), Some(name)) = (arguments.next(), arguments.next()) else {
        return Err("usage: chat <provider or base URL> <model> [context length]".into());
    };
    let mut model = model(&provider, &name)?;
    if let Some(tokens) = arguments.next() {
        model = model.with_context_window(tokens.parse()?);
    }
    let model: Arc<dyn Llm> = Arc::new(model);
    let store = Store::open("chat.db").await?;

    let writer = |name: &str, instruction: &str| -> Result<Arc<dyn Agent>, Box<dyn Error>> {
        let agent = LlmAgentBuilder::new(name).model(model.clone()).instruction(instruction);
        Ok(Arc::new(agent.build()?))
    };
    let poem = DataGraph::builder("write_poem")
        .description("Writes a short poem about a topic, and polishes it.")
        .channels(&["topic", "draft", "poem"])
        .node(AgentNode::new(
            "draft",
            writer("poet", "Write a poem of four lines about the topic. Answer with the poem.")?,
            "topic",
            "draft",
        ))
        .node(AgentNode::new(
            "polish",
            writer("editor", "Improve this poem. Answer with the poem alone.")?,
            "draft",
            "poem",
        ))
        .edge(START, "draft")
        .edge("draft", "polish")
        .edge("polish", END)
        .checkpointer_arc(store.checkpointer())
        .build()?;
    let topic = json!({
        "type": "object",
        "properties": { "topic": { "type": "string", "description": "What the poem is about." } },
        "required": ["topic"]
    });

    let here = std::env::current_dir()?;
    let sandbox = Arc::new(Sandbox::start(Sandbox::workspace_policy(&here)).await?);
    let assistant = LlmAgentBuilder::new("assistant")
        .model(model)
        .instruction("You help a person in their terminal. Keep your answers short.")
        .tool(Arc::new(GraphTool::new(poem, topic)?.with_output(["poem"])?))
        .tool(Arc::new(ShellTool::new(sandbox, &here)))
        .toolset(lingxi_graph::skills(&here)?)
        .build()?;

    let policy =
        DeclarativePolicy::builder().require_approval("shell", "runs a command").allow("*").build();
    let rules = RunConfig::builder().tool_policy(Arc::new(policy)).build();
    let orchestrator = Orchestrator::new("chat", Arc::new(assistant), store, rules)?;
    let session = orchestrator.session("me", "terminal").await?;

    let mut input = BufReader::new(tokio::io::stdin()).lines();
    let mut waiting = session.waiting().await?;
    loop {
        if waiting.is_empty() {
            let Some(message) = ask(&mut input, "\n> ").await? else { break };
            if message.trim().is_empty() {
                continue;
            }
            waiting = show(session.send(message)?).await;
            continue;
        }
        let mut decisions = Vec::new();
        for call in &waiting {
            let request = &call.request;
            let decision = match request.args.get("question") {
                Some(question) => ask(&mut input, &format!("\n{question} ")).await?.map(answer),
                None => {
                    let call = format!("\nRun {} {}? [y/N] ", request.tool_name, request.args);
                    ask(&mut input, &call).await?.map(|reply| match reply.trim() {
                        "y" => ToolApproval::approve(),
                        _ => ToolApproval::deny(),
                    })
                }
            };
            let Some(decision) = decision else { return Ok(()) };
            decisions.push((call.fingerprint.clone(), decision));
        }
        waiting = show(session.decide(decisions).await?).await;
    }
    orchestrator.shutdown().await;
    Ok(())
}

fn model(provider: &str, name: &str) -> Result<LlmClientModel, Box<dyn Error>> {
    if provider.starts_with("http") {
        return Ok(LlmClientModel::openai_compatible(provider, name)?);
    }
    let mut known = builtin_providers()?.into_iter();
    let profile =
        known.find(|profile| profile.profile_name == provider).ok_or("unknown provider")?;
    let region = *profile.regions.first().ok_or("the provider is available nowhere")?;
    let client = LlmClientBuilder::new(&[profile])?.with_region(region).build()?;
    Ok(LlmClientModel::new(client, name)?)
}

async fn ask(input: &mut Lines<BufReader<Stdin>>, prompt: &str) -> std::io::Result<Option<String>> {
    print!("{prompt}");
    std::io::stdout().flush()?;
    input.next_line().await
}

/// Prints a turn as it goes, and returns what it waits for.
async fn show(mut turn: Turn) -> Vec<PendingApproval> {
    let mut speaker = String::new();
    while let Some(event) = turn.next().await {
        let event = match event {
            Ok(event) => event,
            Err(error) => {
                println!("\n[{error}]");
                return Vec::new();
            }
        };
        let author = &event.author;
        for part in event.content().iter().flat_map(|content| &content.parts) {
            let (who, text) = match part {
                Part::Text { text } if event.llm_response.partial => (author.clone(), text),
                Part::Thinking { thinking, .. } if event.llm_response.partial => {
                    (format!("{author} thinks"), thinking)
                }
                Part::FunctionCall { name, args, .. } if !event.llm_response.partial => {
                    speaker.clear();
                    println!("\n[{author} calls {name} {args}]");
                    continue;
                }
                _ => continue,
            };
            if speaker != who {
                println!("\n{who}:");
                speaker = who;
            }
            print!("{text}");
        }
        let _ = std::io::stdout().flush();
    }
    println!();
    turn.finish().await.map(|outcome| outcome.waiting).unwrap_or_default()
}

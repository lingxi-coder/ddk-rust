//! A conversation in the terminal, with a graph, a sandboxed shell, and the skills of the
//! current directory. It continues when it is started again: it is kept in `chat.db`.
//!
//! What is typed while the assistant works reaches it before its next step. `/now …` breaks off
//! what is being done, and `/later …` waits until that is done. `/compact` puts a summary in the
//! place of a long conversation; what follows it says what the summary has to pay attention to.
//!
//! ```sh
//! # A provider llm-client knows, with its API key in the environment
//! ANTHROPIC_API_KEY=... cargo run --example chat -- anthropic claude-sonnet-5-6
//! DEEPSEEK_API_KEY=... cargo run --example chat -- deepseek deepseek-flash
//! # An OpenAI-compatible endpoint, and the context length it was started with
//! cargo run --example chat -- http://127.0.0.1:11434/v1 qwen3:4b 32768
//! # With LingXi's file, shell and web tools in place of the sandboxed shell
//! cargo run --features builtin-tools --example chat -- http://127.0.0.1:11434/v1 qwen3:4b 32768
//! ```

use std::error::Error;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use futures::StreamExt;
use futures::stream::SelectAll;
use lingxi_graph::agent::{AgentNode, GraphTool, LlmAgentBuilder};
use lingxi_graph::core::{
    Agent, Content, DeclarativePolicy, Event, Llm, Part, RunConfig, ToolApproval,
};
use lingxi_graph::data_graph::{DataGraph, END, START};
use lingxi_graph::model::LlmClientModel;
use lingxi_graph::model::client::{LlmClientBuilder, builtin_providers};
use lingxi_graph::{MessagePriority, Orchestrator, Session, Store, Turn, answer};
use serde_json::json;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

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
    let assistant = LlmAgentBuilder::new("assistant")
        .model(model)
        .instruction("You help a person in their terminal. Keep your answers short.")
        .tool(Arc::new(GraphTool::new(poem, topic)?.with_output(["poem"])?))
        .toolset(lingxi_graph::skills(&here)?);
    let assistant = equip(assistant, &here).await?.build()?;

    let policy =
        DeclarativePolicy::builder().require_approval("shell", "runs a command").allow("*").build();
    let rules = RunConfig::builder().tool_policy(Arc::new(policy)).build();
    let orchestrator = Orchestrator::new("chat", Arc::new(assistant), store, rules)?;
    let session = orchestrator.session("me", "terminal").await?;

    let mut lines = typed();
    while let Some(turn) = next(&session, &mut lines).await? {
        show(&session, turn, &mut lines).await;
    }
    orchestrator.shutdown().await;
    Ok(())
}

/// Gives the agent a shell that can change nothing outside of `here`.
#[cfg(not(feature = "builtin-tools"))]
async fn equip(agent: LlmAgentBuilder, here: &Path) -> Result<LlmAgentBuilder, Box<dyn Error>> {
    use lingxi_graph::sandbox::{Sandbox, ShellTool};
    let sandbox = Sandbox::start(Sandbox::workspace_policy(here)).await?;
    Ok(agent.tool(Arc::new(ShellTool::new(Arc::new(sandbox), here))))
}

/// Gives the agent LingXi's tools. A call that changes something waits for a person.
#[cfg(feature = "builtin-tools")]
async fn equip(agent: LlmAgentBuilder, here: &Path) -> Result<LlmAgentBuilder, Box<dyn Error>> {
    let tools = lingxi_graph::builtin_tools::BuiltinTools::builder(here).build()?;
    Ok(agent.toolset(Arc::new(tools)))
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

/// What is typed, line by line. A thread of its own reads it, so the program can end while that
/// waits for a line.
fn typed() -> UnboundedReceiver<String> {
    let (lines, typed) = unbounded_channel();
    std::thread::spawn(move || {
        let mut read = std::io::stdin().lines().map_while(Result::ok);
        read.try_for_each(|line| lines.send(line))
    });
    typed
}

async fn ask(lines: &mut UnboundedReceiver<String>, prompt: &str) -> Option<String> {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    lines.recv().await
}

/// Asks what to do next: to decide what waits, or else for a message.
async fn next(
    session: &Session,
    lines: &mut UnboundedReceiver<String>,
) -> Result<Option<Turn>, Box<dyn Error>> {
    let waiting = session.waiting().await?;
    let mut decisions = Vec::new();
    for call in &waiting {
        let request = &call.request;
        let decision = match request.args.get("question") {
            Some(question) => ask(lines, &format!("\n{question} ")).await.map(answer),
            None => {
                let call = format!("\nRun {} {}? [y/N] ", request.tool_name, request.args);
                ask(lines, &call).await.map(|reply| match reply.trim() {
                    "y" => ToolApproval::approve(),
                    _ => ToolApproval::deny(),
                })
            }
        };
        let Some(decision) = decision else { return Ok(None) };
        decisions.push((call.fingerprint.clone(), decision));
    }
    if !decisions.is_empty() {
        return Ok(Some(session.decide(decisions).await?));
    }
    while let Some(line) = ask(lines, "\n> ").await {
        if let Some(turn) = send(session, &line) {
            return Ok(Some(turn));
        }
    }
    Ok(None)
}

/// Sends what was typed, to be read when it says.
fn send(session: &Session, line: &str) -> Option<Turn> {
    let line = line.trim();
    let (command, rest) = line.split_once(' ').unwrap_or((line, ""));
    let say = |text, priority| session.send_with(Content::new("user").with_text(text), priority);
    let sent = match command {
        "" => return None,
        "/now" => say(rest, MessagePriority::Now),
        "/later" => say(rest, MessagePriority::Later),
        "/compact" => session.compact(Some(rest.to_owned()).filter(|rest| !rest.is_empty())),
        _ => say(line, MessagePriority::Next),
    };
    sent.inspect_err(|error| println!("\n[{error}]")).ok()
}

/// Prints what goes on until all is done, and sends what is typed meanwhile.
async fn show(session: &Session, turn: Turn, lines: &mut UnboundedReceiver<String>) {
    let mut turns = SelectAll::from_iter([turn]);
    let mut speaker = String::new();
    loop {
        tokio::select! {
            event = turns.next() => match event {
                Some(Ok(event)) => print(&event, &mut speaker),
                Some(Err(error)) => println!("\n[{error}]"),
                None => break,
            },
            Some(line) = lines.recv() => turns.extend(send(session, &line)),
        }
    }
    println!();
}

/// Prints an event after what `speaker` said.
fn print(event: &Event, speaker: &mut String) {
    let (author, partial) = (&event.author, event.llm_response.partial);
    if event.actions.compaction.is_some() {
        speaker.clear();
        println!("\n[{author} goes on from a summary]");
    }
    for part in event.content().iter().flat_map(|content| &content.parts) {
        let (who, text) = match part {
            Part::Text { text } if partial => (author.clone(), text),
            Part::Thinking { thinking, .. } if partial => (format!("{author} thinks"), thinking),
            Part::Text { text } if author == "user" => {
                speaker.clear();
                println!("\n[read: {text}]");
                continue;
            }
            Part::FunctionCall { name, args, .. } if !partial => {
                speaker.clear();
                println!("\n[{author} calls {name} {args}]");
                continue;
            }
            _ => continue,
        };
        if *speaker != who {
            println!("\n{who}:");
            *speaker = who;
        }
        print!("{text}");
    }
    let _ = std::io::stdout().flush();
}

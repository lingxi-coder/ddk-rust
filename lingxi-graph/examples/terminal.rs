//! A graph in which a person at the terminal and an agent talk to each other. The terminal is a
//! node like the agent's, and the `messages` channel holds what both say.
//!
//! ```text
//! START ──> terminal ──> assistant
//!              ↑             │
//!              └─────────────┘
//! ```
//!
//! What is typed while the agent works reaches it before its next step, and `/now …` breaks off
//! what it is doing. Ctrl-D ends the conversation.
//!
//! ```sh
//! # An OpenAI-compatible endpoint
//! cargo run --example terminal -- http://127.0.0.1:11434/v1 qwen3:4b
//! ```

use std::error::Error;
use std::io::Write;
use std::sync::Arc;

use futures::StreamExt;
use lingxi_graph::MessagePriority;
use lingxi_graph::agent::LlmAgentBuilder;
use lingxi_graph::core::{Content, RunConfig, SteeringInbox};
use lingxi_graph::data_graph::state::StateSchema;
use lingxi_graph::data_graph::{
    DataGraph, ExecutionConfig, MemoryCheckpointer, START, State, StreamEvent, StreamMode,
};
use lingxi_graph::graph::{AgentNode, GraphCaller, UserNode};
use lingxi_graph::model::LlmClientModel;
use tokio::sync::mpsc::unbounded_channel;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut arguments = std::env::args().skip(1);
    let (Some(url), Some(name)) = (arguments.next(), arguments.next()) else {
        return Err("usage: terminal <base URL> <model>".into());
    };
    let assistant = LlmAgentBuilder::new("assistant")
        .model(Arc::new(LlmClientModel::openai_compatible(&url, &name)?))
        .instruction("You talk to a person at a terminal. Keep your answers short.")
        .build()?;
    let graph = DataGraph::builder("conversation")
        .state_schema(StateSchema::builder().list_channel("messages").build())
        .node(UserNode::new("terminal", "messages"))
        .node(AgentNode::chat("assistant", Arc::new(assistant), "messages"))
        .edge(START, "terminal")
        .edge("terminal", "assistant")
        .edge("assistant", "terminal")
        .checkpointer(MemoryCheckpointer::new())
        .build()?;

    let (typed, mut lines) = unbounded_channel();
    std::thread::spawn(move || {
        let lines = std::io::stdin().lines().map_while(Result::ok);
        lines.filter(|line| !line.trim().is_empty()).try_for_each(|line| typed.send(line))
    });
    // What was typed waits here until a node reads it.
    let inbox = SteeringInbox::new();
    let say = |line: String| {
        let (text, priority) = match line.trim().strip_prefix("/now ") {
            Some(text) => (text, MessagePriority::Now),
            None => (line.as_str(), MessagePriority::Next),
        };
        let message = Content::new("user").with_text(text);
        inbox.push_as(priority, message.clone(), message, "me", false)
    };

    loop {
        if inbox.is_empty() {
            print!("\n> ");
            std::io::stdout().flush()?;
            let Some(line) = lines.recv().await else { return Ok(()) };
            say(line)?;
        }
        // Goes on from the terminal's node, until that has nothing more to read.
        let caller = GraphCaller::new(RunConfig::default()).with_messages(inbox.clone());
        let config = Arc::new(caller).configure(ExecutionConfig::new("conversation"));
        let run = graph.stream(State::new(), config, StreamMode::Messages);
        futures::pin_mut!(run);
        loop {
            tokio::select! {
                event = run.next() => match event.transpose()? {
                    Some(StreamEvent::Message { content, .. }) => print!("{content}"),
                    Some(_) => {}
                    None => break,
                },
                Some(line) = lines.recv() => drop(say(line)?),
            }
            std::io::stdout().flush()?;
        }
    }
}

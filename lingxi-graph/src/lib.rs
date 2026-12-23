#![deny(missing_docs)]
//! Conversations with an agent that runs data graphs as its tools.
//!
//! | Piece | What it does |
//! |---|---|
//! | [`Orchestrator`] | holds one agent, and the rules for it and every agent it uses |
//! | [`Session`] | one conversation: its turns, the messages that reach them, what waits for a person, its history |
//! | [`Store`] | what lasts: conversations, approvals, tool-call records, graph checkpoints |
//! | [`graph::GraphTool`] | a data graph the orchestrator calls |
//! | [`graph::AgentNode`] | an agent as one step of such a graph |
//! | [`graph::UserNode`] | the user as one: what they say next |
//!
//! An agent, in the orchestrator's place or inside a graph, is given what it may use:
//!
//! | To give an agent | Add |
//! |---|---|
//! | a function | [`tool::FunctionTool`] with `tool` |
//! | the tools of MCP servers | [`tool::McpServerManager`] with `toolset` |
//! | skills | [`skills()`] with `toolset` |
//! | a sandboxed shell | [`sandbox::ShellTool`] with `tool` |
//! | the file, shell, web and task tools of LingXi | `builtin_tools::BuiltinTools` with `toolset` (feature `builtin-tools`) |
//!
//! See [`Orchestrator`] for an example.

mod orchestrator;
mod session;
mod store;
mod turns;

pub use orchestrator::Orchestrator;
pub use session::{Outcome, SESSION_BUSY_CODE, SESSION_CLOSED_CODE, Session, Turn};
pub use store::{STORE_IN_USE_CODE, Store};

pub use data_graph;
pub use ddk_agent as agent;
pub use ddk_agent::graph;
#[cfg(feature = "builtin-tools")]
pub use ddk_builtin_tools as builtin_tools;
pub use ddk_core as core;
pub use ddk_core::MessagePriority;
pub use ddk_model as model;
#[cfg(feature = "sandbox")]
pub use ddk_sandbox as sandbox;
pub use ddk_session as sessions;
#[cfg(feature = "skills")]
pub use ddk_skill as skill;
pub use ddk_tool as tool;

/// The README, whose examples are compiled with the documentation tests.
#[cfg(all(doctest, feature = "mcp", feature = "sandbox", feature = "skills", feature = "sqlite"))]
#[doc = include_str!("../README.md")]
mod readme {}

/// The skills under `root`, in `.skills` and `.claude/skills`, for an agent to load when it
/// needs them.
///
/// A skill's `allowed-tools` give the agent nothing: it uses the tools it has.
///
/// # Errors
///
/// Returns an error when a skill file cannot be read, or is not a skill.
///
/// # Example
///
/// ```no_run
/// use lingxi_graph::agent::LlmAgentBuilder;
///
/// # fn build() -> lingxi_graph::core::Result<()> {
/// let agent = LlmAgentBuilder::new("assistant").toolset(lingxi_graph::skills(".")?);
/// # Ok(())
/// # }
/// ```
#[cfg(feature = "skills")]
pub fn skills(
    root: impl AsRef<std::path::Path>,
) -> ddk_core::Result<std::sync::Arc<ddk_skill::SkillToolset>> {
    struct NoTools;
    impl ddk_core::ToolRegistry for NoTools {
        fn resolve(&self, _name: &str) -> Option<std::sync::Arc<dyn ddk_core::Tool>> {
            None
        }
    }
    let index = ddk_skill::load_skill_index(root)
        .map_err(|error| ddk_core::AdkError::config(format!("cannot load skills: {error}")))?;
    let config = ddk_skill::SkillToolsetConfig {
        validation_mode: ddk_core::ValidationMode::Permissive,
        ..Default::default()
    };
    Ok(std::sync::Arc::new(ddk_skill::SkillToolset::new(
        index.into(),
        std::sync::Arc::new(NoTools),
        config,
    )))
}

/// The approval that answers a graph's question with `value`.
///
/// # Example
///
/// ```no_run
/// # async fn run(session: lingxi_graph::Session) -> lingxi_graph::core::Result<()> {
/// let question = session.waiting().await?.remove(0);
/// println!("{}", question.request.args["question"]);
/// session.decide([(question.fingerprint, lingxi_graph::answer(30))]).await?.finish().await?;
/// # Ok(())
/// # }
/// ```
pub fn answer(value: impl Into<serde_json::Value>) -> ddk_core::ToolApproval {
    ddk_core::ToolApproval::approve()
        .with_edited_args(serde_json::json!({ "answer": value.into() }))
}

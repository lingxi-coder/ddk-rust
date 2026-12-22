//! Agents inside data graphs, and data graphs as tools of an agent.
//!
//! | Type | Use |
//! |---|---|
//! | [`AgentNode`] | runs an agent as one step of a graph |
//! | [`GraphTool`] | lets an agent run a graph as one tool call |
//! | [`GraphCaller`] | what a graph run acts for, when a host starts it without an agent |
//!
//! A graph's agents run under their caller's [`RunConfig`](ddk_core::RunConfig): the same
//! hooks, tool policy, approvals, budget and ledger decide what an agent may do, whether it
//! leads the conversation or is a step of a graph it called.
//!
//! # Waiting for a person
//!
//! A graph stops when a tool call of one of its agents, or a governed node, needs a decision,
//! and when a node asks a question with an interrupt. With a
//! [`tool_confirmation_handler`](ddk_core::RunConfig::tool_confirmation_handler) the answer
//! arrives while the graph waits. Without one the pause is saved in the graph's checkpoint and
//! [`GraphTool`] holds its own call, like any other call that needs approval; the run that
//! brings the decision continues the graph from there. A tool call that already ran is not run
//! again.

mod approval;
mod caller;
mod node;
mod session;
mod tool;

pub use caller::GraphCaller;
pub use node::AgentNode;
pub use tool::GraphTool;

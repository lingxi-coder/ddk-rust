//! Agents inside data graphs, and data graphs as tools of an agent.
//!
//! | Type | Use |
//! |---|---|
//! | [`AgentNode`] | runs an agent as one step of a graph |
//! | [`UserNode`] | adds what the user says next to a graph's state |
//! | [`GraphTool`] | lets an agent run a graph as one tool call |
//! | [`GraphCaller`] | what a graph run acts for, when a host starts it without an agent |
//!
//! A graph's agents run under their caller's [`RunConfig`](ddk_core::RunConfig): the same
//! hooks, tool policy, approvals, budget and ledger decide what an agent may do, whether it
//! leads the conversation or is a step of a graph it called.
//!
//! # Messages from the user
//!
//! Nodes talk to each other through the channels of the graph's state, and the user is no
//! exception. What a person says at a terminal or in another interface waits in the one queue
//! of the run, and a node takes it from there into a channel: a [`UserNode`] when the graph
//! gets to it, or an [`AgentNode`] that [takes messages](AgentNode::with_messages) while its
//! agent works.
//!
//! ```text
//! terminal, UI ──> queue of the run ──> UserNode ──> messages channel <──> AgentNode
//!                          └──────── while its agent works ────────────────────┘
//! ```
//!
//! For a graph an agent calls, the queue is the one `Runner::steer_with` fills. A host that
//! runs a graph itself passes its own to [`GraphCaller::with_messages`]. Each message says how
//! urgent it is with its [`MessagePriority`](ddk_core::MessagePriority).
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
mod messages;
mod node;
mod session;
mod tool;
mod user;

pub use caller::GraphCaller;
pub use node::AgentNode;
pub use tool::GraphTool;
pub use user::UserNode;

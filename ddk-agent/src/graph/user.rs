//! The user of a graph as one of its nodes.

use std::collections::HashMap;

use async_trait::async_trait;
use data_graph::state::StateSchema;
use data_graph::{GraphError, Node, NodeContext, NodeOutput, Result};
use serde_json::{Value, json};

use super::GraphCaller;
use super::messages::{Message, check_channel};

/// The user of a graph, at a terminal or another interface: a node that adds what they say
/// next to a list channel.
///
/// What they sent while other nodes worked waits in the run's queue. The node takes the most
/// urgent messages there, all of one [priority](ddk_core::MessagePriority). When none waits,
/// the graph pauses with the node's [prompt](Self::with_prompt) as its question, and the
/// answer is the message: its text, or a [`Content`](ddk_core::Content) as JSON.
///
/// Together with an [`AgentNode::chat`](super::AgentNode::chat) on the same channel it makes a
/// conversation.
///
/// # Example
///
/// ```no_run
/// use data_graph::state::StateSchema;
/// use data_graph::{DataGraph, MemoryCheckpointer, START};
/// use ddk_agent::graph::{AgentNode, UserNode};
/// # use std::sync::Arc;
///
/// # fn build(assistant: Arc<dyn ddk_core::Agent>) -> data_graph::Result<DataGraph> {
/// DataGraph::builder("conversation")
///     .state_schema(StateSchema::builder().list_channel("messages").build())
///     .node(UserNode::new("user", "messages"))
///     .node(AgentNode::chat("assistant", assistant, "messages"))
///     .edge(START, "user")
///     .edge("user", "assistant")
///     .edge("assistant", "user")
///     .checkpointer(MemoryCheckpointer::new())
///     .build()
/// # }
/// ```
pub struct UserNode {
    name: String,
    channel: String,
    prompt: String,
}

impl UserNode {
    /// A node named `name` that adds the user's messages to list channel `channel`.
    pub fn new(name: impl Into<String>, channel: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            channel: channel.into(),
            prompt: "What would you like to say?".to_string(),
        }
    }

    /// What the user is asked when the graph waits for them.
    #[must_use]
    pub fn with_prompt(mut self, prompt: impl Into<String>) -> Self {
        self.prompt = prompt.into();
        self
    }

    /// The messages that wait for the graph to get here, each on record with its caller.
    async fn waiting(&self, ctx: &NodeContext) -> Vec<Message> {
        let Some(caller) = ctx.config.caller::<GraphCaller>() else { return Vec::new() };
        let Some(inbox) = &caller.inbox else { return Vec::new() };
        let mut messages = Vec::new();
        for message in inbox.take_turn() {
            let event = message.to_event(caller.invocation(), "");
            if !caller.forward(&self.name, &event).await {
                inbox.delivered(&message.marker.steer_id, &event.id);
            }
            messages.push(Message::from(message.content));
        }
        messages
    }
}

#[async_trait]
impl Node for UserNode {
    fn name(&self) -> &str {
        &self.name
    }

    fn description(&self) -> &str {
        "Waits for what the user says next"
    }

    fn is_stateful(&self) -> bool {
        true
    }

    fn validate_against(&self, schema: &StateSchema) -> Result<()> {
        check_channel(&self.name, &self.channel, schema)
    }

    async fn execute(&self, ctx: &NodeContext) -> Result<NodeOutput> {
        let mut messages = match ctx.resume_value() {
            Some(answer) => Message::read(answer)
                .ok()
                .filter(|messages| messages.iter().all(Message::is_users))
                .ok_or_else(|| GraphError::NodeExecutionFailed {
                    node: self.name.clone(),
                    message: format!("{answer} is not a message of the user"),
                })?,
            None => self.waiting(ctx).await,
        };
        messages.retain(Message::says_something);
        if messages.is_empty() {
            return Ok(NodeOutput::interrupt(&self.prompt));
        }
        let said: Value = json!(messages);
        Ok(NodeOutput::new().with_updates(HashMap::from([(self.channel.clone(), said)])))
    }
}

//! The messages of a conversation in a graph's state.

use data_graph::GraphError;
use data_graph::state::{Reducer, StateSchema};
use ddk_core::history::ProviderOrigin;
use ddk_core::{Content, Event, Part, SteeringMarker};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One message as a channel and a checkpoint keep it: a [`Content`], with what the next agent
/// that reads the conversation has to know about it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Message {
    role: String,
    parts: Vec<Part>,
    /// The agent that said it. The one that reads it, when it is not named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    author: Option<String>,
    /// Set when it reached an agent at work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    steering: Option<SteeringMarker>,
    /// The model whose thinking and signatures it holds, which no other model is sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    origin: Option<ProviderOrigin>,
}

/// What a node or a person may write in a channel for a message.
#[derive(Deserialize)]
#[serde(untagged)]
enum Written {
    Said(String),
    Message(Message),
    Plain { role: String, content: String },
}

impl Message {
    /// The messages `channel` holds, or why it holds something else.
    pub(super) fn read(channel: &Value) -> Result<Vec<Self>, String> {
        let written = match channel {
            Value::Null => return Ok(Vec::new()),
            Value::Array(messages) => messages.as_slice(),
            one => std::slice::from_ref(one),
        };
        let read = |written: &Value| {
            let message = match Written::deserialize(written) {
                Ok(Written::Said(text)) => Content::new("user").with_text(text).into(),
                Ok(Written::Message(message)) => message,
                Ok(Written::Plain { role, content }) => {
                    Content::new(role).with_text(content).into()
                }
                Err(_) => return Err(format!("{written} is not a message")),
            };
            match message.role.as_str() {
                "user" | "model" | "assistant" | "function" | "tool" => Ok(message),
                role => Err(format!("a message cannot have the role '{role}'")),
            }
        };
        written.iter().map(read).collect()
    }

    /// The message `event` holds, if any.
    fn of_event(event: &Event) -> Option<Self> {
        let mut content = event.content()?.clone();
        content.parts.retain(|part| match part {
            // The call's result is there as well.
            Part::FunctionResponse { function_response, .. } => {
                !ddk_core::is_confirmation_pending(&function_response.response)
            }
            _ => true,
        });
        (!content.parts.is_empty()).then(|| Self {
            author: (event.author != "user").then(|| event.author.clone()),
            steering: event.actions.steering.clone(),
            origin: ProviderOrigin::of_response(event.llm_response.provider_metadata.as_ref()),
            ..content.into()
        })
    }

    /// What `events` of a node's agents add to their conversation. What their tools report,
    /// and the agents behind those, is no part of it.
    pub(super) fn of_events(events: &[Event]) -> Vec<Self> {
        let calls = ddk_core::history::function_call_ids(events);
        let belongs = |event: &&Event| {
            event.actions.tool_confirmation.is_none()
                && event.actions.compaction.is_none()
                && !ddk_core::history::is_tool_branch_event("", &event.branch, &calls)
        };
        events.iter().filter(belongs).filter_map(Self::of_event).collect()
    }

    /// The event of a session in which `reader` finds the message.
    pub(super) fn into_event(self, invocation: &str, reader: &str) -> Event {
        let mut event = Event::new(invocation);
        event.author = match self.is_users() {
            true => "user".to_string(),
            false => self.author.unwrap_or_else(|| reader.to_string()),
        };
        event.actions.steering = self.steering;
        if let Some(origin) = self.origin {
            origin.record(&mut event.llm_response.provider_metadata);
        }
        event.set_content(Content { role: self.role, parts: self.parts });
        event
    }

    /// Whether the user said it.
    pub(super) fn is_users(&self) -> bool {
        self.role == "user"
    }

    /// Whether there is anything in it to answer.
    pub(super) fn says_something(&self) -> bool {
        Content::from(self.clone()).carries_user_input()
    }

    /// The message a run of an agent answers when it is given `conversation`: the user's
    /// latest one that is not an addition to a turn.
    pub(super) fn asked(conversation: &[Self]) -> Content {
        let own = |message: &&Self| message.is_users() && message.steering.is_none();
        let asked = conversation.iter().rfind(own).cloned();
        asked.map_or_else(|| Content::new("user"), Content::from)
    }
}

impl From<Content> for Message {
    fn from(Content { role, parts }: Content) -> Self {
        Self { role, parts, author: None, steering: None, origin: None }
    }
}

impl From<Message> for Content {
    fn from(message: Message) -> Self {
        Self { role: message.role, parts: message.parts }
    }
}

/// Refuses a `channel` in which each message of `node` would replace the last.
pub(super) fn check_channel(
    node: &str,
    channel: &str,
    schema: &StateSchema,
) -> data_graph::Result<()> {
    match schema.get_reducer(channel) {
        Reducer::Append | Reducer::Custom(_) => Ok(()),
        Reducer::Overwrite | Reducer::Sum => Err(GraphError::InvalidGraph(format!(
            "node '{node}' adds messages to channel '{channel}', which does not keep a list: \
             declare it with StateSchema::builder().list_channel(\"{channel}\")"
        ))),
    }
}

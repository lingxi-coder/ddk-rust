//! The messages of a conversation in a graph's state.

use std::time::Duration;

use data_graph::GraphError;
use data_graph::state::{Reducer, StateSchema};
use ddk_core::history::ProviderOrigin;
use ddk_core::{Content, Event, EventCompaction, Part, SteeringMarker};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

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
    /// What an agent had come to read in place of the older messages when it was said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    summary: Option<Box<Summary>>,
}

/// What an agent reads in place of the first messages of a conversation that is too long for
/// its model.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Summary {
    /// The agent that wrote it.
    author: String,
    /// How many messages it covers.
    covers: usize,
    /// The digest of those messages. The summary counts only while they are the same.
    digest: String,
    content: Content,
    /// What the agent was given again with it, such as the files it had read last.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    restored: Vec<Content>,
    /// How the messages that stay are read after it, and what the provider that wrote it itself
    /// needs to read it back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider_metadata: Option<Value>,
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
        Self::said_in(events).map(|(_, message)| message).collect()
    }

    /// The same, each with the position of its event.
    fn said_in(events: &[Event]) -> impl Iterator<Item = (usize, Self)> {
        let calls = ddk_core::history::function_call_ids(events);
        let belongs = move |event: &Event| {
            event.actions.tool_confirmation.is_none()
                && event.actions.compaction.is_none()
                && !ddk_core::history::is_tool_branch_event("", &event.branch, &calls)
        };
        let events = events.iter().enumerate().filter(move |(_, event)| belongs(event));
        events.filter_map(|(at, event)| Some((at, Self::of_event(event)?)))
    }

    /// What `events` of a node's agents add to `given`, the conversation they went on with.
    ///
    /// When one of them summarized the older part, the summary is kept with the message that
    /// came next, so that the node starts from it when it runs again.
    pub(super) fn said_after(given: &[Self], events: &[Event]) -> Vec<Self> {
        let mut said: Vec<_> = Self::said_in(events).collect();
        for (position, event) in events.iter().enumerate() {
            let Some(compaction) = &event.actions.compaction else { continue };
            let end = compaction.end_timestamp;
            // The inverse of `into_events`: whatever the agents said themselves came later.
            let last_given = usize::try_from(end.timestamp_millis()).unwrap_or(usize::MAX);
            let covered = said.iter().take_while(|(at, _)| events[*at].timestamp <= end).count();
            let covers = given.len().min(last_given.saturating_add(1)) + covered;
            let messages = given.iter().chain(said.iter().map(|(_, message)| message));
            let summary = Summary {
                author: event.author.clone(),
                covers,
                digest: digest(messages.take(covers)),
                content: compaction.compacted_content.clone(),
                restored: compaction.restored_content.clone(),
                provider_metadata: event.llm_response.provider_metadata.clone(),
            };
            if let Some((_, next)) = said.iter_mut().find(|(at, _)| *at > position) {
                next.summary = Some(Box::new(summary));
            }
        }
        said.into_iter().map(|(_, message)| message).collect()
    }

    /// The latest summary in `conversation` by an agent that `is_own`, with the position of the
    /// message that carries it. One of messages that are no longer the same does not count.
    pub(super) fn summary_in(
        conversation: &[Self],
        is_own: impl Fn(&str) -> bool,
    ) -> Option<(usize, &Summary)> {
        conversation.iter().enumerate().rev().find_map(|(at, message)| {
            let summary = message.summary.as_deref()?;
            let holds = is_own(&summary.author)
                && (1..=at).contains(&summary.covers)
                && summary.digest == digest(&conversation[..summary.covers]);
            holds.then_some((at, summary))
        })
    }

    /// The events of a session in which `reader` finds `conversation`, and starts from
    /// `summary` if there is one.
    ///
    /// A session tells by their times which events a summary covers, and a channel keeps no
    /// times. So the first message gets the first millisecond there is, the next one the
    /// second, and so on: the same each time, and before anything the agents say themselves.
    pub(super) fn into_events(
        conversation: &[Self],
        summary: Option<(usize, &Summary)>,
        invocation: &str,
        reader: &str,
    ) -> Vec<Event> {
        let mut events = Vec::with_capacity(conversation.len() + 1);
        for (at, message) in conversation.iter().enumerate() {
            let mut event = message.clone().into_event(invocation, reader);
            event.timestamp = Default::default();
            event.timestamp += Duration::from_millis(at as u64);
            events.push(event);
        }
        if let Some((at, summary)) = summary {
            let mut event = Event::new(invocation);
            event.author = summary.author.clone();
            event.timestamp = events[at - 1].timestamp + Duration::from_micros(1);
            event.llm_response.provider_metadata = summary.provider_metadata.clone();
            let (first, last) = (events[0].timestamp, events[summary.covers - 1].timestamp);
            event.actions.compaction = Some(EventCompaction {
                restored_content: summary.restored.clone(),
                ..EventCompaction::new(first, last, summary.content.clone())
            });
            events.insert(at, event);
        }
        events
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

impl Summary {
    /// The messages it leaves of `conversation`.
    pub(super) fn rest<'a>(&self, conversation: &'a [Message]) -> &'a [Message] {
        &conversation[self.covers..]
    }
}

/// The digest of what `messages` say, whichever summaries they carry.
fn digest<'a>(messages: impl IntoIterator<Item = &'a Message>) -> String {
    let said = messages.into_iter().map(|message| {
        let mut said = json!(message);
        said.as_object_mut().map(|said| said.remove("summary"));
        said
    });
    ddk_core::json_digest(&said.collect())
}

impl From<Content> for Message {
    fn from(Content { role, parts }: Content) -> Self {
        Self { role, parts, author: None, steering: None, origin: None, summary: None }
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

#[cfg(test)]
mod tests {
    use super::*;
    use ddk_core::FunctionResponseData;

    fn said(role: &str, text: &str) -> Message {
        Content::new(role).with_text(text).into()
    }

    /// What an agent adds to `given` that divides, summarizes all that was said, and answers.
    fn added_to(given: &[Message]) -> Vec<Message> {
        let quotient = FunctionResponseData::new("divide", json!(1.0 / 11.0));
        let mut result = Event::new("turn");
        result.set_content(Content {
            role: "function".to_string(),
            parts: vec![Part::FunctionResponse {
                function_response: quotient,
                id: Some("c1".to_string()),
                annotations: None,
            }],
        });
        let mut summary = Event::new("turn");
        summary.actions.compaction = Some(EventCompaction::new(
            Default::default(),
            result.timestamp,
            Content::new("model").with_text("They divided."),
        ));
        let mut answer = Event::new("turn");
        answer.set_content(Content::new("model").with_text("Less than a tenth."));
        Message::said_after(given, &[result, summary, answer])
    }

    /// How many messages the summary in `conversation` stands for, if it counts.
    fn covered(conversation: &[Message]) -> Option<usize> {
        Message::summary_in(conversation, |_| true).map(|(_, summary)| summary.covers)
    }

    #[test]
    fn a_summary_counts_while_the_messages_it_covers_are_together() {
        let given = vec![said("user", "What is 1 / 11?")];
        let added = added_to(&given);
        assert_eq!(covered(&[given.clone(), added.clone()].concat()), Some(2));
        // The agent of a node beside it may have said something, which then stands in between.
        let beside = vec![said("model", "I am at it.")];
        assert_eq!(covered(&[given, beside, added].concat()), None);
    }

    #[test]
    fn a_summary_counts_when_the_messages_come_from_a_store() {
        let mut conversation = vec![said("user", "What is 1 / 11?")];
        conversation.extend(added_to(&conversation));
        let stored = json!(conversation).to_string();
        let read = Message::read(&serde_json::from_str(&stored).unwrap()).unwrap();
        assert_eq!(covered(&read), Some(2));
    }
}

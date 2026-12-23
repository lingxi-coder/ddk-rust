//! A Claude model that, as the newer ones do, ties each of its thoughts to all that came before
//! it, and refuses a request that sends the thought back after anything else.

use std::collections::VecDeque;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures::{StreamExt, stream};
use lingxi_graph::core::Llm;
use lingxi_graph::model::LlmClientModel;
use lingxi_graph::model::client::protocol::{LlmError, Region};
use lingxi_graph::model::client::{HttpRequest, LlmClientBuilder, StreamResponse, Transport};
use serde_json::{Value, json};

/// Answers with the turns of its script. Each starts with a thought that shows no text, a blank
/// line, and a thought that is redacted.
pub struct Claude {
    script: Mutex<VecDeque<Vec<Value>>>,
    /// How many tokens it reads at most.
    room: usize,
    calls: AtomicUsize,
    refused: AtomicUsize,
}

pub fn says(text: &str) -> Value {
    json!({ "type": "text", "text": text })
}

pub fn calls(tool: &str, args: Value) -> Value {
    json!({ "type": "tool_use", "name": tool, "input": args })
}

impl Claude {
    pub fn new(script: impl IntoIterator<Item = Vec<Value>>) -> (Arc<dyn Llm>, Arc<Self>) {
        Self::with_room(usize::MAX, script)
    }

    /// One that turns down what is longer than `room` tokens.
    pub fn with_room(
        room: usize,
        script: impl IntoIterator<Item = Vec<Value>>,
    ) -> (Arc<dyn Llm>, Arc<Self>) {
        let claude = Arc::new(Self {
            script: Mutex::new(script.into_iter().collect()),
            room,
            calls: AtomicUsize::new(0),
            refused: AtomicUsize::new(0),
        });
        let profile = serde_json::from_value(json!({
            "provider_id": "anthropic", "profile_name": "claude", "protocol": "anthropic_messages",
            "base_url": "https://api.anthropic.com", "auth": "none",
            "models": [{
                "display_model": "claude", "request_model": "claude", "billing_model": "claude",
                "metadata": { "applicationOutputTokens": 8_000 }
            }]
        }));
        let client = LlmClientBuilder::with_transport(claude.clone(), &[profile.unwrap()])
            .with_region(Region::International)
            .build();
        (Arc::new(LlmClientModel::new(client.unwrap(), "claude").unwrap()), claude)
    }

    /// How many requests it has refused.
    pub fn refused(&self) -> usize {
        self.refused.load(Ordering::SeqCst)
    }

    fn reply(&self, body: &Value) -> Result<String, String> {
        let (before, last) = read(body)?;
        let (size, room) = (tokens(&before), self.room);
        if size > room {
            return Err(format!("prompt is too long: {size} tokens > {room} maximum"));
        }
        Ok(self.answer(before, last))
    }

    fn answer(&self, mut before: String, mut last: Option<String>) -> String {
        let read = tokens(&before);
        let mut thinks = |before: &str| {
            let seal = seal(before, last.as_deref());
            last = Some(seal.clone());
            seal
        };
        let mut content = vec![(
            json!({ "type": "thinking", "thinking": "", "signature": "" }),
            vec![
                json!({ "type": "thinking_delta", "thinking": "" }),
                json!({ "type": "signature_delta", "signature": thinks(&before) }),
            ],
        )];
        let blank = says("\n\n");
        before += &blank.to_string();
        content.push(start(blank));
        content.push((json!({ "type": "redacted_thinking", "data": thinks(&before) }), vec![]));
        let turn = self.script.lock().unwrap().pop_front().expect("nothing left to say");
        let written = turn.iter().map(|block| tokens(&block.to_string())).sum::<usize>();
        let stop = if turn.iter().any(|block| block["type"] == "tool_use") {
            "tool_use"
        } else {
            "end_turn"
        };
        content.extend(turn.into_iter().map(|mut block| {
            if block["type"] == "tool_use" {
                let call = self.calls.fetch_add(1, Ordering::SeqCst);
                block["id"] = json!(format!("toolu_{call}"));
            }
            start(block)
        }));

        let message = json!({
            "id": "msg", "type": "message", "role": "assistant", "model": "claude", "content": [],
            "stop_reason": null, "stop_sequence": null,
            "usage": { "input_tokens": read, "output_tokens": 1 }
        });
        let mut events = vec![json!({ "type": "message_start", "message": message })];
        for (index, (block, deltas)) in content.into_iter().enumerate() {
            events.push(json!({
                "type": "content_block_start", "index": index, "content_block": block
            }));
            events.extend(deltas.into_iter().map(
                |delta| json!({ "type": "content_block_delta", "index": index, "delta": delta }),
            ));
            events.push(json!({ "type": "content_block_stop", "index": index }));
        }
        let stop = json!({ "stop_reason": stop, "stop_sequence": null });
        events.push(json!({
            "type": "message_delta", "delta": stop, "usage": { "output_tokens": written }
        }));
        events.push(json!({ "type": "message_stop" }));
        let event =
            |event: Value| format!("event: {}\ndata: {event}\n\n", event["type"].as_str().unwrap());
        events.into_iter().map(event).collect()
    }
}

fn tokens(text: &str) -> usize {
    text.len().div_ceil(4)
}

/// How a block of an answer is streamed: its start, and what is added to it.
fn start(mut block: Value) -> (Value, Vec<Value>) {
    let delta = match block["type"].as_str() {
        Some("text") => json!({ "type": "text_delta", "text": block["text"].take() }),
        _ => {
            let input = std::mem::replace(&mut block["input"], json!({})).to_string();
            json!({ "type": "input_json_delta", "partial_json": input })
        }
    };
    if block["type"] == "text" {
        block["text"] = json!("");
    }
    (block, vec![delta])
}

/// A thought's signature: what came before it, and the thought it followed.
fn seal(before: &str, last: Option<&str>) -> String {
    let hash = |text: &str| {
        let mut hasher = DefaultHasher::new();
        text.hash(&mut hasher);
        hasher.finish()
    };
    format!("{} {}", hash(before), last.map_or(0, hash))
}

/// Reads a conversation up to its end, and returns all it holds but thoughts, and its last
/// thought. An error says what is out of place.
fn read(body: &Value) -> Result<(String, Option<String>), String> {
    let thought = |block: &Value| {
        let seal = block["signature"].as_str().or(block["data"].as_str());
        seal.map(str::to_string)
    };
    let mut before = format!("{}{}", body["system"], body["tools"]);
    let mut last: Option<String> = None;
    let messages = body["messages"].as_array().unwrap();
    for (m, message) in messages.iter().enumerate() {
        before += &format!("\n{m} {}: ", message["role"]);
        let blocks = message["content"].as_array().unwrap();
        let thinks = blocks.iter().any(|block| thought(block).is_some());
        for (b, block) in blocks.iter().enumerate() {
            let Some(thought) = thought(block) else {
                if !thinks && block["text"].as_str().is_some_and(|text| text.trim().is_empty()) {
                    return Err(format!(
                        "messages.{m}: text content blocks must contain non-whitespace text"
                    ));
                }
                before += &block.to_string();
                continue;
            };
            let (place, follows) = thought.split_once(' ').unwrap();
            let expected = seal(&before, last.as_deref());
            let (here, after) = expected.split_once(' ').unwrap();
            if place != here || last.is_some() && follows != after {
                return Err(format!(
                    "messages.{m}.content.{b}: Invalid `signature` in `thinking` block. The \
                     block is bound to a different conversation. Remove the block, or set \
                     `thinking.block_binding.prefix_mismatch_behavior` to \"drop_block\"."
                ));
            }
            last = Some(thought);
        }
    }
    before += &format!("\n{} \"assistant\": ", messages.len());
    Ok((before, last))
}

#[async_trait]
impl Transport for Claude {
    async fn send(&self, request: HttpRequest) -> Result<StreamResponse, LlmError> {
        // A session tells its events apart by the millisecond.
        tokio::time::sleep(Duration::from_millis(2)).await;
        let body = serde_json::from_slice(&request.body).unwrap();
        let (status, kind, body) = match self.reply(&body) {
            Ok(answer) => (200, "text/event-stream", answer),
            Err(message) => {
                self.refused.fetch_add(1, Ordering::SeqCst);
                let error = json!({ "type": "invalid_request_error", "message": message });
                let error = json!({ "type": "error", "error": error }).to_string();
                (400, "application/json", error)
            }
        };
        Ok(StreamResponse {
            status,
            headers: vec![("content-type".to_string(), kind.to_string())],
            body: stream::iter([Ok(body.into())]).boxed(),
        })
    }
}

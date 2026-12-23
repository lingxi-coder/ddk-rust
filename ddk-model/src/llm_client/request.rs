//! A `ddk-core` request as an llm-client request.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ddk_core::{
    AdkError, Content, EmbeddedResource, FunctionResponseData, GenerateContentConfig, LlmRequest,
    Part, Result, ToolResultStatus,
};
use lingxi_llm_client::protocol::{
    ChatRequest, ContentBlock, ConversationMessage, DocumentSource, ImageSource, JsonPayload,
    MessageRole, OutputFormat, SystemBlock, ToolSpec, ToolUseId, VideoSource,
};
use serde_json::{Value, json};

use super::error::unsupported;
use super::replay;

/// Builds the request for `model` from `request`, whose foreign native parts are already gone.
pub(super) fn chat_request(model: &str, request: &LlmRequest) -> Result<ChatRequest> {
    if request.previous_response_id.is_some() {
        return Err(unsupported(
            "llm-client sends the whole conversation; it cannot continue from a previous \
             response id",
        ));
    }
    let mut chat = ChatRequest::new(model);
    for content in &request.contents {
        if content.role == "system" {
            chat.system.extend(content.parts.iter().filter_map(system_block));
            continue;
        }
        let assistant = matches!(content.role.as_str(), "model" | "assistant");
        let role = if assistant { MessageRole::Assistant } else { MessageRole::User };
        let blocks = blocks(content, assistant);
        if blocks.is_empty() {
            continue;
        }
        match chat.messages.last_mut() {
            // Every answer to a turn's tool calls belongs in the one message after it.
            Some(last) if !assistant && last.role == role => last.content.extend(blocks),
            _ => chat.messages.push(ConversationMessage {
                role,
                content: blocks,
                native_options: Vec::new(),
            }),
        }
    }
    answer_in_call_order(&mut chat.messages);
    chat.tools =
        request.tools.iter().map(|(name, declared)| tool(name, declared)).collect::<Result<_>>()?;
    if let Some(config) = &request.config {
        configure(&mut chat, config)?;
    }
    Ok(chat)
}

/// Puts the answers to a turn's tool calls in the order of the calls, before anything else in
/// their message. Calls that run at once finish in any order, and a history read back from the
/// session has their answers in that order. A provider must see the same conversation each time:
/// it caches what it has seen, and may tie the model's reasoning to it.
fn answer_in_call_order(messages: &mut [ConversationMessage]) {
    for at in 1..messages.len() {
        let (turns, answers) = messages.split_at_mut(at);
        let calls: Vec<_> = turns[at - 1]
            .content
            .iter()
            .filter_map(|block| match block {
                ContentBlock::ToolUse { id, .. } => Some(id),
                _ => None,
            })
            .collect();
        if calls.len() > 1 {
            answers[0].content.sort_by_key(|block| match block {
                ContentBlock::ToolResult { tool_use_id, .. } => {
                    calls.iter().position(|call| *call == tool_use_id).unwrap_or(calls.len())
                }
                _ => usize::MAX,
            });
        }
    }
}

fn system_block(part: &Part) -> Option<SystemBlock> {
    match part {
        Part::Text { text } if !text.trim().is_empty() => Some(SystemBlock::new(text)),
        _ => None,
    }
}

fn blocks(content: &Content, assistant: bool) -> Vec<ContentBlock> {
    if assistant && let Some(blocks) = replay::restore(&content.parts) {
        return blocks;
    }
    content.parts.iter().filter_map(block).collect()
}

/// `part` as a block, or `None` for a part that says nothing to a model.
pub(super) fn block(part: &Part) -> Option<ContentBlock> {
    Some(match part {
        // Providers reject blank text.
        Part::Text { text } if text.trim().is_empty() => return None,
        Part::Text { text } => text_block(text),
        Part::Thinking { thinking, signature } => {
            ContentBlock::Thinking { text: thinking.clone(), signature: signature.clone() }
        }
        Part::FunctionCall { name, args, id, thought_signature } => ContentBlock::ToolUse {
            id: tool_id(id.as_deref(), name),
            name: name.clone(),
            input: if args.is_null() { payload(&json!({})) } else { payload(args) },
            provider_id: None,
            caller: None,
            toolset_name: None,
            thought_signature: thought_signature.clone(),
        },
        Part::FunctionResponse { function_response, id, .. } => ContentBlock::ToolResult {
            tool_use_id: tool_id(id.as_deref(), &function_response.name),
            content: JsonPayload::string(&result_text(&function_response.response)),
            is_error: part
                .tool_result_status()
                .is_some_and(ToolResultStatus::is_error)
                .then_some(true),
            blocks: result_blocks(function_response),
            cache_reference: None,
            toolset_name: None,
        },
        Part::InlineData { mime_type, data, .. } => inline(mime_type, data),
        Part::FileData { mime_type, file_uri, .. } => file(mime_type, file_uri),
        Part::EmbeddedResource { resource: EmbeddedResource::Text(resource) } => {
            if resource.text.trim().is_empty() {
                return None;
            }
            text_block(&resource.text)
        }
        Part::EmbeddedResource { resource: EmbeddedResource::Blob(resource) } => {
            let mime_type = resource.mime_type.as_deref().unwrap_or("application/octet-stream");
            inline(mime_type, &resource.data)
        }
        // This client keeps its own native blocks in the replay copy; no other's reach it.
        Part::ServerToolCall { .. } | Part::ServerToolResponse { .. } => return None,
    })
}

pub(super) fn text_block(text: impl Into<String>) -> ContentBlock {
    ContentBlock::Text { text: text.into(), thought_signature: None, citations: None }
}

/// A history written without call ids still pairs each call with its answer by name.
pub(super) fn tool_id(id: Option<&str>, name: &str) -> ToolUseId {
    ToolUseId::from(id.map_or_else(|| format!("call_{name}"), str::to_owned))
}

pub(super) fn payload(value: &Value) -> JsonPayload {
    JsonPayload::from_generated_value(value).expect("a JSON value serializes")
}

fn result_text(response: &Value) -> String {
    match response {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// The result's text and files as structured blocks, when it has files.
fn result_blocks(result: &FunctionResponseData) -> Option<JsonPayload> {
    if result.inline_data.is_empty() && result.file_data.is_empty() {
        return None;
    }
    let note = |text: String| json!({"type": "text", "text": text});
    // Providers reject blank text.
    let text = result_text(&result.response);
    let mut blocks: Vec<_> = (!text.trim().is_empty()).then(|| note(text)).into_iter().collect();
    for data in &result.inline_data {
        let kind = match data.mime_type.as_str() {
            mime if mime.starts_with("image/") => "image",
            "application/pdf" => "document",
            _ => {
                blocks.push(note(inline_note(&data.mime_type, &data.data)));
                continue;
            }
        };
        blocks.push(json!({"type": kind, "source": {
            "type": "base64",
            "media_type": data.mime_type,
            "data": STANDARD.encode(&data.data),
        }}));
    }
    for data in &result.file_data {
        blocks.push(if data.mime_type.starts_with("image/") && is_web(&data.file_uri) {
            json!({"type": "image", "source": {"type": "url", "url": data.file_uri}})
        } else {
            note(file_note(&data.mime_type, &data.file_uri))
        });
    }
    Some(payload(&Value::Array(blocks)))
}

fn inline(mime_type: &str, data: &[u8]) -> ContentBlock {
    let media_type = mime_type.to_owned();
    let encoded = || STANDARD.encode(data);
    if mime_type.starts_with("image/") {
        ContentBlock::Image { source: ImageSource::Base64 { media_type, data: encoded() } }
    } else if mime_type == "application/pdf" {
        let source = DocumentSource::Base64 { media_type, data: encoded() };
        ContentBlock::Document { source, title: None }
    } else if mime_type.starts_with("video/") {
        ContentBlock::Video { source: VideoSource::Base64 { media_type, data: encoded() } }
    } else if let Some(format) = mime_type.strip_prefix("audio/") {
        let format = match format {
            "mpeg" => "mp3",
            "x-wav" | "wave" | "vnd.wave" => "wav",
            other => other,
        };
        ContentBlock::Audio { format: format.to_owned(), data: encoded() }
    } else {
        text_block(inline_note(mime_type, data))
    }
}

fn file(mime_type: &str, uri: &str) -> ContentBlock {
    let url = uri.to_owned();
    if !is_web(uri) {
        text_block(file_note(mime_type, uri))
    } else if mime_type.starts_with("image/") {
        ContentBlock::Image { source: ImageSource::Url { url } }
    } else if mime_type.starts_with("video/") {
        ContentBlock::Video { source: VideoSource::Url { url } }
    } else if mime_type == "application/pdf" {
        ContentBlock::Document { source: DocumentSource::Url { url }, title: None }
    } else {
        text_block(file_note(mime_type, uri))
    }
}

pub(super) fn is_web(uri: &str) -> bool {
    uri.starts_with("https://") || uri.starts_with("http://")
}

/// An attachment no provider takes as media: its text, or that it is there and was left out.
fn inline_note(mime_type: &str, data: &[u8]) -> String {
    match std::str::from_utf8(data) {
        Ok(text) => format!("<attachment mime_type=\"{mime_type}\">\n{text}\n</attachment>"),
        Err(_) => format!(
            "<attachment mime_type=\"{mime_type}\" bytes=\"{}\" omitted=\"true\" />",
            data.len()
        ),
    }
}

fn file_note(mime_type: &str, uri: &str) -> String {
    format!("<attachment mime_type=\"{mime_type}\" uri=\"{uri}\" />")
}

fn tool(name: &str, declared: &Value) -> Result<ToolSpec> {
    let schema = match &declared["parameters"] {
        Value::Null => &json!({"type": "object", "properties": {}}),
        schema => schema,
    };
    serde_json::from_value(json!({
        "name": name,
        "description": declared["description"].as_str().unwrap_or_default(),
        "input_schema": schema,
    }))
    .map_err(|error| AdkError::model(format!("tool '{name}' cannot be declared: {error}")))
}

fn configure(chat: &mut ChatRequest, config: &GenerateContentConfig) -> Result<()> {
    let unknown: Vec<_> = [
        ("top_k", config.top_k.is_some()),
        ("frequency_penalty", config.frequency_penalty.is_some()),
        ("presence_penalty", config.presence_penalty.is_some()),
        ("seed", config.seed.is_some()),
        ("top_logprobs", config.top_logprobs.is_some()),
        ("response_modalities", config.response_modalities.is_some()),
        ("cached_content", config.cached_content.is_some()),
    ]
    .into_iter()
    .filter_map(|(name, set)| set.then_some(name))
    .collect();
    if !unknown.is_empty() {
        return Err(unsupported(format!(
            "llm-client has no setting for {}; leave it unset",
            unknown.join(", ")
        )));
    }
    if let Some(tokens) = config.max_output_tokens {
        let tokens = u32::try_from(tokens).ok().filter(|tokens| *tokens > 0).ok_or_else(|| {
            AdkError::model(format!("max_output_tokens must be positive, not {tokens}"))
        })?;
        chat.max_tokens = Some(tokens);
    }
    chat.temperature = config.temperature;
    // Through the decimal the caller wrote, so 0.9 is not sent as 0.8999999761581421.
    chat.controls.top_p = config.top_p.and_then(|top_p| top_p.to_string().parse().ok());
    chat.stop_sequences.clone_from(&config.stop_sequences);
    if let Some(schema) = &config.response_schema {
        chat.output_format = OutputFormat::JsonSchema {
            name: "response".to_owned(),
            schema: payload(&closed(schema)),
            strict: true,
        };
    }
    Ok(())
}

/// `schema` with every object closed, which strict output requires of each provider. An
/// object that says itself whether it takes other properties is left as written.
fn closed(schema: &Value) -> Value {
    match schema {
        Value::Object(object) => {
            let mut object: serde_json::Map<_, _> =
                object.iter().map(|(key, value)| (key.clone(), closed(value))).collect();
            if object.get("type").and_then(Value::as_str) == Some("object")
                && object.get("properties").is_some_and(Value::is_object)
            {
                object.entry("additionalProperties").or_insert(Value::Bool(false));
            }
            Value::Object(object)
        }
        Value::Array(items) => Value::Array(items.iter().map(closed).collect()),
        other => other.clone(),
    }
}

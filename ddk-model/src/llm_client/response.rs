//! An llm-client answer as a `ddk-core` response.
use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ddk_core::{
    BuiltinToolUse, CitationMetadata, CitationSource, FinishReason, Part, UsageMetadata,
};
use lingxi_llm_client::protocol::{
    ContentBlock, DocumentSource, ImageSource, JsonPayload, StopReason, StreamEvent, ToolUseId,
    Usage, VideoSource,
};
use serde_json::Value;

use super::replay::{self, block_text};

/// Gives each tool call of an answer that the server sent without an ID one of its own.
/// llm-client takes such a call for one that broke off, and an agent tells calls apart by ID.
#[derive(Default)]
pub(super) struct CallIds(HashMap<usize, ToolUseId>);

impl CallIds {
    pub(super) fn fill_in(&mut self, event: &mut StreamEvent) {
        if let StreamEvent::ToolCallDelta { block, id, .. } = event
            && id.as_str().is_empty()
        {
            let own = || ToolUseId::from(format!("call_{}", uuid::Uuid::new_v4().simple()));
            id.clone_from(self.0.entry(*block).or_insert_with(own));
        }
    }
}

/// What `event` adds that a caller can show at once.
pub(super) fn delta(event: &StreamEvent) -> Option<Part> {
    Some(match event {
        StreamEvent::TextDelta { text, .. } | StreamEvent::TextDeltaJsUtf16 { text, .. }
            if !text.is_empty() =>
        {
            Part::Text { text: text.clone() }
        }
        StreamEvent::ReasoningDelta { text, .. } if !text.is_empty() => {
            Part::Thinking { thinking: text.clone(), signature: None }
        }
        _ => return None,
    })
}

/// The parts of a finished answer, with a replay copy when they cannot represent all of it.
pub(super) fn parts(blocks: &[ContentBlock]) -> Vec<Part> {
    let mut parts: Vec<_> = blocks.iter().filter_map(part).collect();
    parts.extend(replay::copy(blocks, &parts));
    parts
}

fn part(block: &ContentBlock) -> Option<Part> {
    if let Some(text) = block_text(block) {
        return (!text.is_empty()).then(|| Part::Text { text: text.to_owned() });
    }
    Some(match block {
        ContentBlock::Thinking { text, signature } => {
            Part::Thinking { thinking: text.clone(), signature: signature.clone() }
        }
        // It shows nothing, and tells that the turn has a thought. The replay copy holds it.
        ContentBlock::RedactedThinking { .. } => {
            Part::Thinking { thinking: String::new(), signature: None }
        }
        ContentBlock::ToolUse { id, name, input, thought_signature, .. } => Part::FunctionCall {
            name: name.clone(),
            args: serde_json::to_value(input).unwrap_or(Value::Null),
            id: Some(id.to_string()),
            thought_signature: thought_signature.clone(),
        },
        ContentBlock::Image { source: ImageSource::Base64 { media_type, data } }
        | ContentBlock::Document { source: DocumentSource::Base64 { media_type, data }, .. }
        | ContentBlock::Video { source: VideoSource::Base64 { media_type, data } } => {
            media(media_type.clone(), data)?
        }
        ContentBlock::Audio { format, data } => media(format!("audio/{format}"), data)?,
        ContentBlock::Image { source: ImageSource::Url { url } } => file("image/*", url),
        ContentBlock::Video { source: VideoSource::Url { url } } => file("video/*", url),
        ContentBlock::ProviderContent { value, .. } => {
            Part::Thinking { thinking: summary(value)?, signature: None }
        }
        // Kept in the replay copy: nothing in them is for a person or a tool.
        _ => return None,
    })
}

/// What a reasoning item of the Responses API shows of the reasoning: a summary, or all of it
/// when the model hides none. The item itself goes back in the replay copy.
fn summary(item: &JsonPayload) -> Option<String> {
    let item = serde_json::to_value(item).ok().filter(|item| item["type"] == "reasoning")?;
    ["summary", "content"].into_iter().find_map(|shown| {
        let parts = item[shown].as_array()?.iter();
        let texts: Vec<_> = parts.filter_map(|part| part["text"].as_str()).collect();
        (!texts.is_empty()).then(|| texts.join("\n\n"))
    })
}

fn media(mime_type: String, data: &str) -> Option<Part> {
    let data = STANDARD.decode(data).ok()?;
    Some(Part::InlineData { mime_type, data, uri: None, annotations: None })
}

fn file(mime_type: &str, url: &str) -> Part {
    Part::FileData { mime_type: mime_type.to_owned(), file_uri: url.to_owned(), annotations: None }
}

pub(super) fn finish_reason(reason: &StopReason) -> FinishReason {
    match reason {
        StopReason::EndTurn | StopReason::ToolUse | StopReason::StopSequence => FinishReason::Stop,
        StopReason::MaxTokens => FinishReason::MaxTokens,
        StopReason::Refusal => FinishReason::Refusal,
        StopReason::Other(reason) => match reason.to_ascii_lowercase().as_str() {
            "content_filter" | "safety" | "prohibited_content" | "blocklist" => {
                FinishReason::Safety
            }
            "recitation" => FinishReason::Recitation,
            "malformed_function_call" | "unexpected_tool_call" => FinishReason::MalformedToolCall,
            _ => FinishReason::Other,
        },
    }
}

/// `usage` in the counters budgets read, priced at `cost` US dollars when that is known.
pub(super) fn usage(usage: &Usage, cost: Option<f64>) -> UsageMetadata {
    let count = |tokens: u64| i32::try_from(tokens).unwrap_or(i32::MAX);
    let reported = |tokens: u64| (tokens > 0).then(|| count(tokens));
    // llm-client counts cached input apart; `prompt_token_count` is the whole prompt.
    let prompt = usage.input_tokens + usage.cache_read_tokens + usage.cache_write_tokens;
    let tools = usage.server_tool_usage.unwrap_or_default();
    UsageMetadata {
        prompt_token_count: count(prompt),
        candidates_token_count: count(usage.output_tokens),
        total_token_count: count(prompt + usage.output_tokens),
        cache_read_input_token_count: reported(usage.cache_read_tokens),
        cache_creation_input_token_count: reported(usage.cache_write_tokens),
        thinking_token_count: reported(usage.reasoning_tokens),
        cost: usage.cost.map(|cost| cost.nano_usd as f64 / 1e9).or(cost),
        provider_usage: serde_json::to_value(usage).ok(),
        builtin_tool_uses: [
            ("web_search", tools.web_search_requests),
            ("web_fetch", tools.web_fetch_requests),
            ("file_search", tools.file_search_requests),
        ]
        .into_iter()
        .filter_map(|(kind, uses)| {
            let uses = u32::try_from(uses?).ok().filter(|uses| *uses > 0)?;
            Some(BuiltinToolUse::new(kind, uses))
        })
        .collect(),
        ..UsageMetadata::default()
    }
}

/// The web sources the answer's text cites, each at the text that cites it.
pub(super) fn citations(blocks: &[ContentBlock]) -> Option<CitationMetadata> {
    let mut offset = 0;
    let mut citation_sources = Vec::new();
    for block in blocks {
        let Some(text) = block_text(block) else { continue };
        let end = offset + text.chars().count();
        let (ContentBlock::Text { citations, .. } | ContentBlock::TextJsUtf16 { citations, .. }) =
            block
        else {
            continue;
        };
        let cited = citations.iter().flatten().filter_map(|all| serde_json::to_value(all).ok());
        for source in cited.filter_map(|all| all.as_array().cloned()).flatten() {
            let Some(uri) = source["url"].as_str() else { continue };
            citation_sources.push(CitationSource {
                uri: Some(uri.to_owned()),
                title: source["title"].as_str().map(str::to_owned),
                start_index: i32::try_from(offset).ok(),
                end_index: i32::try_from(end).ok(),
                license: None,
                publication_date: None,
            });
        }
        offset = end;
    }
    (!citation_sources.is_empty()).then_some(CitationMetadata { citation_sources })
}

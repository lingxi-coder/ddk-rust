//! What a model reads of a result: LingXi's rules for empty, large and binary results.

use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use lingxi_core::host::task_output::MAX_PERSISTED_OUTPUT_BYTES;
use lingxi_core::host::tool_invoker::ToolInvocationResult;
use lingxi_core::types::utf16_json::Utf16JsonProjection;
use lingxi_core::types::{ContentBlock, ConversationMessage, DocumentSource, ImageSource};
use orchestrator::tool_result_persistence as persistence;
use orchestrator::turn_loop::{tool_dispatch, tool_results};
use serde_json::{Value, json};

use crate::json::value;

/// Where results that are too large for the model are kept, and from which size on.
pub(crate) struct Shelf {
    pub(crate) config_home: PathBuf,
    pub(crate) dir: PathBuf,
    /// In UTF-16 code units. `None` for a tool whose results are never too large.
    pub(crate) limit: Option<usize>,
}

/// A result as DDK's agents take it: the text the model reads, with pictures and documents next
/// to it. `call` names the call, and with it the file of a large result.
///
/// LingXi says nothing about the exit code of a command that failed, which then looks like one
/// that worked. Here the text begins with it, as it does for the agents that keep LingXi's memory.
pub(crate) async fn for_model(
    tool: &str,
    call: &str,
    result: ToolInvocationResult,
    shelf: &Shelf,
) -> Value {
    let ToolInvocationResult { data, model_content, new_messages, .. } = result;
    let text = model_content.unwrap_or_else(|| tool_dispatch::source_tool_result_text(&data));
    let injected =
        tool_api::tool_result_media::inline_read_pdf_is_injected(tool, &data, &new_messages);
    let blocks =
        tool_dispatch::main_tool_result_content_blocks(tool, &data, &text, false, false, injected);
    let blocks = blocks.as_ref();

    let silent = tool_results::tool_result_is_blank(&text, None);
    let mut texts = Vec::new();
    let mut files = Vec::new();
    if tool_results::tool_result_has_media(blocks) {
        for block in blocks.map(blocks_of).unwrap_or_default() {
            take(block, &mut texts, &mut files);
        }
    } else {
        texts.push(match saved_by_the_shell(tool, &data, &text) {
            Some(text) => text,
            None => shortened(tool, call, text, shelf).await,
        });
    }
    // LingXi sends these as messages of their own after the results of the turn.
    for message in new_messages {
        if let ConversationMessage::User { content, .. } = message {
            for block in content {
                take(block, &mut texts, &mut files);
            }
        }
    }
    if let Some(code) = exit_code(&data) {
        if silent {
            texts.clear();
        }
        texts.insert(0, format!("Exit code {code}"));
    }
    texts.retain(|text| !text.trim().is_empty());
    let text = texts.join("\n");
    if files.is_empty() {
        Value::String(text)
    } else {
        json!({"response": text, "inline_data": files})
    }
}

/// The exit code of a command that failed. A `grep` that finds nothing did not.
pub(crate) fn exit_code(data: &Utf16JsonProjection) -> Option<&str> {
    data.string_at("/returnCodeInterpretation")?.strip_prefix("Command failed with exit code ")
}

fn blocks_of(blocks: &Utf16JsonProjection) -> Vec<ContentBlock> {
    let Value::Array(blocks) = value(blocks) else { return Vec::new() };
    blocks.into_iter().filter_map(|block| serde_json::from_value(block).ok()).collect()
}

fn take(block: ContentBlock, texts: &mut Vec<String>, files: &mut Vec<Value>) {
    let (media_type, data) = match block {
        ContentBlock::Text { text, .. } | ContentBlock::TextJsUtf16 { text, .. } => {
            texts.push(text);
            return;
        }
        ContentBlock::Image { source: ImageSource::Base64 { media_type, data } }
        | ContentBlock::Document { source: DocumentSource::Base64 { media_type, data } } => {
            (media_type, data)
        }
        _ => return,
    };
    match STANDARD.decode(data) {
        Ok(bytes) => files.push(json!({"mime_type": media_type, "data": bytes})),
        Err(_) => texts.push(format!("[{media_type} data that could not be decoded]")),
    }
}

/// The start of a command's output and the file with all of it, when the shell has written one.
fn saved_by_the_shell(
    tool: &str,
    data: &Utf16JsonProjection,
    text: &Utf16JsonProjection,
) -> Option<String> {
    if tool != "Bash" || tool_results::tool_result_is_blank(text, None) {
        return None;
    }
    let file = tool_results::process_output_file_from_source(data)?;
    let (preview, more) = tool_results::preview_source_text(text, persistence::PREVIEW_CHARS);
    let bytes = |size: u64| usize::try_from(size).unwrap_or(usize::MAX);
    Some(String::from_utf16_lossy(&persistence::wrap_utf16(
        bytes(file.size),
        &file.path,
        &preview,
        more || bytes(file.size) > persistence::PREVIEW_CHARS,
        (file.size >= MAX_PERSISTED_OUTPUT_BYTES).then(|| bytes(MAX_PERSISTED_OUTPUT_BYTES)),
    )))
}

/// `text`, or the start of it and the file it is written to when it is too large.
async fn shortened(tool: &str, call: &str, text: Utf16JsonProjection, shelf: &Shelf) -> String {
    if tool_results::tool_result_is_blank(&text, None) {
        return format!("({tool} completed with no output)");
    }
    let units = text.string_units("").unwrap_or_default();
    if shelf.limit.is_some_and(|limit| units.len() > limit) {
        let saved = persistence::persist(
            &shelf.config_home,
            &shelf.dir,
            call,
            &text,
            false,
            persistence::MAX_PERSIST_BYTES,
        );
        match saved.await {
            Ok(saved) => {
                return String::from_utf16_lossy(&persistence::wrap_utf16(
                    saved.original_size,
                    &saved.filepath.display().to_string(),
                    &saved.preview_utf16,
                    saved.has_more,
                    saved.truncated_at,
                ));
            }
            Err(error) => tracing::error!(tool, %error, "a large tool result could not be saved"),
        }
    }
    String::from_utf16_lossy(&units)
}

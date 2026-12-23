//! A DDK history as the messages of LingXi's engine, and back.
//!
//! Each entry of the history is one message. The id of a message leads back to its entry, so what
//! the engine sends on unchanged reaches the model exactly as before.

use std::collections::HashMap;

pub(crate) use compaction::estimate_content_tokens as tokens_of_text;
use ddk_core::history::{is_replay_only, is_system_notice};
use ddk_core::intra_compaction::is_compaction_summary;
use ddk_core::{Content, EmbeddedResource, FunctionResponseData, InlineDataPart, Part};
use lingxi_core::types::utf16_json::Utf16JsonProjection as Json;
use lingxi_core::types::{
    ContentBlock, ConversationMessage, DocumentSource, ImageSource, MessageId, ToolUseId,
};
use serde_json::{Value, json};

/// What the engine counts for an image or a document.
const MEDIA_TOKENS: u64 = 2_000;

/// A history and its messages.
pub(crate) struct History {
    contents: Vec<Content>,
    messages: Vec<ConversationMessage>,
    places: HashMap<MessageId, usize>,
}

impl History {
    pub(crate) fn new(contents: &[Content]) -> Self {
        let messages: Vec<_> = contents.iter().map(message).collect();
        let places = messages.iter().enumerate().map(|(at, message)| (message.id(), at)).collect();
        Self { contents: contents.to_vec(), messages, places }
    }

    pub(crate) fn messages(&self) -> &[ConversationMessage] {
        &self.messages
    }

    /// The entry that `message` stands for.
    pub(crate) fn place(&self, message: &ConversationMessage) -> Option<usize> {
        self.places.get(&message.id()).copied()
    }

    /// What the model reads of `message`: its entry, without the media that the engine took out.
    pub(crate) fn content(&self, message: &ConversationMessage) -> Content {
        let Some(at) = self.place(message) else {
            return Content::new("user").with_text(text_of(message));
        };
        let mut content = self.contents[at].clone();
        let parts =
            content.parts.iter_mut().zip(blocks(&self.messages[at]).iter().zip(blocks(message)));
        for (part, (before, after)) in parts {
            if before != after {
                leave_out_media(part);
            }
        }
        content
    }
}

/// The estimated tokens of `contents`, counted as the engine counts its messages.
pub(crate) fn tokens(contents: &[Content]) -> u64 {
    contents.iter().flat_map(|content| &content.parts).map(part_tokens).sum()
}

fn part_tokens(part: &Part) -> u64 {
    match part {
        Part::Text { text } => tokens_of_text(text),
        Part::Thinking { thinking, .. } => tokens_of_text(thinking),
        Part::FunctionCall { name, args, .. } => {
            let input = if args.is_null() { "{}".to_owned() } else { args.to_string() };
            tokens_of_text(&format!("{name}{input}"))
        }
        Part::FunctionResponse { function_response, .. } => {
            let files = function_response.inline_data.len() + function_response.file_data.len();
            tokens_of_text(&response_text(&function_response.response))
                + files as u64 * MEDIA_TOKENS
        }
        Part::EmbeddedResource { resource: EmbeddedResource::Text(text) } => {
            tokens_of_text(&text.text)
        }
        Part::InlineData { .. } | Part::FileData { .. } | Part::EmbeddedResource { .. } => {
            MEDIA_TOKENS
        }
        // The other parts of the turn say the same.
        copy if is_replay_only(copy) => 0,
        Part::ServerToolCall { server_tool_call: item }
        | Part::ServerToolResponse { server_tool_response: item } => {
            tokens_of_text(&item.to_string())
        }
    }
}

fn message(content: &Content) -> ConversationMessage {
    let blocks = content.parts.iter().map(block).collect();
    let summary = is_compaction_summary(content);
    if matches!(content.role.as_str(), "model" | "assistant") && !summary {
        return ConversationMessage::Assistant {
            id: MessageId::new(),
            content: blocks,
            stop_reason: None,
            resumable: None,
            per_turn_effort: None,
        };
    }
    let mut message = ConversationMessage::user(MessageId::new(), String::new());
    if let ConversationMessage::User { content: empty, is_meta, is_compact_summary, .. } =
        &mut message
    {
        *empty = blocks;
        *is_compact_summary = summary;
        *is_meta = !summary && is_system_notice(content);
    }
    message
}

fn block(part: &Part) -> ContentBlock {
    match part {
        Part::Text { text } => text_block(text),
        Part::Thinking { thinking, signature } => {
            ContentBlock::Thinking { thinking: thinking.clone(), signature: signature.clone() }
        }
        Part::FunctionCall { name, args, id, .. } => ContentBlock::ToolUse {
            id: tool_id(id.as_deref(), name),
            name: name.clone(),
            input: json_of(args),
            provider_id: None,
        },
        Part::FunctionResponse { function_response, id, .. } => ContentBlock::ToolResult {
            tool_use_id: tool_id(id.as_deref(), &function_response.name),
            content: Json::from(response_text(&function_response.response)),
            is_error: part.tool_result_status().map(|status| status.is_error()),
            provider_tool_use_id: None,
            content_blocks: result_blocks(function_response),
        },
        Part::EmbeddedResource { resource: EmbeddedResource::Text(text) } => text_block(&text.text),
        Part::InlineData { mime_type, .. } | Part::FileData { mime_type, .. } => media(mime_type),
        Part::EmbeddedResource { resource: EmbeddedResource::Blob(blob) } => {
            media(blob.mime_type.as_deref().unwrap_or_default())
        }
        copy if is_replay_only(copy) => ContentBlock::RedactedThinking { data: String::new() },
        Part::ServerToolCall { server_tool_call: item }
        | Part::ServerToolResponse { server_tool_response: item } => text_block(&item.to_string()),
    }
}

/// The text and the files of a tool's result, when it has files.
fn result_blocks(result: &FunctionResponseData) -> Option<Json> {
    let inline = result.inline_data.iter().map(|data| &data.mime_type);
    let kinds: Vec<_> = inline
        .chain(result.file_data.iter().map(|data| &data.mime_type))
        .map(|mime_type| if is_image(mime_type) { "image" } else { "document" })
        .collect();
    if kinds.is_empty() {
        return None;
    }
    let text = json!({"type": "text", "text": response_text(&result.response)});
    let files = kinds.into_iter().map(|kind| json!({"type": kind}));
    Some(json_of(&Value::Array(std::iter::once(text).chain(files).collect())))
}

/// An image or a document. The engine only needs to know that it is there.
fn media(mime_type: &str) -> ContentBlock {
    let (media_type, data) = (mime_type.to_owned(), String::new());
    if is_image(mime_type) {
        ContentBlock::Image { source: ImageSource::Base64 { media_type, data } }
    } else {
        ContentBlock::Document { source: DocumentSource::Base64 { media_type, data } }
    }
}

/// Puts a note in the place of the files of `part`.
fn leave_out_media(part: &mut Part) {
    let note = |mime_type: &str| if is_image(mime_type) { "[image]" } else { "[document]" };
    match part {
        Part::InlineData { mime_type, .. } | Part::FileData { mime_type, .. } => {
            *part = Part::Text { text: note(mime_type).to_owned() };
        }
        Part::EmbeddedResource { resource: EmbeddedResource::Blob(blob) } => {
            let mime_type = blob.mime_type.as_deref().unwrap_or_default();
            *part = Part::Text { text: note(mime_type).to_owned() };
        }
        Part::FunctionResponse { function_response: result, .. } => {
            let inline = result.inline_data.iter().map(|data| note(&data.mime_type));
            let files = result.file_data.iter().map(|data| note(&data.mime_type));
            result.inline_data = inline
                .chain(files)
                .map(|note| InlineDataPart {
                    mime_type: "text/plain".to_owned(),
                    data: note.as_bytes().to_vec(),
                    uri: None,
                    annotations: None,
                })
                .collect();
            result.file_data.clear();
        }
        _ => {}
    }
}

fn is_image(mime_type: &str) -> bool {
    mime_type.starts_with("image/")
}

fn text_block(text: &str) -> ContentBlock {
    ContentBlock::Text { text: text.to_owned(), citations: None }
}

/// A history without call ids still pairs each call with its answer by name.
fn tool_id(id: Option<&str>, name: &str) -> ToolUseId {
    ToolUseId::from(id.unwrap_or(name).to_owned())
}

fn json_of(value: &Value) -> Json {
    Json::from_serde_value(value).unwrap_or_else(|_| Json::from(value.to_string()))
}

fn response_text(response: &Value) -> String {
    match response {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn blocks(message: &ConversationMessage) -> &[ContentBlock] {
    match message {
        ConversationMessage::User { content, .. }
        | ConversationMessage::Assistant { content, .. } => content,
        ConversationMessage::System { .. } => &[],
    }
}

/// The text of a message that the engine wrote.
pub(crate) fn text_of(message: &ConversationMessage) -> String {
    let texts = blocks(message).iter().filter_map(|block| match block {
        ContentBlock::Text { text, .. } | ContentBlock::TextJsUtf16 { text, .. } => {
            Some(text.as_str())
        }
        _ => None,
    });
    texts.collect::<Vec<_>>().join("\n")
}

#[cfg(test)]
mod tests {
    use compaction::grouping::estimate_tokens_for_range;
    use compaction::strip_media::strip_images_from_messages;
    use ddk_core::history::REPLAY_ONLY_KEY;
    use ddk_core::{BlobResourceContents, FileDataPart, TextResourceContents, ToolResultStatus};

    use super::*;

    fn inline(mime_type: &str) -> InlineDataPart {
        let mime_type = mime_type.to_owned();
        InlineDataPart { mime_type, data: vec![1, 2, 3], uri: None, annotations: None }
    }

    fn picture() -> Part {
        Part::InlineData {
            mime_type: "image/png".to_owned(),
            data: vec![1, 2, 3],
            uri: None,
            annotations: None,
        }
    }

    /// One turn of a user and one of a model, with every kind of part, and what the tools said.
    fn history() -> Vec<Content> {
        let mut result = FunctionResponseData::new("look", json!({"seen": "a cat"}));
        result.inline_data.push(inline("image/png"));
        result.file_data.push(FileDataPart {
            mime_type: "application/pdf".to_owned(),
            file_uri: "gs://a/b.pdf".to_owned(),
            annotations: None,
        });
        let blob = BlobResourceContents {
            uri: "file:///b".to_owned(),
            mime_type: Some("application/pdf".to_owned()),
            data: vec![1, 2],
        };
        let note = TextResourceContents {
            uri: "file:///n".to_owned(),
            mime_type: None,
            text: "a note".to_owned(),
        };
        let user = vec![
            Part::Text { text: "Look at this picture.".to_owned() },
            picture(),
            Part::EmbeddedResource { resource: EmbeddedResource::Blob(blob) },
            Part::EmbeddedResource { resource: EmbeddedResource::Text(note) },
        ];
        let model = vec![
            Part::Thinking { thinking: "A cat?".to_owned(), signature: Some("s".to_owned()) },
            Part::FunctionCall {
                name: "look".to_owned(),
                args: json!({"at": "it"}),
                id: Some("c1".to_owned()),
                thought_signature: None,
            },
            Part::FunctionCall {
                name: "wait".to_owned(),
                args: Value::Null,
                id: None,
                thought_signature: None,
            },
            Part::ServerToolCall { server_tool_call: json!({"name": "web_search"}) },
            Part::ServerToolResponse {
                server_tool_response: json!({REPLAY_ONLY_KEY: true, "content": "all of it again"}),
            },
        ];
        let answer = |function_response: FunctionResponseData, id: Option<&str>| {
            let id = id.map(str::to_owned);
            Part::FunctionResponse { function_response, id, annotations: None }
        };
        let mut waited = answer(FunctionResponseData::new("wait", json!("too long")), None);
        waited.set_tool_result_status(ToolResultStatus::Failed, None);
        let results = vec![answer(result, Some("c1")), waited];
        [("user", user), ("model", model), ("function", results)]
            .map(|(role, parts)| Content { role: role.to_owned(), parts })
            .to_vec()
    }

    #[test]
    fn what_the_engine_passes_on_is_the_history_as_it_was() {
        let contents = history();
        let history = History::new(&contents);
        let again = history.messages().iter().map(|message| history.content(message));
        assert_eq!(again.collect::<Vec<_>>(), contents);
        let has_failed = |block: &ContentBlock| {
            matches!(block, ContentBlock::ToolResult { is_error: Some(true), .. })
        };
        let results: Vec<_> = blocks(&history.messages()[2]).iter().map(has_failed).collect();
        assert_eq!(results, [false, true]);
        let mut written = ConversationMessage::user(MessageId::new(), "Summarize.".to_owned());
        assert_eq!(history.content(&written), Content::new("user").with_text("Summarize."));
        assert_eq!(history.place(&written), None);
        written = history.messages()[2].clone();
        assert_eq!(history.place(&written), Some(2));
    }

    #[test]
    fn tokens_are_counted_as_the_engine_counts_them() {
        for content in history() {
            for part in &content.parts {
                let one = [Content { role: content.role.clone(), parts: vec![part.clone()] }];
                let (own, engine) =
                    (tokens(&one), estimate_tokens_for_range(History::new(&one).messages()));
                // Where there are files, the engine counts the fields around the text as well.
                let has_files = matches!(part, Part::FunctionResponse { function_response, .. }
                    if !function_response.inline_data.is_empty());
                let more = if has_files { 20 } else { 0 };
                assert!((own..=own + more).contains(&engine), "{part:?}: {own}, {engine}");
            }
        }
    }

    #[test]
    fn a_note_stands_for_what_the_model_does_not_take() {
        let contents = history();
        let history = History::new(&contents);
        let stripped = strip_images_from_messages(history.messages().to_vec());
        let read: Vec<_> = stripped.iter().map(|message| history.content(message)).collect();
        let texts: Vec<_> = read[0].parts.iter().filter_map(Part::text).collect();
        assert_eq!(texts, ["Look at this picture.", "[image]", "[document]"]);
        assert_eq!(read[0].parts[3], contents[0].parts[3], "a text stays");
        assert_eq!(read[1], contents[1]);
        let [Part::FunctionResponse { function_response: result, id, .. }, waited] =
            &read[2].parts[..]
        else {
            panic!("{read:?}")
        };
        assert_eq!((id.as_deref(), &result.response), (Some("c1"), &json!({"seen": "a cat"})));
        let notes = result.inline_data.iter().map(|note| (&*note.mime_type, &note.data[..]));
        let expected = [("text/plain", &b"[image]"[..]), ("text/plain", b"[document]")];
        assert_eq!(notes.collect::<Vec<_>>(), expected);
        assert!(result.file_data.is_empty());
        assert_eq!(*waited, contents[2].parts[1]);
    }

    #[test]
    fn a_summary_and_a_notice_are_no_messages_of_a_person() {
        let says = |text: &str| Content::new("user").with_text(text);
        let summary =
            compaction::get_compact_user_summary_message("<summary>\nAll.", true, None, false);
        let notice = ddk_core::history::system_notice("A task has ended.");
        let history = History::new(&[says(&summary), notice, says("Go on.")]);
        let kinds = history.messages().iter().map(|message| match message {
            ConversationMessage::User { is_compact_summary, is_meta, .. } => {
                (*is_compact_summary, *is_meta)
            }
            other => panic!("{other:?}"),
        });
        assert_eq!(kinds.collect::<Vec<_>>(), [(true, false), (false, true), (false, false)]);
    }
}

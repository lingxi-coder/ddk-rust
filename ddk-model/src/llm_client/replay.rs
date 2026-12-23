//! A model turn in the provider's own blocks, kept beside its parts.
//!
//! A [`Part`] cannot represent everything a provider sends and wants back unchanged on the next
//! turn: sealed reasoning, a signature on plain text, a provider's own items. When a turn holds
//! such a block, its exact blocks travel with the parts as a replay-only copy.
use ddk_core::Part;
use ddk_core::history::REPLAY_ONLY_KEY;
use lingxi_llm_client::protocol::ContentBlock;
use serde_json::{Value, json};

use super::request::{self, payload};

const KIND: &str = "llm_client_blocks";

/// The copy to keep of `blocks`, or `None` when `parts` already say everything.
pub(super) fn copy(blocks: &[ContentBlock], parts: &[Part]) -> Option<Part> {
    // Sealed reasoning is tied to all that the turn holds before it, blank text included.
    let sealed = blocks.iter().any(|block| seal(block).is_some());
    let kept = |block: &&ContentBlock| {
        !is_blank(block) || sealed && block_text(block).is_some_and(|text| !text.is_empty())
    };
    let blocks: Vec<_> = blocks.iter().filter(kept).collect();
    let rebuilt: Vec<_> = parts.iter().filter_map(request::block).collect();
    if rebuilt.iter().eq(blocks.iter().copied()) {
        return None;
    }
    let content = serde_json::to_string(&blocks).ok()?;
    Some(Part::ServerToolResponse {
        server_tool_response: json!({"type": KIND, REPLAY_ONLY_KEY: true, "content": content}),
    })
}

/// The blocks to send for a turn made of `parts`, from its copy. What was changed after the
/// model wrote the turn is sent as changed. `None` sends the parts: there is no copy, or it
/// cannot stand for them.
pub(super) fn restore(parts: &[Part]) -> Option<Vec<ContentBlock>> {
    let mut blocks: Vec<ContentBlock> = parts.iter().find_map(|part| match part {
        Part::ServerToolResponse { server_tool_response: copy } if copy["type"] == KIND => {
            serde_json::from_str(copy["content"].as_str()?).ok()
        }
        _ => None,
    })?;
    let mut text = String::new();
    let mut thoughts = 0;
    let mut calls: Vec<(Option<&str>, &str, &Value)> = Vec::new();
    for part in parts {
        match part {
            Part::Text { text: more } => text.push_str(more),
            Part::Thinking { .. } => thoughts += 1,
            Part::FunctionCall { name, args, id, .. } => calls.push((id.as_deref(), name, args)),
            _ => {}
        }
    }
    // A turn loses its thinking when what came before it is summarized.
    if thoughts < blocks.iter().filter(|block| is_thought(block)).count() {
        blocks.retain(|block| !is_thought(block) && !is_blank(block));
    }
    if blocks.iter().filter_map(block_text).collect::<String>().trim() != text.trim() {
        rewrite(&mut blocks, text);
    }
    // Each call goes with the block of its ID. An agent gives a call whose ID is taken another
    // one, so a call no block has the ID of goes with the next block that calls its tool.
    let mut called = vec![false; blocks.len()];
    for by_id in [true, false] {
        for (block, called) in blocks.iter_mut().zip(&mut called).filter(|(_, called)| !**called) {
            let ContentBlock::ToolUse { id, name, input, .. } = block else { continue };
            let same = |(call, tool, _): &(Option<&str>, &str, _)| {
                *tool == name && (!by_id || *call == Some(id.as_str()))
            };
            let Some(at) = calls.iter().position(same) else { continue };
            let (call, _, args) = calls.remove(at);
            *called = true;
            if !by_id {
                *id = request::tool_id(call, name);
            }
            if serde_json::to_value(&*input).ok().as_ref() != Some(args) {
                *input = payload(args);
            }
        }
    }
    let mut called = called.into_iter();
    blocks.retain(|block| {
        called.next() == Some(true) || !matches!(block, ContentBlock::ToolUse { .. })
    });
    // A call left over is one the model did not write, so the copy cannot stand for the turn.
    calls.is_empty().then_some(blocks)
}

/// Puts `text` in the place of the turn's own text, so the reasoning before a call stays there.
fn rewrite(blocks: &mut Vec<ContentBlock>, text: String) {
    let first = |is: fn(&ContentBlock) -> bool| blocks.iter().position(is);
    let at = first(|block| block_text(block).is_some())
        .or_else(|| first(|block| matches!(block, ContentBlock::ToolUse { .. })))
        .unwrap_or(blocks.len());
    blocks.retain(|block| block_text(block).is_none());
    if !text.trim().is_empty() {
        blocks.insert(at, request::text_block(text));
    }
}

/// The text a person reads in `block`.
pub(super) fn block_text(block: &ContentBlock) -> Option<&str> {
    match block {
        ContentBlock::Text { text, .. } | ContentBlock::TextJsUtf16 { text, .. } => Some(text),
        _ => None,
    }
}

fn is_thought(block: &ContentBlock) -> bool {
    matches!(block, ContentBlock::Thinking { .. } | ContentBlock::RedactedThinking { .. })
}

/// The seal of reasoning that only its provider can read or check.
pub(super) fn seal(block: &ContentBlock) -> Option<&str> {
    match block {
        ContentBlock::Thinking { signature, .. } => {
            signature.as_deref().filter(|signature| !signature.is_empty())
        }
        ContentBlock::RedactedThinking { data } => Some(data),
        _ => None,
    }
}

/// Text that says nothing. Providers reject a message that holds nothing else.
pub(super) fn is_blank(block: &ContentBlock) -> bool {
    matches!(
        block,
        ContentBlock::Text { text, thought_signature: None, citations: None | Some(None) }
            if text.trim().is_empty()
    )
}

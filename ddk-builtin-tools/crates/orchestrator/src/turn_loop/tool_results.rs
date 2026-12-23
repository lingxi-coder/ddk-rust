// Reduced from LingXi `harness-runtime/crates/orchestrator/src/turn_loop/tool_results.rs`: only what the tools here use.
use lingxi_core::host::effort::trim_js_whitespace;
use lingxi_core::types::utf16_json::Utf16JsonProjection;

/// HOOK.2 twin of [`dispatch_tool_uses`] that ALSO returns whether any
/// `PreToolUse` hook in this batch requested `continue:false`
/// (preventContinuation). The batched turn loop
/// ([`execute_one_turn_with_recovery_tracked`]) uses the flag to end the turn
/// step (TS `query.ts:1518-1521` `{ reason: 'hook_stopped' }`); the streaming
/// concurrent path keeps the plain [`dispatch_tool_uses`] wrapper.
#[allow(clippy::too_many_lines)]
/// `Gzg` (2.1.220 BIN off **230270568**, immediately above `F0u`):
///
/// ```text
/// if(!e)return!0;
/// if(typeof e==="string")return e.trim()==="";
/// if(!Array.isArray(e))return!1;
/// if(e.length===0)return!0;
/// return e.every(t=>typeof t==="object"&&"type"in t&&t.type==="text"
///                 &&"text"in t&&(typeof t.text!=="string"||t.text.trim()===""))
/// ```
///
/// The port's `tool_result` carries EITHER a plain string (`content_blocks ==
/// None`) or the verbatim block array — so the array arm is driven by
/// `content_blocks` and the string arm by `content`.
pub fn tool_result_is_blank(
    content: &Utf16JsonProjection,
    content_blocks: Option<&Utf16JsonProjection>,
) -> bool {
    match content_blocks {
        None => content
            .string_at("")
            .is_some_and(|text| trim_js_whitespace(text).is_empty()),
        Some(blocks) => {
            let Some(count) = blocks.array_len("") else {
                return false;
            };
            count == 0
                || (0..count).all(|index| {
                    let item = format!("/{index}");
                    blocks.string_at(&format!("{item}/type")) == Some("text")
                        && blocks.at_pointer(&format!("{item}/text")).is_some()
                        && blocks
                            .string_at(&format!("{item}/text"))
                            .is_none_or(|text| trim_js_whitespace(text).is_empty())
                })
        }
    }
}

/// `U0u` (2.1.220 BIN off **230271605**): an array containing ANY `image` or
/// `document` block is never persisted, regardless of size.
pub fn tool_result_has_media(content_blocks: Option<&Utf16JsonProjection>) -> bool {
    content_blocks.is_some_and(|blocks| {
        (0..blocks.array_len("").unwrap_or_default()).any(|index| {
            matches!(
                blocks.string_at(&format!("/{index}/type")),
                Some("image" | "document")
            )
        })
    })
}

/// `q0u` (2.1.220 BIN off **230271734**): a string's own length, or the sum of
/// the `text` block lengths in an array (non-text blocks contribute 0).
pub fn tool_result_size(
    content: &Utf16JsonProjection,
    content_blocks: Option<&Utf16JsonProjection>,
) -> usize {
    match content_blocks {
        None => content.string_units("").map_or(0, |units| units.len()),
        Some(blocks) => (0..blocks.array_len("").unwrap_or_default())
            .map(|index| {
                if blocks.string_at(&format!("/{index}/type")) == Some("text") {
                    blocks
                        .string_units(&format!("/{index}/text"))
                        .map_or(0, |units| units.len())
                } else {
                    0
                }
            })
            .sum(),
    }
}

/// Read the rooted process-output identity emitted by the Bash tool.
pub fn process_output_file_from_source(
    data: &Utf16JsonProjection,
) -> Option<lingxi_core::host::process::ProcessOutputFile> {
    let path = data
        .string_at("/persistedOutputPath")
        .or_else(|| data.string_at("/outputFilePath"))?;
    let size = data
        .number_at("/persistedOutputSize")
        .or_else(|| data.number_at("/outputFileSize"))?;
    if !size.is_finite() || size < 0.0 || size.fract() != 0.0 || size >= u64::MAX as f64 {
        return None;
    }
    let task_id = data
        .string_at("/outputTaskId")
        .map(str::to_owned)
        .or_else(|| {
            std::path::Path::new(path)
                .file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
        })?;
    if task_id.is_empty() || path.is_empty() {
        return None;
    }
    Some(lingxi_core::host::process::ProcessOutputFile {
        task_id,
        path: path.to_owned(),
        size: size as u64,
    })
}

pub fn source_text_from_units(units: &[u16]) -> Utf16JsonProjection {
    Utf16JsonProjection::root_string(String::from_utf16_lossy(units), units.to_vec())
        .expect("display text matches its UTF-16 source")
}

pub fn preview_source_text(content: &Utf16JsonProjection, limit: usize) -> (Vec<u16>, bool) {
    let units = content.string_units("").unwrap_or_default();
    crate::tool_result_persistence::preview_utf16(&units, limit)
}

// Reduced from LingXi `harness-runtime/crates/orchestrator/src/turn_loop/tool_dispatch.rs`: only what the tools here use.
use lingxi_core::types::utf16_json::{JsonValueView, Utf16JsonProjection};

fn source_tool_search_reference_blocks(
    data: &Utf16JsonProjection,
) -> Option<Vec<Utf16JsonProjection>> {
    let count = data.array_len("/matches")?;
    if count == 0 {
        return None;
    }
    let blocks = (0..count)
        .filter_map(|index| {
            let name = data.subprojection(&format!("/matches/{index}")).ok()?;
            name.string_units("")?;
            Some(
                Utf16JsonProjection::object(vec![
                    ("type".into(), "tool_reference".into()),
                    ("tool_name".into(), name),
                ])
                .expect("ToolSearch reference is a JSON object"),
            )
        })
        .collect::<Vec<_>>();
    (!blocks.is_empty()).then_some(blocks)
}

pub fn main_tool_result_content_blocks(
    name: &str,
    data: &Utf16JsonProjection,
    model_text: &Utf16JsonProjection,
    is_mcp: bool,
    output_replaced: bool,
    inline_pdf_is_injected: bool,
) -> Option<Utf16JsonProjection> {
    if output_replaced {
        return None;
    }
    if is_mcp {
        return data.array_len("").map(|_| {
            Utf16JsonProjection::array(
                tool_api::tool_result_media::media_content_blocks(data).unwrap_or_default(),
            )
            .expect("MCP media blocks form an array")
        });
    }
    let blocks = match name {
        "Agent" | "Task" | "SendMessage"
            if (name == "SendMessage" && data.string_at("/display").is_some())
                || (name != "SendMessage"
                    && matches!(
                        data.string_at("/status"),
                        Some("completed" | "async_launched")
                    )) =>
        {
            // Delegations and native peer receipts use a single text
            // block. Keep the source units, including lone surrogates.
            Some(vec![Utf16JsonProjection::object(vec![
                ("type".into(), "text".into()),
                ("text".into(), model_text.clone()),
            ])
            .expect("Agent result text block")])
        }
        "ToolSearch" => source_tool_search_reference_blocks(data),
        "Read" if inline_pdf_is_injected => None,
        "Read" | "computer" => {
            tool_api::tool_result_media::media_content_blocks_for_tool(name, data, model_text)
        }
        _ => tool_api::tool_result_media::image_content_blocks(data)
            .or_else(|| tool_api::tool_result_media::bash_image_content_blocks(data)),
    };
    blocks.map(|blocks| {
        Utf16JsonProjection::array(blocks).expect("tool result media blocks form an array")
    })
}

/// A bounded model preview that still counts the full serialized suffix for the
/// existing omission notice. Raw output stays on the result/recovery carrier.
struct ToolResultPreview {
    text: String,
    units: usize,
    omitted: usize,
}

impl std::io::Write for ToolResultPreview {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        // The projection writer emits complete UTF-8 scalars and ASCII JSON
        // escapes on each write, including exact lone-surrogate escapes.
        let chunk = std::str::from_utf8(bytes)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        for character in chunk.chars() {
            if self.omitted == 0 && self.units + character.len_utf16() <= 50_000 {
                self.units += character.len_utf16();
                self.text.push(character);
            } else {
                self.omitted += 1;
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn source_tool_result_text(result: &Utf16JsonProjection) -> Utf16JsonProjection {
    for pointer in ["", "/model_content", "/content", "/result"] {
        if result
            .at_pointer(pointer)
            .and_then(JsonValueView::code_units)
            .is_some()
        {
            return result
                .subprojection(pointer)
                .expect("string pointer exists");
        }
    }
    if result.at_pointer("").is_some_and(JsonValueView::is_null) || result.array_len("").is_some() {
        // Strings and arrays have always bypassed the object preview limit.
        return result
            .to_json_string()
            .expect("tool output is a valid source projection")
            .into();
    }
    let mut preview = ToolResultPreview {
        text: String::new(),
        units: 0,
        omitted: 0,
    };
    result
        .write_json_to(&mut preview)
        .expect("tool output is a valid source projection");
    if preview.omitted > 0 {
        preview.text.push_str(&format!(
            "\n[{} more character{} of this tool result not shown]",
            preview.omitted,
            if preview.omitted == 1 { "" } else { "s" }
        ));
    }
    preview.text.into()
}

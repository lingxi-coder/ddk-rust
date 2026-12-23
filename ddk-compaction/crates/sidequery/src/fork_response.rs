// Reduced from LingXi `harness-runtime/crates/sidequery/src/fork_response.rs`: without the
// translation of a provider's blocks.
//! Lossless host history projection for isolated fork continuations.
use crate::side_query::{ForkedSideQueryResponse, SideQueryResponse};
use lingxi_core::types::{utf16_json::Utf16JsonProjection, ContentBlock, ToolUseId};

pub(crate) fn synthesize(response: SideQueryResponse) -> ForkedSideQueryResponse {
    let candidates = response
        .text
        .iter()
        .filter(|text| text.string_units("").is_some())
        .cloned()
        .collect();
    let mut assistant_content: Vec<_> = response
        .text
        .iter()
        .map(|text| {
            let units = text
                .string_units("")
                .expect("side-query text is a source string");
            match String::from_utf16(&units) {
                Ok(text) => ContentBlock::Text {
                    text,
                    citations: None,
                },
                Err(_) => ContentBlock::TextJsUtf16 {
                    text: String::from_utf16_lossy(&units),
                    utf16_code_units: units,
                    citations: None,
                },
            }
        })
        .collect();
    assistant_content.extend(response.tool_calls.iter().filter_map(|call| {
        Some(ContentBlock::ToolUse {
            id: ToolUseId::from(call.string_at("/id")?.to_owned()),
            name: call.string_at("/name")?.to_owned(),
            input: call.subprojection("/input").unwrap_or_else(|_| {
                Utf16JsonProjection::parse("null").expect("null is valid JSON source")
            }),
            provider_id: None,
        })
    }));
    ForkedSideQueryResponse {
        response,
        assistant_content,
        candidates,
        request_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthesized_candidate_keeps_lone_surrogate_source_units() {
        let units = vec![b'R' as u16, 0xd800, b'!'.into()];
        let text =
            Utf16JsonProjection::root_string(String::from_utf16_lossy(&units), units.clone())
                .unwrap();
        let response = SideQueryResponse {
            text: Some(text),
            structured: None,
            tool_calls: Vec::new(),
            usage: cost::Usage::default(),
            stop_reason: None,
            retry_count: 0,
        };

        let fork = synthesize(response);
        assert_eq!(fork.candidates.len(), 1);
        assert_eq!(fork.candidates[0].string_units(""), Some(units));
        assert!(matches!(
            fork.assistant_content.as_slice(),
            [ContentBlock::TextJsUtf16 {
                utf16_code_units,
                ..
            }] if utf16_code_units == &[b'R' as u16, 0xd800, b'!' as u16]
        ));
    }
}

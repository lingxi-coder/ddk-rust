// Reduced from LingXi `harness-runtime/crates/llm-runtime/src/history.rs`: only what the tools here use.
//! Host history and presentation DTOs. Provider execution uses SDK protocol types.
//! These serialized shapes remain stable for transcript and UI consumers.
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Application tool registration converted to SDK ToolSpec at the input edge.
///
/// Most tools are caller-defined (`tool_type == None`): the provider receives
/// `name`/`description`/`input_schema`. A hosted tool (Anthropic computer use,
/// web search, code execution) sets `tool_type` to the provider wire type
/// (e.g. `computer_use_20250124`); the provider then passes it through as a
/// typed hosted tool and attaches the matching beta header. `extra` carries
/// hosted-tool-specific wire fields (e.g. `display_width_px`) merged verbatim
/// into the encoded tool object. Ported 1:1 from codex `liter-llm`
/// hosted-tool passthrough (`provider/anthropic.rs`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ToolDeclaration {
    /// Exact schema at the host tool-admission boundary, never a wire field.
    #[serde(skip)]
    pub input_schema_projection: Option<lingxi_core::types::utf16_json::Utf16JsonProjection>,
    /// Tool name.
    pub name: String,
    /// Source-backed JSON string, retaining exact JavaScript UTF-16 units.
    pub description: lingxi_llm_client::protocol::JsonPayload,
    /// Source-backed JSON schema, retaining ordering and exact string units.
    pub input_schema: lingxi_llm_client::protocol::JsonPayload,
    /// Hosted-tool wire type, when this is a provider-hosted tool (e.g.
    /// `computer_use_20250124`). `None` ⇒ caller-defined tool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_type: Option<String>,
    /// Extra hosted-tool wire fields merged verbatim into the encoded tool
    /// object (e.g. `display_width_px`, `display_height_px`). Empty for
    /// caller-defined tools.
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub extra: serde_json::Map<String, Value>,
    /// Structured-output strict mode (claude `tool.strict`): when `true` and the
    /// model supports it, the Anthropic codec converts `input_schema` to its
    /// strict form ([`lingxi_llm_client::providers::anthropic::strict_schema`]) and sends `strict: true`. Default
    /// `false` for every caller-defined tool, so the encoded wire bytes are
    /// unchanged until a tool opts in.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strict: bool,
    /// Anthropic dynamic-tool-loading marker. Only discovered deferred tools
    /// carry this; unsupported codecs ignore it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub defer_loading: bool,
}

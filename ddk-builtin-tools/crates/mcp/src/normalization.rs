// Reduced from LingXi `harness-runtime/crates/mcp/src/normalization.rs`: only what the tools here use.
//! Pure MCP name-normalization — 1:1 port of claude-code
//! `src/services/mcp/normalization.ts` (a standalone no-dependency module).
//!
//! Server names become the `<server>` token in the `mcp__<server>__<tool>`
//! tool full-name, which the Anthropic API requires to match
//! `^[a-zA-Z0-9_-]{1,64}$`. A server named `my.server` or `My Server` would
//! otherwise produce an invalid tool name and break EVERY tool on that server.
//!
//! ## Wiring status
//!
//! Applied at two boundaries:
//!
//! - the [`crate::client::McpClient`] FQN boundary (build in `list_tools`,
//!   strip in `call_tool`) so the round-trip is self-consistent for
//!   invalid-char names;
//! - the [`crate::registry::McpRegistry::connect`] rewrite site, which stamps
//!   the normalized `<server>` token into each discovered tool's `full_name`
//!   (the posix transport emits an EMPTY token, deferring the rewrite here),
//!   and the [`crate::registry::McpRegistry::get_client`] /
//!   [`crate::registry::McpRegistry::get_config`] normalize-match
//!   (`normalize(stored_key) == arg`, mirroring claude-code's
//!   `normalizeNameForMCP(client.name) === serverName`), which keeps the raw
//!   `config.name` for `/mcp` display while resolving a model-supplied
//!   normalized token.
//!
//! Individual `mcp__server__tool` entries ARE advertised to the model: the
//! composition root builds a per-tool `tool_mcp::MCPTool` for every discovered
//! tool (`tool_mcp::build_registered_mcp_tools`) and registers them into the
//! wire `ToolRegistry` (`engine-desktop` `register_mcp_tools`), so
//! `ConversationOrchestrator::build_wire_tools` serializes each tool under its
//! normalized FQN. The model-facing FQN normalizes BOTH the server AND the tool
//! segment (matching claude-code `buildMcpToolName`, `client.ts:1768`); the raw
//! wire tool name is kept on [`lingxi_core::host::McpToolDto::tool_name`] and recovered for
//! dispatch by [`crate::registry::McpRegistry::resolve_wire_tool_name`].

/// Normalize a server name to the API pattern `^[a-zA-Z0-9_-]{1,64}$` by
/// replacing every invalid character (including `.` and spaces) with `_`.
///
/// For claude.ai servers (names starting with `"claude.ai "`), additionally
/// collapse runs of `_` to a single `_` and strip leading/trailing `_`, so the
/// normalized name can't interfere with the `__` delimiter in tool full-names.
///
/// Faithful to `normalizeNameForMCP`. NOTE: like claude-code, this does NOT
/// truncate to 64 chars — the `{1,64}` length bound is the API's, not enforced
/// here.
#[must_use]
pub fn normalize_name_for_mcp(name: &str) -> String {
    lingxi_core::types::normalize_name_for_mcp(name)
}

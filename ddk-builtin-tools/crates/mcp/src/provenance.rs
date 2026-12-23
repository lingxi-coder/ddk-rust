// Reduced from LingXi `harness-runtime/crates/mcp/src/provenance.rs`: only what the tools here use.
//! Host-owned MCP provenance exposed to tool hooks.
use serde::{Deserialize, Serialize};

/// MCP server identity attached to a tool hook. This is derived from the
/// configured host record, never from a model-visible normalized alias.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerProvenance {
    /// Logical server name before MCP normalization.
    pub name: crate::McpServerName,
    /// Native provenance source (`user`, `project`, `plugin`, `sdk`, etc.).
    pub source: String,
}

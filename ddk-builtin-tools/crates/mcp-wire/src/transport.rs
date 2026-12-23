// Reduced from LingXi `harness-runtime/crates/mcp-wire/src/transport.rs`: only what the tools here use.
//! MCP (Model Context Protocol) transport abstraction.
//!
//! The `McpTransport` trait is the boundary between the MCP client layer and
//! platform-specific transport implementations. Engine
//! code receives an `Arc<dyn McpTransport>` and never speaks the wire
//! protocol directly.
//!
//! See spec §7 (MCP) and D17 (Runtime boundary).
use serde::{Deserialize, Serialize};

/// Tighten-only per-tool ceiling supplied by host/org policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum McpPermissionCeiling {
    /// No additional restriction.
    Allow,
    /// Require interactive approval at minimum.
    Ask,
    /// Block the tool.
    Deny,
}

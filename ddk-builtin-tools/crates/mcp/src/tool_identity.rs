// Reduced from LingXi `harness-runtime/crates/mcp/src/tool_identity.rs`: only what the tools here use.
//! Host-derived MCP capability identities. Model-facing aliases never authorize a call.
use serde::{Deserialize, Serialize};

/// One exact tool definition from one exact configured server revision.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpToolIdentity {
    /// Stable host configuration slot; independent of MCP identifier normalization.
    pub server_config_id: String,
    /// Digest of the actual host configuration, including transport and policy.
    pub config_revision: String,
    /// Original server tools/list name, before any alias normalization.
    pub raw_tool_name: String,
    /// Digest of the exact discovered definition presented for authorization.
    pub definition_fingerprint: String,
}

/// Host capability guard called again at every actual RPC dispatch, including
/// after lazy connection establishment and authentication/session retries.
pub type McpToolDispatchGuard = std::sync::Arc<dyn Fn(&McpToolIdentity) -> bool + Send + Sync>;

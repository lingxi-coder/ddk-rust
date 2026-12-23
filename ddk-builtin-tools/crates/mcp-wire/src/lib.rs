// Reduced from LingXi `harness-runtime/crates/mcp-wire/src/lib.rs`: only what the tools here use.
//! Source-preserving MCP wire and transport contracts.
#![forbid(unsafe_code)]

mod ids;
pub mod transport;

pub use ids::McpConnectionId;
pub use transport::McpPermissionCeiling;

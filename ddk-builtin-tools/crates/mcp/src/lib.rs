// Reduced from LingXi `harness-runtime/crates/mcp/src/lib.rs`: only what the tools here use.
//! MCP (Model Context Protocol) connection management for `LingXi` Core.
//!
//! Owns the per-connection state machine (`connection.rs`), the
//! [`registry::McpRegistry`] that drives transitions through a
//! platform-supplied [`lingxi_core::host::McpTransport`], the OAuth 2.1
//! handshake skeleton (`oauth.rs`), the per-project MCP-server enable/
//! disable and project-`.mcp.json`-approval gate (`server_gate.rs`), and the
//! `client::McpClient` JSON-RPC client built on top of `lingxi-jsonrpc`
//! (M2-02b — see `docs/superpowers/plans/2026-05-23-m2-02b-mcp-client.md`).
//!
//! There used to be a separate `agent_scope.rs` holding an
//! `AgentScopedConnections` table (`AgentId -> server name -> connection
//! id`) for a subagent's own inline `mcpServers` (§24b). It and the
//! chain built on it were reverted, and the recorded reason was WRONG in
//! a way worth naming, because it sent the next reader down the same
//! dead end.
//!
//! What actually happened: that table presumed a subagent's connections
//! must live in the SHARED, name-keyed registry. Under that premise the
//! only way to stop two subagents colliding on one server name was to
//! mangle the name, which produced the FQN
//! `mcp____agent_scope__<uuid>__<server>__<tool>` — an empty server
//! segment that `tools/mcp::parse_full_name` rejects, `servers_with_tools`
//! drops, and no `mcp__<server>` permission rule can match.
//!
//! But the oracle never uses a shared table here. `Agr` (2.1.251
//! @~160977000) connects each frontmatter server under its PLAIN name and
//! keeps the clients in a per-spawn list that travels with the subagent;
//! `cleanup` tears down only the ones that spawn newly created, leaving a
//! parent's pre-existing connection alone. `PRn` (@160975900) is what
//! decides: a STRING spec references an existing disk-config server
//! (`isNewlyCreated:false`, never torn down), an OBJECT spec is an inline
//! definition (`isNewlyCreated:true`, torn down on exit). Two subagents
//! cannot collide because neither inline client is ever globally
//! registered.
//!
//! So the premise was the bug, not the naming. The port needs the table
//! key to be scoped internally while `config.name` stays plain — the
//! model-facing FQN, the permission rules and `oauth::server_key` all key
//! off that plain name and must not change.
//!
//! There used to be a separate `approval.rs` with its own
//! `McpApprovalPolicy`/`ApprovalStatus`; it was a dead duplicate (zero
//! external references, and its one config flag was written but never
//! read) of the approval gate that `server_gate.rs`'s `McpPolicyContext::
//! decide` actually implements, so it was deleted (§25b). If it is ever
//! revived: its `ConfigScope::Dynamic -> PendingApproval` mapping would
//! silently regress §27a, which made `--mcp-config` entries `Dynamic`
//! specifically so they are NOT approval-gated — see
//! `server_gate.rs`'s `decide` and its `project_approval_is_scope_aware`
//! test's `ConfigScope::Dynamic` case.

#![forbid(unsafe_code)]
// Documentation debt, not a decision that docs do not matter: this crate had
// 23 undocumented public item(s) when `missing_docs` was measured across the
// workspace (2026-09-16). The lint stays `warn` at the workspace level so a NEW
// crate still inherits the requirement; this allow is scoped here so the debt
// is visible per crate and can be repaid one crate at a time by deleting this
// line.
#![allow(missing_docs)]
// Dead code kept visible, not swept: this crate had 4 item(s) rustc could
// reach from nothing when the workspace was measured (2026-09-16). The lint
// stays `warn` at the workspace level so a NEW crate still inherits it; this
// allow is scoped here so the count is per crate and repayable by deleting this
// line. This is the category where "named, computed, never wired" hides — some
// of these read like features that were built and never connected. Each wants a
// decision (delete, or wire), not a blanket deletion.
// ⚠️ The count above is ONE macOS, lib-target measurement. It is not a list of
// deletable items — see docs/HANDOFF-dead-code-adjudication-2026-09-17.md,
// which records two near-misses where it said "dead" about live code.
#![allow(dead_code)]
pub mod normalization;
pub mod provenance;
pub mod tool_identity;
pub use provenance::McpServerProvenance;
mod server_name;
pub use server_name::McpServerName;

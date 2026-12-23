// Reduced from LingXi `harness-runtime/crates/llm-runtime/src/lib.rs`: only what the tools here use.
//! Application LLM runtime backed by `lingxi-llm-client`.
//!
//! The shared client owns wire formats, request execution, streams, files,
//! model resolution and price arithmetic. This crate owns application policy,
//! credential lifecycle, platform adaptation, retry and durable-accounting hooks.

#![forbid(unsafe_code)]
// Documentation debt, not a decision that docs do not matter: this crate had
// 28 undocumented public item(s) when `missing_docs` was measured across the
// workspace (2026-09-16). The lint stays `warn` at the workspace level so a NEW
// crate still inherits the requirement; this allow is scoped here so the debt
// is visible per crate and can be repaid one crate at a time by deleting this
// line.
#![allow(missing_docs)]
// Dead code kept visible, not swept: this crate had 1 item(s) rustc could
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
pub use lingxi_llm_client::protocol::Region;
pub use lingxi_llm_client::protocol::SystemPromptInput;

pub mod accounts;
pub mod error;
mod execution_context;
pub use execution_context::ApiAttemptsLeft;
pub mod history;
pub mod model;
pub use error::{api_error_status, LlmError, MediaDelegationAccounting};
pub use lingxi_llm_client::protocol::WebSearchConfig;
pub use lingxi_llm_client::protocol::{ServerToolUsage, Usage};

pub use history::ToolDeclaration;

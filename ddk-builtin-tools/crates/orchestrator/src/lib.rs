// Reduced from LingXi `harness-runtime/crates/orchestrator/src/lib.rs`: only what the tools here use.
//! Top-level conversational orchestrator — drives the turn loop.
//!
//! `ConversationOrchestrator` is the single owner of an in-process AI
//! coding conversation:
//!
//! 1. Append the user prompt to `SessionState`.
//! 2. Call the model — batched (`messages_create`) or streaming, depending on
//!    the entry.
//! 3. Dispatch `tool_use` blocks through `ToolRegistry`, after the `PreToolUse`
//!    hook and the permission gate.
//! 4. Append the assistant message to the session.
//! 5. Loop until the turn ends or a limit stops it.
//!
//! There are THREE public entries over TWO loops — `run_turn`,
//! `run_turn_with_cancel` (batched) and `run_turn_streaming` (the one
//! `bridge-server` drives, so desktop and mobile go through it). The loops have
//! the same shape and share the steps they have in common — preparation, the
//! guards, the end-of-turn sequence (`conversation/drivers/`) — but they are
//! still two loops, and a branch added to one is dead on the other.
//! `docs/unified-conversation-driver-plan-2026-09-15.md`
//! §9.5 lists what is shared, what deliberately is not, and which test pins
//! each difference.
//!
//! See spec §2.2 (data flow diagram) and §4.2 (turn loop limits).
#![forbid(unsafe_code)]
// Documentation debt, not a decision that docs do not matter: this crate had
// 15 undocumented public item(s) when `missing_docs` was measured across the
// workspace (2026-09-16). The lint stays `warn` at the workspace level so a NEW
// crate still inherits the requirement; this allow is scoped here so the debt
// is visible per crate and can be repaid one crate at a time by deleting this
// line.
#![allow(missing_docs)]
pub mod prompt;
pub mod tool_result_persistence;
pub mod turn_loop;
pub use prompt::{GitStatus, SystemPromptContext};

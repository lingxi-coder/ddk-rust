// Written for DDK in place of LingXi `harness-runtime/crates/sidequery/src/provider_input.rs`.
//! Input that LingXi adds for one provider.
//!
//! The client of these crates builds a request from the agent's own, so it needs none of it. The
//! types have no values, and the fields that name them stay empty.

/// The exact blocks of a system prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SystemPromptInput {}

/// The report of a finished background task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskDeliveryRequest {}

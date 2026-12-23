// Reduced from LingXi `harness-runtime/crates/llm-runtime/src/lib.rs`: what its compaction uses.
//! Models' limits, errors of a model call, and the attempts an operation has left.

#![forbid(unsafe_code)]
#![allow(missing_docs)]

pub mod error;
mod execution_context;
pub mod model;

pub use error::LlmError;
pub use execution_context::{ApiAttemptReservation, ApiAttemptsLeft};

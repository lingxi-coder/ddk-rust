//! LingXi's compaction for DDK agents.
//!
//! An agent that works for long has more to read again before each step than its model takes in.
//! [`Compactor`] has the model write a summary of the conversation in time, and the agent goes on
//! from there. What the summary has to contain, how much of the conversation stays beside it, what
//! happens when a provider turns the conversation down, and when to stop trying: all of this is
//! LingXi's engine, which `crates/` holds as it is. This crate connects it to an agent of DDK.
//!
//! The runner of DDK uses it by default. The README tells where the engine comes from, how a copy
//! is compared with the original, and what differs.

#![deny(missing_docs)]

mod budget;
mod client;
mod compactor;
mod convert;
mod job;
mod memory;
pub mod restore;

pub use compactor::Compactor;
pub use memory::CompactionMemory;

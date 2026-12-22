// Modified for DDK from ADK-Rust 77ec8a22 (crate name).
//! LLM-based event summarizer for context compaction.
//!
//! [`LlmEventSummarizer`] lives in `ddk-core`, so the runner's auto-compaction summarizes with
//! it as well; this module keeps its `ddk_agent` path.

pub use ddk_core::LlmEventSummarizer;

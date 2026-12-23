// Modified for DDK from ADK-Rust 77ec8a22 (module selection and crate name).
//! The model and tool loop of DDK agents.
//!
//! | Type | Use |
//! |---|---|
//! | [`LlmAgent`] | a model that calls tools and sub-agents until it has an answer |
//! | [`CustomAgent`] | an agent written as a function |
//! | [`SequentialAgent`], [`ParallelAgent`], [`LoopAgent`], [`ConditionalAgent`] | simple compositions; use Data Graph for everything else |
//! | `graph` | with the feature `graph`: agents as steps of a Data Graph, and graphs as an agent's tools |
//!
//! Every agent is a [`ddk_core::Agent`]. `ddk-runner` runs one in a persisted session.

#![allow(clippy::result_large_err)]
#![deny(missing_docs)]

mod acting_agent_context;
mod call_ids;
pub mod compaction;
mod custom_agent;
#[cfg(feature = "graph")]
pub mod graph;
mod grounding;
mod guardrails;
mod invocation_hooks;
mod llm_agent;
mod requested_call;
mod skill_shim;
pub mod subagents;
pub mod tool_call_markup;
mod tool_ledger;
mod workflow;

pub use compaction::LlmEventSummarizer;
pub use custom_agent::{CustomAgent, CustomAgentBuilder};
pub use ddk_core::{AfterToolCallbackFull, Agent, OnToolErrorCallback};
#[cfg(feature = "graph")]
pub use graph::{AgentNode, GraphCaller, GraphTool, UserNode};
pub use llm_agent::{
    DEFAULT_MAX_ITERATIONS, DEFAULT_TOOL_TIMEOUT, LlmAgent, LlmAgentBuilder, extract_typed,
};
pub use tool_call_markup::{normalize_content, normalize_option_content};
pub use tool_ledger::held_call_ledger_key;
pub use workflow::{
    ConditionalAgent, DEFAULT_LOOP_MAX_ITERATIONS, DecisionAgent, DecisionAgentBuilder,
    LlmConditionalAgent, LlmConditionalAgentBuilder, LoopAgent, ParallelAgent, SequentialAgent,
};

/// Whether message content is recorded on spans. Off unless
/// `OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT` is `SPAN_ONLY` or `SPAN_AND_EVENT`.
fn capture_content_on_spans() -> bool {
    std::env::var("OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT").is_ok_and(|mode| {
        matches!(mode.trim().to_ascii_uppercase().as_str(), "SPAN_ONLY" | "SPAN_AND_EVENT")
    })
}

/// The README, whose examples are compiled with the documentation tests.
#[cfg(all(doctest, feature = "graph"))]
#[doc = include_str!("../README.md")]
mod readme {}

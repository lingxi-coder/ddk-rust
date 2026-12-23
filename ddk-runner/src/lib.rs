// Modified for DDK from ADK-Rust 77ec8a22 (crate name).
//! # ddk-runner
//!
//! Agent execution runtime for DDK.
//!
//! ## Overview
//!
//! This crate provides the execution runtime:
//!
//! - [`Runner`] - Runs an agent tree against a session and streams its events
//! - [`RunnerConfigBuilder`] - Typestate builder returned by [`Runner::builder`]
//! - [`RunnerConfig`] - Struct-literal configuration for [`Runner::new`]
//! - [`InvocationContext`] - Execution context implementation
//! - [`Launcher`] - Minimal stdin/stdout console loop
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use std::sync::Arc;
//!
//! use ddk_core::{Agent, Content};
//! use ddk_runner::Runner;
//! use ddk_session::{CreateRequest, InMemorySessionService, SessionService};
//! use futures::StreamExt;
//!
//! async fn run(agent: Arc<dyn Agent>) -> ddk_core::Result<()> {
//!     let sessions = Arc::new(InMemorySessionService::new());
//!     sessions
//!         .create(CreateRequest {
//!             app_name: "my_app".into(),
//!             user_id: "user".into(),
//!             session_id: Some("session".into()),
//!             state: Default::default(),
//!         })
//!         .await?;
//!
//!     let runner = Runner::builder()
//!         .app_name("my_app")
//!         .agent(agent)
//!         .session_service(sessions)
//!         .build()?;
//!
//!     let mut events =
//!         runner.run_str("user", "session", Content::new("user").with_text("Hello")).await?;
//!     while let Some(event) = events.next().await {
//!         let _event = event?;
//!     }
//!     runner.close().await;
//!     Ok(())
//! }
//! ```
//!
//! ## Features
//!
//! - Session loading, event persistence, and state propagation
//! - Artifact and memory services on the invocation context
//! - Transfer restrictions enforced on every transfer
//! - Run budgets, the spend ledger, tool policy, the kill switch, and audit records
//! - Plugin hooks for every model and tool call (with the `plugins` feature)
//! - Steering a running agent with [`Runner::steer`], screened like the run's own message
//!
//! ## Feature flags
//!
//! | Feature | Default | Enables |
//! |---------|---------|---------|
//! | `plugins` | yes | `plugin_manager` through `ddk-plugin` |
//! | `skills` | no | `Runner::with_skill_injector`, `Runner::with_auto_skills_mut` and skill injection through `ddk-skill` |
//! | `context-compaction` | no | The `compaction` module: `CompactionStrategy`, `TruncationCompaction`, `SummarisationCompaction`, and `RunnerConfigBuilder::context_compaction` |
#![allow(clippy::result_large_err)]
#![deny(missing_docs)]

mod acting;
mod agent_invoker;
pub mod builder;
mod cache;
#[cfg(feature = "context-compaction")]
pub mod compaction;
mod context;
pub mod history;
pub mod intra_compaction;
mod launcher;
pub mod prewarm;
mod runner;
pub mod spend;
pub mod tool_concurrency;

pub use builder::RunnerConfigBuilder;
pub use context::{InvocationContext, MutableSession};
pub use history::{ActivityGuard, HistoryControl, RewindTarget, SessionActivity};
pub use launcher::Launcher;
pub use prewarm::{Prewarm, PrewarmReport};
#[doc(hidden)]
pub use runner::InFlight;
pub use runner::{Runner, RunnerConfig, RunnerInvocation};
pub use spend::LlmSpendEstimate;

// Re-export RequestContext for convenience
pub use ddk_core::RequestContext;

// Re-export compaction types for convenience
pub use ddk_core::IntraCompactionConfig;
pub use ddk_core::{BaseEventsSummarizer, EventsCompactionConfig};
pub use intra_compaction::IntraInvocationCompactor;

// Re-export secret service trait for convenience
pub use ddk_core::SecretService;

// Re-export the steering types `Runner::steer` and `Runner::steer_with` use
pub use ddk_core::{MessagePriority, SteerOutcome, SteerReceipt};

// Re-export cache types for convenience
pub use cache::{CacheMetrics, CachePerformanceAnalyzer};
pub use ddk_core::{CacheCapable, ContextCacheConfig};

/// The README, whose examples are compiled with the documentation tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme {}

//! Models for DDK agents.
//!
//! [`LlmClientModel`] serves an agent through llm-client, which speaks each provider's own
//! protocol. [`MockLlm`] and [`ScriptedLlm`] answer from a script, for tests.
#[cfg(feature = "llm-client")]
mod llm_client;
mod mock;
mod scripted;

/// The llm-client this crate is built with. Build the client from here, so that both use the
/// same version.
#[cfg(feature = "llm-client")]
pub use lingxi_llm_client as client;
#[cfg(feature = "llm-client")]
pub use llm_client::{LlmClientModel, RetryPolicy, WebSearchResults};
pub use mock::MockLlm;
pub use scripted::{SCRIPT_EXHAUSTED_CODE, ScriptedLlm, ScriptedResponse};

/// The README, whose examples are compiled with the documentation tests.
#[cfg(all(doctest, feature = "llm-client"))]
#[doc = include_str!("../README.md")]
mod readme {}

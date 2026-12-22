//! Typed decisions: named questions about supplied evidence, answered with probabilities.
//!
//! [`DecisionNode`] asks from a graph and writes the answers to a channel, where conditional
//! edges can route on them. A [`DecisionService`] answers; [`RemoteDecisions`] is the one for
//! providers with a dedicated decision endpoint. An ordinary chat model that should pick one of
//! several options is `ddk_core::Decider`'s job instead.
//!
//! An answer is evidence, not permission: thresholds, what to do on a refusal, and approval stay
//! with the workflow.
mod node;
#[cfg(feature = "remote")]
mod remote;
mod service;
mod types;

/// The llm-client this crate is built with, for the transport [`RemoteDecisions`] sends through.
#[cfg(feature = "remote")]
pub use lingxi_llm_client as client;
pub use node::DecisionNode;
#[cfg(feature = "remote")]
pub use remote::{DecisionProtocol, RemoteDecisions};
pub use service::{DecisionCall, DecisionError, DecisionService};
pub use types::{Answer, Image, Input, Question, Response, Usage};

/// The README, whose examples are compiled with the documentation tests.
#[cfg(all(doctest, feature = "remote"))]
#[doc = include_str!("../README.md")]
mod readme {}

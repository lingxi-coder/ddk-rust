use std::time::Duration;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::{Input, Response};

/// Answers questions about evidence. An implementation runs no tools and grants nothing.
#[async_trait]
pub trait DecisionService: Send + Sync {
    /// Answers every question in `input` within the limits of `call`.
    async fn evaluate(&self, input: Input, call: DecisionCall) -> Result<Response, DecisionError>;
}

/// The limits of one call.
#[derive(Clone, Debug)]
pub struct DecisionCall {
    /// How long the call may take.
    pub timeout: Duration,
    /// Cancelled when the caller no longer wants the answer.
    pub cancellation: CancellationToken,
}

/// Why a decision was not made.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecisionError {
    /// The evidence, the questions or the answers break the contract.
    #[error("invalid decision: {0}")]
    Invalid(String),
    /// The caller cancelled the call.
    #[error("the decision was cancelled")]
    Cancelled,
    /// The call took longer than it may.
    #[error("the decision took too long")]
    Timeout,
    /// The service failed. The text holds no response body and no credential.
    #[error("the decision service failed: {0}")]
    Service(String),
}

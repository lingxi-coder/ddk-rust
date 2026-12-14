//! Embed a Harness Runtime session as a DDK agent.
//!
//! The host assembles the runtime with its own model, tools, permissions, and
//! persistence. An agent exposes turns and their output to Rust callers and,
//! with the `graph` feature, to Data Graph workflows.

#![forbid(unsafe_code)]

mod events;
mod output;

#[cfg(feature = "graph")]
mod node;
#[cfg(feature = "graph")]
pub use node::AgentNode;

pub use harness_runtime::{
    CancellationToken, HandleError, Harness, OutputStream, RunInput, SessionId, ShutdownReport,
    TurnOutcome,
};
pub use lingxi_core::host::OutputEvent;
pub use lingxi_core::host::orchestrator::OutputTurnScope;

use crate::events::{EventProducer, TurnEvents};
use crate::output::{AgentOutput, ProgressObserver};
use futures_core::Stream;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, TryAcquireError};
use tokio::task::JoinHandle;

const ADMITTED_TURNS: usize = 9; // one running turn and up to eight queued callers

/// One host-configured Harness session. Calls on the same instance share its
/// conversation and run one at a time.
pub struct Agent {
    name: String,
    description: String,
    runtime: Arc<AgentRuntime>,
}

/// Metadata and runtime composition for a DDK agent.
pub struct AgentBuilder {
    name: String,
    description: String,
}

/// Completion of an admitted Harness turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentTurn {
    /// Harness session that admitted the turn.
    pub session_id: SessionId,
    /// Harness reports completion, cancellation, or a turn limit.
    pub outcome: TurnOutcome,
    /// The accepted final assistant text on completion, if present.
    /// This honors any Harness display override.
    pub reply: Option<String>,
}

/// Selected Harness output callbacks followed by the turn result.
#[derive(Debug)]
pub enum AgentEvent {
    /// Text or a Harness message, tool, or lifecycle event.
    Output(Box<OutputEvent>),
    /// The turn has finished and its reply is available.
    Finished(AgentTurn),
}

/// A lazy stream for one turn. Dropping it requests cooperative cancellation.
pub type AgentStream = Pin<Box<dyn Stream<Item = Result<AgentEvent, AgentError>> + Send>>;

/// Failure to admit or finish a turn.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AgentError {
    #[error("agent is shutting down")]
    ShuttingDown,
    #[error("turn cancelled before admission")]
    CancelledBeforeStart,
    #[error("agent turn queue is full")]
    Busy,
    #[error("the output consumer fell behind and the turn was cancelled")]
    OutputBackpressure,
    #[error(transparent)]
    Runtime(#[from] HandleError),
    #[error("Harness reported a terminal model error: {0}")]
    TerminalModel(String),
    #[error("agent task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
}

struct AgentRuntime {
    harness: Harness,
    output: Arc<AgentOutput>,
    turn: Mutex<()>,
    admission: Arc<Semaphore>,
    closing: CancellationToken,
}

impl Agent {
    /// Start with the agent's display name.
    pub fn builder(name: impl Into<String>) -> AgentBuilder {
        AgentBuilder {
            name: name.into(),
            description: String::new(),
        }
    }

    /// Identity used by the host when presenting this agent.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Human-readable purpose assigned by the host.
    pub fn description(&self) -> &str {
        &self.description
    }

    /// Run one turn and return its outcome. The input is passed to Harness unchanged.
    pub async fn invoke(
        &self,
        input: RunInput,
        cancel: CancellationToken,
    ) -> Result<AgentTurn, AgentError> {
        self.invoke_with_progress(input, cancel, None).await
    }

    async fn invoke_with_progress(
        &self,
        input: RunInput,
        cancel: CancellationToken,
        progress: Option<ProgressObserver>,
    ) -> Result<AgentTurn, AgentError> {
        let permit = self.runtime.admit(&cancel)?;
        let cancel = cancel.child_token();
        let _cancel_on_drop = cancel.clone().drop_guard();
        self.runtime
            .start_turn(input, cancel, permit, None, progress)
            .await?
    }

    /// Run a turn while emitting text, tool, and completion events. Keep polling
    /// the stream to receive events. Adjacent text may be delivered together.
    /// A full buffer cancels the turn and reports `AgentError::OutputBackpressure`.
    pub fn stream(&self, input: RunInput, cancel: CancellationToken) -> AgentStream {
        let runtime = Arc::clone(&self.runtime);
        Box::pin(async_stream::stream! {
            let permit = match runtime.admit(&cancel) {
                Ok(permit) => permit,
                Err(error) => {
                    yield Err(error);
                    return;
                }
            };
            let cancel = cancel.child_token();
            let _cancel_on_drop = cancel.clone().drop_guard();
            let events = Arc::new(TurnEvents::new(cancel.clone()));
            let turn = runtime.start_turn(input, cancel, permit, Some(events.clone()), None);
            while let Some(event) = events.recv().await {
                yield Ok(AgentEvent::Output(event));
            }
            yield match turn.await {
                Ok(_) if events.overloaded() => Err(AgentError::OutputBackpressure),
                Ok(Ok(result)) => Ok(AgentEvent::Finished(result)),
                Ok(Err(error)) => Err(error),
                Err(error) => Err(error.into()),
            };
        })
    }

    /// Stop admission, release queued callers and drain the dedicated runtime.
    pub async fn shutdown(&self) -> ShutdownReport {
        self.runtime.admission.close();
        self.runtime.closing.cancel();
        let _turn = self.runtime.turn.lock().await;
        self.runtime.harness.shutdown().await
    }
}

impl AgentBuilder {
    /// Set metadata for callers. Set model instructions through the Harness host.
    #[must_use]
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    /// Assemble a dedicated Harness, installing the supplied output when
    /// composing the session. Submit its turns through this agent to keep event
    /// and reply ownership scoped to each call. Custom session implementations
    /// can propagate `OutputTurnScope` when they spawn a turn's output worker.
    pub async fn build<F, Fut, E>(self, assemble: F) -> Result<Agent, E>
    where
        F: FnOnce(Arc<dyn OutputStream>) -> Fut,
        Fut: Future<Output = Result<Harness, E>>,
    {
        let output = Arc::new(AgentOutput::default());
        let harness = assemble(output.clone()).await?;
        Ok(Agent {
            name: self.name,
            description: self.description,
            runtime: Arc::new(AgentRuntime {
                harness,
                output,
                turn: Mutex::new(()),
                admission: Arc::new(Semaphore::new(ADMITTED_TURNS)),
                closing: CancellationToken::new(),
            }),
        })
    }
}

impl AgentRuntime {
    fn admit(&self, cancel: &CancellationToken) -> Result<OwnedSemaphorePermit, AgentError> {
        if cancel.is_cancelled() {
            return Err(AgentError::CancelledBeforeStart);
        }
        Arc::clone(&self.admission)
            .try_acquire_owned()
            .map_err(|error| match error {
                TryAcquireError::Closed => AgentError::ShuttingDown,
                TryAcquireError::NoPermits => AgentError::Busy,
            })
    }

    fn start_turn(
        self: &Arc<Self>,
        input: RunInput,
        cancel: CancellationToken,
        permit: OwnedSemaphorePermit,
        events: Option<Arc<TurnEvents>>,
        progress: Option<ProgressObserver>,
    ) -> JoinHandle<Result<AgentTurn, AgentError>> {
        let runtime = Arc::clone(self);
        // Let Harness finish cancellation and release its session bookkeeping even
        // if the consumer drops the future or the stream.
        tokio::spawn(async move {
            let _permit = permit;
            let _producer = events.clone().map(EventProducer);
            runtime.run(input, cancel, events, progress).await
        })
    }

    async fn run(
        &self,
        input: RunInput,
        cancel: CancellationToken,
        events: Option<Arc<TurnEvents>>,
        progress: Option<ProgressObserver>,
    ) -> Result<AgentTurn, AgentError> {
        let _turn = tokio::select! {
            biased;
            () = self.closing.cancelled() => return Err(AgentError::ShuttingDown),
            () = cancel.cancelled() => return Err(AgentError::CancelledBeforeStart),
            guard = self.turn.lock() => guard,
        };
        if self.closing.is_cancelled() {
            return Err(AgentError::ShuttingDown);
        }
        let session = self.harness.session();
        let session_id = session.id().await;
        if cancel.is_cancelled() {
            return Err(AgentError::CancelledBeforeStart);
        }
        let (outcome, output) = {
            let turn = self.output.begin(events, progress);
            let outcome =
                OutputTurnScope::run(Some(turn.output.scope.clone()), session.run(input, cancel))
                    .await?;
            (outcome, turn.output.take_result())
        };
        let reply = match outcome {
            TurnOutcome::EndTurn => {
                if let Some(reason) = output.terminal_error {
                    return Err(AgentError::TerminalModel(reason));
                }
                match (output.message_id, output.display_text) {
                    (_, Some(display)) => display.string_at("").map(str::to_owned),
                    (Some(id), None) => session.assistant_text(id).await,
                    (None, None) => None,
                }
                .filter(|reply| !reply.is_empty())
            }
            TurnOutcome::Cancelled | TurnOutcome::MaxTurns => None,
        };
        Ok(AgentTurn {
            session_id,
            outcome,
            reply,
        })
    }
}

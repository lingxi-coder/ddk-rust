// Modified for Data Graph from ADK-Rust fa30cd6e. See README.md for attribution.
//! Error types for data-graph

use std::time::Duration;

use crate::interrupt::Interrupt;
use thiserror::Error;

/// Result type for graph operations
pub type Result<T> = std::result::Result<T, GraphError>;

/// Errors that can occur during graph operations
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum GraphError {
    /// A node requested a missing, incompatible or unavailable host resource.
    #[error(transparent)]
    Resource(#[from] ddk_core::ResourceError),

    /// Graph structure is invalid
    #[error("Invalid graph structure: {0}")]
    InvalidGraph(String),

    /// Node not found
    #[error("Node not found: {0}")]
    NodeNotFound(String),

    /// Edge target not found
    #[error("Edge target not found: {0}")]
    EdgeTargetNotFound(String),

    /// No entry point defined
    #[error("No entry point defined (missing edge from START)")]
    NoEntryPoint,

    /// Recursion limit exceeded
    #[error("Recursion limit exceeded: {0} steps")]
    RecursionLimitExceeded(usize),

    /// Execution was interrupted
    #[error("Execution interrupted: {0:?}")]
    Interrupted(Box<InterruptedExecution>),

    /// Node execution failed
    #[error("Node '{node}' execution failed: {message}")]
    NodeExecutionFailed { node: String, message: String },

    /// Node timed out
    #[error("Node '{node}' timed out after {elapsed:?}")]
    NodeTimedOut { node: String, elapsed: Duration },

    /// Fan-in node timed out waiting for upstream paths
    #[error("Fan-in node '{node}' timed out: received {received}/{expected} upstream outputs")]
    FanInTimedOut { node: String, received: usize, expected: usize },

    /// A fan-in node's remaining predecessors can no longer run, and fewer than
    /// its `min_predecessors` arrived.
    #[error(
        "fan-in node '{node}' needs {required} upstream outputs but received {received}, and no \
         other predecessor can still run in this pass. Lower `min_predecessors`, or route every \
         required branch to the node"
    )]
    FanInIncomplete {
        /// The fan-in node.
        node: String,
        /// How many predecessors arrived.
        received: usize,
        /// The `min_predecessors` it was configured with.
        required: usize,
    },

    /// State serialization error
    #[error("State serialization error: {0}")]
    SerializationError(String),

    /// Checkpoint error, including a failure of the checkpointer's database.
    #[error("Checkpoint error: {0}")]
    CheckpointError(String),

    /// A checkpoint was refused because its thread already holds a checkpoint with an
    /// equal or higher version.
    ///
    /// Raised when two writers continue one thread: the writer that falls behind is
    /// refused instead of interleaving its checkpoints with the other's.
    #[error(
        "checkpoint version {version} for thread '{thread_id}' conflicts with stored version {head}. \
         Another writer advanced the thread; reload its newest checkpoint and continue from version {head} + 1"
    )]
    CheckpointConflict {
        /// The thread the checkpoint belongs to.
        thread_id: String,
        /// The version the writer tried to store.
        version: u64,
        /// The highest version already stored for the thread.
        head: u64,
    },

    /// A node wrote a channel the state schema does not declare.
    ///
    /// Only raised when channel enforcement is on. An undeclared channel
    /// otherwise takes the overwrite reducer, which silently discards the
    /// appends a list channel was meant to collect.
    #[error(
        "node '{node}' wrote undeclared channel '{channel}'. Declare it on the graph, or drop the write"
    )]
    UndeclaredChannel {
        /// The node that produced the update.
        node: String,
        /// The channel name that is not declared.
        channel: String,
    },

    /// A subgraph mapping names a channel the relevant side does not declare.
    #[error("subgraph '{subgraph}' maps channel '{channel}', which the {side} does not declare")]
    SubgraphChannelMismatch {
        /// The subgraph node's name.
        subgraph: String,
        /// The channel that is not declared.
        channel: String,
        /// Which side is missing it, the parent or the subgraph.
        side: String,
    },

    /// Router returned unknown target
    #[error("Router returned unknown target: {0}")]
    UnknownRouteTarget(String),

    /// IO error
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),

    /// JSON error
    #[error("JSON error: {0}")]
    JsonError(#[from] serde_json::Error),

    /// A functional-API workflow suspended at an interrupt and needs an answer.
    ///
    /// Supply the answer under `continuation_key` with
    /// [`ExecutionConfig::with_resume_value`](crate::node::ExecutionConfig::with_resume_value)
    /// and invoke the entrypoint again. A `#[task]` retry policy does not retry it.
    #[error("workflow suspended at interrupt '{continuation_key}': {message}")]
    Suspended {
        /// Key identifying the interrupt site within the thread.
        continuation_key: String,
        /// The message passed to the interrupt.
        message: String,
    },

    /// A resume answer was refused before any node ran: it does not satisfy the
    /// pause's `response_schema`, or, under
    /// [`ExecutionConfig::strict_resume`](crate::node::ExecutionConfig::strict_resume),
    /// its key is not the id of a pause pending in the thread. The checkpoint is
    /// unchanged, so the run can be resumed again with a valid answer.
    #[error("resume answer '{key}' refused: {reason}")]
    ResumeRejected {
        /// The key the answer was supplied under: an interrupt id or a node name.
        key: String,
        /// Why it was refused.
        reason: String,
    },

    /// The caller cancelled a run.
    ///
    /// Raised when the run's
    /// [`ExecutionConfig::cancellation_token`](crate::node::ExecutionConfig) is
    /// cancelled. Retry policies treat cancellation as terminal.
    #[error("workflow cancelled")]
    Cancelled,

    /// Other error (used by extensions like the functional API)
    #[error("{0}")]
    Other(String),
}

/// Information about an interrupted execution
#[derive(Debug, Clone)]
pub struct InterruptedExecution {
    /// Thread ID for resumption
    pub thread_id: String,
    /// Checkpoint ID for resumption
    pub checkpoint_id: String,
    /// The interrupt that occurred: the first of [`Self::interrupts`].
    pub interrupt: Interrupt,
    /// Every pause of the step, in node-name order.
    ///
    /// Nodes of one super-step run together, so several can pause at once, such
    /// as two nodes each requesting host approval. A static gate is a
    /// single pause.
    pub interrupts: Vec<Interrupt>,
    /// Current state at interruption
    pub state: crate::state::State,
    /// Step number when interrupted
    pub step: usize,
}

impl InterruptedExecution {
    /// Create a new interrupted execution with a single pause.
    pub fn new(
        thread_id: String,
        checkpoint_id: String,
        interrupt: Interrupt,
        state: crate::state::State,
        step: usize,
    ) -> Self {
        let interrupts = vec![interrupt.clone()];
        Self { thread_id, checkpoint_id, interrupt, interrupts, state, step }
    }

    /// Records every pause of the step; the first stays [`Self::interrupt`].
    ///
    /// An empty list leaves the single pause given to [`Self::new`].
    #[must_use]
    pub fn with_interrupts(mut self, interrupts: Vec<Interrupt>) -> Self {
        if let Some(first) = interrupts.first() {
            self.interrupt = first.clone();
            self.interrupts = interrupts;
        }
        self
    }
}

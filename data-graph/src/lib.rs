// Modified for Data Graph from ADK-Rust fa30cd6e. See README.md for attribution.
//! Stateful data workflows built from nodes and edges.
//!
//! ```rust
//! use data_graph::prelude::*;
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> data_graph::Result<()> {
//! let graph = DataGraph::builder("processor")
//!     .description("Process data through multiple steps")
//!     .channels(&["data", "result"])
//!     .node_fn("fetch", |_ctx| async move {
//!         Ok(NodeOutput::new().with_update("data", json!({"items": [1, 2, 3]})))
//!     })
//!     .node_fn("transform", |ctx| async move {
//!         let data = ctx.get("data").cloned().unwrap_or_default();
//!         Ok(NodeOutput::new().with_update("result", data))
//!     })
//!     .edge(START, "fetch")
//!     .edge("fetch", "transform")
//!     .edge("transform", END)
//!     .build()?;
//!
//! // Execute
//! let result = graph.invoke(State::new(), ExecutionConfig::new("thread_1")).await?;
//! assert_eq!(result["result"], json!({"items": [1, 2, 3]}));
//! # Ok(())
//! # }
//! ```
//!
//! ## Loops and Conditional Edges
//!
//! ```rust
//! use data_graph::prelude::*;
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> data_graph::Result<()> {
//! let graph = DataGraph::builder("counter")
//!     .channels(&["count"])
//!     .node_fn("step", |ctx| async move {
//!         let count = ctx.get("count").and_then(Value::as_i64).unwrap_or(0);
//!         Ok(NodeOutput::new().with_update("count", json!(count + 1)))
//!     })
//!     .edge(START, "step")
//!     .conditional_edge(
//!         "step",
//!         |state: &State| {
//!             let count = state.get("count").and_then(Value::as_i64).unwrap_or(0);
//!             if count < 3 { "step".to_string() } else { END.to_string() }
//!         },
//!         [("step", "step"), (END, END)], // Cycle back until the count reaches 3
//!     )
//!     .build()?;
//!
//! let result = graph.invoke(State::new(), ExecutionConfig::new("thread_2")).await?;
//! assert_eq!(result["count"], json!(3));
//! # Ok(())
//! # }
//! ```
#![allow(clippy::result_large_err)]

pub mod action_ledger;
pub mod checkpoint;
pub mod checkpointers;
pub mod child;
#[cfg(feature = "conformance")]
pub mod conformance;
pub mod data_graph;
#[cfg(feature = "action-http")]
pub mod egress;

pub mod deferred;
pub mod edge;
pub mod error;
pub mod executor;
pub mod governed;
pub mod graph;
pub mod interrupt;
pub mod node;
pub mod record;
pub mod retry;
pub mod shape;
pub mod state;
pub mod stream;
pub mod subgraph;
pub mod timeout;

#[cfg(feature = "node-cache")]
pub mod cache;

#[cfg(feature = "delta-checkpoint")]
pub mod delta;

#[cfg(feature = "time-travel")]
pub mod time_travel;

#[cfg(feature = "action")]
pub mod action;
#[cfg(feature = "action")]
pub mod workflow;
#[cfg(feature = "action")]
pub use data_graph_actions as actions;

#[cfg(feature = "yaml")]
pub mod definition;

#[cfg(feature = "functional")]
pub mod functional;

// Functional API re-exports for convenient access
#[cfg(feature = "functional")]
pub use functional::schema::{ExpectedType, StateSchemaValidator};
#[cfg(feature = "functional")]
pub use functional::{
    AppendReducer, ExecutionLog, FunctionalError, MergeReducer, MessagesValue, ReducedValue,
    ReplaceReducer, TaskContext, TypedReducer, UntrackedValue,
};

// Re-exports
pub use checkpoint::{Checkpointer, Durability, MemoryCheckpointer, RetentionPolicy};
pub use data_graph::{DataGraph, DataGraphBuilder};
pub use ddk_core::{ResourceError, ResourceRegistry, ResourceStats};

#[cfg(feature = "sqlite")]
pub use action_ledger::SqliteActionLedger;
pub use action_ledger::{ActionLedger, ActionLedgerError, InMemoryActionLedger, NodeEffect};
pub use deferred::{DeferredNodeConfig, FanInTracker, MergeStrategy};
pub use edge::{END, Edge, EdgeTarget, Router, START};
pub use error::{GraphError, InterruptedExecution, Result};
pub use executor::PregelExecutor;
pub use governed::{
    ApprovalDecision, ApprovalRequest, EffectRecord, GovernedError, GovernedNode, NodeApproval,
};
pub use graph::{CompiledGraph, StateGraph};
pub use interrupt::{GraphApprovalPause, Interrupt, interrupt, interrupt_with_data};
pub use node::{ExecutionConfig, FunctionNode, Node, NodeContext, NodeOutput};
pub use record::{Lineage, NodeRecord, NodeStatus, RunRecord, StepKind, StepRecord};
pub use shape::{EdgeShape, GovernedShape, GraphShape, NodeKind, NodeShape};
pub use state::{
    Channel, Checkpoint, PendingWrite, Reducer, State, StateSchema, StateSchemaBuilder,
};
pub use stream::{StreamEvent, StreamMode};
pub use timeout::{OnTimeout, ProgressHandle, TimeoutPolicy, execute_with_timeout};

#[cfg(feature = "sqlite")]
pub use checkpoint::SqliteCheckpointer;
#[cfg(feature = "firestore")]
pub use checkpointers::firestore::FirestoreCheckpointer;
#[cfg(feature = "mongodb")]
pub use checkpointers::mongodb::MongoCheckpointer;
#[cfg(feature = "neo4j")]
pub use checkpointers::neo4j::Neo4jCheckpointer;
#[cfg(feature = "postgres")]
pub use checkpointers::postgres::PostgresCheckpointer;
#[cfg(feature = "redis")]
pub use checkpointers::redis::RedisCheckpointer;

#[cfg(feature = "node-cache")]
pub use cache::{CacheBackend, NodeCache, NodeCachePolicy, compute_cache_key};

#[cfg(feature = "delta-checkpoint")]
pub use delta::{
    CheckpointType, DeltaCheckpointer, DeltaConfig, Diff, MapDelta, StringDelta, StringOp, VecDelta,
};

#[cfg(feature = "time-travel")]
pub use time_travel::{ForkError, ForkSpec, StepInfo, TimeTravelHandle, fork_thread};

/// Prelude module for convenient imports
pub mod prelude {
    pub use crate::checkpoint::{Checkpointer, Durability, MemoryCheckpointer};
    pub use crate::data_graph::{DataGraph, DataGraphBuilder};
    pub use crate::deferred::{DeferredNodeConfig, FanInTracker, MergeStrategy};
    pub use crate::edge::{END, Edge, EdgeTarget, Router, START};
    pub use crate::error::{GraphError, InterruptedExecution, Result};
    pub use crate::graph::{CompiledGraph, StateGraph};
    pub use crate::interrupt::{GraphApprovalPause, Interrupt, interrupt, interrupt_with_data};
    pub use crate::node::{ExecutionConfig, FunctionNode, Node, NodeContext, NodeOutput};
    pub use crate::state::{Channel, Checkpoint, Reducer, State, StateSchema, StateSchemaBuilder};
    pub use crate::stream::{StreamEvent, StreamMode};
    pub use crate::{ResourceError, ResourceRegistry, ResourceStats};

    #[cfg(feature = "sqlite")]
    pub use crate::checkpoint::SqliteCheckpointer;

    #[cfg(feature = "action")]
    pub use crate::action::ActionNodeExecutor;

    // Re-export commonly used serde_json
    pub use serde_json::{Value, json};
}

#[cfg(feature = "functional")]
pub use data_graph_macros::{entrypoint, task};

// Modified for Data Graph from ADK-Rust fa30cd6e. See README.md for attribution.
//! The answer to a node's pause answers that pause only.
//!
//! A dynamic pause could be answered only through state, and state outlives the
//! pause: a review node in a loop, or on a later run, read
//! the earlier approval and let the next request through without asking.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use data_graph::checkpoint::MemoryCheckpointer;
use data_graph::edge::{END, START};
use data_graph::error::GraphError;
use data_graph::graph::{CompiledGraph, StateGraph};
use data_graph::node::{ExecutionConfig, NodeOutput};
use data_graph::state::State;
use serde_json::json;

/// `review` pauses until answered; `execute` counts the refunds it issues.
fn refund_graph(executions: Arc<AtomicUsize>) -> CompiledGraph {
    StateGraph::with_channels(&["request", "decision"])
        .add_node_fn("review", |ctx| async move {
            match ctx.resume_value().and_then(|answer| answer.as_str()) {
                Some("approve") => Ok(NodeOutput::new().with_update("decision", json!("approved"))),
                Some(_) => Ok(NodeOutput::new()
                    .with_update("decision", json!("rejected"))
                    .with_goto([END])),
                None => Ok(NodeOutput::interrupt("approve this refund?")),
            }
        })
        .add_node_fn("execute", move |_| {
            let executions = Arc::clone(&executions);
            async move {
                executions.fetch_add(1, Ordering::SeqCst);
                Ok(NodeOutput::new())
            }
        })
        .add_edge(START, "review")
        .add_edge("review", "execute")
        .add_edge("execute", END)
        .compile()
        .unwrap()
        .with_checkpointer(MemoryCheckpointer::new())
}

#[tokio::test]
async fn an_answer_reaches_the_paused_node_without_entering_state() {
    let executions = Arc::new(AtomicUsize::new(0));
    let graph = refund_graph(Arc::clone(&executions));

    let paused = graph.invoke(State::new(), ExecutionConfig::new("refund-1")).await;
    assert!(matches!(paused, Err(GraphError::Interrupted(_))));

    let state = graph
        .invoke(
            State::new(),
            ExecutionConfig::new("refund-1").with_resume_value("review", json!("approve")),
        )
        .await
        .unwrap();

    assert_eq!(state.get("decision"), Some(&json!("approved")));
    assert!(!state.values().any(|value| value == &json!("approve")), "{state:?}");
    assert_eq!(executions.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_answer_for_a_node_that_did_not_pause_is_not_delivered() {
    let executions = Arc::new(AtomicUsize::new(0));
    let graph = refund_graph(Arc::clone(&executions));

    let outcome = graph
        .invoke(
            State::new(),
            ExecutionConfig::new("refund-2").with_resume_value("review", json!("approve")),
        )
        .await;

    assert!(matches!(outcome, Err(GraphError::Interrupted(_))), "the first run must still ask");
    assert_eq!(executions.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_answer_to_a_subgraphs_pause_reaches_the_node_inside() {
    let executions = Arc::new(AtomicUsize::new(0));
    let inner = Arc::new(refund_graph(Arc::clone(&executions)));
    let graph = StateGraph::with_channels(&["decision"])
        .add_node(data_graph::subgraph::SubgraphNode::new("refund", inner))
        .add_edge(START, "refund")
        .add_edge("refund", END)
        .compile()
        .unwrap()
        .with_checkpointer(MemoryCheckpointer::new());

    let paused = graph.invoke(State::new(), ExecutionConfig::new("nested-refund")).await;
    assert!(matches!(paused, Err(GraphError::Interrupted(_))));
    let state = graph
        .invoke(
            State::new(),
            ExecutionConfig::new("nested-refund").with_resume_value("refund", json!("approve")),
        )
        .await
        .unwrap();

    assert_eq!(
        (state.get("decision"), executions.load(Ordering::SeqCst)),
        (Some(&json!("approved")), 1)
    );
}

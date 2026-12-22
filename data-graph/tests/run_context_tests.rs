//! What one run hands its nodes: who it acts for, and what a paused node continues from.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use data_graph::action_ledger::InMemoryActionLedger;
use data_graph::checkpoint::{Checkpointer, MemoryCheckpointer};
use data_graph::data_graph::DataGraph;
use data_graph::edge::{END, START};
use data_graph::error::GraphError;
use data_graph::governed::GovernedNode;
use data_graph::graph::{CompiledGraph, StateGraph};
use data_graph::node::{ExecutionConfig, Node, NodeContext, NodeOutput};
use data_graph::state::State;
use data_graph::stream::{StreamEvent, StreamMode};
use data_graph::subgraph::SubgraphNode;
use data_graph::timeout::{OnTimeout, TimeoutPolicy};
use futures::StreamExt;
use serde_json::json;

struct Conversation(&'static str);

fn caller_of(ctx: &NodeContext) -> serde_json::Value {
    json!(ctx.config.caller::<Conversation>().map(|caller| caller.0))
}

#[tokio::test]
async fn every_node_of_a_run_sees_its_caller() {
    let inner = Arc::new(
        StateGraph::with_channels(&["inner"])
            .add_node_fn("read", |ctx| async move {
                Ok(NodeOutput::new().with_update("inner", caller_of(&ctx)))
            })
            .add_edge(START, "read")
            .add_edge("read", END)
            .compile()
            .unwrap(),
    );
    let checkpointer = Arc::new(MemoryCheckpointer::new());
    let graph = StateGraph::with_channels(&["inner", "outer", "child"])
        .add_node(SubgraphNode::new("nested", inner))
        .add_node_fn("child", |ctx| async move {
            Ok(NodeOutput::new().with_update("child", caller_of(&ctx)))
        })
        .add_node_fn("outer", |ctx| async move {
            let child = ctx.run_node("child", json!({})).await?;
            Ok(NodeOutput::new()
                .with_update("outer", caller_of(&ctx))
                .with_update("child", child["child"].clone()))
        })
        .add_edge(START, "nested")
        .add_edge("nested", "outer")
        .add_edge("outer", END)
        .compile()
        .unwrap()
        .with_checkpointer_arc(checkpointer.clone());

    let config = ExecutionConfig::new("t").with_caller(Arc::new(Conversation("c-7")));
    let state = graph.invoke(State::new(), config).await.unwrap();
    for channel in ["inner", "outer", "child"] {
        assert_eq!(state[channel], json!("c-7"), "{channel}");
    }

    // The next run of the thread has the caller it is given, not the last one's.
    let saved = checkpointer.list("t").await.unwrap();
    assert!(!saved.is_empty());
    let state = graph.invoke(State::new(), ExecutionConfig::new("u")).await.unwrap();
    assert_eq!(state["outer"], json!(null));
}

/// Charges once, then asks; the run that resumes it reports the charge it kept.
fn charging_graph(charges: Arc<AtomicUsize>) -> CompiledGraph {
    StateGraph::with_channels(&["charge", "answer"])
        .add_node_fn("pay", move |ctx| {
            let charges = Arc::clone(&charges);
            async move {
                if let Some(kept) = ctx.pause_state() {
                    return Ok(NodeOutput::new()
                        .with_update("charge", kept["charge"].clone())
                        .with_update("answer", ctx.resume_value().cloned().unwrap_or_default()));
                }
                let charge = charges.fetch_add(1, Ordering::SeqCst) + 1;
                ctx.keep_for_resume(json!({ "charge": charge }))?;
                Ok(NodeOutput::interrupt("send the receipt?"))
            }
        })
        .add_edge(START, "pay")
        .add_edge("pay", END)
        .compile()
        .unwrap()
        .with_checkpointer(MemoryCheckpointer::new())
}

#[tokio::test]
async fn a_resumed_node_continues_from_what_it_kept() {
    let charges = Arc::new(AtomicUsize::new(0));
    let graph = charging_graph(Arc::clone(&charges));

    let Err(GraphError::Interrupted(paused)) =
        graph.invoke(State::new(), ExecutionConfig::new("t")).await
    else {
        panic!("the node pauses")
    };
    let shown = serde_json::to_string(&paused.interrupt).unwrap();
    assert!(!shown.contains("charge"), "a pause does not show what the node kept: {shown}");

    let config = ExecutionConfig::new("t").with_resume_value("pay", json!("yes"));
    let state = graph.invoke(State::new(), config).await.unwrap();
    assert_eq!((&state["charge"], &state["answer"]), (&json!(1), &json!("yes")));
    assert_eq!(charges.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_streamed_or_governed_node_keeps_its_state_too() {
    for governed in [false, true] {
        let charges = Arc::new(AtomicUsize::new(0));
        let mut graph = charging_graph(Arc::clone(&charges));
        if governed {
            graph = graph.with_governed_node("pay", GovernedNode::new());
        }
        let ledger = Arc::new(InMemoryActionLedger::new());
        let config = || ExecutionConfig::new("t").with_action_ledger(ledger.clone());

        let events: Vec<_> =
            graph.stream(State::new(), config(), StreamMode::Messages).collect().await;
        assert!(
            events.iter().any(|event| matches!(event, Ok(StreamEvent::Interrupted { .. }))),
            "{events:?}"
        );
        let resumed: Vec<_> = graph
            .stream(
                State::new(),
                config().with_resume_value("pay", json!("yes")),
                StreamMode::Messages,
            )
            .collect()
            .await;
        let done = resumed.iter().find_map(|event| match event {
            Ok(StreamEvent::Done { state, .. }) => Some(state),
            _ => None,
        });
        assert_eq!(done.expect("the run finishes")["charge"], json!(1), "governed: {governed}");
        assert_eq!(charges.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn what_a_node_kept_belongs_to_one_pause() {
    // The node pauses in every pass of the loop, and finds nothing kept from the last one.
    let graph = StateGraph::with_channels(&["passes"])
        .add_node_fn("ask", |ctx| async move {
            let passes = ctx.get("passes").and_then(|passes| passes.as_u64()).unwrap_or(0);
            if let Some(kept) = ctx.pause_state() {
                assert_eq!(kept, &json!(passes));
                return Ok(NodeOutput::new().with_update("passes", json!(passes + 1)));
            }
            ctx.keep_for_resume(json!(passes))?;
            Ok(NodeOutput::interrupt("again?"))
        })
        .add_edge(START, "ask")
        .add_conditional_edges(
            "ask",
            |state| if state["passes"] == json!(2) { END.to_string() } else { "ask".to_string() },
            [("ask", "ask"), (END, END)],
        )
        .compile()
        .unwrap()
        .with_checkpointer(MemoryCheckpointer::new());

    for _ in 0..2 {
        let paused = graph.invoke(State::new(), ExecutionConfig::new("t")).await;
        assert!(matches!(paused, Err(GraphError::Interrupted(_))));
    }
    let state = graph.invoke(State::new(), ExecutionConfig::new("t")).await.unwrap();
    assert_eq!(state["passes"], json!(2));
}

#[tokio::test]
async fn a_node_cannot_keep_what_nothing_saves() {
    let asks = || {
        StateGraph::with_channels(&["answer"])
            .add_node_fn("ask", |ctx| async move {
                ctx.keep_for_resume(json!("work"))?;
                Ok(NodeOutput::interrupt("continue?"))
            })
            .add_edge(START, "ask")
            .add_edge("ask", END)
            .compile()
            .unwrap()
    };
    // A subgraph's own checkpointer is the one that counts.
    let parent = StateGraph::with_channels(&["answer"])
        .add_node(SubgraphNode::new("nested", Arc::new(asks())))
        .add_edge(START, "nested")
        .add_edge("nested", END)
        .compile()
        .unwrap()
        .with_checkpointer(MemoryCheckpointer::new());
    for graph in [asks(), parent] {
        let error = graph.invoke(State::new(), ExecutionConfig::new("t")).await.unwrap_err();
        assert!(error.to_string().contains("has no checkpointer"), "{error}");
    }
}

/// Calls a service that never answers.
struct Send(Arc<AtomicUsize>);

#[async_trait]
impl Node for Send {
    fn name(&self) -> &str {
        "send"
    }
    fn is_stateful(&self) -> bool {
        true
    }
    async fn execute(&self, _ctx: &NodeContext) -> data_graph::Result<NodeOutput> {
        self.0.fetch_add(1, Ordering::SeqCst);
        std::future::pending().await
    }
}

#[tokio::test]
async fn a_stateful_node_that_timed_out_is_not_sent_again_in_any_stream_mode() {
    for mode in [StreamMode::Values, StreamMode::Messages] {
        let sent = Arc::new(AtomicUsize::new(0));
        let graph = DataGraph::builder("sender")
            .channels(&["out"])
            .node(Send(Arc::clone(&sent)))
            .node_timeout(
                "send",
                TimeoutPolicy {
                    run_timeout: Some(Duration::from_millis(20)),
                    on_timeout: OnTimeout::Retry { max_attempts: 3 },
                    ..Default::default()
                },
            )
            .checkpointer(MemoryCheckpointer::new())
            .edge(START, "send")
            .edge("send", END)
            .build()
            .unwrap();
        for resumed in [false, true] {
            let events: Vec<_> =
                graph.stream(State::new(), ExecutionConfig::new("t"), mode).collect().await;
            let error = events
                .into_iter()
                .find_map(Result::err)
                .unwrap_or_else(|| panic!("{mode:?} resumed {resumed}: the run fails"));
            assert_eq!(
                matches!(error, GraphError::NodeTimedOut { .. }),
                !resumed,
                "{mode:?} resumed {resumed}: {error}"
            );
        }
        assert_eq!(sent.load(Ordering::SeqCst), 1, "{mode:?}");
    }
}

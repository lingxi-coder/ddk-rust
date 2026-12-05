// Modified for Data Graph from ADK-Rust fa30cd6e. See README.md for attribution.
//! Tests for checkpoint retention.
//!
//! A long-running thread accumulates one checkpoint per super-step. Without a
//! policy that grows without bound. The invariant that matters most is that the
//! newest checkpoint is never discarded, because it is the one a resume loads.

use data_graph::checkpoint::{Checkpointer, MemoryCheckpointer, RetentionPolicy};
use data_graph::edge::{END, START};
use data_graph::graph::{CompiledGraph, StateGraph};
use data_graph::node::{ExecutionConfig, NodeOutput};
use data_graph::state::{Checkpoint, State};
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// A chain of `steps` nodes, so the run leaves that many checkpoints.
fn chain(
    steps: usize,
    retention: Option<RetentionPolicy>,
) -> (CompiledGraph, Arc<MemoryCheckpointer>) {
    let checkpointer = Arc::new(MemoryCheckpointer::new());
    let mut graph = StateGraph::with_channels(&["count"]);
    for index in 0..steps {
        let name: &'static str = Box::leak(format!("step{index}").into_boxed_str());
        graph = graph.add_node_fn(name, move |ctx| async move {
            let current = ctx.get("count").and_then(|v| v.as_i64()).unwrap_or(0);
            Ok(NodeOutput::new().with_update("count", json!(current + 1)))
        });
    }
    let mut graph = graph.add_edge(START, "step0");
    for index in 0..steps.saturating_sub(1) {
        let from: &'static str = Box::leak(format!("step{index}").into_boxed_str());
        let to: &'static str = Box::leak(format!("step{}", index + 1).into_boxed_str());
        graph = graph.add_edge(from, to);
    }
    let last: &'static str = Box::leak(format!("step{}", steps - 1).into_boxed_str());
    let compiled = graph
        .add_edge(last, END)
        .compile()
        .unwrap()
        .with_checkpointer_arc(Arc::clone(&checkpointer) as Arc<dyn Checkpointer>);

    let compiled = match retention {
        Some(policy) => compiled.with_checkpoint_retention(policy),
        None => compiled,
    };
    (compiled, checkpointer)
}

#[tokio::test]
async fn without_a_policy_every_checkpoint_is_kept() {
    let (graph, checkpointer) = chain(6, None);
    graph.invoke(State::new(), ExecutionConfig::new("unlimited")).await.unwrap();

    let kept = checkpointer.list("unlimited").await.unwrap();
    assert!(kept.len() > 3, "the whole history is kept, found {}", kept.len());
}

#[tokio::test]
async fn a_count_policy_keeps_only_the_newest() {
    let (graph, checkpointer) = chain(6, Some(RetentionPolicy::keep_last(2)));
    graph.invoke(State::new(), ExecutionConfig::new("counted")).await.unwrap();

    let kept = checkpointer.list("counted").await.unwrap();
    assert_eq!(kept.len(), 2, "the policy holds the thread at two");
}

#[tokio::test]
async fn the_newest_checkpoint_survives_the_tightest_policy() {
    // keep_last(0) is raised to 1: discarding the newest would end the thread.
    let policy = RetentionPolicy::keep_last(0);
    assert_eq!(policy.max_per_thread, Some(1));

    let (graph, checkpointer) = chain(5, Some(policy));
    let state = graph.invoke(State::new(), ExecutionConfig::new("tightest")).await.unwrap();

    let kept = checkpointer.list("tightest").await.unwrap();
    assert_eq!(kept.len(), 1, "exactly one is left");
    assert_eq!(
        checkpointer.load("tightest").await.unwrap().map(|c| c.state.get("count").cloned()),
        Some(state.get("count").cloned()),
        "and it is the newest, holding the final state"
    );
}

#[tokio::test]
async fn a_pruned_thread_still_resumes() {
    // The point of keeping the newest: a paused run must still continue.
    let checkpointer = Arc::new(MemoryCheckpointer::new());
    let graph = StateGraph::with_channels(&["first", "second"])
        .add_node_fn("one", |_ctx| async move {
            Ok(NodeOutput::new().with_update("first", json!(true)))
        })
        .add_node_fn("two", |_ctx| async move {
            Ok(NodeOutput::new().with_update("second", json!(true)))
        })
        .add_edge(START, "one")
        .add_edge("one", "two")
        .add_edge("two", END)
        .compile()
        .unwrap()
        .with_checkpointer_arc(Arc::clone(&checkpointer) as Arc<dyn Checkpointer>)
        .with_checkpoint_retention(RetentionPolicy::keep_last(1))
        .with_interrupt_before(&["two"]);

    let first = graph.invoke(State::new(), ExecutionConfig::new("pruned-resume")).await;
    assert!(first.is_err(), "the first run pauses");
    assert_eq!(checkpointer.list("pruned-resume").await.unwrap().len(), 1);

    let state = graph
        .invoke(State::new(), ExecutionConfig::new("pruned-resume"))
        .await
        .expect("a pruned thread must still resume");
    assert_eq!(state.get("second"), Some(&json!(true)));
}

#[tokio::test]
async fn an_age_policy_discards_by_timestamp() {
    // Built by hand, because a real run's checkpoints are all seconds old.
    let checkpointer = MemoryCheckpointer::new();
    let old = {
        let mut c = Checkpoint::new("aged", State::new(), 0, vec![]);
        c.created_at = chrono::Utc::now() - chrono::Duration::hours(48);
        c
    };
    let recent = Checkpoint::new("aged", State::new(), 1, vec![]).with_version(2);
    checkpointer.save(&old).await.unwrap();
    checkpointer.save(&recent).await.unwrap();

    let removed = checkpointer
        .prune("aged", &RetentionPolicy::max_age(Duration::from_secs(3600)))
        .await
        .unwrap();
    assert_eq!(removed, 1, "the 48-hour-old one goes");
    assert_eq!(checkpointer.list("aged").await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_policy_never_leaves_a_thread_empty() {
    // Every checkpoint is older than the limit, and one is still kept.
    let checkpointer = MemoryCheckpointer::new();
    for step in 0..3 {
        let mut c =
            Checkpoint::new("all-old", State::new(), step, vec![]).with_version(step as u64 + 1);
        c.created_at = chrono::Utc::now() - chrono::Duration::days(30);
        checkpointer.save(&c).await.unwrap();
    }

    checkpointer
        .prune("all-old", &RetentionPolicy::max_age(Duration::from_secs(60)))
        .await
        .unwrap();
    assert_eq!(
        checkpointer.list("all-old").await.unwrap().len(),
        1,
        "the newest survives even when the whole thread is past the limit"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn the_sqlite_backend_prunes_the_same_set() {
    use data_graph::checkpoint::SqliteCheckpointer;

    let checkpointer = SqliteCheckpointer::new("sqlite::memory:").await.unwrap();
    for step in 0..5 {
        checkpointer
            .save(&Checkpoint::new("sql", State::new(), step, vec![]).with_version(step as u64 + 1))
            .await
            .unwrap();
    }

    let removed = checkpointer.prune("sql", &RetentionPolicy::keep_last(2)).await.unwrap();
    assert_eq!(removed, 3, "five saved, two kept");
    assert_eq!(checkpointer.list("sql").await.unwrap().len(), 2);
    assert!(checkpointer.load("sql").await.unwrap().is_some(), "and the newest still loads");
}

/// `a`, then `b` behind a gate, then `c`, then `d` behind a second gate. Counts the
/// runs of `a`.
fn two_gates(
    retention: Option<RetentionPolicy>,
) -> (CompiledGraph, Arc<MemoryCheckpointer>, Arc<AtomicUsize>) {
    let checkpointer = Arc::new(MemoryCheckpointer::new());
    let runs_of_a = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&runs_of_a);
    let mut graph =
        StateGraph::with_channels(&["a", "b", "c", "d"]).add_node_fn("a", move |_ctx| {
            let counter = Arc::clone(&counter);
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(NodeOutput::new().with_update("a", json!(true)))
            }
        });
    for name in ["b", "c", "d"] {
        graph = graph.add_node_fn(name, move |_ctx| async move {
            Ok(NodeOutput::new().with_update(name, json!(true)))
        });
    }
    let compiled = graph
        .add_edge(START, "a")
        .add_edge("a", "b")
        .add_edge("b", "c")
        .add_edge("c", "d")
        .add_edge("d", END)
        .compile()
        .unwrap()
        .with_checkpointer_arc(Arc::clone(&checkpointer) as Arc<dyn Checkpointer>)
        .with_interrupt_before(&["b", "d"]);
    let compiled = match retention {
        Some(policy) => compiled.with_checkpoint_retention(policy),
        None => compiled,
    };
    (compiled, checkpointer, runs_of_a)
}

/// The checkpoint a paused run names.
fn paused_at(outcome: data_graph::Result<State>) -> String {
    match outcome {
        Err(data_graph::GraphError::Interrupted(paused)) => paused.checkpoint_id,
        other => panic!("expected a pause, got {other:?}"),
    }
}

async fn ids(checkpointer: &MemoryCheckpointer, thread: &str) -> Vec<String> {
    let checkpoints = checkpointer.list(thread).await.unwrap();
    checkpoints.into_iter().map(|checkpoint| checkpoint.checkpoint_id).collect()
}

#[tokio::test]
async fn a_pause_no_run_resumed_survives_a_later_branch() {
    let (graph, checkpointer, _) = two_gates(None);
    let thread = "branched";

    let first_gate = paused_at(graph.invoke(State::new(), ExecutionConfig::new(thread)).await);
    let second_gate = paused_at(graph.invoke(State::new(), ExecutionConfig::new(thread)).await);

    // The first approval is redone on the same thread: a second branch runs past the
    // second gate's checkpoint and pauses at its own copy of the gate.
    let redone = paused_at(
        graph
            .invoke(State::new(), ExecutionConfig::new(thread).with_resume_from(&first_gate))
            .await,
    );
    assert_ne!(redone, second_gate);

    // An operator's sweep with the tightest policy.
    let removed = checkpointer.prune(thread, &RetentionPolicy::keep_last(1)).await.unwrap();
    assert!(removed > 0, "the history the branches no longer need goes");
    let kept = ids(&checkpointer, thread).await;
    assert_eq!(
        kept,
        vec![second_gate.clone(), redone.clone()],
        "the newest, and the first branch's pause that no run answered, are kept"
    );

    let state = graph
        .invoke(State::new(), ExecutionConfig::new(thread).with_resume_from(&second_gate))
        .await
        .expect("the pause a caller was handed still resumes");
    assert_eq!(state.get("d"), Some(&json!(true)));

    // Answered now, so the next sweep lets it go; the redone branch's pause stays.
    checkpointer.prune(thread, &RetentionPolicy::keep_last(1)).await.unwrap();
    let kept = ids(&checkpointer, thread).await;
    assert!(!kept.contains(&second_gate), "an answered pause is no longer kept: {kept:?}");
    assert!(kept.contains(&redone), "the other branch's pause still is: {kept:?}");
}

#[tokio::test]
async fn resuming_a_pruned_checkpoint_is_refused_before_anything_runs() {
    let (graph, checkpointer, runs_of_a) = two_gates(Some(RetentionPolicy::keep_last(1)));
    let thread = "pruned-resume-point";

    let first_gate = paused_at(graph.invoke(State::new(), ExecutionConfig::new(thread)).await);
    paused_at(graph.invoke(State::new(), ExecutionConfig::new(thread)).await);
    assert!(
        !ids(&checkpointer, thread).await.contains(&first_gate),
        "the first pause was answered, so retention let it go"
    );
    assert_eq!(runs_of_a.load(Ordering::SeqCst), 1);

    let refused = graph
        .invoke(State::new(), ExecutionConfig::new(thread).with_resume_from(&first_gate))
        .await;
    match refused {
        Err(data_graph::GraphError::CheckpointError(message)) => {
            assert!(message.contains(&first_gate), "the error names the checkpoint: {message}")
        }
        other => panic!("expected the resume to be refused, got {other:?}"),
    }
    assert_eq!(runs_of_a.load(Ordering::SeqCst), 1, "nothing ran again");
}

#[tokio::test]
async fn editing_a_paused_thread_moves_its_open_pause_to_the_revision() {
    let (graph, checkpointer, _) = two_gates(None);
    let thread = "edited";

    let paused = paused_at(graph.invoke(State::new(), ExecutionConfig::new(thread)).await);
    graph.update_state(thread, [("a".to_string(), json!("edited"))]).await.unwrap();
    let revision = checkpointer.load(thread).await.unwrap().unwrap();
    assert_eq!(revision.open_pauses().unwrap(), vec![revision.checkpoint_id.clone()]);

    checkpointer.prune(thread, &RetentionPolicy::keep_last(1)).await.unwrap();
    assert_eq!(ids(&checkpointer, thread).await, vec![revision.checkpoint_id.clone()]);
    assert!(!ids(&checkpointer, thread).await.contains(&paused));

    let finished = paused_at(graph.invoke(State::new(), ExecutionConfig::new(thread)).await);
    let second = checkpointer.load_by_id(&finished).await.unwrap().unwrap();
    assert_eq!(second.state.get("a"), Some(&json!("edited")), "the edit carried into the resume");
    assert_eq!(second.open_pauses().unwrap(), vec![finished], "only the new pause is open");
}

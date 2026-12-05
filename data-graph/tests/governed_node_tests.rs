// Modified for Data Graph from ADK-Rust fa30cd6e. See README.md for attribution.
//! Host approval and node replay through the extracted execution ledger.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use data_graph::checkpoint::{Checkpointer, MemoryCheckpointer};
use data_graph::governed::{GovernedError, effect_log};
use data_graph::{
    ApprovalDecision, ApprovalRequest, CompiledGraph, END, ExecutionConfig, GovernedNode,
    GraphApprovalPause, GraphError, InMemoryActionLedger, NodeApproval, NodeOutput, Result, START,
    State, StateGraph, StreamEvent, StreamMode,
};
use futures::StreamExt;
use serde_json::{Value, json};

struct Review;

#[async_trait::async_trait]
impl NodeApproval for Review {
    async fn decide(
        &self,
        request: &ApprovalRequest,
        answer: Option<&Value>,
    ) -> Result<ApprovalDecision> {
        Ok(match answer.and_then(Value::as_bool) {
            Some(true) => ApprovalDecision::Execute { args: request.args.clone() },
            Some(false) => ApprovalDecision::Refuse { reason: "declined".into() },
            None => ApprovalDecision::Pending,
        })
    }
}

fn job(
    checkpointer: Arc<dyn Checkpointer>,
    hits: Arc<AtomicUsize>,
    governed: GovernedNode,
) -> CompiledGraph {
    StateGraph::with_channels(&["amount", "operation"])
        .add_node_fn("prepare", |_| async { Ok(NodeOutput::new().with_update("amount", 42)) })
        .add_node_fn("send", move |ctx| {
            let hits = hits.clone();
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                Ok(NodeOutput::new().with_update("operation", ctx.operation_id().unwrap()))
            }
        })
        .add_edge(START, "prepare")
        .add_edge("prepare", "send")
        .add_edge("send", END)
        .compile()
        .unwrap()
        .with_checkpointer_arc(checkpointer)
        .with_governed_node("send", governed)
}

#[tokio::test]
async fn the_messages_stream_runs_a_governed_node_through_its_bracket() {
    let checkpointer = Arc::new(MemoryCheckpointer::new());
    let hits = Arc::new(AtomicUsize::new(0));
    let graph = job(checkpointer.clone(), hits.clone(), GovernedNode::new().with_approval());
    let ledger = Arc::new(InMemoryActionLedger::new());
    let config = || {
        ExecutionConfig::new("t1")
            .with_action_ledger(ledger.clone())
            .with_approval(Arc::new(Review))
    };
    let first: Vec<_> = graph.stream(State::new(), config(), StreamMode::Messages).collect().await;
    let pause = first
        .iter()
        .filter_map(|event| event.as_ref().ok())
        .find_map(GraphApprovalPause::from_stream_event)
        .unwrap();
    assert_eq!(pause.request.args["amount"], json!(42));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    let second: Vec<_> = graph
        .stream(State::new(), config().with_resume_value("send", json!(true)), StreamMode::Messages)
        .collect()
        .await;
    let state = second
        .iter()
        .find_map(|event| match event {
            Ok(StreamEvent::Done { state, .. }) => Some(state),
            _ => None,
        })
        .unwrap();
    assert_eq!(state["operation"], json!(pause.request.operation_id));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let entries = effect_log(checkpointer.as_ref(), "t1").await.unwrap();
    assert_eq!(entries[0].key, pause.request.operation_id);
}

#[tokio::test]
async fn an_answer_to_changed_arguments_does_not_authorize_the_call() {
    let hits = Arc::new(AtomicUsize::new(0));
    let graph =
        job(Arc::new(MemoryCheckpointer::new()), hits.clone(), GovernedNode::new().with_approval());
    let ledger = Arc::new(InMemoryActionLedger::new());
    let config = || {
        ExecutionConfig::new("changed")
            .with_action_ledger(ledger.clone())
            .with_approval(Arc::new(Review))
    };
    let first = graph.invoke(State::new(), config()).await.unwrap_err();
    let GraphError::Interrupted(first) = first else { panic!("expected approval pause") };
    graph.update_state("changed", [("amount".into(), json!(97))]).await.unwrap();
    let stale = graph.invoke(State::new(), config().with_resume_value("send", json!(true))).await;
    let Err(GraphError::Interrupted(stale)) = stale else {
        panic!("expected a fresh approval pause")
    };
    let before = GraphApprovalPause::from_interrupted_execution(&first).unwrap();
    let current = GraphApprovalPause::from_interrupted_execution(&stale).unwrap();
    assert_ne!(before.request.operation_id, current.request.operation_id);
    assert_eq!(current.request.args["amount"], json!(97));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn without_a_host_handler_a_node_requiring_approval_is_not_run() {
    let hits = Arc::new(AtomicUsize::new(0));
    let graph =
        job(Arc::new(MemoryCheckpointer::new()), hits.clone(), GovernedNode::new().with_approval());
    let result = graph
        .invoke(
            State::new(),
            ExecutionConfig::new("t1").with_action_ledger(Arc::new(InMemoryActionLedger::new())),
        )
        .await
        .unwrap_err();
    assert_eq!(GovernedError::code_of(&result), Some("graph.not_run"));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "time-travel")]
#[tokio::test]
async fn concurrent_forks_claim_a_call_once_and_reuse_the_result() {
    use data_graph::time_travel::ForkSpec;
    use tokio::sync::Notify;

    let hits = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(Notify::new());
    let finish = Arc::new(Notify::new());
    let (node_hits, node_started, node_finish) = (hits.clone(), started.clone(), finish.clone());
    let graph = Arc::new(
        StateGraph::with_channels(&["sent"])
            .add_node_fn("stage", |_| async { Ok(NodeOutput::new()) })
            .add_node_fn("send", move |_| {
                let (hits, started, finish) =
                    (node_hits.clone(), node_started.clone(), node_finish.clone());
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    started.notify_one();
                    finish.notified().await;
                    Ok(NodeOutput::new().with_update("sent", true))
                }
            })
            .add_edge(START, "stage")
            .add_edge("stage", "send")
            .add_edge("send", END)
            .compile()
            .unwrap()
            .with_checkpointer(MemoryCheckpointer::new())
            .with_interrupt_after(&["stage"])
            .with_governed_node("send", GovernedNode::new()),
    );
    let ledger = Arc::new(InMemoryActionLedger::new());
    let setup = graph.invoke(State::new(), ExecutionConfig::new("root")).await;
    let Err(GraphError::Interrupted(paused)) = setup else { panic!("expected stage to pause") };
    for id in ["fork-1", "fork-2"] {
        graph
            .time_travel("root")
            .unwrap()
            .fork(ForkSpec::new(&paused.checkpoint_id, id))
            .await
            .unwrap();
    }

    let winner = {
        let graph = graph.clone();
        let ledger = ledger.clone();
        tokio::spawn(async move {
            graph
                .invoke(State::new(), ExecutionConfig::new("fork-1").with_action_ledger(ledger))
                .await
        })
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), started.notified()).await.unwrap();
    let config = || ExecutionConfig::new("fork-2").with_action_ledger(ledger.clone());
    let racing = graph.invoke(State::new(), config()).await.unwrap_err();
    assert_eq!(GovernedError::code_of(&racing), Some("graph.outcome_unknown"));
    finish.notify_one();
    let completed = winner.await.unwrap().unwrap();
    let resumed = graph.invoke(State::new(), config()).await.unwrap();
    assert_eq!(resumed, completed);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn a_call_interrupted_by_process_exit_is_never_run_again() {
    use data_graph::{SqliteActionLedger, SqliteCheckpointer};

    const CHILD_DIR: &str = "DATA_GRAPH_QA_RESTART_CHILD_DIR";
    let child = std::env::var_os(CHILD_DIR);
    let dir = child.as_ref().map(std::path::PathBuf::from).unwrap_or_else(|| {
        std::env::temp_dir().join(format!("data-graph-restart-{}", uuid::Uuid::new_v4()))
    });
    std::fs::create_dir_all(&dir).unwrap();
    let url = format!("sqlite://{}?mode=rwc", dir.join("graph.sqlite").display());
    let log = dir.join("provider.log");
    if child.is_none() {
        let subprocess = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "governed_node_tests::a_call_interrupted_by_process_exit_is_never_run_again",
            ])
            .env(CHILD_DIR, &dir)
            .output()
            .unwrap();
        assert_eq!(
            subprocess.status.code(),
            Some(75),
            "{}",
            String::from_utf8_lossy(&subprocess.stderr)
        );
    }

    let checkpointer = Arc::new(SqliteCheckpointer::new(&url).await.unwrap());
    let ledger = Arc::new(SqliteActionLedger::new(&url).await.unwrap());
    ledger.migrate().await.unwrap();
    let graph = StateGraph::with_channels(&["prepared"])
        .add_node_fn("prepare", |_| async { Ok(NodeOutput::new().with_update("prepared", true)) })
        .add_node_fn("send", {
            let log = log.clone();
            let should_exit = child.is_some();
            move |ctx| {
                let log = log.clone();
                async move {
                    use std::io::Write;
                    let mut file =
                        std::fs::OpenOptions::new().create(true).append(true).open(log)?;
                    writeln!(file, "{}", ctx.operation_id().unwrap())?;
                    file.sync_all()?;
                    if should_exit {
                        std::process::exit(75);
                    }
                    Ok(NodeOutput::new())
                }
            }
        })
        .add_edge(START, "prepare")
        .add_edge("prepare", "send")
        .add_edge("send", END)
        .compile()
        .unwrap()
        .with_checkpointer_arc(checkpointer)
        .with_governed_node("send", GovernedNode::new());
    let outcome = graph
        .invoke(State::new(), ExecutionConfig::new("restart").with_action_ledger(ledger))
        .await
        .unwrap_err();
    let keys = std::fs::read_to_string(log).unwrap();
    assert_eq!(keys.lines().count(), 1);
    assert!(outcome.to_string().contains(keys.trim()));
    assert_eq!(GovernedError::code_of(&outcome), Some("graph.outcome_unknown"));
    drop(graph);
    std::fs::remove_dir_all(dir).unwrap();
}

use std::{
    future::pending,
    sync::{Arc, Mutex},
    time::Duration,
};

use data_decision::{
    DecisionNode,
    decision_api::{DecisionService, Error, Input, InvocationContext, Response},
};
use data_graph::{
    ApprovalDecision, ApprovalRequest, DataGraph, END, ExecutionConfig, GovernedNode, GraphError,
    InMemoryActionLedger, MemoryCheckpointer, NodeApproval, NodeOutput, START, State,
};
use serde_json::{Value, json};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

struct Service {
    result: Option<Result<Response, Error>>,
    calls: Mutex<Vec<(Input, InvocationContext)>>,
    started: Notify,
}

impl Service {
    fn new(result: Option<Result<Response, Error>>) -> Arc<Self> {
        Arc::new(Self {
            result,
            calls: Mutex::new(Vec::new()),
            started: Notify::new(),
        })
    }
}

#[async_trait::async_trait]
impl DecisionService for Service {
    async fn evaluate(&self, input: Input, context: InvocationContext) -> Result<Response, Error> {
        self.calls.lock().unwrap().push((input, context));
        self.started.notify_one();
        match &self.result {
            Some(result) => result.clone(),
            None => pending().await,
        }
    }
}

fn evidence() -> Value {
    json!({
        "state": { "report": "Tests are missing" },
        "images": [{ "data_url": "data:image/png;base64,AA==" }],
        "questions": {
            "review": {
                "type": "choice", "instructions": "Which queue should handle this?",
                "options": { "normal": "Standard review", "follow_up": "Request missing evidence" }
            },
            "complete": { "type": "binary", "instructions": "Is the report complete?" },
            "severity": {
                "type": "score", "instructions": "Score the issue", "levels": ["Minor", "Major"]
            }
        }
    })
}

fn decision() -> Value {
    json!({
        "state_revision": 0,
        "answers": {
            "review": { "type": "choice", "option": "follow_up", "probabilities": null, "confidence": 0.9 },
            "complete": { "type": "binary", "probability": 0.1 },
            "severity": { "type": "refused", "reason": "Severity is unclear" }
        },
        "usage": { "input_tokens": 35, "output_tokens": 12 },
        "actual_model": "fixture",
        "elapsed_ms": 7
    })
}

fn setup(service: Arc<Service>) -> DataGraph {
    build(DecisionNode::new("judge", service, "evidence", "decision"))
}

fn build(node: DecisionNode) -> DataGraph {
    DataGraph::builder("review")
        .channels(&["evidence", "decision"])
        .node(node)
        .edge(START, "judge")
        .edge("judge", END)
        .build()
        .unwrap()
}

#[tokio::test]
async fn host_decision_is_written_to_state_and_routes_the_workflow() {
    let response = decision();
    let service = Service::new(Some(Ok(serde_json::from_value(response.clone()).unwrap())));
    let graph = DataGraph::builder("review")
        .channels(&["evidence", "decision", "routed"])
        .node(DecisionNode::new(
            "judge",
            service.clone(),
            "evidence",
            "decision",
        ))
        .edge(START, "judge")
        .conditional_edge(
            "judge",
            |state| {
                state["decision"]["answers"]["review"]["option"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            },
            [("follow_up", "request_evidence"), ("normal", END)],
        )
        .node_fn("request_evidence", |_| async {
            Ok(NodeOutput::new().with_update("routed", true))
        })
        .edge("request_evidence", END)
        .build()
        .unwrap();

    let request = evidence();
    let state = graph
        .invoke(
            State::from([("evidence".into(), request.clone())]),
            ExecutionConfig::new("review"),
        )
        .await
        .unwrap();

    assert_eq!(state["decision"], response);
    assert_eq!(state["routed"], json!(true));
    let calls = service.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(serde_json::to_value(&calls[0].0).unwrap(), request);
    assert_eq!(calls[0].1.timeout, Duration::from_secs(30));
}

#[tokio::test]
async fn invalid_evidence_never_reaches_the_host() {
    let service = Service::new(None);
    let graph = setup(service.clone());
    let mut with_model = evidence();
    with_model["model"] = json!("unauthorized-model");
    let mut with_remote_image = evidence();
    with_remote_image["images"][0]["data_url"] = json!("https://example.com/image.png");

    for state in [
        State::new(),
        State::from([("evidence".into(), with_model)]),
        State::from([("evidence".into(), with_remote_image)]),
    ] {
        let error = graph
            .invoke(state, ExecutionConfig::default())
            .await
            .unwrap_err();
        assert!(matches!(error, GraphError::NodeExecutionFailed { node, .. } if node == "judge"));
    }
    assert!(service.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn invalid_host_answers_fail_before_the_workflow_can_route() {
    let mut response = decision();
    response["answers"]["review"]["option"] = json!("unknown_queue");
    let service = Service::new(Some(Ok(serde_json::from_value(response).unwrap())));
    let error = setup(service.clone())
        .invoke(
            State::from([("evidence".into(), evidence())]),
            ExecutionConfig::new("invalid-answer"),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, GraphError::NodeExecutionFailed { message, .. } if message.contains("invalid answer for question review"))
    );
    assert_eq!(service.calls.lock().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn graph_cancellation_reaches_the_inflight_decision() {
    let service = Service::new(None);
    let graph = setup(service.clone());
    let cancellation = CancellationToken::new();
    let execution = graph.invoke(
        State::from([("evidence".into(), evidence())]),
        ExecutionConfig::new("cancel").with_cancellation_token(cancellation.clone()),
    );
    let (result, ()) = tokio::join!(execution, async {
        tokio::time::timeout(Duration::from_secs(1), service.started.notified())
            .await
            .unwrap();
        cancellation.cancel();
    });

    let error = result.unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&GraphError::Cancelled.to_string())
    );
    let calls = service.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].1.cancellation.is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn deadline_cancels_only_the_decision_request() {
    let service = Service::new(None);
    let timeout = Duration::from_millis(100);
    let cancellation = CancellationToken::new();
    let graph = build(
        DecisionNode::new("judge", service.clone(), "evidence", "decision").with_timeout(timeout),
    );
    let error = graph
        .invoke(
            State::from([("evidence".into(), evidence())]),
            ExecutionConfig::new("deadline").with_cancellation_token(cancellation.clone()),
        )
        .await
        .unwrap_err();

    assert!(
        matches!(error, GraphError::NodeTimedOut { node, elapsed } if node == "judge" && elapsed >= timeout)
    );
    let calls = service.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1.timeout, timeout);
    assert!(calls[0].1.cancellation.is_cancelled());
    assert!(!cancellation.is_cancelled());
}

struct RedactEvidence;

#[async_trait::async_trait]
impl NodeApproval for RedactEvidence {
    async fn decide(
        &self,
        request: &ApprovalRequest,
        _answer: Option<&Value>,
    ) -> data_graph::Result<ApprovalDecision> {
        let mut args = request.args.clone();
        args["state"] = json!("approved excerpt");
        Ok(ApprovalDecision::Execute { args })
    }
}

#[tokio::test]
async fn governed_call_sends_only_the_approved_evidence() {
    let service = Service::new(Some(Ok(serde_json::from_value(decision()).unwrap())));
    let graph = DataGraph::builder("review")
        .channels(&["evidence", "decision", "internal"])
        .node(DecisionNode::new(
            "judge",
            service.clone(),
            "evidence",
            "decision",
        ))
        .edge(START, "judge")
        .edge("judge", END)
        .checkpointer(MemoryCheckpointer::new())
        .governed_node("judge", GovernedNode::new().with_approval())
        .build()
        .unwrap();
    graph
        .invoke(
            State::from([
                ("evidence".into(), evidence()),
                ("internal".into(), json!("unrelated graph state")),
            ]),
            ExecutionConfig::new("approved")
                .with_action_ledger(Arc::new(InMemoryActionLedger::new()))
                .with_approval(Arc::new(RedactEvidence)),
        )
        .await
        .unwrap();

    let mut expected = evidence();
    expected["state"] = json!("approved excerpt");
    let calls = service.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(serde_json::to_value(&calls[0].0).unwrap(), expected);
}

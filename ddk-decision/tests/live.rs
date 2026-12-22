//! A real model behind a TypeSafe System One endpoint decides where a graph goes.
//!
//! ```sh
//! export LIVE_MODEL_URL=http://127.0.0.1:8000 LIVE_MODEL=unsloth/Qwen4-35B-A3B-MLX-4bit
//! cargo test --test live -- --ignored
//! ```
use std::sync::Arc;

use data_graph::{DataGraph, END, ExecutionConfig, NodeOutput, START, State};
use ddk_decision::client::transport::HttpTransport;
use ddk_decision::{DecisionNode, DecisionProtocol, RemoteDecisions};
use serde_json::{Value, json};

fn review() -> DataGraph {
    let setting = |name| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let service = RemoteDecisions::new(
        Arc::new(HttpTransport::new().unwrap()),
        DecisionProtocol::TypeSafeSystemOne,
        format!("{}/v1/systemone", setting("LIVE_MODEL_URL")),
        setting("LIVE_MODEL"),
    );
    let judge = DecisionNode::new("judge", Arc::new(service), "evidence", "decision")
        .with_timeout(std::time::Duration::from_secs(120));
    DataGraph::builder("review")
        .channels(&["evidence", "decision", "outcome"])
        .node(judge)
        .node_fn("publish", |_| async { Ok(NodeOutput::new().with_update("outcome", "published")) })
        .node_fn("ask", |_| async { Ok(NodeOutput::new().with_update("outcome", "sent back")) })
        .edge(START, "judge")
        .conditional_edge(
            "judge",
            |state| state["decision"]["answers"]["queue"]["option"].as_str().unwrap().to_owned(),
            [("ready", "publish"), ("incomplete", "ask")],
        )
        .edge("publish", END)
        .edge("ask", END)
        .build()
        .unwrap()
}

async fn judged(report: &str) -> State {
    let evidence = json!({
        "state": { "report": report },
        "questions": {
            "queue": {
                "type": "choice",
                "instructions": "Can this test report be published?",
                "options": {
                    "ready": "Every check has a result.",
                    "incomplete": "A check has no result yet."
                }
            },
            "failed": { "type": "binary", "instructions": "A check failed." },
            "severity": {
                "type": "score",
                "instructions": "How bad are the problems the report names?",
                "levels": ["There are none.", "They are small.", "They block the release."]
            }
        }
    });
    let input = State::from([("evidence".into(), evidence)]);
    review().invoke(input, ExecutionConfig::new("live")).await.unwrap()
}

fn number(state: &State, question: &str, field: &str) -> f64 {
    let answer: &Value = &state["decision"]["answers"][question];
    answer[field].as_f64().unwrap_or_else(|| panic!("{answer}"))
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn a_real_model_decides_where_the_graph_goes() {
    let good = judged("Unit tests: passed. Load test: passed. Security scan: passed.").await;
    let bad = judged(
        "Unit tests: FAILED, the program crashes at start and loses data. Load test: not run \
         yet, no result.",
    )
    .await;
    assert_eq!(good["outcome"], "published", "{}", good["decision"]);
    assert_eq!(bad["outcome"], "sent back", "{}", bad["decision"]);
    assert!(number(&good, "failed", "probability") < 0.5, "{}", good["decision"]);
    assert!(number(&bad, "failed", "probability") > 0.5, "{}", bad["decision"]);
    let severity = |state| number(state, "severity", "value");
    assert!(severity(&good) < severity(&bad), "{} {}", good["decision"], bad["decision"]);
    assert!(bad["decision"]["usage"]["input_tokens"].as_u64() > Some(0), "{}", bad["decision"]);
}

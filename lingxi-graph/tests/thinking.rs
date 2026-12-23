//! What a model that ties its thoughts to the conversation before them makes of ours.

#[path = "common/claude.rs"]
mod claude;

use std::sync::Arc;

use claude::{Claude, calls, says};
use lingxi_graph::agent::{LlmAgentBuilder, LoopAgent};
use lingxi_graph::core::{IntraCompactionConfig, Llm, RunConfig};
use lingxi_graph::tool::FunctionTool;
use lingxi_graph::{Orchestrator, Session, Store};
use serde_json::{Value, json};

async fn conversation(
    model: &Arc<dyn Llm>,
    instruction: &str,
    store: &Store,
    rules: RunConfig,
) -> Session {
    let clock =
        FunctionTool::new("clock", "Tells the time.", |_ctx, _args| async { Ok(json!("noon")) });
    let agent = LlmAgentBuilder::new("assistant")
        .model(model.clone())
        .instruction(instruction)
        .tool(Arc::new(clock));
    let agent = Arc::new(agent.build().unwrap());
    let orchestrator = Orchestrator::new("app", agent, store.clone(), rules).unwrap();
    orchestrator.session("ana", "1").await.unwrap()
}

async fn reply(session: &Session, text: &str) -> String {
    session.send(text).unwrap().finish().await.unwrap().reply.unwrap()
}

#[tokio::test]
async fn new_instructions_cost_the_earlier_thoughts_and_not_the_conversation() {
    let (model, claude) = Claude::new(["one", "two", "three", "four"].map(|text| vec![says(text)]));
    let store = Store::in_memory();
    let session = conversation(&model, "Be brief.", &store, RunConfig::default()).await;
    assert_eq!(reply(&session, "1").await, "one");
    assert_eq!(reply(&session, "2").await, "two");
    assert_eq!(claude.refused(), 0);

    let session = conversation(&model, "Be kind.", &store, RunConfig::default()).await;
    assert_eq!(reply(&session, "3").await, "three");
    assert_eq!(reply(&session, "4").await, "four");
    assert_eq!(claude.refused(), 1, "only the first time");
}

/// Four turns, of which the third begins with a summary of what was said.
fn turns() -> [Vec<Value>; 6] {
    [
        vec![says(&"word ".repeat(1_200))],
        vec![calls("clock", json!({}))],
        vec![says("It is noon.")],
        vec![says("<summary>They talked.</summary>")],
        vec![says("three")],
        vec![says("four")],
    ]
}

#[tokio::test]
async fn a_summary_takes_the_place_of_the_earlier_thoughts() {
    let (model, claude) = Claude::new(turns());
    let limit = IntraCompactionConfig::at_tokens(2_000);
    let rules = RunConfig::builder().intra_compaction(limit).build();
    let session = conversation(&model, "Be brief.", &Store::in_memory(), rules).await;
    reply(&session, "1").await;
    assert_eq!(reply(&session, "2").await, "It is noon.");
    assert_eq!(reply(&session, &"3".repeat(2_000)).await, "three");
    assert_eq!(reply(&session, "4").await, "four");
    assert_eq!(claude.refused(), 0);
}

#[tokio::test]
async fn an_answer_kept_beside_a_summary_costs_its_thoughts_and_not_the_conversation() {
    let (model, claude) = Claude::with_room(4_000, turns());
    let session =
        conversation(&model, "Be brief.", &Store::in_memory(), RunConfig::default()).await;
    reply(&session, "1").await;
    assert_eq!(reply(&session, "2").await, "It is noon.");
    // This message is one too many, so the model sums up what was said before its last answer.
    assert_eq!(reply(&session, &"3".repeat(10_000)).await, "three");
    assert_eq!(claude.refused(), 2, "the long conversation and the thoughts of the last answer");
    assert_eq!(reply(&session, "4").await, "four");
    assert_eq!(claude.refused(), 2, "only the first time");
}

#[tokio::test]
async fn an_agent_in_a_loop_keeps_its_thoughts() {
    let (model, claude) = Claude::new(["one", "two", "three", "four"].map(|text| vec![says(text)]));
    let writer = LlmAgentBuilder::new("writer").model(model).build().unwrap();
    let agent = Arc::new(LoopAgent::new("rounds", vec![Arc::new(writer)]).with_max_iterations(4));
    let orchestrator =
        Orchestrator::new("app", agent, Store::in_memory(), RunConfig::default()).unwrap();
    let session = orchestrator.session("ana", "1").await.unwrap();
    assert_eq!(reply(&session, "write").await, "four");
    assert_eq!(claude.refused(), 0);
}

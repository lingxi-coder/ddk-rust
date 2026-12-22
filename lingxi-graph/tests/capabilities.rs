//! MCP servers, skills, tools, the sandbox, hooks and approvals, for the orchestrator and for an
//! agent inside a graph alike.
#![cfg(any(target_os = "macos", target_os = "linux"))]

#[path = "common/claude.rs"]
mod claude;
mod common;

use std::sync::Arc;

use claude::{Claude, calls, says};
use lingxi_graph::agent::{AgentNode, GraphTool, LlmAgentBuilder};
use lingxi_graph::core::{
    DeclarativePolicy, Event, Part, RunConfig, ToolApproval, ToolExecutionStrategy,
};
use lingxi_graph::data_graph::{DataGraph, END, START};
use lingxi_graph::sandbox::{Sandbox, ShellTool};
use lingxi_graph::tool::FunctionTool;
use lingxi_graph::{Orchestrator, Store};
use serde_json::{Value, json};

/// What each call of `tool` returned to `agent`.
fn returned(events: &[Event], agent: &str, tool: &str) -> Vec<Value> {
    events
        .iter()
        .filter(|event| event.author == agent)
        .filter_map(Event::content)
        .flat_map(|content| &content.parts)
        .filter_map(|part| match part {
            Part::FunctionResponse { function_response, .. } if function_response.name == tool => {
                Some(function_response.response.clone())
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn the_orchestrator_and_a_graphs_agent_have_the_same_means_and_rules() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let workspace = root.join("workspace");
    common::write(
        &workspace.join(".claude/skills/refunds/SKILL.md"),
        "---\nname: refunds\ndescription: How refunds work.\nallowed-tools: Bash, Read\n---\n\
         Look the order up first.\n",
    );

    let sandbox = Sandbox::start(Sandbox::workspace_policy(&workspace)).await.unwrap();
    let shell = Arc::new(ShellTool::new(Arc::new(sandbox), &workspace));
    let skills = lingxi_graph::skills(&workspace).unwrap();
    let orders = common::orders("1001").await;
    let clock = Arc::new(FunctionTool::new("clock", "Tells the time.", |_ctx, _args| async {
        Ok(json!("noon"))
    }));
    let outside = root.join("outside.txt");
    // Both use every means they have, then write a file they may and one they may not.
    let equipped = |name: &str, then: Vec<Value>| {
        let command = format!("echo {name} > {name}.txt; echo {name} > {}", outside.display());
        let mut script = vec![
            vec![calls("load_skill", json!({ "skill_name": "refunds" }))],
            // The clock is the faster one.
            vec![calls("find_order", json!({ "order": "42" })), calls("clock", json!({}))],
            vec![calls("shell", json!({ "command": command }))],
        ];
        script.extend(then.into_iter().map(|block| vec![block]));
        let (model, claude) = Claude::new(script);
        let agent = LlmAgentBuilder::new(name)
            .model(model)
            .tool_execution_strategy(ToolExecutionStrategy::Parallel)
            .toolset(skills.clone())
            .toolset(orders.clone())
            .tool(clock.clone())
            .tool(shell.clone());
        (agent, claude)
    };

    let store = Store::open(root.join("conversations.db")).await.unwrap();
    let (clerk, clerks_model) = equipped("clerk", vec![says("refunded")]);
    let refund = DataGraph::builder("refund")
        .description("Refunds an order.")
        .channels(&["order", "result"])
        .node(AgentNode::new("clerk", Arc::new(clerk.build().unwrap()), "order", "result"))
        .edge(START, "clerk")
        .edge("clerk", END)
        .checkpointer_arc(store.checkpointer())
        .build()
        .unwrap();
    let order = json!({ "type": "object", "properties": { "order": { "type": "string" } } });
    let refund = GraphTool::new(refund, order).unwrap().with_output(["result"]).unwrap();
    let refunds = calls("refund", json!({ "order": "42" }));
    let (assistant, assistants_model) =
        equipped("assistant", vec![refunds, says("Order 42 is refunded."), says("Bye.")]);
    let assistant = assistant.tool(Arc::new(refund)).build().unwrap();

    let log = Arc::new(common::Log::default());
    let policy =
        DeclarativePolicy::builder().require_approval("shell", "runs a command").allow("*").build();
    let rules =
        RunConfig::builder().invocation_hook(log.clone()).tool_policy(Arc::new(policy)).build();
    let orchestrator = Orchestrator::new("shop", Arc::new(assistant), store, rules).unwrap();
    let session = orchestrator.session("ana", "1").await.unwrap();

    let mut outcome = session.send("refund order 42").unwrap().finish().await.unwrap();
    for name in ["assistant", "clerk"] {
        assert_eq!(outcome.waiting.len(), 1, "{name} asks before it runs a command");
        let call = &outcome.waiting[0];
        assert_eq!(call.request.tool_name, "shell");
        let agent = call.request.acting.as_ref().unwrap().agent.id.as_str();
        assert!(agent.ends_with(name), "{agent}");
        assert!(!workspace.join(format!("{name}.txt")).exists(), "not before it is approved");
        let approve = [(call.fingerprint.clone(), ToolApproval::approve())];
        outcome = session.decide(approve).await.unwrap().finish().await.unwrap();
        let written = std::fs::read_to_string(workspace.join(format!("{name}.txt"))).unwrap();
        assert_eq!(written.trim(), name);
        assert!(!outside.exists(), "the sandbox keeps {name} inside the workspace");
    }
    assert_eq!(outcome.reply.as_deref(), Some("Order 42 is refunded."));
    let outcome = session.send("thanks").unwrap().finish().await.unwrap();
    assert_eq!(outcome.reply.as_deref(), Some("Bye."));

    let events = session.events().await.unwrap();
    for name in ["assistant", "clerk"] {
        let skill = returned(&events, name, "load_skill");
        assert!(skill[0].to_string().contains("Look the order up first."), "{skill:?}");
        let order = returned(&events, name, "find_order");
        assert!(order[0].to_string().contains("a red kettle"), "{order:?}");
        assert_eq!(returned(&events, name, "clock"), [json!("noon")]);
        let command = returned(&events, name, "shell").pop().unwrap();
        assert_eq!(command["exit_code"], json!(1), "{command}");
        let logged = log.of(name);
        for tool in ["load_skill", "find_order", "clock", "shell"] {
            assert!(logged.iter().any(|call| call == tool), "{logged:?}");
        }
    }
    let refund = returned(&events, "assistant", "refund").pop().unwrap();
    assert_eq!(refund, json!({ "result": "refunded" }));
    // Nothing of a conversation changed after the model had thought about it.
    assert_eq!((assistants_model.refused(), clerks_model.refused()), (0, 0));
    orchestrator.shutdown().await;
}

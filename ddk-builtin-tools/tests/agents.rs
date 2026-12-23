//! Several agents with the same tools, and agents that go on in another process.

mod common;

use std::sync::Arc;

use data_graph::state::StateSchema;
use data_graph::{DataGraph, END, ExecutionConfig, NodeOutput, START, State};
use ddk_agent::{AgentNode, LlmAgent, LlmAgentBuilder};
use ddk_builtin_tools::{BuiltinTools, PermissionMode};
use ddk_core::{LlmRequest, RunConfig, ToolConfirmationDecision, ToolExecutionStrategy};
use ddk_model::{ScriptedLlm, ScriptedResponse};
use ddk_tool::{AgentTool, AgentToolStateMergePolicy};
use serde_json::json;

use common::{Desk, answers, coder, decided, held, results, run, runner, sessions, shell};

/// An agent whose model follows `script`, and which can call a coder with `tools`. The coder may
/// not leave anything in the session but a report.
fn lead(
    tools: &BuiltinTools,
    calls: ToolExecutionStrategy,
    script: Vec<ScriptedResponse>,
) -> (LlmAgent, Arc<ScriptedLlm>) {
    let model = Arc::new(ScriptedLlm::new("scripted", script));
    let coder = AgentTool::new(Arc::new(coder(tools)))
        .output_state_keys(["report"])
        .state_merge_policy(AgentToolStateMergePolicy::RejectConflicts);
    let lead = LlmAgentBuilder::new("lead")
        .model(model.clone())
        .tool(Arc::new(coder))
        .tool_execution_strategy(calls);
    (lead.build().unwrap(), model)
}

#[tokio::test]
async fn an_agent_that_is_called_twice_has_two_shells() {
    let desk = Desk::new();
    desk.write("a/x", "");
    desk.write("b/x", "");
    let tools = desk.tools().permission_mode(PermissionMode::BypassPermissions).build().unwrap();
    let ask = |commands: String| ("coder", json!({ "request": commands }));
    let calls = [
        ask(shell(["cd a", "touch ready; while [ ! -e ../b/ready ]; do sleep 0.05; done", "pwd"])),
        ask(shell(["cd b", "touch ready; while [ ! -e ../a/ready ]; do sleep 0.05; done", "pwd"])),
    ];
    let again = ScriptedResponse::function_calls([ask(shell(["pwd"]))]);
    let script = vec![ScriptedResponse::function_calls(calls), again, ScriptedResponse::text("ok")];
    let (lead, model) = lead(&tools, ToolExecutionStrategy::Parallel, script);
    run(&runner(lead, sessions().await), "go", RunConfig::default()).await;
    let answers = answers(&model.last_request().unwrap());
    let folders: Vec<_> = answers.iter().map(|said| results(said).pop().unwrap()).collect();
    assert_eq!(folders, [desk.path("a"), desk.path("b"), desk.root.display().to_string()]);
}

#[tokio::test]
async fn what_ends_in_the_background_of_a_call_is_told_to_the_caller() {
    let desk = Desk::new();
    let tools = desk.tools().permission_mode(PermissionMode::BypassPermissions).build().unwrap();
    let build = json!({"command": "sleep 0.3; echo built", "run_in_background": true});
    let calls = [
        ("coder", json!({"request": format!("Bash {build}")})),
        ("Bash", json!({"command": "sleep 1"})),
    ];
    let calls = calls.map(|(name, args)| ScriptedResponse::function_call(name, args));
    let script: Vec<_> = calls.into_iter().chain([ScriptedResponse::text("ok")]).collect();
    let model = Arc::new(ScriptedLlm::new("scripted", script));
    let lead = LlmAgentBuilder::new("lead")
        .model(model.clone())
        .tool(Arc::new(AgentTool::new(Arc::new(coder(&tools)))))
        .toolset(Arc::new(tools.clone()));
    run(&runner(lead.build().unwrap(), sessions().await), "go", RunConfig::default()).await;
    let texts = |request: &LlmRequest| {
        let parts = request.contents.iter().flat_map(|content| &content.parts);
        parts.filter_map(|part| part.text().map(str::to_owned)).collect::<Vec<_>>().join("\n")
    };
    let read: Vec<_> = model.requests().iter().map(texts).collect();
    assert!(!read[1].contains("<task-notification>"), "{}", read[1]);
    assert_eq!(read[2].matches("<task-notification>").count(), 1, "{}", read[2]);
    assert!(read[2].contains("completed"), "{}", read[2]);
}

/// Has a coder go to a folder and make a file there, which a person has to allow. With `again`
/// the process is started anew before they do.
async fn allowed_later(called: bool, again: bool) {
    let desk = Desk::new();
    let notes = desk.write("a/notes.txt", "one\n");
    let tools = || desk.tools().build().unwrap();
    let edit = json!({"file_path": notes, "old_string": "one", "new_string": "two"});
    // What was read in part is not known from the history.
    let read = match again {
        true => json!({ "file_path": notes }),
        false => json!({ "file_path": notes, "limit": 1 }),
    };
    let work = format!("{}\nRead {read}\nEdit {edit}\n{}", shell(["cd a"]), shell(["touch made"]));
    let sessions = sessions().await;

    let mut tools_now = tools();
    let mut waiting = None;
    let mut asked = Vec::new();
    // The edit waits, then the command, and then all is done.
    for step in 0..3 {
        if again {
            tools_now = tools();
        }
        let config = match &waiting {
            Some(held) => decided(held, ToolConfirmationDecision::Approve),
            None => RunConfig::default(),
        };
        let message = if step == 0 { work.as_str() } else { "" };
        let events = if called {
            // While the first one waits, another one is done.
            let ask = |work: &str| ("coder", json!({ "request": work }));
            let calls = ScriptedResponse::function_calls([ask(&work), ask(&shell(["pwd"]))]);
            let first = if step == 0 { vec![calls] } else { vec![] };
            let script = first.into_iter().chain([ScriptedResponse::text("ok")]).collect();
            let (lead, _) = lead(&tools_now, ToolExecutionStrategy::Sequential, script);
            run(&runner(lead, sessions.clone()), if step == 0 { "go" } else { "" }, config).await
        } else {
            run(&runner(coder(&tools_now), sessions.clone()), message, config).await
        };
        if step < 2 {
            let held = held(&events);
            asked.push(held.tool_name.clone());
            waiting = Some(held);
        }
    }
    assert_eq!(asked, ["Edit", "Bash"], "called: {called}, again: {again}");
    assert_eq!(desk.read("a/notes.txt"), "two\n", "called: {called}, again: {again}");
    assert!(desk.root.join("a/made").exists(), "called: {called}, again: {again}");
}

#[tokio::test]
async fn a_call_that_is_allowed_later_runs_where_its_agent_is() {
    allowed_later(false, false).await;
    allowed_later(true, false).await;
}

#[tokio::test]
async fn a_call_that_is_allowed_in_another_process_runs_where_its_agent_was() {
    allowed_later(false, true).await;
    allowed_later(true, true).await;
}

#[tokio::test]
async fn a_file_that_changed_in_between_has_to_be_read_again() {
    let desk = Desk::new();
    let notes = desk.write("notes.txt", "one\n");
    let tools = || desk.tools().permission_mode(PermissionMode::AcceptEdits).build().unwrap();
    let sessions = sessions().await;
    let read = format!("Read {}", json!({ "file_path": notes }));
    run(&runner(coder(&tools()), sessions.clone()), &read, RunConfig::default()).await;
    desk.write("notes.txt", "one more\n");
    let edit = json!({"file_path": notes, "old_string": "one", "new_string": "two"});
    let edit = format!("Edit {edit}");
    let events = run(&runner(coder(&tools()), sessions), &edit, RunConfig::default()).await;
    assert_eq!(desk.read("notes.txt"), "one more\n");
    let said = events.last().unwrap().content().unwrap().parts[0].text().unwrap();
    assert!(said.contains("File has been modified since read"), "{said}");
}

#[tokio::test]
async fn a_folder_that_is_not_allowed_any_more_is_left() {
    let (before, now) = (Desk::new(), Desk::new());
    before.write("a/x", "");
    let sessions = sessions().await;
    let tools = before.tools().build().unwrap();
    run(&runner(coder(&tools), sessions.clone()), &shell(["cd a"]), RunConfig::default()).await;
    let tools = now.tools().build().unwrap();
    let events = run(&runner(coder(&tools), sessions), &shell(["pwd"]), RunConfig::default()).await;
    let said = events.last().unwrap().content().unwrap().parts[0].text().unwrap();
    assert_eq!(results(&json!(said)), [now.root.display().to_string()]);
}

#[tokio::test]
async fn a_shell_goes_with_the_conversation_of_a_node() {
    let desk = Desk::new();
    desk.write("a/x", "");
    let tools = desk.tools().build().unwrap();
    let agent = || Arc::new(coder(&tools));
    let channels = StateSchema::builder().channel("task").channel("done").list_channel("messages");
    let graph = DataGraph::builder("work")
        .state_schema(channels.build())
        .node(AgentNode::chat("talk", agent(), "messages"))
        .node(AgentNode::new("work", agent(), "task", "done"))
        .node_fn("ask", |_| async {
            let next = shell(["pwd"]);
            let ask = NodeOutput::new().with_update("messages", json!([next]));
            Ok(ask.with_update("task", json!(next)))
        })
        .node(AgentNode::chat("talk more", agent(), "messages"))
        .node(AgentNode::new("work anew", agent(), "task", "done"))
        .edge(START, "talk")
        .edge("talk", "work")
        .edge("work", "ask")
        .edge("ask", "talk more")
        .edge("talk more", "work anew")
        .edge("work anew", END)
        .build()
        .unwrap();
    let mut input = State::new();
    input.insert("messages".into(), json!([shell(["cd a"])]));
    input.insert("task".into(), json!(shell(["cd a"])));
    let state = graph.invoke(input, ExecutionConfig::new("t1")).await.unwrap();
    // The one goes on with its conversation, and the other begins anew.
    let talk = state["messages"].as_array().unwrap().last().unwrap();
    assert_eq!(results(&talk["parts"][0]["text"]), [desk.path("a")]);
    assert_eq!(results(&state["done"]), [desk.root.display().to_string()]);
}

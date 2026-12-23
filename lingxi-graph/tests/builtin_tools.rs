//! LingXi's file and shell tools in the hands of an orchestrator and of an agent in its graph.
#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};
use std::time::Duration;

use lingxi_graph::agent::{AgentNode, GraphTool, LlmAgentBuilder};
use lingxi_graph::builtin_tools::BuiltinTools;
use lingxi_graph::core::{Event, Part, RunConfig, ToolApproval};
use lingxi_graph::data_graph::{DataGraph, END, START};
use lingxi_graph::model::{ScriptedLlm, ScriptedResponse};
use lingxi_graph::{Orchestrator, Session, Store};
use serde_json::{Value, json};
use tempfile::TempDir;

/// An empty folder to work in, and one for what the tools store.
fn folder() -> (TempDir, PathBuf) {
    static ONCE: Once = Once::new();
    let own = Path::new(env!("CARGO_TARGET_TMPDIR"));
    // SAFETY: every test begins here, so nothing else reads the environment yet.
    ONCE.call_once(|| unsafe {
        std::env::set_var("DDK_CONFIG_DIR", own.join("config"));
        std::env::set_var("LINGXI_TMPDIR", own);
    });
    let folder = tempfile::tempdir_in(own).unwrap();
    let root = folder.path().canonicalize().unwrap();
    (folder, root)
}

fn says(text: &str) -> ScriptedResponse {
    ScriptedResponse::text(text)
}

fn calls(tool: &str, args: Value) -> ScriptedResponse {
    ScriptedResponse::function_call(tool, args)
}

fn agent(
    name: &str,
    tools: &BuiltinTools,
    script: impl IntoIterator<Item = ScriptedResponse>,
) -> (LlmAgentBuilder, Arc<ScriptedLlm>) {
    let model = Arc::new(ScriptedLlm::new("scripted", script));
    let agent = LlmAgentBuilder::new(name).model(model.clone()).toolset(Arc::new(tools.clone()));
    (agent, model)
}

async fn session(assistant: LlmAgentBuilder, store: &Store) -> (Orchestrator, Session) {
    let assistant = Arc::new(assistant.build().unwrap());
    let orchestrator =
        Orchestrator::new("app", assistant, store.clone(), RunConfig::default()).unwrap();
    let session = orchestrator.session("ana", "1").await.unwrap();
    (orchestrator, session)
}

async fn reply(session: &Session, text: &str) -> Option<String> {
    let outcome = session.send(text).unwrap().finish().await.unwrap();
    // A session tells its events apart by the millisecond.
    tokio::time::sleep(Duration::from_millis(5)).await;
    outcome.reply
}

/// What the calls of `agent` returned, as texts.
fn returned(events: &[Event], agent: &str) -> Vec<String> {
    let events = events.iter().filter(|event| event.author == agent);
    let parts = events.filter_map(Event::content).flat_map(|content| &content.parts);
    parts
        .filter_map(|part| match part {
            Part::FunctionResponse { function_response, .. } => {
                let response = &function_response.response;
                Some(response.as_str().map_or_else(|| response.to_string(), str::to_owned))
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn an_orchestrator_and_an_agent_of_its_graph_work_in_folders_of_their_own() {
    let (_folder, root) = folder();
    std::fs::create_dir(root.join("letters")).unwrap();
    let tools = BuiltinTools::builder(&root).allow("Bash").build().unwrap();
    let letter = root.join("letter.txt");
    let writes = json!({ "file_path": letter, "content": "Dear Bo" });
    let (clerk, _) = agent(
        "clerk",
        &tools,
        [calls("Bash", json!({ "command": "pwd" })), calls("Write", writes), says("written")],
    );
    let store = Store::in_memory();
    let write = DataGraph::builder("write")
        .description("Writes a letter.")
        .channels(&["to", "said"])
        .node(AgentNode::new("clerk", Arc::new(clerk.build().unwrap()), "to", "said"))
        .edge(START, "clerk")
        .edge("clerk", END)
        .checkpointer_arc(store.checkpointer())
        .build()
        .unwrap();
    let to = json!({ "type": "object", "properties": { "to": { "type": "string" } } });
    let (assistant, _) = agent(
        "assistant",
        &tools,
        [
            calls("Bash", json!({ "command": "cd letters" })),
            calls("write", json!({ "to": "Bo" })),
            calls("Bash", json!({ "command": "pwd" })),
            says("It is written."),
        ],
    );
    let assistant = assistant.tool(Arc::new(GraphTool::new(write, to).unwrap()));
    let (orchestrator, session) = session(assistant, &store).await;

    let outcome = session.send("Write to Bo.").unwrap().finish().await.unwrap();
    // Nobody has allowed the clerk to write.
    let waiting = outcome.waiting;
    assert_eq!(waiting.iter().map(|call| &*call.request.tool_name).collect::<Vec<_>>(), ["Write"]);
    assert!(!letter.exists());
    let decisions = waiting.into_iter().map(|call| (call.fingerprint, ToolApproval::approve()));
    let outcome = session.decide(decisions).await.unwrap().finish().await.unwrap();
    assert_eq!((outcome.waiting.len(), outcome.reply.as_deref()), (0, Some("It is written.")));
    assert_eq!(std::fs::read_to_string(&letter).unwrap(), "Dear Bo");

    let events = session.events().await.unwrap();
    let (clerks, assistants) = (returned(&events, "clerk"), returned(&events, "assistant"));
    assert_eq!(clerks[0], root.to_str().unwrap());
    let place = assistants.last().unwrap();
    assert_eq!(Path::new(place), root.join("letters"), "{assistants:?}");
    orchestrator.shutdown().await;
}

#[tokio::test]
async fn the_end_of_a_background_command_begins_a_turn() {
    let (_folder, root) = folder();
    let tools = BuiltinTools::builder(&root).allow("Bash").build().unwrap();
    let bakes = json!({ "command": "sleep 0.3; echo ready", "run_in_background": true });
    let (baker, model) = agent(
        "baker",
        &tools,
        [calls("Bash", bakes), says("It is in the oven."), says("The bread is ready.")],
    );
    let (orchestrator, session) = session(baker, &Store::in_memory()).await;
    assert_eq!(reply(&session, "Bake bread.").await.as_deref(), Some("It is in the oven."));

    let news = tools.next_news(session.identity());
    let news = tokio::time::timeout(Duration::from_secs(20), news).await.unwrap().join("\n");
    assert_eq!(reply(&session, &news).await.as_deref(), Some("The bread is ready."));
    let request = model.requests().pop().unwrap();
    let told = request.contents.last().unwrap().parts[0].text().unwrap();
    assert!(told.contains("<status>completed</status>"), "{told}");
    tools.close_session(session.identity()).await.unwrap();
    orchestrator.shutdown().await;
}

#[tokio::test]
async fn a_file_is_there_again_after_a_summary() {
    let (_folder, root) = folder();
    let recipe = root.join("recipe.md");
    std::fs::write(&recipe, "Two eggs, no more.\n").unwrap();
    let tools = BuiltinTools::builder(&root).build().unwrap();
    let (cook, model) = agent(
        "cook",
        &tools,
        [
            calls("Read", json!({ "file_path": recipe })),
            says("I have read it."),
            says("Yes."),
            says("<summary>They cook.</summary>"),
            says("Two."),
        ],
    );
    let (orchestrator, session) = session(cook, &Store::in_memory()).await;
    reply(&session, "Read the recipe.").await;
    reply(&session, "Are you hungry?").await;
    session.compact(None).unwrap().finish().await.unwrap();
    assert_eq!(reply(&session, "How many eggs?").await.as_deref(), Some("Two."));
    let request = model.requests().pop().unwrap();
    let request = serde_json::to_string(&request.contents).unwrap();
    assert!(request.contains("They cook."), "{request}");
    assert!(request.contains("Two eggs, no more."), "{request}");
    assert!(!request.contains("Read the recipe."), "{request}");
    orchestrator.shutdown().await;
}

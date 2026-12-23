//! What a toolset tells the model between its calls, calls that say themselves whether they may
//! overlap, and failures whose text is the result.

use async_trait::async_trait;
use ddk_agent::LlmAgentBuilder;
use ddk_core::history::{SYSTEM_NOTICE_AUTHOR, is_system_notice};
use ddk_core::tool_response::TOOL_ERROR_RESULT_CODE;
use ddk_core::{
    AdkError, Content, ErrorCategory, ErrorComponent, Event, InvocationContext, LlmRequest, Part,
    ReadonlyContext, Result, SessionId, Tool, ToolContext, ToolExecutionStrategy, ToolResultStatus,
    Toolset, UserId,
};
use ddk_model::{ScriptedLlm, ScriptedResponse};
use ddk_runner::Runner;
use ddk_session::{CreateRequest, GetRequest, InMemorySessionService, SessionService};
use ddk_tool::{FilteredToolset, MergedToolset, PrefixedToolset};
use futures::TryStreamExt;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A shell whose finished background commands are told before the next model call.
#[derive(Default)]
struct Shell {
    finished: Arc<Mutex<Vec<String>>>,
    running: Arc<AtomicUsize>,
    /// The most calls that ran at one time.
    peak: Arc<AtomicUsize>,
}

struct Run(Arc<Mutex<Vec<String>>>, Arc<AtomicUsize>, Arc<AtomicUsize>);

#[async_trait]
impl Tool for Run {
    fn name(&self) -> &str {
        "run"
    }

    fn description(&self) -> &str {
        "Runs a command"
    }

    fn may_overlap(&self, args: &Value) -> bool {
        args["command"] == "ls"
    }

    async fn execute(&self, _ctx: Arc<dyn ToolContext>, args: Value) -> Result<Value> {
        self.2.fetch_max(self.1.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(20)).await;
        self.1.fetch_sub(1, Ordering::SeqCst);
        match args["command"].as_str().unwrap() {
            "false" => Err(AdkError::new(
                ErrorComponent::Tool,
                ErrorCategory::Internal,
                TOOL_ERROR_RESULT_CODE,
                "Exit code 1\nno such file",
            )),
            "build" => {
                let told = "<system-reminder>\nThe build ended.\n</system-reminder>";
                self.0.lock().unwrap().extend([told.to_owned(), "The disk is full.".to_owned()]);
                Ok(json!("started"))
            }
            command => Ok(json!(command)),
        }
    }
}

#[async_trait]
impl Toolset for Shell {
    fn name(&self) -> &str {
        "shell"
    }

    async fn tools(&self, _ctx: Arc<dyn ReadonlyContext>) -> Result<Vec<Arc<dyn Tool>>> {
        Ok(vec![Arc::new(Run(self.finished.clone(), self.running.clone(), self.peak.clone()))])
    }

    async fn notices(&self, _ctx: &dyn InvocationContext) -> Result<Vec<String>> {
        Ok(std::mem::take(&mut self.finished.lock().unwrap()))
    }
}

/// A toolset whose notices cannot be read.
struct Broken;

#[async_trait]
impl Toolset for Broken {
    fn name(&self) -> &str {
        "broken"
    }

    async fn tools(&self, _ctx: Arc<dyn ReadonlyContext>) -> Result<Vec<Arc<dyn Tool>>> {
        Ok(Vec::new())
    }

    async fn notices(&self, _ctx: &dyn InvocationContext) -> Result<Vec<String>> {
        Err(AdkError::tool("no connection"))
    }
}

/// Runs an agent with `toolsets` until it answers. Returns what its model was asked and the
/// session's events.
async fn run(
    toolsets: impl IntoIterator<Item = Arc<dyn Toolset>>,
    replies: Vec<ScriptedResponse>,
) -> (Vec<LlmRequest>, Vec<Event>) {
    let model = Arc::new(ScriptedLlm::new("scripted", replies));
    let mut agent = LlmAgentBuilder::new("worker")
        .model(model.clone())
        .tool_execution_strategy(ToolExecutionStrategy::Auto);
    for toolset in toolsets {
        agent = agent.toolset(toolset);
    }
    let sessions = Arc::new(InMemorySessionService::new());
    let session = CreateRequest {
        app_name: "notices".into(),
        user_id: "user".into(),
        session_id: Some("session".into()),
        state: HashMap::new(),
    };
    sessions.create(session).await.unwrap();
    let runner = Runner::builder()
        .app_name("notices")
        .agent(Arc::new(agent.build().unwrap()))
        .session_service(sessions.clone() as Arc<dyn SessionService>)
        .build()
        .unwrap();
    let (user, session) = (UserId::new("user").unwrap(), SessionId::new("session").unwrap());
    let said = Content::new("user").with_text("go");
    let events = runner.run(user, session, said).await.unwrap();
    events.try_collect::<Vec<_>>().await.unwrap();
    let session = GetRequest {
        app_name: "notices".into(),
        user_id: "user".into(),
        session_id: "session".into(),
        num_recent_events: None,
        after: None,
    };
    let events = sessions.get(session).await.unwrap().events().all();
    (model.requests(), events)
}

fn runs(command: &str) -> ScriptedResponse {
    ScriptedResponse::function_call("run", json!({ "command": command }))
}

fn texts(request: &LlmRequest) -> Vec<&str> {
    request.contents.iter().flat_map(|content| &content.parts).filter_map(Part::text).collect()
}

#[tokio::test]
async fn a_toolset_tells_the_model_once_what_happened() {
    let shell = Arc::new(Shell::default());
    let (asked, events) = run(
        [Arc::new(Broken) as Arc<dyn Toolset>, shell],
        vec![runs("build"), runs("ls"), ScriptedResponse::text("done")],
    )
    .await;
    let told = [
        "<system-reminder>\nThe build ended.\n</system-reminder>",
        "[System notice] The disk is full.",
    ];
    assert_eq!(asked.len(), 3);
    assert_eq!(texts(&asked[0]), ["go"]);
    // After the results of the step, so that the calls keep their answers beside them.
    let contents = &asked[1].contents;
    assert_eq!(contents[contents.len() - 3].role, "function");
    assert_eq!(texts(&asked[1]), ["go", told[0], told[1]]);
    assert_eq!(texts(&asked[2]), ["go", told[0], told[1]]);
    let saved: Vec<_> = events
        .iter()
        .filter(|event| event.author == SYSTEM_NOTICE_AUTHOR)
        .map(|event| event.llm_response.content.as_ref().unwrap())
        .collect();
    assert_eq!(saved.iter().filter_map(|said| said.parts[0].text()).collect::<Vec<_>>(), told);
    assert!(saved.iter().all(|said| is_system_notice(said)));
}

#[tokio::test]
async fn a_toolset_inside_others_is_heard_too() {
    let shell = Arc::new(Shell::default());
    let inner = PrefixedToolset::new(shell.clone(), "my");
    let filtered = FilteredToolset::new(Arc::new(inner), Box::new(|_| true));
    let merged = MergedToolset::new("all", vec![Arc::new(Broken), Arc::new(filtered)]);
    let calls = |commands: [&str; 2]| {
        ScriptedResponse::function_calls(
            commands.map(|command| ("my_run", json!({ "command": command }))),
        )
    };
    let (asked, _) = run(
        [Arc::new(merged) as Arc<dyn Toolset>],
        vec![calls(["ls", "ls"]), calls(["ls", "build"]), ScriptedResponse::text("done")],
    )
    .await;
    assert_eq!(shell.peak.load(Ordering::SeqCst), 2);
    assert_eq!(texts(&asked[1]), ["go"]);
    assert_eq!(texts(&asked[2]).len(), 3);
}

#[tokio::test]
async fn a_call_overlaps_others_only_when_it_says_so() {
    for (commands, most) in [(["ls", "ls"], 2), (["ls", "rm"], 1), (["rm", "rm"], 1)] {
        let shell = Arc::new(Shell::default());
        let calls = commands.map(|command| ("run", json!({ "command": command })));
        let replies = vec![ScriptedResponse::function_calls(calls), ScriptedResponse::text("done")];
        run([shell.clone() as Arc<dyn Toolset>], replies).await;
        assert_eq!(shell.peak.load(Ordering::SeqCst), most, "{commands:?}");
    }
}

#[tokio::test]
async fn the_text_of_a_failure_is_the_result() {
    let shell = Arc::new(Shell::default()) as Arc<dyn Toolset>;
    let (asked, _) = run([shell], vec![runs("false"), ScriptedResponse::text("done")]).await;
    let answer = asked[1].contents.last().unwrap().parts.first().unwrap();
    let Part::FunctionResponse { function_response, .. } = answer else {
        panic!("expected a result, got {answer:?}");
    };
    assert_eq!(function_response.response, json!("Exit code 1\nno such file"));
    assert_eq!(answer.tool_result_status(), Some(ToolResultStatus::Failed));
}

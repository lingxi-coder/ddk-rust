//! What the tests of the tools share.
#![allow(dead_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};
use std::time::Duration;

use async_trait::async_trait;
use ddk_agent::{LlmAgent, LlmAgentBuilder};
use ddk_builtin_tools::{BuiltinTools, BuiltinToolsBuilder};
use ddk_core::intra_compaction::COMPACTION_REQUEST_KEY;
use ddk_core::{
    Agent, Content, Event, Llm, LlmRequest, LlmResponse, LlmResponseStream, Part, Result,
    RunConfig, SessionId, ToolConfirmationDecision, ToolConfirmationRequest, UserId,
};
use ddk_runner::Runner;
use ddk_session::{CreateRequest, InMemorySessionService, SessionService};
use futures::StreamExt;
use serde_json::{Value, json};
use tempfile::TempDir;

/// A PNG of one pixel.
pub const DOT: &[u8] = &[
    0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d, b'I', b'H', b'D', b'R', 0, 0, 0,
    1, 0, 0, 0, 1, 8, 6, 0, 0, 0, 0x1f, 0x15, 0xc4, 0x89, 0, 0, 0, 0x0d, b'I', b'D', b'A', b'T',
    0x78, 0x9c, 0x63, 0xf8, 0xcf, 0xc0, 0xf0, 0x1f, 0, 5, 0, 1, 0xff, 0x89, 0x99, 0x3d, 0x1d, 0, 0,
    0, 0, b'I', b'E', b'N', b'D', 0xae, 0x42, 0x60, 0x82,
];

/// Keeps what the tools store out of the person's own folders.
pub fn own_folders() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let own = Path::new(env!("CARGO_TARGET_TMPDIR"));
        // SAFETY: every test begins here, so nothing else reads the environment yet.
        unsafe {
            std::env::set_var("DDK_CONFIG_DIR", own.join("config"));
            std::env::set_var("LINGXI_TMPDIR", own);
        }
    });
}

pub struct Desk {
    dir: TempDir,
    pub root: PathBuf,
}

impl Desk {
    pub fn new() -> Self {
        own_folders();
        let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let root = dir.path().canonicalize().unwrap();
        Self { dir, root }
    }

    pub fn tools(&self) -> BuiltinToolsBuilder {
        BuiltinTools::builder(self.dir.path())
    }

    pub fn write(&self, name: &str, text: &str) -> String {
        let path = self.root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_owned()
    }

    pub fn path(&self, name: &str) -> String {
        self.root.join(name).to_str().unwrap().to_owned()
    }

    pub fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.root.join(name)).unwrap()
    }
}

/// Where the runs of a test keep their session `s1`.
pub async fn sessions() -> Arc<dyn SessionService> {
    let sessions = InMemorySessionService::new();
    let session = CreateRequest {
        app_name: "app".into(),
        user_id: "ana".into(),
        session_id: Some("s1".into()),
        state: HashMap::new(),
    };
    sessions.create(session).await.unwrap();
    Arc::new(sessions)
}

pub fn runner(agent: impl Agent + 'static, sessions: Arc<dyn SessionService>) -> Runner {
    let runner = Runner::builder().app_name("app").agent(Arc::new(agent));
    runner.session_service(sessions).build().unwrap()
}

/// Sends `message` in the session, and returns what happens until the agent is done.
pub async fn run(runner: &Runner, message: &str, config: RunConfig) -> Vec<Event> {
    run_within(Duration::from_secs(60), runner, message, config).await
}

/// The same for an agent that may take as long as `limit`.
pub async fn run_within(
    limit: Duration,
    runner: &Runner,
    message: &str,
    config: RunConfig,
) -> Vec<Event> {
    let (user, session) = (UserId::new("ana").unwrap(), SessionId::new("s1").unwrap());
    let content = Content::new("user").with_text(message);
    let events = runner.run_with_config(user, session, content, Some(config)).await.unwrap();
    let events = tokio::time::timeout(limit, events.collect::<Vec<_>>());
    events.await.unwrap().into_iter().map(Result::unwrap).collect()
}

pub fn answers(request: &LlmRequest) -> Vec<Value> {
    let parts = request.contents.iter().flat_map(|content| &content.parts);
    parts
        .filter_map(|part| match part {
            Part::FunctionResponse { function_response, .. } => {
                Some(function_response.response.clone())
            }
            _ => None,
        })
        .collect()
}

/// The text of `value`, which has to be one.
pub fn words(value: &Value) -> &str {
    value.as_str().unwrap_or_else(|| panic!("not a text: {value}"))
}

pub fn held(events: &[Event]) -> ToolConfirmationRequest {
    let mut held = events.iter().filter_map(|event| event.actions.tool_confirmation.clone());
    held.next().expect("a call waits for a person")
}

pub fn decided(held: &ToolConfirmationRequest, decision: ToolConfirmationDecision) -> RunConfig {
    let mut config = RunConfig::default();
    let id = held.function_call_id.clone().unwrap();
    config.tool_confirmation_decisions.insert(id, decision);
    config
}

/// A model that does what it is told: each line of the message is a tool and its arguments. In
/// the end it says the results. Asked for a summary, it has little to say.
pub struct Obeys;

#[async_trait]
impl Llm for Obeys {
    fn name(&self) -> &str {
        "obeys"
    }

    async fn generate_content(
        &self,
        asked: LlmRequest,
        _stream: bool,
    ) -> Result<LlmResponseStream> {
        let config = asked.config.unwrap_or_default();
        if config.extensions.contains_key(COMPACTION_REQUEST_KEY) {
            let summary = Content::new("model").with_text("<summary>\nThey worked.\n</summary>");
            return Ok(says(summary));
        }
        // No model is so fast that a session cannot tell its answer from what was before it.
        tokio::time::sleep(Duration::from_millis(2)).await;
        // Other messages are the one of a run that brings only a decision, a summary, and what
        // the tools have to say.
        let lines = |content: &Content| match &content.parts[..] {
            [Part::Text { text }] if content.role == "user" => {
                text.lines().all(|line| line.ends_with('}')).then(|| text.clone())
            }
            _ => None,
        };
        let told = asked.contents.iter().rposition(|content| lines(content).is_some());
        let told = told.unwrap_or(asked.contents.len() - 1);
        let done = answers(&LlmRequest::new("obeys", asked.contents[told..].to_vec()));
        let lines = lines(&asked.contents[told]).unwrap_or_default();
        let part = match lines.lines().nth(done.len()) {
            Some(line) => {
                let (name, args) = line.split_once(' ').unwrap();
                Part::FunctionCall {
                    name: name.into(),
                    args: serde_json::from_str(args)
                        .unwrap_or_else(|_| panic!("not a call: {line:?} in {:?}", asked.contents)),
                    id: None,
                    thought_signature: None,
                }
            }
            None => Part::Text { text: json!(done).to_string() },
        };
        Ok(says(Content { role: "model".into(), parts: vec![part] }))
    }
}

fn says(content: Content) -> LlmResponseStream {
    let answer = LlmResponse { content: Some(content), turn_complete: true, ..Default::default() };
    Box::pin(futures::stream::iter([Ok(answer)]))
}

/// The message that has [`Obeys`] run `commands`.
pub fn shell<const N: usize>(commands: [&str; N]) -> String {
    let lines = commands.map(|command| format!("Bash {}", json!({ "command": command })));
    lines.join("\n")
}

pub fn coder(tools: &BuiltinTools) -> LlmAgent {
    let coder = LlmAgentBuilder::new("coder").model(Arc::new(Obeys));
    coder.toolset(Arc::new(tools.clone())).build().unwrap()
}

/// What the coder says in the end, for each call it made.
pub fn results(said: &Value) -> Vec<Value> {
    let said = said.get("response").unwrap_or(said);
    serde_json::from_str(words(said)).unwrap_or_else(|_| panic!("not results: {said}"))
}

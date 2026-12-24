//! The tools in the hands of an agent whose model follows a script.

mod common;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ddk_agent::LlmAgentBuilder;
use ddk_builtin_tools::{
    BuiltinTools, BuiltinToolsBuilder, PermissionMode, WebPage, WebSearch, WebSearchAnswer,
    WebSearchFinding, WebSearchQuery,
};
use ddk_core::egress::ToolEgress;
use ddk_core::{
    AdkIdentity, Content, Event, LlmRequest, Part, RunConfig, SessionId, Tool, ToolCallbackContext,
    ToolConfirmationDecision, ToolResultStatus, Toolset, UserId,
};
use ddk_model::{ScriptedLlm, ScriptedResponse};
use ddk_runner::Runner;
use futures::StreamExt;
use serde_json::{Value, json};

use common::{DOT, Desk, answers, decided, held, run, runner, sessions, words};

struct Work {
    model: Arc<ScriptedLlm>,
    runner: Runner,
}

fn text(text: &str) -> ScriptedResponse {
    ScriptedResponse::text(text)
}

fn call(tool: &str, args: Value) -> ScriptedResponse {
    ScriptedResponse::function_call(tool, args)
}

impl Work {
    async fn new(tools: &BuiltinTools, script: Vec<ScriptedResponse>) -> Self {
        let model = Arc::new(ScriptedLlm::new("scripted", script));
        let agent = LlmAgentBuilder::new("coder")
            .model(model.clone())
            .toolset(Arc::new(tools.clone()))
            .build()
            .unwrap();
        Self { model, runner: runner(agent, sessions().await) }
    }

    async fn run(&self, message: &str) -> Vec<Event> {
        self.run_with(message, RunConfig::default()).await
    }

    async fn run_with(&self, message: &str, config: RunConfig) -> Vec<Event> {
        run(&self.runner, message, config).await
    }

    /// The answers to the calls that the model has read last, in their order.
    fn answers(&self) -> Vec<Value> {
        answers(&self.model.last_request().unwrap())
    }
}

/// Everything the model has read last, one text after the other.
fn read_by_model(request: &LlmRequest) -> String {
    let parts = request.contents.iter().flat_map(|content| &content.parts);
    parts.filter_map(|part| part.text()).collect::<Vec<_>>().join("\n")
}

fn who() -> AdkIdentity {
    AdkIdentity::new("app".try_into().unwrap(), "ana".try_into().unwrap(), "s1".try_into().unwrap())
}

#[tokio::test]
async fn files_are_written_read_edited_and_searched() {
    let desk = Desk::new();
    let tools = desk.tools().permission_mode(PermissionMode::AcceptEdits).build().unwrap();
    let notes = desk.path("notes.txt");
    let old = desk.write("old.txt", "alpha\nbeta\n");
    let work = Work::new(
        &tools,
        vec![
            call("Write", json!({"file_path": notes, "content": "one\ntwo\n"})),
            call("Edit", json!({"file_path": old, "old_string": "beta", "new_string": "gamma"})),
            call("Read", json!({"file_path": old})),
            call("Edit", json!({"file_path": old, "old_string": "beta", "new_string": "gamma"})),
            call("Glob", json!({"pattern": "*.txt"})),
            call("Grep", json!({"pattern": "two", "output_mode": "content"})),
            text("done"),
        ],
    )
    .await;
    work.run("go").await;

    let answers = work.answers();
    assert_eq!(desk.read("notes.txt"), "one\ntwo\n");
    assert_eq!(desk.read("old.txt"), "alpha\ngamma\n");
    assert!(words(&answers[0]).starts_with("File created successfully at:"), "{}", answers[0]);
    // A file has to be read before it is changed.
    assert_eq!(
        words(&answers[1]),
        "File has not been read yet. Read it first before writing to it.",
    );
    assert!(words(&answers[2]).starts_with("1\talpha\n2\tbeta"), "{}", answers[2]);
    assert!(words(&answers[3]).contains("has been updated"), "{}", answers[3]);
    assert!(words(&answers[4]).contains("notes.txt"), "{}", answers[4]);
    assert_eq!(words(&answers[5]), "notes.txt:2:two");
}

#[tokio::test]
async fn the_agent_knows_where_it_is() {
    let (desk, more) = (Desk::new(), Desk::new());
    let tools = desk.tools().add_dir(&more.root).build().unwrap();
    let work = Work::new(&tools, vec![text("hi"), text("hi again")]).await;
    work.run("hello").await;
    work.run("hello again").await;
    for request in work.model.requests() {
        let told: Vec<_> =
            request.contents.iter().take_while(|content| content.role == "system").collect();
        let [told] = told[..] else { panic!("{:?}", request.contents) };
        let told = told.parts[0].text().unwrap();
        let root = format!("\n - Primary working directory: {}\n", desk.root.display());
        assert!(told.starts_with("# Environment\n") && told.contains(&root), "{told}");
        assert!(told.contains(&format!("\n  - {}\n", more.root.display())), "{told}");
    }
}

#[tokio::test]
async fn a_shell_stays_in_the_folder_it_went_to() {
    let desk = Desk::new();
    desk.write("inner/a.txt", "");
    let tools = desk.tools().build().unwrap();
    let work = Work::new(
        &tools,
        vec![
            call("Bash", json!({"command": "cd inner && ls"})),
            call("Bash", json!({"command": "pwd"})),
            text("done"),
        ],
    )
    .await;
    work.run("go").await;
    let answers = work.answers();
    assert_eq!(words(&answers[0]), "a.txt");
    assert_eq!(words(&answers[1]), desk.path("inner"));
}

/// What a command may do is judged from the folder in which it starts.
#[tokio::test]
async fn powershell_goes_where_bash_went() {
    if !powershell_is_installed() {
        eprintln!("skipping: pwsh is not installed");
        return;
    }
    let desk = Desk::new();
    desk.write("inner/a.txt", "");
    let tools = desk
        .tools()
        .permission_mode(PermissionMode::AcceptEdits)
        .allow("PowerShell(Set-Location *)")
        .build()
        .unwrap();
    let work = Work::new(
        &tools,
        vec![
            call("Bash", json!({"command": "cd inner"})),
            call("PowerShell", json!({"command": "Set-Content ../made.txt 'text'"})),
            call("PowerShell", json!({"command": "Set-Location .."})),
            call("Bash", json!({"command": "pwd"})),
            text("done"),
        ],
    )
    .await;
    let events = work.run("go").await;
    assert!(events.iter().all(|event| event.actions.tool_confirmation.is_none()));
    assert_eq!(desk.read("made.txt"), "text\n");
    assert_eq!(words(&work.answers()[3]), desk.root.to_str().unwrap());
}

/// The tool adds to a command to learn where the shell went.
#[tokio::test]
async fn a_command_may_end_with_anything() {
    let confined = json!({"enabled": true, "failIfUnavailable": true});
    for settings in [json!({}), confined] {
        let desk = Desk::new();
        let Ok(tools) = desk.tools().allow("Bash").sandbox(settings).build() else {
            eprintln!("no sandbox here");
            return;
        };
        let commands = [
            "cat > made.txt <<'END'\nit's here\nEND",
            "cat made.txt # all of it",
            "echo one;",
            "mkdir inner; cd inner # and stay",
            "pwd\n",
        ];
        let script = commands.map(|command| call("Bash", json!({"command": command})));
        let script = script.into_iter().chain([text("done")]).collect();
        let work = Work::new(&tools, script).await;
        work.run("go").await;
        let answers = work.answers();
        assert_eq!(desk.read("made.txt"), "it's here\n", "{answers:?}");
        for (answer, output) in [(1, "it's here"), (2, "one"), (4, &desk.path("inner"))] {
            let first = words(&answers[answer]).lines().next();
            assert_eq!(first, Some(output), "{answers:?}");
        }
    }
}

#[tokio::test]
async fn a_failed_command_is_told_as_the_shell_says_it() {
    let desk = Desk::new();
    let tools = desk.tools().allow("Bash").build().unwrap();
    let work = Work::new(
        &tools,
        vec![
            call("Bash", json!({"command": "echo broken >&2; exit 3"})),
            call("Bash", json!({"command": "false"})),
            call("Bash", json!({"command": "grep needle missing.txt"})),
            call("Bash", json!({"command": "sleep 9", "timeout": 1000})),
            text("done"),
        ],
    )
    .await;
    let events = work.run("go").await;
    let missing = "Exit code 2\ngrep: missing.txt: No such file or directory";
    let stopped =
        "Command timed out after 1s\n<error>Command was aborted before completion</error>";
    assert_eq!(work.answers(), ["Exit code 3\nbroken", "Exit code 1", missing, stopped]);
    let parts = events.iter().filter_map(|event| event.content()).flat_map(|c| &c.parts);
    let status: Vec<_> = parts.filter_map(Part::tool_result_status).collect();
    assert_eq!(status, [ToolResultStatus::Failed; 4]);
}

fn powershell_is_installed() -> bool {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).any(|dir| dir.join("pwsh").is_file())
}

#[tokio::test]
async fn powershell_tells_the_exit_code_of_a_program() {
    if !powershell_is_installed() {
        eprintln!("skipping: pwsh is not installed");
        return;
    }
    let desk = Desk::new();
    let tools = desk.tools().allow("PowerShell").build().unwrap();
    let work = Work::new(
        &tools,
        vec![
            call("PowerShell", json!({"command": "'it''s'"})),
            call("PowerShell", json!({"command": "grep needle missing.txt"})),
            call("PowerShell", json!({"command": "Start-Sleep 99", "timeout": 1000})),
            text("done"),
        ],
    )
    .await;
    let events = work.run("go").await;
    let answers = work.answers();
    let data = |answer| serde_json::from_str::<Value>(words(answer)).unwrap();
    let codes: Vec<_> = answers.iter().map(|answer| data(answer)["exit_code"].clone()).collect();
    assert_eq!(codes, [0, 2, 143], "{answers:?}");
    let parts = events.iter().filter_map(|event| event.content()).flat_map(|c| &c.parts);
    let status: Vec<_> = parts.filter_map(Part::tool_result_status).collect();
    assert_eq!(status, [ToolResultStatus::Failed; 2]);
}

#[tokio::test]
async fn a_person_is_asked_before_a_command_changes_something() {
    let desk = Desk::new();
    let tools = desk.tools().build().unwrap();
    for (decision, runs) in
        [(ToolConfirmationDecision::Approve, true), (ToolConfirmationDecision::Deny, false)]
    {
        let work = Work::new(
            &tools,
            vec![call("Bash", json!({"command": "touch made.txt"})), text("wait"), text("done")],
        )
        .await;
        let held = held(&work.run("go").await);
        assert_eq!(
            (held.tool_name.as_str(), &held.args["command"]),
            ("Bash", &json!("touch made.txt"))
        );
        assert!(!desk.root.join("made.txt").exists());

        work.run_with("", decided(&held, decision)).await;
        let answers = work.answers();
        assert_eq!(desk.root.join("made.txt").exists(), runs, "{answers:?}");
        let expected = if runs {
            "(Bash completed with no output)"
        } else {
            "The user doesn't want to proceed with this tool use."
        };
        assert!(words(&answers[0]).starts_with(expected), "{answers:?}");
        let _ = std::fs::remove_file(desk.root.join("made.txt"));
    }
}

#[tokio::test]
async fn rules_decide_before_a_person_does() {
    let desk = Desk::new();
    let secret = desk.write("secrets/key.txt", "s3cret");
    let tools = desk
        .tools()
        .allow("Bash(touch *)")
        .deny("Read(./secrets/**)")
        .deny("Bash(touch forbidden*)")
        .build()
        .unwrap();
    let work = Work::new(
        &tools,
        vec![
            call("Bash", json!({"command": "touch made.txt"})),
            call("Bash", json!({"command": "touch forbidden.txt"})),
            call("Read", json!({"file_path": secret})),
            // The rule still holds when the shell is in the folder.
            call("Bash", json!({"command": "cd secrets"})),
            call("Bash", json!({"command": "cat key.txt"})),
            text("done"),
        ],
    )
    .await;
    let events = work.run("go").await;
    assert!(events.iter().all(|event| event.actions.tool_confirmation.is_none()));
    assert!(desk.root.join("made.txt").exists() && !desk.root.join("forbidden.txt").exists());
    let answers = work.answers();
    assert!(words(&answers[1]).contains("has been denied"), "{}", answers[1]);
    for answer in [&answers[2], &answers[4]] {
        assert!(!words(answer).contains("s3cret"), "{answer}");
        assert!(words(answer).contains("denied"), "{answer}");
    }
}

#[tokio::test]
async fn accepted_edits_copy_no_denied_file() {
    let desk = Desk::new();
    desk.write("secrets/key.txt", "s3cret");
    let tools = desk
        .tools()
        .permission_mode(PermissionMode::AcceptEdits)
        .deny("Read(./secrets/**)")
        .build()
        .unwrap();
    let work = Work::new(
        &tools,
        vec![
            call("Bash", json!({"command": "touch made.txt"})),
            call("Bash", json!({"command": "cp made.txt copy.txt"})),
            call("Bash", json!({"command": "cp secrets/key.txt key.txt"})),
            text("done"),
        ],
    )
    .await;
    let events = work.run("go").await;
    assert!(events.iter().all(|event| event.actions.tool_confirmation.is_none()));
    let answers = work.answers();
    assert!(desk.root.join("copy.txt").exists(), "{answers:?}");
    assert!(!desk.root.join("key.txt").exists(), "{answers:?}");
    assert!(words(&answers[2]).contains("denied"), "{}", answers[2]);
}

#[tokio::test]
async fn nobody_is_asked_when_the_mode_says_so() {
    let desk = Desk::new();
    for (mode, runs) in
        [(PermissionMode::DontAsk, false), (PermissionMode::BypassPermissions, true)]
    {
        let tools = desk.tools().permission_mode(mode).build().unwrap();
        let work = Work::new(
            &tools,
            vec![call("Bash", json!({"command": "touch made.txt"})), text("done")],
        )
        .await;
        let events = work.run("go").await;
        assert!(events.iter().all(|event| event.actions.tool_confirmation.is_none()));
        assert_eq!(desk.root.join("made.txt").exists(), runs, "{mode:?}");
    }
}

#[tokio::test]
async fn the_agent_hears_when_a_command_in_the_background_ends() {
    let desk = Desk::new();
    let tools = desk.tools().allow("Bash").build().unwrap();
    let work = Work::new(
        &tools,
        vec![
            call(
                "Bash",
                json!({"command": "sleep 0.3; echo built", "run_in_background": true,
                "description": "Build"}),
            ),
            call("Bash", json!({"command": "sleep 1"})),
            text("done"),
            text("nothing new"),
        ],
    )
    .await;
    work.run("go").await;
    let answers = work.answers();
    let started = words(&answers[0]);
    assert!(started.starts_with("Command running in background with ID: "), "{started}");
    // The model reads the news before it goes on, once.
    let read = read_by_model(&work.model.last_request().unwrap());
    assert_eq!(read.matches("<task-notification>").count(), 1, "{read}");
    assert!(read.contains("Build") && read.contains("completed"), "{read}");
    let file = read.split("<output-file>").nth(1).unwrap().split("</output-file>").next().unwrap();
    assert!(std::fs::read_to_string(file).unwrap().starts_with("built\n"));
    // It stays in the session.
    work.run("anything else?").await;
    let read = read_by_model(&work.model.last_request().unwrap());
    assert_eq!(read.matches("<task-notification>").count(), 1, "{read}");
}

#[tokio::test]
async fn the_application_hears_what_ends_between_runs() {
    let desk = Desk::new();
    let tools = desk.tools().allow("Bash").build().unwrap();
    let command = json!({"command": "sleep 0.5; echo built", "run_in_background": true});
    let work = Work::new(&tools, vec![call("Bash", command), text("started")]).await;
    work.run("go").await;
    let news = tokio::time::timeout(Duration::from_secs(20), tools.next_news(&who())).await;
    let news = news.unwrap();
    assert_eq!(news.len(), 1);
    assert!(ddk_core::history::is_system_notice(&Content::new("user").with_text(&news[0])));
    // Nothing is told twice.
    let again = tokio::time::timeout(Duration::from_millis(300), tools.next_news(&who())).await;
    assert!(again.is_err());
}

#[tokio::test]
async fn closing_a_session_stops_its_commands() {
    let desk = Desk::new();
    let tools = desk.tools().allow("Bash").build().unwrap();
    let command = "for i in $(seq 200); do echo $i >> ticks; sleep 0.1; done";
    let command = json!({"command": command, "run_in_background": true});
    let work = Work::new(&tools, vec![call("Bash", command), text("started")]).await;
    work.run("go").await;
    while !desk.root.join("ticks").exists() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tools.close_session(&who()).await.unwrap();
    let ticks = desk.read("ticks");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(desk.read("ticks"), ticks);
}

#[tokio::test]
async fn a_cancelled_run_moves_its_command_to_the_background() {
    let counts = "for i in $(seq 200); do echo $i >> ticks; sleep 0.1; done";
    let mut commands = vec![("Bash", counts.to_owned())];
    if powershell_is_installed() {
        commands.push(("PowerShell", format!("sh -c '{counts}'")));
    }
    for (tool, command) in commands {
        let desk = Desk::new();
        let tools = desk.tools().allow(tool).build().unwrap();
        let work = Work::new(&tools, vec![call(tool, json!({"command": command}))]).await;
        let stop = async {
            while !desk.root.join("ticks").exists() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(work.runner.interrupt("s1"));
        };
        let user = UserId::new("ana").unwrap();
        let session = SessionId::new("s1").unwrap();
        let events = work.runner.run(user, session, Content::new("user").with_text("go"));
        let run = async { events.await.unwrap().collect::<Vec<_>>().await };
        tokio::join!(run, stop);
        let goes_on = async || {
            let ticks = desk.read("ticks");
            tokio::time::sleep(Duration::from_millis(500)).await;
            desk.read("ticks") != ticks
        };
        assert!(goes_on().await, "{tool}");
        tools.close_session(&who()).await.unwrap();
        assert!(!goes_on().await, "{tool}");
        assert!(desk.read("ticks").lines().count() < 200, "{tool}");
    }
}

#[tokio::test]
async fn code_runs_in_an_interpreter() {
    let desk = Desk::new();
    let tools = desk.tools().tools(["REPL"]).permission_mode(PermissionMode::BypassPermissions);
    let code = json!({"language": "python", "code": "print(6 * 7)"});
    let work = Work::new(&tools.build().unwrap(), vec![call("REPL", code), text("done")]).await;
    work.run("go").await;
    assert!(words(&work.answers()[0]).contains("42"), "{:?}", work.answers());
}

#[tokio::test]
async fn a_long_output_goes_into_a_file() {
    let desk = Desk::new();
    let tools = desk.tools().allow("Bash").build().unwrap();
    let work =
        Work::new(&tools, vec![call("Bash", json!({"command": "seq 1 20000"})), text("done")])
            .await;
    work.run("go").await;
    let answers = work.answers();
    let answer = words(&answers[0]);
    assert!(answer.starts_with("<persisted-output>\nOutput too large"), "{answer}");
    assert!(answer.len() < 5_000, "{}", answer.len());
    let file = answer.lines().find_map(|line| line.split_once("saved to: ")).unwrap().1;
    assert!(std::fs::read_to_string(file).unwrap().ends_with("\n20000\n"));
}

#[tokio::test]
async fn a_picture_is_shown_to_the_model() {
    let desk = Desk::new();
    std::fs::write(desk.root.join("dot.png"), DOT).unwrap();
    let tools = desk.tools().allow("Bash").build().unwrap();
    let read = json!({"file_path": desk.path("dot.png")});
    let dot = STANDARD.encode(DOT);
    let plot = format!("printf 'data:image/png;base64,{dot}'; echo broken >&2; exit 3");
    let plot = json!({"command": plot});
    let work = Work::new(&tools, vec![call("Read", read), call("Bash", plot), text("done")]).await;
    work.run("go").await;
    let request = work.model.last_request().unwrap();
    let parts = request.contents.iter().flat_map(|content| &content.parts);
    let shown: Vec<_> = parts
        .filter_map(|part| match part {
            Part::FunctionResponse { function_response, .. } => Some(function_response),
            _ => None,
        })
        .collect();
    assert_eq!(shown.len(), 2);
    for answer in &shown {
        let [file] = &answer.inline_data[..] else { panic!("{answer:?}") };
        assert!(file.mime_type.starts_with("image/") && !file.data.is_empty());
    }
    // The picture does not hide that the command failed.
    assert_eq!(shown[1].response, "Exit code 3\nbroken");
}

struct Library;

#[async_trait]
impl WebSearch for Library {
    fn supports(&self, query: &WebSearchQuery) -> bool {
        query.blocked_domains.is_empty()
    }

    async fn search(&self, query: &WebSearchQuery) -> ddk_core::Result<WebSearchAnswer> {
        let page = WebPage::new("Handbook", format!("https://example.com/{}", query.text));
        Ok(WebSearchAnswer::new([
            WebSearchFinding::Text("One page fits.".into()),
            WebSearchFinding::Pages(vec![page]),
        ]))
    }
}

#[tokio::test]
async fn the_web_is_searched_by_the_service_of_the_application() {
    let desk = Desk::new();
    let tools = desk.tools().web_search(Arc::new(Library)).allow("WebSearch").build().unwrap();
    let work = Work::new(
        &tools,
        vec![
            call("WebSearch", json!({"query": "rust"})),
            call("WebSearch", json!({"query": "rust", "blocked_domains": ["example.org"]})),
            text("done"),
        ],
    )
    .await;
    work.run("go").await;
    let answers = work.answers();
    let found = words(&answers[0]);
    assert!(found.starts_with("Web search results for query: \"rust\""), "{found}");
    assert!(found.contains("One page fits.") && found.contains("https://example.com/rust"));
    assert!(!words(&answers[1]).contains("https://example.com/rust"), "{}", answers[1]);
}

/// `ctx` with nothing but names.
async fn listed(tools: &BuiltinTools) -> Vec<Arc<dyn Tool>> {
    let ctx = ToolCallbackContext::new(Arc::new(Names), "none".into(), json!({}));
    tools.tools(Arc::new(ctx)).await.unwrap()
}

struct Names;

#[async_trait]
impl ddk_core::ReadonlyContext for Names {
    fn invocation_id(&self) -> &str {
        "i1"
    }
    fn agent_name(&self) -> &str {
        "coder"
    }
    fn user_id(&self) -> &str {
        "ana"
    }
    fn app_name(&self) -> &str {
        "app"
    }
    fn session_id(&self) -> &str {
        "s1"
    }
    fn branch(&self) -> &str {
        ""
    }
    fn user_content(&self) -> &Content {
        static NONE: std::sync::LazyLock<Content> =
            std::sync::LazyLock::new(|| Content::new("user"));
        &NONE
    }
}

#[async_trait]
impl ddk_core::CallbackContext for Names {
    fn artifacts(&self) -> Option<Arc<dyn ddk_core::Artifacts>> {
        None
    }
}

fn names(tools: &[Arc<dyn Tool>]) -> Vec<&str> {
    tools.iter().map(|tool| tool.name()).collect()
}

#[tokio::test]
async fn the_application_chooses_the_tools() {
    let desk = Desk::new();
    // Not every computer has PowerShell.
    let all = listed(&desk.tools().without(["PowerShell"]).build().unwrap()).await;
    assert_eq!(
        names(&all),
        [
            "Bash",
            "Edit",
            "Glob",
            "Grep",
            "NotebookEdit",
            "Read",
            "TaskCreate",
            "TaskGet",
            "TaskList",
            "TaskOutput",
            "TaskStop",
            "TaskUpdate",
            "WebFetch",
            "Write",
        ]
    );
    let few = desk.tools().tools(["Read", "Monitor", "TodoWrite", "REPL"]).build().unwrap();
    assert_eq!(names(&listed(&few).await), ["Read", "Monitor", "TodoWrite", "REPL"]);
    let fewer = desk.tools().without(["Bash", "WebFetch"]).web_search(Arc::new(Library));
    let fewer = listed(&fewer.build().unwrap()).await;
    let fewer = names(&fewer);
    assert!(!fewer.contains(&"Bash") && fewer.contains(&"WebSearch"), "{fewer:?}");
}

#[tokio::test]
async fn calls_that_only_read_may_overlap() {
    let desk = Desk::new();
    let tools = listed(&desk.tools().build().unwrap()).await;
    let tool = |name| tools.iter().find(|tool| tool.name() == name).unwrap();
    assert!(tool("Bash").may_overlap(&json!({"command": "ls"})));
    assert!(!tool("Bash").may_overlap(&json!({"command": "rm a.txt"})));
    assert!(tool("Read").may_overlap(&json!({"file_path": "/a"})));
    assert!(!tool("Write").may_overlap(&json!({"file_path": "/a", "content": ""})));
    assert!(tool("Read").is_read_only() && !tool("Bash").is_read_only());
}

#[tokio::test]
async fn a_policy_learns_what_a_call_talks_to() {
    let desk = Desk::new();
    let plain = listed(&desk.tools().build().unwrap()).await;
    let checked = listed(&desk.tools().check_domains().build().unwrap()).await;
    let egress = |tools: &[Arc<dyn Tool>], name: &str, args: Value| {
        tools.iter().find(|tool| tool.name() == name).unwrap().egress(&args)
    };
    let page = json!({"url": "https://docs.rs/serde"});
    let docs = ToolEgress::for_urls(["https://docs.rs/serde"]);
    assert_eq!(egress(&plain, "WebFetch", page.clone()), docs);
    let both = ToolEgress::for_urls(["https://docs.rs/serde", "https://api.anthropic.com/"]);
    assert_eq!(egress(&checked, "WebFetch", page), both);
    assert_eq!(egress(&plain, "Read", json!({"file_path": "/etc/hosts"})), ToolEgress::None);
    assert_eq!(egress(&plain, "Bash", json!({"command": "ls"})), ToolEgress::Undeclared);
}

#[test]
fn wrong_settings_are_told_at_once() {
    let desk = Desk::new();
    let wrong = |builder: BuiltinToolsBuilder| builder.build().err().unwrap().message;
    assert!(wrong(BuiltinTools::builder(desk.path("none"))).contains("cannot be used"));
    assert!(wrong(BuiltinTools::builder(desk.write("a.txt", ""))).contains("not a folder"));
    assert!(wrong(desk.tools().add_dir(desk.path("none"))).contains("cannot be used"));
    assert!(
        wrong(desk.tools().tools(["Raed"])).starts_with("there is no tool 'Raed'; there are Read,")
    );
    assert!(wrong(desk.tools().without(["bash"])).contains("no tool 'bash'"));
    assert!(wrong(desk.tools().deny("Raed(a)")).contains("in the rule 'Raed(a)'"));
    assert!(wrong(desk.tools().tools(["WebSearch"])).contains("web_search"));
    assert!(wrong(desk.tools().sandbox(json!({"enabld": true}))).contains("'enabld'"));
}

#[tokio::test]
async fn commands_run_in_the_sandbox_without_a_question() {
    let desk = Desk::new();
    let outside = tempfile::tempdir_in(std::env::home_dir().unwrap()).unwrap();
    let outside = outside.path().join("made.txt");
    desk.write("secrets/key.txt", "s3cret");
    desk.write("open.txt", "s3 is open");
    let settings =
        json!({"enabled": true, "failIfUnavailable": true, "autoAllowBashIfSandboxed": true});
    let tools = desk.tools().deny("Read(./secrets/**)").sandbox(settings);
    let Ok(tools) = tools.build() else {
        eprintln!("no sandbox here");
        return;
    };
    let work = Work::new(
        &tools,
        vec![
            call("Bash", json!({"command": "echo inside > made.txt"})),
            call("Bash", json!({"command": format!("echo outside > {}", outside.display())})),
            // It names no denied file, so only the sandbox can stop it.
            call("Bash", json!({"command": "grep -r s3 ."})),
            text("done"),
        ],
    )
    .await;
    let events = work.run("go").await;
    let asked = events.iter().filter(|event| event.actions.tool_confirmation.is_some()).count();
    let answers = work.answers();
    assert!(desk.root.join("made.txt").exists(), "{answers:?}");
    assert_eq!(desk.read("made.txt"), "inside\n");
    assert!(!outside.exists());
    assert_eq!(asked, 0, "{answers:?}");
    let found = answers[2].to_string();
    assert!(found.contains("s3 is open") && !found.contains("s3cret"), "{found}");
}

//! How an agent goes on from a summary: what the model is asked, what stays of the conversation,
//! what the session keeps, and what a person, a hook or a toolset has to do with it.

use async_trait::async_trait;
use ddk_agent::{LlmAgentBuilder, ParallelAgent, SequentialAgent};
use ddk_compaction::Compactor;
use ddk_core::intra_compaction::{COMPACTION_REQUEST_KEY, is_compaction_summary};
use ddk_core::{
    AdkError, Agent, BeforeCompactionResult, BudgetTracker, CallbackContext, CompactedHistory,
    CompactionTrigger, Content, ErrorCategory, ErrorComponent, Event, HistoryCompactionRequest,
    HistoryCompactor, IntraCompactionConfig, InvocationContext, InvocationHooks, Llm, LlmRequest,
    LlmResponse, LlmResponseStream, Part, ReadonlyContext, Result, RunBudget, RunConfig, SessionId,
    Tool, ToolConfirmationDecision, ToolContext, Toolset, UsageMetadata, UserId,
};
use ddk_plugin::{PluginBuilder, PluginManager};
use ddk_runner::Runner;
use ddk_session::{CreateRequest, GetRequest, InMemorySessionService, SessionService};
use ddk_tool::{BasicToolset, FilteredToolset, FunctionTool, MergedToolset, PrefixedToolset};
use futures::StreamExt;
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const APP: &str = "talks";

/// Gives its answers one after another, then "done", and keeps what it was asked. Asked for a
/// summary it writes "summary 1", "summary 2" and so on.
#[derive(Default)]
struct Model {
    window: Option<u64>,
    answers: Mutex<VecDeque<Result<LlmResponse>>>,
    /// Come before "summary 1".
    summaries: Mutex<VecDeque<Result<String>>>,
    /// How long it writes at each of the first summaries.
    writes_for: Mutex<VecDeque<Duration>>,
    /// Shared with each summary that is being written.
    writing: Arc<()>,
    asked: Mutex<Vec<LlmRequest>>,
    asked_to_summarize: Mutex<Vec<LlmRequest>>,
}

impl Model {
    fn new(window: Option<u64>, answers: impl IntoIterator<Item = Result<LlmResponse>>) -> Self {
        Self { window, answers: Mutex::new(answers.into_iter().collect()), ..Self::default() }
    }

    fn with_summaries(self, summaries: impl IntoIterator<Item = Result<String>>) -> Self {
        Self { summaries: Mutex::new(summaries.into_iter().collect()), ..self }
    }

    fn writing_for(self, first: Duration) -> Self {
        Self { writes_for: Mutex::new([first].into()), ..self }
    }

    fn is_writing(&self) -> bool {
        Arc::strong_count(&self.writing) > 1
    }

    /// Waits until it has been asked for a summary, and is at work on it or done.
    async fn has_begun(&self, is_writing: bool) {
        let begun = async {
            while self.asked_to_summarize.lock().unwrap().is_empty()
                || self.is_writing() != is_writing
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), begun).await.unwrap();
    }

    /// The requests of the agent, each in a few words.
    fn asked(&self) -> Vec<Vec<String>> {
        self.asked.lock().unwrap().iter().map(|request| words(&request.contents)).collect()
    }

    /// The requests for summaries, each in a few words.
    fn asked_to_summarize(&self) -> Vec<Vec<String>> {
        let asked = self.asked_to_summarize.lock().unwrap();
        asked.iter().map(|request| words(&request.contents)).collect()
    }
}

#[async_trait]
impl Llm for Model {
    fn name(&self) -> &str {
        "scripted"
    }

    fn context_window(&self) -> Option<u64> {
        self.window
    }

    async fn generate_content(
        &self,
        asked: LlmRequest,
        _stream: bool,
    ) -> Result<LlmResponseStream> {
        let config = asked.config.as_ref();
        if config.is_some_and(|config| config.extensions.contains_key(COMPACTION_REQUEST_KEY)) {
            let count = {
                let mut requests = self.asked_to_summarize.lock().unwrap();
                requests.push(asked);
                requests.len()
            };
            let _writing = self.writing.clone();
            let pause = self.writes_for.lock().unwrap().pop_front();
            tokio::time::sleep(pause.unwrap_or_default()).await;
            let next = self.summaries.lock().unwrap().pop_front();
            let summary = next.unwrap_or_else(|| Ok(format!("summary {count}")))?;
            let written = said(&format!("<summary>\n{summary}\n</summary>"));
            return Ok(Box::pin(futures::stream::iter([written])));
        }
        self.asked.lock().unwrap().push(asked);
        // No provider is so fast that a session cannot tell the answer from what was before it.
        tokio::time::sleep(Duration::from_millis(2)).await;
        let next = self.answers.lock().unwrap().pop_front();
        Ok(Box::pin(futures::stream::iter([next.unwrap_or_else(|| said("done"))])))
    }
}

fn answer(parts: Vec<Part>) -> Result<LlmResponse> {
    let content = Some(Content { role: "model".to_owned(), parts });
    Ok(LlmResponse { content, turn_complete: true, ..Default::default() })
}

fn said(text: &str) -> Result<LlmResponse> {
    answer(vec![Part::Text { text: text.to_owned() }])
}

/// Thinks and looks a page up.
fn looks_up(page: u32) -> Result<LlmResponse> {
    let thinking = format!("page {page}?");
    answer(vec![
        Part::Thinking { thinking, signature: Some(format!("signed {page}")) },
        Part::FunctionCall {
            name: "lookup".to_owned(),
            args: json!({ "page": page }),
            id: Some(format!("call-{page}")),
            thought_signature: None,
        },
    ])
}

/// `answer`, for which the provider counted so many tokens with its request.
fn counted(tokens: i32, answer: Result<LlmResponse>) -> Result<LlmResponse> {
    let usage = UsageMetadata { prompt_token_count: tokens, ..Default::default() };
    answer.map(|answer| LlmResponse { usage_metadata: Some(usage), ..answer })
}

/// Sends a letter, which a person has to approve.
fn sends() -> Result<LlmResponse> {
    answer(vec![Part::FunctionCall {
        name: "send".to_owned(),
        args: json!({}),
        id: Some("call-send".to_owned()),
        thought_signature: None,
    }])
}

fn too_long() -> AdkError {
    let mut error = AdkError::new(
        ErrorComponent::Model,
        ErrorCategory::InvalidInput,
        "model.scripted.api_error",
        "prompt is too long: 210 tokens > 200 maximum",
    );
    error.details.upstream_status_code = Some(400);
    error
}

fn overloaded() -> AdkError {
    AdkError::model("the model is overloaded")
}

/// Each entry with its role and what is in it.
fn words(contents: &[Content]) -> Vec<String> {
    let part = |part: &Part| match part {
        Part::Text { text } if text.starts_with("CRITICAL: Respond with TEXT ONLY") => {
            match text.split_once("Additional Instructions:\n") {
                Some((_, more)) => format!("<how to summarize> {}", more.lines().next().unwrap()),
                None => "<how to summarize>".to_owned(),
            }
        }
        Part::Text { text } => text.trim().to_owned(),
        Part::Thinking { thinking, signature } => {
            format!("({thinking} {})", signature.as_deref().unwrap_or_default())
        }
        Part::FunctionCall { name, args, .. } => format!("{name}({})", args["page"]),
        Part::FunctionResponse { function_response, .. } => {
            function_response.response["text"].as_str().unwrap_or("<held>").to_owned()
        }
        other => format!("{other:?}"),
    };
    let entry = |content: &Content| {
        let parts: Vec<_> = content.parts.iter().map(part).collect();
        let text = parts.join(" ");
        if is_compaction_summary(content) {
            let (_, summary) = text.split_once("Summary:\n").unwrap();
            return format!("{}: [{}]", content.role, summary.lines().next().unwrap());
        }
        format!("{}: {text}", content.role)
    };
    contents.iter().map(entry).collect()
}

/// A conversation with one agent.
struct Talk {
    model: Arc<Model>,
    runner: Runner,
    sessions: Arc<InMemorySessionService>,
}

/// What the runner of a [`Talk`] has besides its agent.
#[derive(Default)]
struct With {
    config: IntraCompactionConfig,
    toolset: Option<Arc<dyn Toolset>>,
    plugins: Option<PluginManager>,
}

impl With {
    /// A summary begins at 60 percent of the limit, while the agent goes on.
    fn background() -> Self {
        let config = IntraCompactionConfig::default().in_background(0.6);
        Self { config, ..Self::default() }
    }
}

impl Talk {
    async fn new(model: Model) -> Self {
        Self::with(model, With::default()).await
    }

    async fn with(model: Model, with: With) -> Self {
        let model = Arc::new(model);
        let agent = agent(&model, with.toolset);
        let sessions = Arc::new(InMemorySessionService::new());
        sessions
            .create(CreateRequest {
                app_name: APP.to_owned(),
                user_id: "ana".to_owned(),
                session_id: Some("s".to_owned()),
                state: HashMap::new(),
            })
            .await
            .unwrap();
        let mut runner = Runner::builder()
            .app_name(APP)
            .agent(agent)
            .session_service(sessions.clone() as Arc<dyn SessionService>)
            .intra_compaction_config(with.config);
        if let Some(plugins) = with.plugins {
            runner = runner.plugin_manager(Arc::new(plugins));
        }
        Self { model, runner: runner.build().unwrap(), sessions }
    }

    /// The same session, taken up by another process.
    fn taken_up(&self, model: Model) -> Self {
        let model = Arc::new(model);
        let runner = Runner::builder()
            .app_name(APP)
            .agent(agent(&model, None))
            .session_service(self.sessions.clone() as Arc<dyn SessionService>)
            .build()
            .unwrap();
        Self { model, runner, sessions: self.sessions.clone() }
    }

    async fn say_with(&self, text: &str, config: RunConfig) -> Vec<Result<Event>> {
        let (user, session) = (UserId::new("ana").unwrap(), SessionId::new("s").unwrap());
        let content = Content::new("user").with_text(text);
        let events = self.runner.run_with_config(user, session, content, Some(config)).await;
        events.unwrap().collect().await
    }

    /// What a run says at last.
    async fn say(&self, text: &str) -> String {
        let events = self.say_with(text, RunConfig::default()).await;
        let last =
            events.into_iter().map(Result::unwrap).filter_map(|event| event.llm_response.content);
        words(&[last.last().unwrap()]).remove(0)
    }

    async fn compact(&self, instructions: Option<&str>) -> Result<Event> {
        let (user, session) = (UserId::new("ana").unwrap(), SessionId::new("s").unwrap());
        self.runner.compact(user, session, instructions.map(str::to_owned)).await
    }

    async fn events(&self) -> Vec<Event> {
        let session = self.sessions.get(GetRequest {
            app_name: APP.to_owned(),
            user_id: "ana".to_owned(),
            session_id: "s".to_owned(),
            num_recent_events: None,
            after: None,
        });
        session.await.unwrap().events().all()
    }

    /// The summaries that the session has.
    async fn recorded(&self) -> usize {
        self.events().await.iter().filter(|event| event.actions.compaction.is_some()).count()
    }
}

fn agent(model: &Arc<Model>, toolset: Option<Arc<dyn Toolset>>) -> Arc<dyn Agent> {
    let lookup = |_ctx: Arc<dyn ToolContext>, args: Value| async move {
        Ok(json!({ "text": format!("text of page {}", args["page"]) }))
    };
    let held =
        |_ctx: Arc<dyn ToolContext>, _args: Value| async move { Ok(json!({"text": "sent"})) };
    let mut agent = LlmAgentBuilder::new("reader")
        .instruction("Be brief.")
        .model(model.clone() as Arc<dyn Llm>)
        .tool(Arc::new(FunctionTool::new("lookup", "reads one page", lookup)))
        .tool(Arc::new(FunctionTool::new("send", "sends a letter", held)))
        .require_tool_confirmation("send");
    if let Some(toolset) = toolset {
        agent = agent.toolset(toolset);
    }
    Arc::new(agent.build().unwrap())
}

const INSTRUCTIONS: &str = "system: Be brief.";

#[tokio::test]
async fn a_summary_of_all_takes_the_place_of_the_conversation_when_the_window_is_known() {
    // What the provider counts is more than the texts have: 90,000 tokens are the limit.
    let answers = [counted(95_000, looks_up(1)), said("Ends well.")];
    let talk = Talk::new(Model::new(Some(100_000), answers)).await;
    assert_eq!(talk.say("How does it end?").await, "model: Ends well.");

    // The model is asked for the summary with all that it would have been asked next.
    let conversation = [
        INSTRUCTIONS,
        "user: How does it end?",
        "model: (page 1? signed 1) lookup(1)",
        "function: text of page 1",
        "user: <how to summarize>",
    ];
    assert_eq!(talk.model.asked_to_summarize(), [conversation]);
    {
        let asked = talk.model.asked_to_summarize.lock().unwrap();
        let next = talk.model.asked.lock().unwrap();
        let tools = |request: &LlmRequest| request.tools.keys().cloned().collect::<Vec<_>>();
        assert_eq!(tools(&asked[0]), ["lookup", "send"]);
        assert_eq!(tools(&asked[0]), tools(&next[0]));
    }
    assert_eq!(talk.model.asked()[1], [INSTRUCTIONS, "user: [summary 1]"]);

    // The session has it, so that another process goes on from there.
    assert_eq!(talk.recorded().await, 1);
    let next = talk.taken_up(Model::new(Some(100_000), []));
    next.say("Really?").await;
    let expected = [INSTRUCTIONS, "user: [summary 1]", "model: Ends well.", "user: Really?"];
    assert_eq!(next.model.asked(), [expected]);
}

#[tokio::test]
async fn the_provider_is_not_asked_to_go_on_from_what_a_summary_stands_for() {
    // The provider knows the conversation up to each of its answers by a name.
    let known = |id: &str, answer: Result<LlmResponse>| {
        answer.map(|answer| LlmResponse { interaction_id: Some(id.to_owned()), ..answer })
    };
    let answers = [
        known("first", counted(1_000, looks_up(1))),
        known("second", counted(95_000, looks_up(2))),
        // This one has no name.
        looks_up(3),
        said("Ends well."),
    ];
    let talk = Talk::new(Model::new(Some(100_000), answers)).await;
    talk.say("How does it end?").await;

    let asked = talk.model.asked.lock().unwrap();
    let names: Vec<_> = asked.iter().map(|asked| asked.previous_response_id.as_deref()).collect();
    assert_eq!(names, [None, Some("first"), None, None]);
}

#[tokio::test]
async fn a_summary_counts_for_the_budget_of_the_run() {
    let answers = [counted(95_000, looks_up(1)), said("Ends well.")];
    let talk = Talk::new(Model::new(Some(100_000), answers)).await;
    let tracker = Arc::new(BudgetTracker::new(RunBudget::new()));
    let config = RunConfig { budget_tracker: Some(tracker.clone()), ..RunConfig::default() };
    talk.say_with("How does it end?", config).await;
    assert_eq!((talk.model.asked().len(), talk.model.asked_to_summarize().len()), (2, 1));
    assert_eq!(tracker.usage().model_calls, 3);
}

#[tokio::test]
async fn the_last_round_stays_with_its_thoughts_when_the_window_is_not_known() {
    let answers = [said("Hello Ana."), counted(120_000, looks_up(1)), said("Ends well.")];
    let talk = Talk::new(Model::new(None, answers)).await;
    talk.say("I am Ana.").await;
    talk.say("How does it end?").await;

    let older = [
        INSTRUCTIONS,
        "user: I am Ana.",
        "model: Hello Ana.",
        "user: How does it end?",
        "user: <how to summarize>",
    ];
    assert_eq!(talk.model.asked_to_summarize(), [older]);
    let goes_on = [
        INSTRUCTIONS,
        "user: [summary 1]",
        "model: (page 1? signed 1) lookup(1)",
        "function: text of page 1",
    ];
    assert_eq!(talk.model.asked()[2], goes_on);

    let next = talk.taken_up(Model::new(None, []));
    next.say("Really?").await;
    let expected = goes_on.into_iter().chain(["model: Ends well.", "user: Really?"]);
    assert_eq!(next.model.asked(), [expected.collect::<Vec<_>>()]);
}

#[tokio::test]
async fn nothing_is_left_out_when_the_model_does_not_take_the_conversation_in_at_once() {
    // The model takes in 100,000 tokens. The second time there is no room for the instructions.
    for tokens in [120_000, 99_000] {
        let answers = [said("Hello Ana."), counted(tokens, looks_up(1)), said("Ends well.")];
        let talk = Talk::new(Model::new(Some(100_000), answers)).await;
        let text = format!("I am Ana.{}", " It is a long story.".repeat(1_000));
        talk.say(&text).await;
        talk.say("How does it end?").await;

        let older = [
            INSTRUCTIONS,
            &format!("user: {text}"),
            "model: Hello Ana.",
            "user: How does it end?",
            "user: <how to summarize>",
        ];
        assert_eq!(talk.model.asked_to_summarize(), [older]);
        let goes_on = [
            INSTRUCTIONS,
            "user: [summary 1]",
            "model: (page 1? signed 1) lookup(1)",
            "function: text of page 1",
        ];
        assert_eq!(talk.model.asked()[2], goes_on);
    }
}

#[tokio::test]
async fn what_a_provider_counted_in_the_last_run_counts_for_the_next() {
    let talk = Talk::new(Model::new(Some(100_000), [counted(95_000, said("Hello."))])).await;
    talk.say("Hi.").await;
    assert_eq!(talk.model.asked_to_summarize().len(), 0);

    let next = talk.taken_up(Model::new(Some(100_000), []));
    next.say("How does it end?").await;
    let conversation = [
        INSTRUCTIONS,
        "user: Hi.",
        "model: Hello.",
        "user: How does it end?",
        "user: <how to summarize>",
    ];
    assert_eq!(next.model.asked_to_summarize(), [conversation]);
    assert_eq!(next.model.asked(), [[INSTRUCTIONS, "user: [summary 1]"]]);
}

#[tokio::test]
async fn a_summary_tells_how_much_shorter_the_conversation_became() {
    // The provider counts almost a token for each character. The estimate is a quarter of that.
    let answers = [counted(95_000, looks_up(1)), said("Ends well.")];
    let talk = Talk::new(Model::new(Some(100_000), answers)).await;
    talk.say(&"很长".repeat(50_000)).await;

    let events = talk.events().await;
    let summary = events.into_iter().find_map(|event| event.actions.compaction).unwrap();
    let details = summary.details.unwrap();
    assert!((95_000..95_100).contains(&details.tokens_before), "{details:?}");
    assert!((100..2_000).contains(&details.tokens_after), "{details:?}");
}

#[tokio::test]
async fn what_nobody_has_counted_is_estimated() {
    // 90,000 tokens are the limit. A question has come since the provider counted.
    let long = "How does it end? ".repeat(50);
    for (question, summaries) in [("How does it end?", 0), (&long, 1)] {
        let answers = [counted(89_900, said("Hello."))];
        let talk = Talk::new(Model::new(Some(100_000), answers)).await;
        talk.say("Hi.").await;
        talk.say(question).await;
        assert_eq!(talk.model.asked_to_summarize().len(), summaries);
    }

    // Without any count, the tools are part of it. 36,000 tokens are the limit.
    let manual = "word ".repeat(29_000);
    let nothing = |_ctx: Arc<dyn ToolContext>, _args: Value| async move { Ok(json!({})) };
    let tool: Arc<dyn Tool> = Arc::new(FunctionTool::new("manual", &manual, nothing));
    let toolset: Arc<dyn Toolset> = Arc::new(BasicToolset::new("manuals", vec![tool]));
    let with = With { toolset: Some(toolset), ..With::default() };
    let talk = Talk::with(Model::new(Some(40_000), []), with).await;
    talk.say("Hi.").await;
    assert_eq!(talk.model.asked_to_summarize().len(), 1);
}

#[tokio::test]
async fn a_count_still_holds_for_a_history_that_something_else_shortens() {
    let answers = [counted(95_000, looks_up(1)), said("Ends well.")];
    let model = Arc::new(Model::new(Some(100_000), answers));
    // Takes an entry away before each call: "Hi.", then "done".
    let without_the_oldest = |_ctx: Arc<dyn CallbackContext>, mut history: Vec<Content>| {
        history.remove(0);
        Box::pin(async move { Ok(history) }) as _
    };
    let page = |_ctx: Arc<dyn ToolContext>, _args: Value| async move { Ok(json!({})) };
    let agent = LlmAgentBuilder::new("reader")
        .model(model.clone() as Arc<dyn Llm>)
        .tool(Arc::new(FunctionTool::new("lookup", "reads one page", page)))
        .history_processor(Box::new(without_the_oldest));
    let talk = Talk::new(Model::default()).await;
    talk.say("Hi.").await;
    let runner = Runner::builder()
        .app_name(APP)
        .agent(Arc::new(agent.build().unwrap()))
        .session_service(talk.sessions.clone() as Arc<dyn SessionService>)
        .build()
        .unwrap();
    let talk = Talk { model, runner, sessions: talk.sessions };
    talk.say("How does it end?").await;
    assert_eq!(talk.model.asked_to_summarize().len(), 1);
}

#[tokio::test]
async fn what_the_provider_said_before_a_summary_does_not_count_after_it() {
    for (tokens, goes_on_from) in [(10, Some("i-1".to_owned())), (95_000, None)] {
        // The provider keeps the conversation, and counts its tokens only once.
        let first = counted(tokens, looks_up(1));
        let interaction_id = Some("i-1".to_owned());
        let first = first.map(|first| LlmResponse { interaction_id, ..first });
        let answers = [first, looks_up(2), said("Ends well.")];
        let talk = Talk::new(Model::new(Some(100_000), answers)).await;
        talk.say("How does it end?").await;

        let summaries = usize::from(goes_on_from.is_none());
        assert_eq!(talk.model.asked_to_summarize().len(), summaries);
        assert_eq!(talk.model.asked.lock().unwrap()[1].previous_response_id, goes_on_from);
    }
}

#[tokio::test]
async fn a_request_that_stays_too_long_ends_with_both_reasons() {
    let answers = [said("Hello."), looks_up(1), Err(too_long())];
    let model = Model::new(None, answers).with_summaries([Err(overloaded())]);
    let talk = Talk::new(model).await;
    talk.say("Hi.").await;
    let events = talk.say_with("How does it end?", RunConfig::default()).await;

    let error = events.into_iter().find_map(Result::err).unwrap();
    let expected = "prompt is too long: 210 tokens > 200 maximum · automatic compaction failed: \
                    the model is overloaded";
    assert_eq!(error.message, expected);
    assert_eq!((error.category, error.code), (ErrorCategory::InvalidInput, too_long().code));
    assert_eq!(error.details.upstream_status_code, Some(400));
    assert_eq!((talk.recorded().await, talk.model.asked_to_summarize().len()), (0, 1));
}

#[tokio::test]
async fn a_person_asks_for_a_summary() {
    let answers = [said("Hello Ana."), said("It ends well.")];
    // It works as well when no conversation is compacted by itself.
    for config in [IntraCompactionConfig::default(), IntraCompactionConfig::disabled()] {
        let answers = answers.iter().map(|answer| Ok(answer.as_ref().unwrap().clone()));
        let with = With { config, ..With::default() };
        let talk = Talk::with(Model::new(None, answers), with).await;
        talk.say("I am Ana.").await;
        talk.say("How does it end?").await;
        let before = talk.events().await.len();

        let event = talk.compact(Some("Keep the names.")).await.unwrap();
        let summary = event.actions.compaction.as_ref().unwrap();
        let content = std::slice::from_ref(&summary.compacted_content);
        assert_eq!(words(content), ["user: [summary 1]"]);
        assert!(summary.details.as_ref().unwrap().requested);
        let older = [
            INSTRUCTIONS,
            "user: I am Ana.",
            "model: Hello Ana.",
            "user: How does it end?",
            "user: <how to summarize> Keep the names.",
        ];
        assert_eq!(talk.model.asked_to_summarize(), [older]);

        // Nothing else has happened: nobody said anything, and the agent did not go on.
        assert_eq!(talk.model.asked().len(), 2);
        let after = talk.events().await;
        assert_eq!((after.len(), &after[before].id), (before + 1, &event.id));
        talk.say("Thanks.").await;
        let expected = [INSTRUCTIONS, "user: [summary 1]", "model: It ends well.", "user: Thanks."];
        assert_eq!(talk.model.asked()[2], expected);
    }
}

/// Leaves every conversation as it is.
#[derive(Debug)]
struct Never;

#[async_trait]
impl HistoryCompactor for Never {
    async fn compact(
        &self,
        _ctx: Arc<dyn InvocationContext>,
        _model: Arc<dyn Llm>,
        _request: HistoryCompactionRequest<'_>,
    ) -> Result<Option<CompactedHistory>> {
        Ok(None)
    }
}

#[tokio::test]
async fn a_person_is_told_why_there_is_no_summary() {
    let model = Model::new(None, [Err(overloaded())]).with_summaries([Err(overloaded())]);
    let talk = Talk::new(model).await;
    let reason = async || talk.compact(None).await.unwrap_err().message;
    assert_eq!(reason().await, "No messages to compact");
    talk.say_with("Hi.", RunConfig::default()).await;
    assert_eq!(reason().await, "Not enough messages to compact.");
    talk.say("Hello?").await;
    assert_eq!(reason().await, "Error during compaction: the model is overloaded");
    assert_eq!(talk.recorded().await, 0);

    // One round alone is summarized as a whole. The next summary has nothing to stand for.
    talk.compact(None).await.unwrap();
    let conversation =
        [INSTRUCTIONS, "user: Hi.", "user: Hello?", "model: done", "user: <how to summarize>"];
    assert_eq!(talk.model.asked_to_summarize()[1], conversation);
    assert_eq!(reason().await, "Not enough messages to compact.");
    talk.say("Thanks.").await;
    let asked = talk.model.asked().pop().unwrap();
    assert_eq!(asked, [INSTRUCTIONS, "user: [summary 2]", "user: Thanks."]);

    let host = RunConfig { history_compactor: Some(Arc::new(Never)), ..RunConfig::default() };
    let runner = Runner::builder()
        .app_name(APP)
        .agent(agent(&talk.model, None))
        .session_service(talk.sessions.clone() as Arc<dyn SessionService>)
        .run_config(host)
        .build()
        .unwrap();
    let talk = Talk { runner, ..talk };
    assert_eq!(
        talk.compact(None).await.unwrap_err().message,
        "Nothing in this run writes summaries"
    );

    let steps = SequentialAgent::new("steps", vec![agent(&talk.model, None)]);
    let runner = Runner::builder()
        .app_name(APP)
        .agent(Arc::new(steps))
        .session_service(talk.sessions.clone() as Arc<dyn SessionService>)
        .build()
        .unwrap();
    let reason = Talk { runner, ..talk }.compact(None).await.unwrap_err().message;
    let expected =
        "agent 'steps' does not call a model itself, so it has no conversation to compact";
    assert_eq!(reason, expected);
}

#[tokio::test]
async fn a_call_that_waits_stays_when_a_person_asks_for_a_summary() {
    let answers = [said("Hello Ana."), looks_up(1), sends()];
    let talk = Talk::new(Model::new(None, answers)).await;
    talk.say("I am Ana.").await;
    talk.say_with("Send the letter.", RunConfig::default()).await;

    talk.compact(None).await.unwrap();
    assert_eq!(
        talk.model.asked_to_summarize()[0].len(),
        5,
        "{:?}",
        talk.model.asked_to_summarize()
    );
    let approved = [("call-send".to_owned(), ToolConfirmationDecision::Approve)].into();
    let config = RunConfig::builder().tool_confirmation_decisions(approved).build();
    talk.say_with("Yes.", config).await;
    let goes_on = talk.model.asked().pop().unwrap();
    assert_eq!(goes_on[1], "user: [summary 1]");
    let calls = goes_on.iter().filter(|entry| entry.starts_with("model: send(")).count();
    assert_eq!(calls, 1, "{goes_on:?}");
    assert!(goes_on.contains(&"function: sent".to_owned()), "{goes_on:?}");
}

/// Adds to the instructions, or has something against a summary.
#[derive(Debug, Default)]
struct Hook {
    against: Option<&'static str>,
    told: Mutex<Vec<String>>,
}

#[async_trait]
impl InvocationHooks for Hook {
    async fn before_compaction(
        &self,
        _ctx: Arc<dyn CallbackContext>,
        trigger: CompactionTrigger,
        instructions: Option<&str>,
    ) -> Result<BeforeCompactionResult> {
        self.told.lock().unwrap().push(format!("{trigger:?} {instructions:?}"));
        Ok(match self.against {
            Some(reason) => BeforeCompactionResult::Block(reason.to_owned()),
            None => BeforeCompactionResult::Continue(Some("Keep the dates.".to_owned())),
        })
    }

    async fn after_compaction(
        &self,
        _ctx: Arc<dyn CallbackContext>,
        _trigger: CompactionTrigger,
        summary: &str,
    ) -> Result<Option<String>> {
        self.told.lock().unwrap().push(summary.to_owned());
        Ok(Some("Today is Monday.".to_owned()))
    }
}

fn hooked(hook: &Arc<Hook>) -> RunConfig {
    RunConfig::builder().invocation_hook(hook.clone()).build()
}

#[tokio::test]
async fn hooks_have_a_say_in_a_summary() {
    let answers = [counted(95_000, looks_up(1)), said("Ends well.")];
    let talk = Talk::new(Model::new(Some(100_000), answers)).await;
    let hook = Arc::new(Hook::default());
    talk.say_with("How does it end?", hooked(&hook)).await;

    let asked = talk.model.asked_to_summarize();
    assert_eq!(asked[0].last().unwrap(), "user: <how to summarize> Keep the dates.");
    let notice = "user: [System notice] Today is Monday.";
    assert_eq!(talk.model.asked()[1], [INSTRUCTIONS, "user: [summary 1]", notice]);
    let told = hook.told.lock().unwrap().clone();
    assert_eq!(told, ["BeforeModelCall None", "<summary>\nsummary 1\n</summary>"]);

    // What it said stays with the summary.
    let next = talk.taken_up(Model::new(Some(100_000), []));
    next.say("Really?").await;
    let expected =
        [INSTRUCTIONS, "user: [summary 1]", notice, "model: Ends well.", "user: Really?"];
    assert_eq!(next.model.asked(), [expected]);
}

#[tokio::test]
async fn a_hook_can_prevent_a_summary() {
    let answers = [counted(95_000, looks_up(1)), Err(too_long())];
    let talk = Talk::new(Model::new(Some(100_000), answers)).await;
    let hook = Arc::new(Hook { against: Some("not now"), ..Hook::default() });
    let events = talk.say_with("How does it end?", hooked(&hook)).await;

    // The conversation goes on as it is, and the provider's error is the end of it.
    assert_eq!(talk.model.asked_to_summarize().len(), 0);
    assert_eq!(events.into_iter().find_map(Result::err).unwrap().message, too_long().message);
    let told = hook.told.lock().unwrap().clone();
    assert_eq!(told, ["BeforeModelCall None", "ContextLimitExceeded None"]);
}

#[tokio::test]
async fn a_plugin_has_a_say_in_the_summary_that_a_person_asks_for() {
    let plugin = PluginBuilder::new("dates")
        .before_compaction(Box::new(|_ctx, trigger, instructions| {
            Box::pin(async move {
                assert_eq!(trigger, CompactionTrigger::Requested);
                Ok(match instructions.as_deref() {
                    Some("Nothing.") => BeforeCompactionResult::Block("too little".to_owned()),
                    _ => BeforeCompactionResult::Continue(Some("Keep the dates.".to_owned())),
                })
            })
        }))
        .after_compaction(Box::new(|_ctx, _trigger, summary| {
            Box::pin(async move { Ok(Some(format!("{} characters", summary.len()))) })
        }))
        .build();
    let plugins = Some(PluginManager::new(vec![plugin]));
    let talk = Talk::with(Model::default(), With { plugins, ..With::default() }).await;
    talk.say("Hi.").await;
    talk.say("How does it end?").await;

    let reason = talk.compact(Some("Nothing.")).await.unwrap_err().message;
    assert_eq!(reason, "Compaction blocked by PreCompact hook: too little");
    talk.compact(Some("Keep the names.")).await.unwrap();
    let asked = talk.model.asked_to_summarize.lock().unwrap()[0].contents.pop().unwrap();
    let asked = asked.parts[0].text().unwrap().to_owned();
    assert!(
        asked.contains("Additional Instructions:\nKeep the names.\n\nKeep the dates."),
        "{asked}"
    );
    talk.say("Thanks.").await;
    let notice = "user: [System notice] 30 characters";
    let expected = [INSTRUCTIONS, "user: [summary 1]", "model: done", notice, "user: Thanks."];
    assert_eq!(talk.model.asked()[2], expected);
}

/// Gives back a note after each summary, with a number, and keeps what stayed besides.
#[derive(Default)]
struct Notes(Mutex<Vec<Vec<String>>>);

const GUIDANCE: &str = "system: Take notes.";

#[async_trait]
impl Toolset for Notes {
    fn name(&self) -> &str {
        "notes"
    }

    async fn tools(&self, _ctx: Arc<dyn ReadonlyContext>) -> Result<Vec<Arc<dyn Tool>>> {
        Ok(Vec::new())
    }

    async fn process_llm_request(
        &self,
        _ctx: Arc<dyn ReadonlyContext>,
        request: &mut LlmRequest,
    ) -> Result<()> {
        request.contents.insert(0, Content::new("system").with_text("Take notes."));
        Ok(())
    }

    async fn after_compaction(
        &self,
        ctx: &dyn InvocationContext,
        kept: &[Content],
    ) -> Result<Vec<Content>> {
        assert_eq!(ctx.agent_name(), "reader");
        let mut calls = self.0.lock().unwrap();
        calls.push(words(kept));
        Ok(vec![ddk_core::history::system_notice(&format!("note {}", calls.len()))])
    }
}

#[tokio::test]
async fn what_a_toolset_gives_back_stands_after_the_rest_until_the_next_summary() {
    // Other toolsets around it pass on what it says.
    let notes = Arc::new(Notes::default());
    let inner = Arc::new(PrefixedToolset::new(notes.clone(), "my"));
    let inner = Arc::new(FilteredToolset::new(inner, Box::new(|_| true)));
    let toolset = Arc::new(MergedToolset::new("all", vec![inner]));
    let with = With { toolset: Some(toolset), ..With::default() };
    let talk = Talk::with(Model::default(), with).await;
    let note = |number| format!("user: [System notice] note {number}");
    for text in ["Hi.", "How does it end?"] {
        talk.say(text).await;
    }
    talk.compact(None).await.unwrap();
    talk.say("Really?").await;
    let expected =
        [GUIDANCE, INSTRUCTIONS, "user: [summary 1]", "model: done", &note(1), "user: Really?"];
    assert_eq!(talk.model.asked()[2], expected);

    // The session gives it back to another process as well.
    let next = talk.taken_up(Model::default());
    next.say("And then?").await;
    let all: Vec<_> =
        expected[1..].iter().copied().chain(["model: done", "user: And then?"]).collect();
    assert_eq!(next.model.asked(), [all]);

    talk.compact(None).await.unwrap();
    assert_eq!(talk.model.asked_to_summarize()[1][..5], expected[..5]);
    talk.say("Thanks.").await;
    let expected =
        [GUIDANCE, INSTRUCTIONS, "user: [summary 2]", "model: done", &note(2), "user: Thanks."];
    assert_eq!(talk.model.asked()[3], expected);
    assert_eq!(*notes.0.lock().unwrap(), [["model: done"], ["model: done"]]);
}

/// Tells its news once.
#[derive(Default)]
struct News(Mutex<Vec<String>>);

#[async_trait]
impl Toolset for News {
    fn name(&self) -> &str {
        "news"
    }

    async fn tools(&self, _ctx: Arc<dyn ReadonlyContext>) -> Result<Vec<Arc<dyn Tool>>> {
        Ok(Vec::new())
    }

    async fn notices(&self, _ctx: &dyn InvocationContext) -> Result<Vec<String>> {
        Ok(std::mem::take(&mut self.0.lock().unwrap()))
    }
}

#[tokio::test]
async fn news_wait_for_the_turn_after_a_summary_that_a_person_asks_for() {
    let news = Arc::new(News::default());
    let with = With { toolset: Some(news.clone()), ..With::default() };
    let talk = Talk::with(Model::default(), with).await;
    talk.say("Hi.").await;
    talk.say("How does it end?").await;
    news.0.lock().unwrap().push("A task has ended.".to_owned());
    talk.compact(None).await.unwrap();
    talk.say("Thanks.").await;
    let expected = [
        INSTRUCTIONS,
        "user: [summary 1]",
        "model: done",
        "user: Thanks.",
        "user: [System notice] A task has ended.",
    ];
    assert_eq!(talk.model.asked()[2], expected);
}

#[tokio::test]
async fn three_failures_in_a_row_are_enough() {
    for (window, tokens) in [(Some(100_000), 95_000), (None, 120_000)] {
        let answers = (1..=3).map(|page| counted(tokens, looks_up(page)));
        let last = (1..=3).map(|_| counted(tokens, said("Ends well.")));
        let answers = [said("Hello.")].into_iter().chain(answers).chain(last);
        let failures = [Err(overloaded()), Err(overloaded()), Err(overloaded())];
        let talk = Talk::new(Model::new(window, answers).with_summaries(failures)).await;
        talk.say("Hi.").await;
        assert_eq!(talk.say("How does it end?").await, "model: Ends well.");
        assert_eq!(talk.model.asked_to_summarize().len(), 3);
        assert_eq!(talk.model.asked()[4].len(), 10, "all of it is still there");

        // The next run knows. It does not ask the hooks either.
        let hook = Arc::new(Hook::default());
        talk.say_with("Really?", hooked(&hook)).await;
        assert_eq!(talk.model.asked_to_summarize().len(), 3);
        assert_eq!(hook.told.lock().unwrap().len(), 0);
        // A person may ask all the same.
        talk.compact(None).await.unwrap();
        assert_eq!(talk.model.asked_to_summarize().len(), 4);
    }
}

#[tokio::test]
async fn a_failure_after_a_rejection_counts_as_well() {
    let failures = [Err(overloaded()), Err(overloaded()), Err(overloaded())];
    let model = Model::new(None, []).with_summaries(failures);
    let talk = Talk::new(model).await;
    talk.say("Hi.").await;
    talk.say("How does it end?").await;
    for _ in 1..=3 {
        talk.model.answers.lock().unwrap().push_back(Err(too_long()));
        talk.say_with("Really?", RunConfig::default()).await;
    }
    assert_eq!(talk.model.asked_to_summarize().len(), 3);

    // So the conversation is not summarized before the next call, although it is at its limit.
    talk.model.answers.lock().unwrap().push_back(counted(120_000, said("Yes.")));
    talk.say("Really?").await;
    talk.say("Really?").await;
    assert_eq!(talk.model.asked_to_summarize().len(), 3);
}

#[tokio::test]
async fn a_compactor_that_is_off_leaves_the_conversation_alone() {
    // The runner takes the one that the host brings.
    let off = Arc::new(Compactor::new(IntraCompactionConfig::disabled()));
    let config = RunConfig { history_compactor: Some(off), ..RunConfig::default() };
    let answers = [counted(95_000, looks_up(1)), Err(too_long())];
    let talk = Talk::new(Model::new(Some(100_000), answers)).await;
    let events = talk.say_with("How does it end?", config).await;
    assert_eq!(events.into_iter().find_map(Result::err).unwrap().message, too_long().message);
    assert_eq!(talk.model.asked_to_summarize().len(), 0);
}

#[tokio::test]
async fn a_summary_is_written_while_the_agent_goes_on() {
    // The limit is at 90,000 tokens, and a summary begins at 54,000.
    let answers = [
        counted(60_000, looks_up(1)),
        counted(61_000, looks_up(2)),
        counted(95_000, looks_up(3)),
        said("Ends well."),
    ];
    let model = Model::new(Some(100_000), answers).writing_for(Duration::from_millis(200));
    let talk = Talk::with(model, With::background()).await;
    talk.say("How does it end?").await;

    let begun = [
        INSTRUCTIONS,
        "user: How does it end?",
        "model: (page 1? signed 1) lookup(1)",
        "function: text of page 1",
        "user: <how to summarize>",
    ];
    assert_eq!(talk.model.asked_to_summarize(), [begun]);
    // What the agent has done since then stays as it is.
    let expected = [
        INSTRUCTIONS,
        "user: [summary 1]",
        "model: (page 2? signed 2) lookup(2)",
        "function: text of page 2",
        "model: (page 3? signed 3) lookup(3)",
        "function: text of page 3",
    ];
    assert_eq!(talk.model.asked()[3], expected);
    assert_eq!(talk.recorded().await, 1);
}

#[tokio::test]
async fn a_rejection_waits_for_the_summary_that_was_begun() {
    let answers = [counted(60_000, looks_up(1)), Err(too_long()), said("Ends well.")];
    let model = Model::new(Some(100_000), answers).writing_for(Duration::from_millis(20));
    let talk = Talk::with(model, With::background()).await;
    assert_eq!(talk.say("How does it end?").await, "model: Ends well.");
    assert_eq!(talk.model.asked_to_summarize().len(), 1);
    assert_eq!(talk.model.asked()[2], [INSTRUCTIONS, "user: [summary 1]"]);
}

#[tokio::test]
async fn a_summary_that_a_person_asks_for_ends_the_one_that_was_begun() {
    let answers = [counted(60_000, looks_up(1)), said("Ends well.")];
    let model = Model::new(Some(100_000), answers).writing_for(Duration::from_secs(3_600));
    let talk = Talk::with(model, With::background()).await;
    talk.say("How does it end?").await;
    talk.model.has_begun(true).await;

    talk.compact(None).await.unwrap();
    assert_eq!(talk.model.asked_to_summarize().len(), 2);
    assert!(!talk.model.is_writing());
}

#[tokio::test]
async fn no_summary_is_begun_while_a_call_waits_for_a_person() {
    let answers = [counted(60_000, sends()), said("Not yet.")];
    let talk = Talk::with(Model::new(Some(100_000), answers), With::background()).await;
    talk.say_with("Send the letter.", RunConfig::default()).await;
    assert_eq!(talk.say("Is it sent?").await, "model: Not yet.");
    assert_eq!(talk.model.asked_to_summarize().len(), 0);
}

#[tokio::test]
async fn a_summary_that_was_begun_is_not_used_once_another_process_has_written_one() {
    let answers = [counted(60_000, looks_up(1)), said("Ends well.")];
    let talk = Talk::with(Model::new(Some(100_000), answers), With::background()).await;
    talk.say("How does it end?").await;
    talk.model.has_begun(false).await;

    let other = Model::new(None, []).with_summaries([Ok("of another".to_owned())]);
    let other = talk.taken_up(other);
    other.compact(None).await.unwrap();
    other.say("Really?").await;
    talk.say("And then?").await;
    let expected = [
        INSTRUCTIONS,
        "user: [of another]",
        "model: Ends well.",
        "user: Really?",
        "model: done",
        "user: And then?",
    ];
    assert_eq!(talk.model.asked().pop().unwrap(), expected);
    assert_eq!(talk.recorded().await, 1);
}

#[tokio::test]
async fn when_a_summary_did_not_help_for_long_the_next_one_stands_for_all() {
    let answers = [
        said("Hello."),
        counted(120_000, looks_up(1)),
        counted(120_000, looks_up(2)),
        said("Ends well."),
    ];
    let talk = Talk::new(Model::new(None, answers)).await;
    talk.say("Hi.").await;
    talk.say("How does it end?").await;
    let first = [
        INSTRUCTIONS,
        "user: [summary 1]",
        "model: (page 1? signed 1) lookup(1)",
        "function: text of page 1",
    ];
    assert_eq!(talk.model.asked()[2], first);
    assert_eq!(talk.model.asked()[3], [INSTRUCTIONS, "user: [summary 2]"]);
}

#[tokio::test]
async fn a_summary_in_a_branch_is_not_the_sessions() {
    let answers = [counted(95_000, looks_up(1)), said("Ends well.")];
    let talk = Talk::new(Model::new(Some(100_000), answers)).await;
    let other = Arc::new(Model::default());
    let writer = LlmAgentBuilder::new("writer").model(other.clone() as Arc<dyn Llm>);
    let both = [agent(&talk.model, None), Arc::new(writer.build().unwrap()) as Arc<dyn Agent>];
    let runner = Runner::builder()
        .app_name(APP)
        .agent(Arc::new(ParallelAgent::new("both", both.into())))
        .session_service(talk.sessions.clone() as Arc<dyn SessionService>)
        .build()
        .unwrap();
    let talk = Talk { runner, ..talk };
    talk.say_with("How does it end?", RunConfig::default()).await;

    assert_eq!(talk.model.asked()[1], [INSTRUCTIONS, "user: [summary 1]"]);
    // It says nothing of what the other agent did.
    assert_eq!(talk.recorded().await, 0);
}

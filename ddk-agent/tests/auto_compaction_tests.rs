// Modified for DDK from ADK-Rust 77ec8a22 (crate name, summaries as LingXi's compaction asks for
// them, a model's limit holds for summaries, tests for conversations that are far too long and for
// a compactor the run brings).
//! Auto-compaction inside a run: an `LlmAgent` driven through a `Runner` by a scripted model
//! with a tiny context window compacts its history between tool calls, records each
//! compaction in the session, and compacts and resends a request the model rejects as too long.

use async_trait::async_trait;
use ddk_agent::LlmAgentBuilder;
use ddk_core::history::ProviderOrigin;
use ddk_core::intra_compaction::{
    COMPACTION_REQUEST_KEY, compaction_summary_text, estimate_content_tokens,
    is_compaction_summary, is_native_compaction,
};
use ddk_core::{
    AdkError, BudgetTracker, Content, ContextLimits, ErrorCategory, ErrorComponent, Event,
    FinishReason, IntraCompactionConfig, Llm, LlmEventSummarizer, LlmRequest, LlmResponse,
    LlmResponseStream, NativeCompaction, NativeCompactionRequest, Part, Result, RunBudget,
    RunConfig, SessionId, ToolContext, UserId,
};
use ddk_runner::compaction::{CompactionConfig, CompactionStrategy, TruncationCompaction};
use ddk_runner::{IntraInvocationCompactor, Runner};
use ddk_session::{CreateRequest, GetRequest, InMemorySessionService, SessionService};
use ddk_tool::FunctionTool;
use futures::StreamExt;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const APP: &str = "compaction";

/// Calls `lookup` until it has made `steps` calls, then answers. Without `steps`, it answers
/// every turn in other words. Summary requests get a short
/// summary. A request past `hard_limit` estimated tokens, for a summary too, is rejected inside
/// the stream, as providers reject a prompt longer than the context window. The request for a
/// summary alone has about 1,700.
struct Scripted {
    window: Option<u64>,
    /// In place of what the window tells.
    limits: Option<ContextLimits>,
    hard_limit: Option<u64>,
    /// How it counts tokens for its limit.
    chars_per_token: u32,
    /// Whether it says by how much a request is too long, as few providers do.
    tells_counts: bool,
    steps: AtomicUsize,
    /// After this many lookups, the next answer calls `transfer` once.
    hold_after: Option<usize>,
    held: std::sync::atomic::AtomicBool,
    lookups: AtomicUsize,
    requests: Mutex<Vec<Vec<Content>>>,
    summaries: AtomicUsize,
    /// What a summarizer sent for each summary, with its instructions.
    summarized: Mutex<Vec<String>>,
    /// The pages of the record that the summaries were asked of.
    pages_summarized: Mutex<BTreeSet<u64>>,
    rejections: AtomicUsize,
    rejected_summaries: AtomicUsize,
    /// When set, the model's provider compacts natively; `Some(false)` answers every
    /// compaction request with a plain reply instead.
    native: Option<bool>,
    native_requests: Mutex<Vec<LlmRequest>>,
    /// How long a summary takes to write.
    summary_delay: Duration,
    /// When each summary started and ended, and when each agent request arrived.
    timeline: Mutex<Vec<(&'static str, std::time::Instant)>>,
}

impl Scripted {
    fn new(window: Option<u64>, steps: usize) -> Arc<Self> {
        Self::with_limit(window, None, steps)
    }

    fn with_limit(window: Option<u64>, hard_limit: Option<u64>, steps: usize) -> Arc<Self> {
        Arc::new(Self {
            window,
            limits: None,
            hard_limit,
            chars_per_token: 4,
            tells_counts: true,
            steps: AtomicUsize::new(steps),
            hold_after: None,
            held: std::sync::atomic::AtomicBool::new(false),
            lookups: AtomicUsize::new(0),
            requests: Mutex::new(Vec::new()),
            summaries: AtomicUsize::new(0),
            summarized: Mutex::new(Vec::new()),
            pages_summarized: Mutex::default(),
            rejections: AtomicUsize::new(0),
            rejected_summaries: AtomicUsize::new(0),
            native: None,
            native_requests: Mutex::new(Vec::new()),
            summary_delay: Duration::ZERO,
            timeline: Mutex::new(Vec::new()),
        })
    }

    /// Claude at Anthropic, with a window of its own.
    fn claude(name: &str, window: u64, hard_limit: u64) -> Arc<Self> {
        let mut limits = ContextLimits::of_window(Some(window));
        limits.window_is_set = true;
        limits.claude = Some(name.to_string());
        let mut model = Arc::into_inner(Self::with_limit(None, Some(hard_limit), 0)).unwrap();
        model.limits = Some(limits);
        Arc::new(model)
    }

    /// The same model, which has a token for each character. In Chinese it is about so.
    fn counting_characters(self: Arc<Self>) -> Arc<Self> {
        let mut model = Arc::into_inner(self).unwrap();
        model.chars_per_token = 1;
        Arc::new(model)
    }

    /// The same model, which does not say by how much a request is too long.
    fn without_counts(self: Arc<Self>) -> Arc<Self> {
        let mut model = Arc::into_inner(self).unwrap();
        model.tells_counts = false;
        Arc::new(model)
    }

    /// The same model, with summaries that take `delay` to write.
    fn with_summary_delay(model: Arc<Self>, delay: Duration) -> Arc<Self> {
        let mut model = Arc::into_inner(model).unwrap();
        model.summary_delay = delay;
        Arc::new(model)
    }

    fn mark(&self, what: &'static str) {
        self.timeline.lock().unwrap().push((what, std::time::Instant::now()));
    }

    /// Whether an agent request arrived while a summary was being written.
    fn worked_during_a_summary(&self) -> bool {
        let timeline = self.timeline.lock().unwrap();
        let mut writing = false;
        timeline.iter().any(|(what, _)| match *what {
            "summary-start" => {
                writing = true;
                false
            }
            "summary-end" => {
                writing = false;
                false
            }
            _ => writing,
        })
    }

    /// A model whose provider compacts natively, or fails to when `works` is false. Its turns
    /// carry signed thinking and record the provider's origin.
    fn native(window: u64, steps: usize, works: bool) -> Arc<Self> {
        let mut model = Arc::into_inner(Self::new(Some(window), steps)).unwrap();
        model.native = Some(works);
        Arc::new(model)
    }

    fn native_requests(&self) -> Vec<LlmRequest> {
        self.native_requests.lock().unwrap().clone()
    }

    fn requests(&self) -> Vec<Vec<Content>> {
        self.requests.lock().unwrap().clone()
    }

    /// What was summarized, put together again from the parts it was sent in: each comes with
    /// the summary of those before it.
    fn summarized_text(&self) -> String {
        let asked = self.summarized.lock().unwrap();
        let parts = asked.iter().map(|prompt| {
            let (_, part) = prompt.split_once("\n\n").unwrap();
            match part.strip_prefix("summary of earlier conversation: ") {
                Some(part) => part.split_once('\n').unwrap().1,
                None => part,
            }
        });
        parts.collect()
    }

    fn sizes(&self) -> Vec<u64> {
        self.requests().iter().map(|contents| estimate_content_tokens(contents, 4)).collect()
    }
}

fn respond(content: Content) -> Result<LlmResponseStream> {
    let response = LlmResponse {
        content: Some(content),
        turn_complete: true,
        finish_reason: Some(FinishReason::Stop),
        ..Default::default()
    };
    Ok(Box::pin(futures::stream::iter([Ok(response)])))
}

/// A native turn: the provider's origin recorded, as an `ddk-model` client records it.
fn respond_natively(content: Content) -> Result<LlmResponseStream> {
    let mut response = LlmResponse {
        content: Some(content),
        turn_complete: true,
        finish_reason: Some(FinishReason::Stop),
        ..Default::default()
    };
    ProviderOrigin::new("scripted-vendor", "scripted").record(&mut response.provider_metadata);
    Ok(Box::pin(futures::stream::iter([Ok(response)])))
}

#[async_trait]
impl Llm for Scripted {
    fn name(&self) -> &str {
        "scripted"
    }

    fn context_window(&self) -> Option<u64> {
        self.window
    }

    fn context_limits(&self) -> ContextLimits {
        self.limits.clone().unwrap_or_else(|| ContextLimits::of_window(self.window))
    }

    fn native_compaction(&self) -> Option<NativeCompaction> {
        self.native.map(|_| NativeCompaction::new("scripted-vendor").keeping_thinking())
    }

    async fn generate_content(&self, req: LlmRequest, _stream: bool) -> Result<LlmResponseStream> {
        if let Some(works) = self.native
            && NativeCompactionRequest::of(&req).is_some()
        {
            self.mark("summary-start");
            tokio::time::sleep(self.summary_delay).await;
            self.mark("summary-end");
            self.native_requests.lock().unwrap().push(req);
            let count = self.native_requests.lock().unwrap().len();
            if !works {
                return respond(Content::new("model").with_text("I would rather keep going."));
            }
            let summary = format!("native summary {count}");
            return respond_natively(Content {
                role: "model".to_string(),
                parts: vec![
                    Part::Text { text: compaction_summary_text(&summary) },
                    Part::ServerToolResponse {
                        server_tool_response: json!({
                            "type": "scripted_message",
                            "adk_replay_only": true,
                            "adk_native_compaction": true,
                            "content": [{"type": "compaction", "content": summary, "signature": format!("sig-{count}")}],
                        }),
                    },
                ],
            });
        }
        // LingXi's compaction asks after the conversation, a summarizer with a text of it.
        let is_compaction = req
            .config
            .as_ref()
            .is_some_and(|config| config.extensions.contains_key(COMPACTION_REQUEST_KEY));
        let summary_request = is_compaction
            || req.contents[0].parts.iter().any(|part| {
                part.text().is_some_and(|text| text.contains("Please summarize the conversation"))
            });
        let tokens = estimate_content_tokens(&req.contents, self.chars_per_token);
        let too_long = self.hard_limit.filter(|limit| tokens > *limit);
        if summary_request && too_long.is_none() {
            self.mark("summary-start");
            tokio::time::sleep(self.summary_delay).await;
            self.mark("summary-end");
            let count = self.summaries.fetch_add(1, Ordering::SeqCst) + 1;
            if !is_compaction {
                let asked = req.contents[0].parts.iter().filter_map(Part::text).collect();
                self.summarized.lock().unwrap().push(asked);
            }
            self.pages_summarized.lock().unwrap().extend(pages(&req.contents));
            let summary = match is_compaction {
                true => format!("<summary>\nsummary {count}\n</summary>"),
                false => format!("summary {count}"),
            };
            return respond(Content::new("model").with_text(summary));
        }
        if let Some(limit) = too_long {
            if summary_request { &self.rejected_summaries } else { &self.rejections }
                .fetch_add(1, Ordering::SeqCst);
            let message = match self.tells_counts {
                true => format!("400: prompt is too long: {tokens} tokens > {limit} maximum"),
                false => "400: Your input exceeds the context window of this model.".to_string(),
            };
            let error = AdkError::new(
                ErrorComponent::Model,
                ErrorCategory::InvalidInput,
                "model.scripted.api_error",
                message,
            );
            return Ok(Box::pin(futures::stream::iter([Err(error)])));
        }
        self.mark("agent");
        self.requests.lock().unwrap().push(req.contents);
        // A provider takes time to answer, so its turn is recorded after the tool result
        // before it, as a session store can tell apart.
        tokio::time::sleep(Duration::from_millis(2)).await;
        let made = self.lookups.load(Ordering::SeqCst);
        if self.hold_after == Some(made) && !self.held.swap(true, Ordering::SeqCst) {
            return respond(Content {
                role: "model".to_string(),
                parts: vec![Part::FunctionCall {
                    name: "transfer".to_string(),
                    args: json!({ "amount": 10 }),
                    id: Some("call-hold".to_string()),
                    thought_signature: None,
                }],
            });
        }
        let steps = self.steps.load(Ordering::SeqCst);
        if steps == 0 {
            let turn = self.requests.lock().unwrap().len();
            return respond(Content::new("model").with_text(format!("done with turn {turn}")));
        }
        if made >= steps {
            return respond(Content::new("model").with_text(format!("done after {made} lookups")));
        }
        let call = self.lookups.fetch_add(1, Ordering::SeqCst) + 1;
        let lookup = Part::FunctionCall {
            name: "lookup".to_string(),
            args: json!({ "page": call }),
            id: Some(format!("call-{call}")),
            thought_signature: None,
        };
        if self.native.is_some() {
            let thinking = Part::Thinking {
                thinking: String::new(),
                signature: Some(format!("think-{call}")),
            };
            return respond_natively(Content {
                role: "model".to_string(),
                parts: vec![thinking, lookup],
            });
        }
        respond(Content { role: "model".to_string(), parts: vec![lookup] })
    }
}

/// A `lookup` tool whose every result is about 2,500 estimated tokens.
fn lookup() -> Arc<FunctionTool> {
    Arc::new(FunctionTool::new(
        "lookup",
        "reads one page of the record",
        |_ctx: Arc<dyn ToolContext>, args: Value| async move {
            Ok(json!({ "page": args["page"], "text": "record line ".repeat(800) }))
        },
    ))
}

/// How a test configures the runner's compaction.
#[derive(Default)]
struct Setup {
    intra: Option<IntraCompactionConfig>,
    summarizer: Option<Arc<dyn ddk_core::BaseEventsSummarizer>>,
    strategy: Option<CompactionConfig>,
}

impl Setup {
    fn intra(config: IntraCompactionConfig) -> Self {
        Self { intra: Some(config), ..Self::default() }
    }

    fn off() -> Self {
        Self::intra(IntraCompactionConfig::disabled())
    }
}

async fn runner(model: Arc<Scripted>, setup: Setup) -> (Runner, Arc<InMemorySessionService>) {
    let sessions = Arc::new(InMemorySessionService::new());
    sessions
        .create(CreateRequest {
            app_name: APP.to_string(),
            user_id: "u".to_string(),
            session_id: Some("s".to_string()),
            state: HashMap::new(),
        })
        .await
        .unwrap();
    (runner_over(model, setup, sessions.clone()), sessions)
}

/// A runner that goes on with the session in `sessions`.
fn runner_over(
    model: Arc<Scripted>,
    setup: Setup,
    sessions: Arc<InMemorySessionService>,
) -> Runner {
    let transfer = FunctionTool::new(
        "transfer",
        "moves money",
        |_ctx: Arc<dyn ToolContext>, _args: Value| async move { Ok(json!({ "ok": true })) },
    );
    let agent = LlmAgentBuilder::new("reader")
        .instruction("Read every page, then answer.")
        .model(model as Arc<dyn Llm>)
        .tool(lookup())
        .tool(Arc::new(transfer))
        .require_tool_confirmation("transfer")
        .max_iterations(200)
        .build()
        .unwrap();
    let mut builder = Runner::builder()
        .app_name(APP)
        .agent(Arc::new(agent))
        .session_service(sessions as Arc<dyn SessionService>);
    if let Some(config) = setup.intra {
        builder = builder.intra_compaction_config(config);
    }
    if let Some(summarizer) = setup.summarizer {
        builder = builder.intra_compaction_summarizer(summarizer);
    }
    if let Some(strategy) = setup.strategy {
        builder = builder.context_compaction(strategy);
    }
    builder.build().unwrap()
}

/// Another store with the same session.
async fn copy_of(sessions: &InMemorySessionService) -> Arc<InMemorySessionService> {
    let copy = Arc::new(InMemorySessionService::new());
    copy.create(CreateRequest {
        app_name: APP.to_string(),
        user_id: "u".to_string(),
        session_id: Some("s".to_string()),
        state: HashMap::new(),
    })
    .await
    .unwrap();
    for event in session_events(sessions).await {
        copy.append_event("s", event).await.unwrap();
    }
    copy
}

async fn run(runner: &Runner, text: &str, config: Option<RunConfig>) -> Vec<Result<Event>> {
    runner
        .run_with_config(
            UserId::try_from("u").unwrap(),
            SessionId::try_from("s").unwrap(),
            Content::new("user").with_text(text),
            config,
        )
        .await
        .unwrap()
        .collect()
        .await
}

fn compactions(events: &[Result<Event>]) -> usize {
    events
        .iter()
        .filter(|event| event.as_ref().is_ok_and(|event| event.actions.compaction.is_some()))
        .count()
}

fn final_text(events: &[Result<Event>]) -> Option<String> {
    events.iter().rev().filter_map(|event| event.as_ref().ok()).find_map(|event| {
        let content = event.content()?;
        let text: String = content.parts.iter().filter_map(Part::text).collect();
        text.starts_with("done").then_some(text)
    })
}

fn errors(events: &[Result<Event>]) -> Vec<String> {
    events.iter().filter_map(|event| event.as_ref().err()).map(ToString::to_string).collect()
}

/// Every function response in a request answers a call made earlier in it.
fn balanced(contents: &[Content]) -> bool {
    let mut called = HashSet::new();
    contents.iter().flat_map(|content| &content.parts).all(|part| match part {
        Part::FunctionCall { id, .. } => {
            called.insert(id.clone());
            true
        }
        Part::FunctionResponse { id, .. } => called.contains(id),
        _ => true,
    })
}

/// The pages of the record in `contents`.
fn pages(contents: &[Content]) -> impl Iterator<Item = u64> {
    contents.iter().flat_map(|content| &content.parts).filter_map(|part| match part {
        Part::FunctionResponse { function_response, .. } => {
            function_response.response["page"].as_u64()
        }
        _ => None,
    })
}

/// A summary by the agent's model or a summarizer.
fn is_summary(content: &Content) -> bool {
    is_compaction_summary(content) && !is_native_compaction(content)
}

#[tokio::test]
async fn a_long_tool_loop_compacts_between_model_calls_and_completes() {
    // A 20,000-token window: compaction at 18,000 tokens, about seven lookups in.
    let model = Scripted::new(Some(20_000), 20);
    let (runner, sessions) = runner(model.clone(), Setup::default()).await;

    let events = run(&runner, "read the record", None).await;

    assert_eq!(errors(&events), Vec::<String>::new());
    assert_eq!(final_text(&events).as_deref(), Some("done after 20 lookups"));
    let compacted = compactions(&events);
    assert!(compacted >= 2, "compacted {compacted} times within one run");
    assert_eq!(model.summaries.load(Ordering::SeqCst), compacted);
    // No request reaches the window, and every request keeps each response with its call.
    let sizes = model.sizes();
    assert!(sizes.iter().all(|size| *size < 20_000), "request sizes {sizes:?}");
    assert!(model.requests().iter().all(|contents| balanced(contents)));
    // The latest request starts from a summary, after the instructions.
    let last = model.requests().pop().unwrap();
    assert!(is_summary(&last[1]), "{last:?}");

    // The session records each compaction, so the next run starts from the latest summary.
    let session = sessions
        .get(GetRequest {
            app_name: APP.to_string(),
            user_id: "u".to_string(),
            session_id: "s".to_string(),
            num_recent_events: None,
            after: None,
        })
        .await
        .unwrap();
    let recorded = session.events().all().iter().filter(|e| e.actions.compaction.is_some()).count();
    assert_eq!(recorded, compacted);
    let before = model.requests().len();
    let events = run(&runner, "and the summary?", None).await;
    assert_eq!(errors(&events), Vec::<String>::new());
    let next = &model.requests()[before];
    assert!(is_summary(&next[1]), "the next run starts from the summary: {next:?}");
    assert!(estimate_content_tokens(next, 4) < 18_000);
}

#[tokio::test]
async fn without_auto_compaction_the_history_grows_every_call() {
    let model = Scripted::new(Some(20_000), 12);
    let (runner, _) = runner(model.clone(), Setup::off()).await;

    let events = run(&runner, "read the record", None).await;

    assert_eq!(compactions(&events), 0);
    assert_eq!(model.summaries.load(Ordering::SeqCst), 0);
    let sizes = model.sizes();
    assert!(sizes.windows(2).all(|pair| pair[1] > pair[0]), "sizes {sizes:?}");
    assert!(*sizes.last().unwrap() > 20_000);
}

#[tokio::test]
async fn a_run_config_turns_compaction_off_for_one_run() {
    let model = Scripted::new(Some(20_000), 12);
    let (runner, _) = runner(model.clone(), Setup::default()).await;
    let config = RunConfig::builder().intra_compaction(IntraCompactionConfig::disabled()).build();

    let events = run(&runner, "read the record", Some(config)).await;

    assert_eq!(compactions(&events), 0);
    assert_eq!(model.summaries.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_compactor_that_the_run_brings_records_its_compactions_as_well() {
    let model = Scripted::new(Some(20_000), 20);
    let (runner, sessions) = runner(model.clone(), Setup::off()).await;
    let compactor = IntraInvocationCompactor::with_model_summary(IntraCompactionConfig::default());
    let config = RunConfig { history_compactor: Some(compactor.for_run()), ..RunConfig::default() };

    let events = run(&runner, "read the record", Some(config)).await;

    assert_eq!(final_text(&events).as_deref(), Some("done after 20 lookups"));
    let recorded = session_events(&sessions).await;
    let recorded = recorded.iter().filter(|event| event.actions.compaction.is_some()).count();
    assert!(recorded > 0);
    assert_eq!(
        (compactions(&events), model.summaries.load(Ordering::SeqCst)),
        (recorded, recorded)
    );
}

#[tokio::test]
async fn a_fixed_threshold_takes_precedence_over_the_window() {
    // The window would allow 90,000 tokens; the fixed threshold compacts at 10,000.
    let model = Scripted::new(Some(100_000), 12);
    let (runner, _) =
        runner(model.clone(), Setup::intra(IntraCompactionConfig::at_tokens(10_000))).await;

    let events = run(&runner, "read the record", None).await;

    assert!(compactions(&events) >= 1);
    assert!(model.sizes().iter().all(|size| *size < 14_000), "sizes {:?}", model.sizes());
}

/// Counts its calls and keeps the first entry and the four most recent.
struct CountingTruncation(Arc<AtomicUsize>);

#[async_trait]
impl CompactionStrategy for CountingTruncation {
    async fn compact(
        &self,
        events: Vec<Event>,
        budget: usize,
    ) -> std::result::Result<Vec<Event>, AdkError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        TruncationCompaction { preserve_recent: 4 }.compact(events, budget).await
    }
}

#[tokio::test]
async fn a_compaction_strategy_takes_the_place_of_the_summary() {
    let model = Scripted::new(Some(20_000), 12);
    let calls = Arc::new(AtomicUsize::new(0));
    let strategy = CountingTruncation(calls.clone());
    let setup = Setup {
        strategy: Some(CompactionConfig::new(Box::new(strategy), 12_000)),
        ..Setup::default()
    };
    let (runner, _) = runner(model.clone(), setup).await;

    let events = run(&runner, "read the record", None).await;

    assert_eq!(errors(&events), Vec::<String>::new());
    assert!(calls.load(Ordering::SeqCst) >= 1, "the strategy ran");
    assert_eq!(model.summaries.load(Ordering::SeqCst), 0, "no summary was asked for");
    assert!(model.sizes().iter().all(|size| *size < 16_000), "sizes {:?}", model.sizes());
    assert!(model.requests().iter().all(|contents| balanced(contents)));
}

/// Summarizes with a fixed text, counting its calls.
struct FixedSummary(Arc<AtomicUsize>);

#[async_trait]
impl ddk_core::BaseEventsSummarizer for FixedSummary {
    async fn summarize_events(&self, events: &[Event]) -> Result<Option<Event>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let mut event = Event::new("summary");
        event.set_content(Content::new("model").with_text(format!("{} entries", events.len())));
        Ok(Some(event))
    }
}

#[tokio::test]
async fn a_configured_summarizer_writes_the_summary() {
    let model = Scripted::new(Some(20_000), 12);
    let calls = Arc::new(AtomicUsize::new(0));
    let summarizer = Arc::new(FixedSummary(calls.clone()));
    let setup = Setup { summarizer: Some(summarizer), ..Setup::default() };
    let (runner, _) = runner(model.clone(), setup).await;

    let events = run(&runner, "read the record", None).await;

    assert!(compactions(&events) >= 1);
    assert_eq!(calls.load(Ordering::SeqCst), compactions(&events));
    assert_eq!(model.summaries.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_request_rejected_as_too_long_is_compacted_and_sent_once_more() {
    // The threshold is far above the model's real limit, so only the rejection compacts.
    let model = Scripted::with_limit(None, Some(15_000), 12);
    let (runner, _) =
        runner(model.clone(), Setup::intra(IntraCompactionConfig::at_tokens(1_000_000))).await;

    let events = run(&runner, "read the record", None).await;

    assert_eq!(errors(&events), Vec::<String>::new());
    assert_eq!(final_text(&events).as_deref(), Some("done after 12 lookups"));
    let rejections = model.rejections.load(Ordering::SeqCst);
    assert!(rejections >= 1);
    // Each rejection is answered by exactly one compaction and one resend.
    assert_eq!(compactions(&events), rejections);
    assert_eq!(model.summaries.load(Ordering::SeqCst), rejections);
}

#[tokio::test]
async fn a_rejected_history_of_few_long_entries_is_compacted() {
    // Four lookups are too long for the model, and fewer entries than a compaction may keep.
    let model = Scripted::with_limit(None, Some(9_000), 8);
    let (runner, _) = runner(model.clone(), Setup::default()).await;

    let events = run(&runner, "read the record", None).await;

    assert_eq!(errors(&events), Vec::<String>::new());
    assert_eq!(final_text(&events).as_deref(), Some("done after 8 lookups"));
    let rejections = model.rejections.load(Ordering::SeqCst);
    assert!(rejections >= 1);
    assert_eq!(compactions(&events), rejections);
}

#[tokio::test]
async fn a_run_ends_when_the_summaries_do_not_help_for_long() {
    // After each summary there is room for two more lookups.
    let model = Scripted::with_limit(None, Some(9_000), 40);
    let (runner, _) = runner(model.clone(), Setup::default()).await;

    let events = run(&runner, "read the record", None).await;

    let errors = errors(&events);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("Autocompact is thrashing"), "{errors:?}");
    assert!(!errors[0].contains("too long"), "and not what the provider said: {errors:?}");
    assert_eq!(compactions(&events), 3, "and each time it was soon too long again");
}

#[tokio::test]
async fn a_window_that_is_too_long_for_a_summarizer_goes_to_it_in_parts() {
    let model = Scripted::with_limit(None, Some(1_500), 0);
    let summarizer = Arc::new(LlmEventSummarizer::new(model.clone()));
    let setup = Setup { summarizer: Some(summarizer), ..Setup::default() };
    let (runner, _) = runner(model.clone(), setup).await;
    // Two long messages, then small talk, which alone stays.
    for text in ["first page ".repeat(220), "second page ".repeat(285)] {
        assert_eq!(errors(&run(&runner, &text, None).await), Vec::<String>::new());
    }
    let mut compacted = 0;
    for _ in 0..12 {
        let events = run(&runner, &"and then? ".repeat(8), None).await;
        assert_eq!(errors(&events), Vec::<String>::new());
        compacted += compactions(&events);
    }

    assert_eq!(compacted, 1);
    assert_eq!(model.rejections.load(Ordering::SeqCst), 1);
    assert_eq!(model.rejected_summaries.load(Ordering::SeqCst), 1);
    let summaries = model.summaries.load(Ordering::SeqCst);
    assert!(summaries > 1);
    let summarized = model.summarized_text();
    assert_eq!(summarized.matches("first page ").count(), 220, "nothing is left out");
    assert_eq!(summarized.matches("second page ").count(), 285, "nothing is left out");
    // What the model reads from then on is the last of them.
    let last = model.requests().pop().unwrap();
    assert!(is_summary(&last[1]), "{last:?}");
    let notice = last[1].parts[0].text().unwrap();
    assert!(notice.contains(&format!("summary {summaries}")), "{notice}");
}

#[tokio::test]
async fn a_long_session_goes_on_with_a_model_that_takes_in_much_less() {
    let large = Scripted::new(None, 24);
    let (before, sessions) = runner(large.clone(), Setup::off()).await;
    assert_eq!(errors(&run(&before, "read the record", None).await), Vec::<String>::new());
    assert!(*large.sizes().last().unwrap() > 50_000);

    let models = [
        Scripted::with_limit(Some(10_000), Some(10_000), 0),
        Scripted::with_limit(None, Some(10_000), 0),
        Scripted::with_limit(None, Some(40_000), 0).counting_characters(),
        // Its last round would stay beside a summary, whatever the length.
        Scripted::claude("claude-opus-5-5", 50_000, 30_000),
    ];
    for small in models {
        let limits = small.context_limits();
        let copy = copy_of(&sessions).await;
        let runner = runner_over(small.clone(), Setup::default(), copy);
        let events = run(&runner, "what did you find?", None).await;

        assert_eq!(errors(&events), Vec::<String>::new(), "{limits:?}");
        assert_eq!(final_text(&events).as_deref(), Some("done with turn 1"));
        // Each page is in a summary or still there, and the last answer always is.
        let asked = small.requests().remove(0);
        let mut read = small.pages_summarized.lock().unwrap().clone();
        read.extend(pages(&asked));
        assert_eq!(read, (1..=24).collect(), "{limits:?}");
        assert!(asked.contains(&Content::new("model").with_text("done after 24 lookups")));
        // The smaller ones could take in three pages. That would soon be too long again.
        assert!(small.sizes()[0] < 5_000, "{limits:?}: {:?}", small.sizes());
        // The session has the compaction, so the next turn starts from it.
        let rejected = small.rejections.load(Ordering::SeqCst);
        assert_eq!(errors(&run(&runner, "thanks", None).await), Vec::<String>::new());
        assert_eq!(small.rejections.load(Ordering::SeqCst), rejected, "{limits:?}");
    }
}

#[tokio::test]
async fn a_session_goes_on_when_nobody_says_by_how_much_it_is_too_long() {
    // Four of six pages stay beside the first summary, which is still too much. Of 24 pages, no
    // request for a summary is short enough, so they are read in parts.
    for (lookups, limit, tries) in [(6, 7_000, 2), (24, 10_000, 1)] {
        let (before, sessions) = runner(Scripted::new(None, lookups), Setup::off()).await;
        assert_eq!(errors(&run(&before, "read the record", None).await), Vec::<String>::new());

        let small = Scripted::with_limit(None, Some(limit), 0).without_counts();
        let runner = runner_over(small.clone(), Setup::default(), sessions);
        let events = run(&runner, "what did you find?", None).await;

        assert_eq!(errors(&events), Vec::<String>::new(), "{lookups} pages");
        assert_eq!(small.rejections.load(Ordering::SeqCst), tries, "{lookups} pages");
        assert_eq!(compactions(&events), tries, "{lookups} pages");
        // Each page is in a summary or still there.
        let mut read = small.pages_summarized.lock().unwrap().clone();
        read.extend(pages(&small.requests()[0]));
        let in_parts = small.summarized_text();
        let all = 1..=lookups as u64;
        read.extend(all.clone().filter(|page| in_parts.contains(&format!("{{\"page\":{page},"))));
        assert_eq!(read, all.collect());
    }
}

#[tokio::test]
async fn the_last_round_stays_when_it_has_more_than_half_of_the_room() {
    let (before, sessions) = runner(Scripted::new(None, 24), Setup::off()).await;
    assert_eq!(errors(&run(&before, "read the record", None).await), Vec::<String>::new());

    let small = Scripted::with_limit(Some(10_000), Some(10_000), 0);
    let runner = runner_over(small.clone(), Setup::default(), sessions);
    let question = format!("what did you find? {}", "I need it. ".repeat(2_200));
    assert_eq!(errors(&run(&runner, &question, None).await), Vec::<String>::new());

    let asked = small.requests().remove(0);
    let said = |role: &str, text: &str| Content::new(role).with_text(text);
    assert_eq!(asked[2..], [said("model", "done after 24 lookups"), said("user", &question)]);
}

#[tokio::test]
async fn a_person_gets_a_summary_of_more_than_the_model_takes_in() {
    let (before, sessions) = runner(Scripted::new(None, 24), Setup::off()).await;
    assert_eq!(errors(&run(&before, "read the record", None).await), Vec::<String>::new());

    let small = Scripted::with_limit(Some(10_000), Some(10_000), 0);
    let runner = runner_over(small.clone(), Setup::off(), sessions);
    let (user, session) = (UserId::try_from("u").unwrap(), SessionId::try_from("s").unwrap());
    let summary = runner.compact(user, session, None).await.unwrap().actions.compaction.unwrap();

    let summary = summary.compacted_content.parts[0].text().unwrap().to_string();
    assert!(!summary.contains("NOT covered"), "{summary}");
    assert_eq!(*small.pages_summarized.lock().unwrap(), (1..=24).collect());
    assert_eq!(errors(&run(&runner, "what did you find?", None).await), Vec::<String>::new());
}

#[tokio::test]
async fn a_result_longer_than_the_model_takes_in_does_not_end_the_session() {
    // One lookup alone is too long, also for a request that asks for a summary of it.
    let model = Scripted::with_limit(None, Some(2_000), 1);
    let (runner, _) = runner(model.clone(), Setup::default()).await;

    let events = run(&runner, "read the record", None).await;

    assert_eq!(errors(&events), Vec::<String>::new());
    assert_eq!(final_text(&events).as_deref(), Some("done after 1 lookups"));
    let summarized = model.summarized_text();
    assert_eq!(summarized.matches("record line").count(), 800, "the whole result was read");
}

#[tokio::test]
async fn a_summary_that_is_written_in_parts_is_no_failure() {
    let model = Scripted::with_limit(Some(2_000), Some(2_000), 1);
    let (runner, _) = runner(model.clone(), Setup::default()).await;
    for page in 1..=4 {
        model.steps.store(page, Ordering::SeqCst);
        let events = run(&runner, "read one more page", None).await;
        assert_eq!(errors(&events), Vec::<String>::new());
        assert_eq!(compactions(&events), 1, "page {page}");
        // The next page does not come right after the summary.
        for _ in 0..3 {
            assert_eq!(errors(&run(&runner, "thanks", None).await), Vec::<String>::new());
        }
    }
    // So the agent went on to look at the length before each call.
    assert_eq!(model.rejections.load(Ordering::SeqCst), 0);

    // One such page right after another is no use.
    model.steps.store(10, Ordering::SeqCst);
    let errors = errors(&run(&runner, "read all of it", None).await);
    assert!(errors[0].contains("Autocompact is thrashing"), "{errors:?}");
    assert!(model.lookups.load(Ordering::SeqCst) < 10);
}

#[tokio::test]
async fn a_question_stays_beside_the_summary_of_what_is_too_long() {
    let (before, sessions) = runner(Scripted::new(None, 1), Setup::off()).await;
    assert_eq!(errors(&run(&before, "read the record", None).await), Vec::<String>::new());
    // A session tells the question from the answer before it when they are a millisecond apart.
    tokio::time::sleep(Duration::from_millis(2)).await;

    let model = Scripted::with_limit(None, Some(2_000), 0);
    let runner = runner_over(model.clone(), Setup::default(), sessions);
    let tracker = Arc::new(BudgetTracker::new(RunBudget::new()));
    let config = RunConfig { budget_tracker: Some(tracker.clone()), ..RunConfig::default() };
    let events = run(&runner, "what did you find?", Some(config)).await;

    assert_eq!(errors(&events), Vec::<String>::new());
    let calls = [&model.summaries, &model.rejected_summaries, &model.rejections];
    let calls: usize = calls.map(|count| count.load(Ordering::SeqCst)).iter().sum();
    assert_eq!(tracker.usage().model_calls, (calls + 1) as u64, "every call counts for the run");
    let asked = model.requests().remove(0);
    let summary = asked[1].parts[0].text().unwrap();
    let last = model.summaries.load(Ordering::SeqCst);
    assert!(summary.contains(&format!("\n\nSummary:\nsummary {last}\n\n")), "{summary}");
    assert!(!summary.contains("NOT covered"), "{summary}");
    assert_eq!(asked[2..], [Content::new("user").with_text("what did you find?")]);
}

#[tokio::test]
async fn a_message_in_between_may_be_longer_than_the_model_takes_in() {
    let (before, sessions) = runner(Scripted::new(None, 0), Setup::off()).await;
    let story = format!("It began {}and ended.", "and went on ".repeat(2_000));
    for text in ["hello", "how are you?", &story, "nice, no?", "and now?"] {
        assert_eq!(errors(&run(&before, text, None).await), Vec::<String>::new());
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    for window in [Some(4_000), None] {
        let small = Scripted::with_limit(window, Some(4_000), 0);
        let runner = runner_over(small.clone(), Setup::default(), copy_of(&sessions).await);
        let events = run(&runner, "what happened?", None).await;

        assert_eq!(errors(&events), Vec::<String>::new(), "{window:?}");
        // It is not tried again before there is room.
        assert_eq!(small.rejections.load(Ordering::SeqCst), usize::from(window.is_none()));
        let read = small.summarized_text();
        assert!(read.contains(&format!("user: {story}\n")), "{window:?}");
        assert!(!read.contains("what happened?"), "{window:?}");
        let asked = small.requests().remove(0);
        assert!(is_summary(&asked[1]), "{asked:?}");
        assert_eq!(asked[2..], [Content::new("user").with_text("what happened?")]);
    }
}

#[tokio::test]
async fn a_conversation_with_more_tokens_than_estimated_is_shortened_as_well() {
    // The result has 9,600.
    let model = Scripted::with_limit(None, Some(4_000), 1).counting_characters();
    let (runner, _) = runner(model.clone(), Setup::default()).await;

    let events = run(&runner, "read the record", None).await;

    assert_eq!(errors(&events), Vec::<String>::new());
    assert_eq!(final_text(&events).as_deref(), Some("done after 1 lookups"));
}

#[tokio::test]
async fn a_request_rejected_again_after_compaction_fails_the_run() {
    // Every request is too long, the instructions alone included.
    let model = Scripted::with_limit(None, Some(1), 12);
    let (runner, _) = runner(model.clone(), Setup::default()).await;

    let events = run(&runner, "read the record", None).await;

    let errors = errors(&events);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("prompt is too long"), "{errors:?}");
    // Without all of the conversation it would still be too long, so no summary is asked for.
    assert_eq!(model.rejections.load(Ordering::SeqCst), 1);
    assert_eq!(model.rejected_summaries.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn without_a_compactor_a_rejected_request_fails_the_run() {
    let model = Scripted::with_limit(None, Some(15_000), 12);
    let (runner, _) = runner(model.clone(), Setup::off()).await;

    let events = run(&runner, "read the record", None).await;

    let errors = errors(&events);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(model.rejections.load(Ordering::SeqCst), 1);
    assert_eq!(model.summaries.load(Ordering::SeqCst), 0);
}

fn holds_the_call(contents: &[Content]) -> bool {
    let parts = || contents.iter().flat_map(|content| &content.parts);
    parts().any(|part| {
        matches!(part, Part::FunctionCall { id: Some(id), .. } if id == "call-hold")
    }) && parts().any(|part| {
        matches!(
            part,
            Part::FunctionResponse { function_response, id: Some(id), .. }
                if id == "call-hold" && ddk_core::is_confirmation_pending(&function_response.response)
        )
    })
}

#[tokio::test]
async fn a_call_held_for_confirmation_stays_in_every_compacted_request() {
    let model = Arc::new(Scripted {
        hold_after: Some(6),
        ..Arc::into_inner(Scripted::new(Some(20_000), 10)).unwrap()
    });
    let (runner, _) = runner(model.clone(), Setup::default()).await;

    // The run ends with `transfer` held for a decision.
    let first = run(&runner, "read the record", None).await;
    assert_eq!(errors(&first), Vec::<String>::new());
    assert!(model.held.load(Ordering::SeqCst));
    let held_at = model.requests().len();

    // The next run, with no decision, compacts what came before the held call only.
    let second = run(&runner, "carry on", None).await;
    assert_eq!(errors(&second), Vec::<String>::new());
    assert!(compactions(&second) >= 1, "the second run compacted");
    let requests = model.requests();
    assert!(requests[held_at..].iter().all(|contents| holds_the_call(contents)));
    assert!(requests[held_at..].iter().all(|contents| balanced(contents)));
}

async fn session_events(sessions: &InMemorySessionService) -> Vec<Event> {
    sessions
        .get(GetRequest {
            app_name: APP.to_string(),
            user_id: "u".to_string(),
            session_id: "s".to_string(),
            num_recent_events: None,
            after: None,
        })
        .await
        .unwrap()
        .events()
        .all()
}

#[tokio::test]
async fn a_model_that_compacts_natively_writes_the_summary_and_reads_it_back() {
    let model = Scripted::native(20_000, 20, true);
    let (runner, sessions) = runner(model.clone(), Setup::default()).await;

    let events = run(&runner, "read the record", None).await;

    assert_eq!(errors(&events), Vec::<String>::new());
    assert_eq!(final_text(&events).as_deref(), Some("done after 20 lookups"));
    let compacted = compactions(&events);
    assert!(compacted >= 1, "compacted {compacted} times");
    assert_eq!(model.native_requests().len(), compacted, "the provider wrote every summary");
    assert_eq!(model.summaries.load(Ordering::SeqCst), 0, "the runner's summarizer never ran");
    // The provider reads the conversation with the agent's instructions and tools.
    let asked = &model.native_requests()[0];
    assert_eq!(asked.contents[0].role, "system");
    assert!(asked.tools.contains_key("lookup") && asked.tools.contains_key("transfer"));
    // Every later request opens with the signed compaction, after the instructions.
    let last = model.requests().pop().unwrap();
    assert!(is_native_compaction(&last[1]), "{last:?}");
    assert!(model.requests().iter().all(|contents| balanced(contents)));

    // The session records the compaction with the provider's origin, so the next run replays
    // the signed copy to the same provider.
    let recorded: Vec<Event> = session_events(&sessions)
        .await
        .into_iter()
        .filter(|event| event.actions.compaction.is_some())
        .collect();
    assert_eq!(recorded.len(), compacted);
    let latest = recorded.last().unwrap();
    assert!(is_native_compaction(&latest.actions.compaction.as_ref().unwrap().compacted_content));
    assert_eq!(
        ProviderOrigin::of_response(latest.llm_response.provider_metadata.as_ref()),
        Some(ProviderOrigin::new("scripted-vendor", "scripted"))
    );
    let before = model.requests().len();
    let events = run(&runner, "and the summary?", None).await;
    assert_eq!(errors(&events), Vec::<String>::new());
    let next = &model.requests()[before];
    assert!(is_native_compaction(&next[1]), "the next run starts from it: {next:?}");
}

#[tokio::test]
async fn a_native_compaction_that_fails_falls_back_to_the_agents_model() {
    let model = Scripted::native(20_000, 12, false);
    let (runner, _) = runner(model.clone(), Setup::default()).await;

    let events = run(&runner, "read the record", None).await;

    assert_eq!(errors(&events), Vec::<String>::new());
    let compacted = compactions(&events);
    assert!(compacted >= 1);
    assert!(!model.native_requests().is_empty(), "the provider was asked first");
    assert_eq!(model.summaries.load(Ordering::SeqCst), compacted);
    let last = model.requests().pop().unwrap();
    assert!(is_summary(&last[1]) && !is_native_compaction(&last[1]), "{last:?}");
}

#[tokio::test]
async fn a_provider_that_failed_to_compact_is_not_asked_again_at_once() {
    // Its turn comes at 80,000 tokens, and that of the agent's model at 90,000.
    let model = Scripted::native(100_000, 36, false);
    let (runner, _) = runner(model.clone(), Setup::default()).await;

    let events = run(&runner, "read the record", None).await;

    assert_eq!(errors(&events), Vec::<String>::new());
    let last = *model.sizes().last().unwrap();
    assert!((85_000..90_000).contains(&last), "{last}");
    assert_eq!((model.native_requests().len(), compactions(&events)), (1, 0));
}

#[tokio::test]
async fn a_summary_that_a_person_asks_for_is_not_left_to_the_provider() {
    let model = Scripted::native(20_000, 1, true);
    let (runner, _) = runner(model.clone(), Setup::default()).await;
    assert_eq!(errors(&run(&runner, "read the record", None).await), Vec::<String>::new());

    let (user, session) = (UserId::try_from("u").unwrap(), SessionId::try_from("s").unwrap());
    let event = runner.compact(user, session, None).await.unwrap();

    assert!(is_summary(&event.actions.compaction.unwrap().compacted_content));
    assert_eq!((model.native_requests().len(), model.summaries.load(Ordering::SeqCst)), (0, 1));
}

#[tokio::test]
async fn the_applications_summarizer_writes_the_summary_that_a_person_asks_for() {
    let written = Arc::new(AtomicUsize::new(0));
    let summarizer = Some(Arc::new(FixedSummary(written.clone())) as _);
    let model = Scripted::new(None, 0);
    let (runner, _) = runner(model.clone(), Setup { summarizer, ..Setup::default() }).await;
    let compact = || {
        let (user, session) = (UserId::try_from("u").unwrap(), SessionId::try_from("s").unwrap());
        runner.compact(user, session, None)
    };
    // A summary of so little is longer than what it stands for.
    assert_eq!(errors(&run(&runner, "hello", None).await), Vec::<String>::new());
    let error = compact().await.unwrap_err().message;
    let expected = "Compaction failed · there is no summary that is shorter than the conversation";
    assert_eq!((error.as_str(), written.load(Ordering::SeqCst)), (expected, 1));

    model.steps.store(1, Ordering::SeqCst);
    assert_eq!(errors(&run(&runner, "read the record", None).await), Vec::<String>::new());
    let event = compact().await.unwrap();
    assert!(is_summary(&event.actions.compaction.unwrap().compacted_content));
    let error = compact().await.unwrap_err().message;
    assert_eq!(error, "Not enough messages to compact.");
    assert_eq!(written.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn native_compaction_can_be_turned_off() {
    let model = Scripted::native(20_000, 12, true);
    let config = IntraCompactionConfig::default().with_native(false);
    let (runner, _) = runner(model.clone(), Setup::intra(config)).await;

    let events = run(&runner, "read the record", None).await;

    assert!(compactions(&events) >= 1);
    assert!(model.native_requests().is_empty());
    assert_eq!(model.summaries.load(Ordering::SeqCst), compactions(&events));
}

#[tokio::test]
async fn a_background_compaction_is_written_while_the_agent_goes_on() {
    // Summaries take 40 ms; the agent's calls answer in about 2 ms.
    let model =
        Scripted::with_summary_delay(Scripted::native(20_000, 20, true), Duration::from_millis(40));
    let config = IntraCompactionConfig::default().in_background(0.6);
    let (runner, _) = runner(model.clone(), Setup::intra(config)).await;

    let events = run(&runner, "read the record", None).await;

    assert_eq!(errors(&events), Vec::<String>::new());
    assert_eq!(final_text(&events).as_deref(), Some("done after 20 lookups"));
    assert!(compactions(&events) >= 1);
    assert!(
        model.worked_during_a_summary(),
        "the agent kept calling the model while it was summarized"
    );
    let sizes = model.sizes();
    assert!(sizes.iter().all(|size| *size < 20_000), "request sizes {sizes:?}");
    assert!(model.requests().iter().all(|contents| balanced(contents)));
}

#[tokio::test]
async fn a_summary_started_at_the_end_of_a_turn_opens_the_next_turn() {
    // Four lookups take the last request of the first turn past the background threshold
    // (60% of 16,000 tokens) and below the threshold itself.
    let model = Scripted::native(20_000, 4, true);
    let config = IntraCompactionConfig::default().in_background(0.6);
    let (runner, sessions) = runner(model.clone(), Setup::intra(config)).await;

    let first = run(&runner, "read the record", None).await;
    assert_eq!(errors(&first), Vec::<String>::new());
    assert_eq!(compactions(&first), 0, "the first turn did not wait for a summary");
    // The person takes a moment to reply; the summary is ready by then.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(model.native_requests().len(), 1, "a summary started during the first turn");
    let before = model.requests().len();
    let second = run(&runner, "and the summary?", None).await;

    assert_eq!(errors(&second), Vec::<String>::new());
    assert_eq!(compactions(&second), 1);
    assert_eq!(model.native_requests().len(), 1, "the next turn wrote no summary of its own");
    let next = &model.requests()[before];
    assert!(is_native_compaction(&next[1]), "the next turn opens with the summary: {next:?}");
    let recorded = session_events(&sessions)
        .await
        .into_iter()
        .filter(|event| event.actions.compaction.is_some())
        .count();
    assert_eq!(recorded, 1, "the swap is recorded in the session");
}

//! When a conversation is compacted, and what follows.
//!
//! The steps and their order are those of LingXi's orchestrator
//! (`orchestrator/src/conversation/compaction.rs` and `turn_loop/api_recovery.rs`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use compaction::autocompact::ReactiveCompactOptions;
use compaction::grouping::group_messages_by_api_round;
use compaction::{
    AutoCompactTrackingState, MAX_CONSECUTIVE_AUTOCOMPACT_FAILURES, RAPID_REFILL_THRASHING_MESSAGE,
    compaction_prefix_overflow, get_compact_user_summary_message, is_auto_compact_enabled,
    parse_prompt_too_long_token_counts, rapid_refill_count, should_auto_compact,
};
use ddk_core::history::{balanced_content_cut, held_call_content_limit};
use ddk_core::intra_compaction::{KEEPS_THINKING_KEY, compaction_not_possible};
use ddk_core::{
    AdkError, BaseEventsSummarizer, CompactedHistory, CompactionDetails, CompactionTrigger,
    Content, Event, EventCompaction, HistoryCompactionRequest, HistoryCompactor,
    IntraCompactionConfig, InvocationContext, Llm, LlmEventSummarizer, MeasuredHistory,
    ModelCallScope, Part, Result, ToolDeclarations,
};
use lingxi_core::types::utf16_json::Utf16JsonProjection as Json;
use lingxi_core::types::{ContentBlock, ConversationMessage};

use crate::budget::Budget;
use crate::client::ModelClient;
use crate::convert::{History, tokens, tokens_of_text};
use crate::job::{Failure, Finished, Job, Way, Written, tokens_of_prompt};
use crate::memory::{Begun, CompactionMemory, Conversation};

/// How many summaries may follow one another to make room for one request.
const MOST_SUMMARIES: usize = 20;

/// LingXi's compaction, for the agents of a run.
///
/// Before each model call it looks how long the conversation has become. Once it comes near to
/// what the model takes in, the agent's own model writes a summary with LingXi's instructions,
/// and the agent goes on from the summary. The same happens when a provider turns a request down
/// as too long, and when a person asks for it. A call that waits for a decision stays as it is,
/// with all that follows.
///
/// - A conversation that is longer than what the model takes in at once is summarized step by
///   step, from its beginning on, so that nothing is left out.
/// - After three failures in a row it stops trying. When the conversation is at its limit again
///   right after each of three summaries, it stops too: something in it is too large.
/// - After a summary the [toolsets](ddk_core::Toolset::after_compaction) of the agent give back
///   what it still needs, such as the files it had read last.
/// - The [hooks](ddk_core::InvocationHooks::before_compaction) of the run can add to the
///   instructions, prevent a compaction and say something after it.
///
/// The runner of DDK installs one for each run. An agent without a runner takes one in
/// [`RunConfig::history_compactor`](ddk_core::RunConfig::history_compactor).
///
/// # Example
///
/// ```rust
/// use ddk_compaction::Compactor;
/// use ddk_core::{IntraCompactionConfig, RunConfig};
/// use std::sync::Arc;
///
/// let compactor = Compactor::new(IntraCompactionConfig::default());
/// let config = RunConfig { history_compactor: Some(Arc::new(compactor)), ..Default::default() };
/// # let _ = config;
/// ```
#[derive(Debug, Clone)]
pub struct Compactor {
    config: IntraCompactionConfig,
    memory: Arc<CompactionMemory>,
}

impl Compactor {
    /// A compactor that begins to count the failures of a conversation anew.
    pub fn new(config: IntraCompactionConfig) -> Self {
        Self { config, memory: Arc::default() }
    }

    /// Goes on with what an earlier compactor knew of the conversations.
    pub fn with_memory(mut self, memory: Arc<CompactionMemory>) -> Self {
        self.memory = memory;
        self
    }
}

#[async_trait]
impl HistoryCompactor for Compactor {
    /// # Errors
    ///
    /// Before a model call there are none: without a summary the conversation goes on as it is.
    /// After a request that was too long, the provider's error is returned with the reason why
    /// there is no summary. A person who asks for a summary is told why there is none.
    async fn compact(
        &self,
        ctx: Arc<dyn InvocationContext>,
        model: Arc<dyn Llm>,
        request: HistoryCompactionRequest<'_>,
    ) -> Result<Option<CompactedHistory>> {
        let open = held_call_content_limit(request.history, request.history.len());
        let call = Call {
            compactor: self,
            conversation: Conversation::of(ctx.as_ref()),
            budget: Budget::new(model.name(), &model.context_limits(), &self.config),
            open: &request.history[..open],
            request: &request,
            ctx,
            model,
        };
        match request.trigger {
            CompactionTrigger::BeforeModelCall => Ok(call.before_model_call().await),
            CompactionTrigger::ContextLimitExceeded => call.after_rejection().await,
            CompactionTrigger::Requested => call.on_request().await.map(Some),
        }
    }
}

/// One call of the compactor.
struct Call<'a> {
    compactor: &'a Compactor,
    ctx: Arc<dyn InvocationContext>,
    model: Arc<dyn Llm>,
    request: &'a HistoryCompactionRequest<'a>,
    conversation: Conversation,
    budget: Budget,
    /// The entries that a summary may stand for: those before a call that waits for a decision.
    open: &'a [Content],
}

impl Call<'_> {
    async fn before_model_call(&self) -> Option<CompactedHistory> {
        let config = &self.compactor.config;
        let mut tracking = self.compactor.memory.before_call(&self.conversation);
        if !is_auto_compact_enabled(config.enabled) {
            return None;
        }
        let (tokens, threshold) = (self.tokens(), self.budget.threshold());
        let exceeded = self.budget.is_exceeded_by(tokens);
        let due = exceeded || should_auto_compact(tokens, 0, threshold);
        if config.background {
            if let Some(compacted) = self.take_begun(due).await {
                return Some(compacted);
            }
            if !due {
                self.begin(tokens, threshold).await;
            }
            tracking = self.compactor.memory.tracking(&self.conversation);
        }
        if !due || has_failed_too_often(&tracking) {
            return None;
        }
        self.warn_of_instructions(tokens, threshold);
        tracing::info!(
            agent.name = %self.ctx.agent_name(),
            history.tokens = tokens,
            threshold,
            "the conversation is due for a summary"
        );
        let instructions = self.ask_hooks().await.map_err(|reason| {
            tracing::warn!("Compaction blocked by PreCompact hook: {reason}");
        });
        let instructions = instructions.ok()?;
        let way = self.way(tokens, threshold, exceeded, &tracking);
        let finished = self.summarize(way, instructions, tracking).await;
        self.settle(finished).await
    }

    /// Has the engine write a summary in the given `way`. Of a conversation that the model does
    /// not take in at once it would leave out the oldest rounds, so such a one is
    /// [shortened](Self::shorten) first.
    async fn summarize(
        &self,
        way: Way,
        instructions: Option<Json>,
        tracking: AutoCompactTrackingState,
    ) -> Finished {
        let tokens = self.tokens();
        if self.budget.holds(tokens + tokens_of_prompt(instructions.as_ref())) {
            return self
                .job(self.open, way, instructions, tracking)
                .start(self.scope())
                .finish()
                .await;
        }
        let too_long_by = self.excess(tokens, self.budget.threshold());
        self.shorten(too_long_by, instructions, tracking).await
    }

    /// Makes room after the provider turned a request down as too long.
    async fn after_rejection(&self) -> Result<Option<CompactedHistory>> {
        if !is_auto_compact_enabled(self.compactor.config.enabled) {
            return Ok(None);
        }
        if let Some(compacted) = self.take_begun(true).await {
            return Ok(Some(compacted));
        }
        let rejection = self.request.rejection;
        let counts = rejection.map(|error| parse_prompt_too_long_token_counts(&error.message));
        let counts = counts.and_then(|(counted, most)| counted.zip(most));
        let too_long_by = counts.and_then(|(counted, most)| self.excess(counted, most));
        tracing::info!(
            agent.name = %self.ctx.agent_name(),
            too_long_by,
            "the provider turned the conversation down as too long"
        );
        let instructions = match self.ask_hooks().await {
            Ok(instructions) => instructions,
            Err(reason) => {
                tracing::warn!("Reactive compact blocked by PreCompact hook: {reason}");
                return Ok(None);
            }
        };
        let tracking = self.compactor.memory.tracking(&self.conversation);
        let Finished { summary, tracking } =
            self.shorten(too_long_by, instructions, tracking).await;
        self.compactor.memory.track(&self.conversation, tracking);
        let failure = match summary {
            Ok(Some(written)) => return Ok(Some(self.put_in_place(written).await)),
            Ok(None) => return Ok(None),
            Err(failure) => failure,
        };
        tracing::warn!(error = %failure, "there is no summary of a conversation that is too long");
        Err(match rejection {
            Some(rejection) => still_too_long(rejection, &failure.detail()),
            None => failure.into_error(),
        })
    }

    /// Shortens a conversation that is `too_long_by` so many tokens, without leaving anything
    /// out, however little the model takes in.
    async fn shorten(
        &self,
        too_long_by: Option<u64>,
        instructions: Option<Json>,
        before: AutoCompactTrackingState,
    ) -> Finished {
        let (finished, needs_parts) = self.make_room(too_long_by, instructions, &before).await;
        // It may be that the instructions and the tools alone are too long.
        let can_help = too_long_by.is_none_or(|gap| gap < tokens(self.open));
        if needs_parts
            && can_help
            && let Some(written) = self.scope().within(self.in_parts()).await
        {
            let tracking = AutoCompactTrackingState {
                compacted: true,
                turn_counter: 0,
                consecutive_failures: 0,
                consecutive_rapid_refills: rapid_refill_count(&before),
                ..before
            };
            return Finished { summary: Ok(Some(written)), tracking };
        }
        finished
    }

    /// Summarizes the oldest rounds until the conversation is no longer `too_long_by` so many
    /// tokens. When it is far too long, one request for a summary does not hold enough of it. The
    /// next summary then stands for the one before and for the rounds that follow, and at the end
    /// not much more than the last round stays, or it would soon be too long again.
    ///
    /// Also tells whether the engine got stuck, so that the model has to read it in parts.
    async fn make_room(
        &self,
        mut too_long_by: Option<u64>,
        instructions: Option<Json>,
        before: &AutoCompactTrackingState,
    ) -> (Finished, bool) {
        let mut tracking = before.clone();
        let mut last: Option<Written> = None;
        let mut left = self.open.to_vec();
        // What stays beside one summary is about as long as what was too much.
        let half = too_long_by.map_or(0, |gap| tokens(&left).saturating_sub(gap) / 2);
        let is_far_too_long = too_long_by.is_some_and(|gap| gap > half);
        for _ in 0..MOST_SUMMARIES {
            // As its last resort the engine would leave out the oldest rounds.
            let options = ReactiveCompactOptions { allow_last_resort: false, keep_no_round: false };
            let way = Way::ButLastRounds { too_long_by, options };
            let job = self.job(&left, way, instructions.clone(), before.clone());
            let next = job.start(self.scope()).finish().await;
            let is_stuck = next.summary.as_ref().is_err_and(Failure::needs_parts);
            let mut written = match next.summary {
                Ok(Some(written)) => written,
                // There is more room than before all the same.
                _ if last.is_some() => {
                    let finished = Finished { summary: Ok(last), tracking };
                    return (finished, is_stuck && too_long_by.is_some());
                }
                summary => return (Finished { summary, tracking: next.tracking }, is_stuck),
            };
            tracking = next.tracking;
            let size = tokens(&left);
            left.splice(..written.kept_from, [written.content.clone()]);
            let freed = size.saturating_sub(tokens(&left));
            too_long_by = too_long_by.and_then(|gap| gap.checked_sub(freed)).filter(|gap| *gap > 0);
            if let Some(last) = last {
                // The first of these entries was the last summary.
                written.kept_from += last.kept_from - 1;
                written.took += last.took;
            }
            last = Some(written);
            if too_long_by.is_none() && (!is_far_too_long || tokens(&left) <= half) {
                break;
            }
        }
        (Finished { summary: Ok(last), tracking }, too_long_by.is_some())
    }

    /// Has the model read the conversation in parts, when one of its rounds alone is longer than
    /// what the model takes in. LingXi leaves something out of such a conversation or gives up.
    async fn in_parts(&self) -> Option<Written> {
        let started = Instant::now();
        let is_message = |content: &Content| content.role == "user" && content.carries_user_input();
        let kept_from = match self.open {
            [_, .., last] if is_message(last) => self.open.len() - 1,
            all => all.len(),
        };
        let read = self.open[..kept_from].iter().map(|content| {
            let mut event = Event::new(self.ctx.invocation_id());
            event.author = content.role.clone();
            event.set_content(content.clone());
            event
        });
        let read: Vec<_> = read.collect();
        let summary =
            LlmEventSummarizer::new(Arc::clone(&self.model)).summarize_events(&read).await;
        let summary = summary.map_err(|error| {
            tracing::warn!(error = %error.diagnostics(), "nor is there one written in parts");
        });
        let content = summary.ok()??.actions.compaction?.compacted_content;
        let raw: String = content.parts.iter().filter_map(Part::text).collect();
        let keeps_messages = kept_from < self.request.history.len();
        // The engine gives the summaries that it asks for this heading.
        let text = format!("Summary:\n{raw}");
        let text = get_compact_user_summary_message(&text, true, None, keeps_messages);
        let content = Content::new("user").with_text(text);
        Some(Written { content, raw, kept_from, took: started.elapsed() })
    }

    /// Writes the summary that a person asked for, however short the conversation is.
    async fn on_request(&self) -> Result<CompactedHistory> {
        // One that was begun would stand for less than this one.
        drop(self.compactor.memory.take(&self.conversation, true));
        if self.open.is_empty() {
            return Err(compaction_not_possible("No messages to compact"));
        }
        let instructions = self.ask_hooks().await.map_err(|reason| {
            compaction_not_possible(format!("Compaction blocked by PreCompact hook: {reason}"))
        })?;
        let tracking = AutoCompactTrackingState::default();
        match self.summarize(Way::Requested, instructions, tracking).await.summary {
            Ok(Some(written)) => Ok(self.put_in_place(written).await),
            Ok(None) => Err(compaction_not_possible("No messages to compact")),
            Err(failure) => Err(failure.into_error()),
        }
    }

    /// Begins a summary while the agent goes on, once the conversation is near its limit.
    async fn begin(&self, tokens: u64, threshold: u64) {
        let config = IntraCompactionConfig {
            token_threshold: Some(threshold),
            ..self.compactor.config.clone()
        };
        let threshold = config.background_threshold_for(None);
        let memory = &self.compactor.memory;
        let tracking = memory.tracking(&self.conversation);
        // A summary of a conversation with a call that waits would not fit after the decision.
        let waits = self.open.len() < self.request.history.len();
        if !should_auto_compact(tokens, 0, threshold)
            || waits
            || has_failed_too_often(&tracking)
            || memory.has_begun(&self.conversation)
            || self.scope().check_governance().is_err()
        {
            return;
        }
        let instructions = match self.ask_hooks().await {
            Ok(instructions) => instructions,
            Err(reason) => {
                tracing::warn!("Precomputed compact blocked by PreCompact hook: {reason}");
                return;
            }
        };
        let way = self.way(tokens, threshold, false, &tracking);
        let job = self.job(self.open, way, instructions, tracking);
        let job = job.start(self.scope());
        memory.begin(&self.conversation, Begun { of: self.open.to_vec(), job });
        tracing::info!(
            agent.name = %self.ctx.agent_name(),
            history.tokens = tokens,
            threshold,
            "a summary is written while the agent goes on"
        );
    }

    /// Puts a summary in place that was begun earlier, if it is written or the agent needs it.
    async fn take_begun(&self, needed: bool) -> Option<CompactedHistory> {
        let begun = self.compactor.memory.take(&self.conversation, needed)?;
        if begun.of.len() > self.open.len() || !begun.fits(self.request.history) {
            tracing::info!("the conversation has changed since its summary was begun");
            return None;
        }
        self.settle(begun.job.finish().await).await
    }

    async fn settle(&self, finished: Finished) -> Option<CompactedHistory> {
        self.compactor.memory.track(&self.conversation, finished.tracking);
        match finished.summary {
            Ok(Some(written)) => Some(self.put_in_place(written).await),
            Ok(None) => None,
            Err(failure) => {
                tracing::warn!(
                    agent.name = %self.ctx.agent_name(),
                    error = %failure,
                    "there is no summary, so the conversation goes on as it is"
                );
                None
            }
        }
    }

    /// The summary, what stays of the conversation, and what the agent needs again.
    async fn put_in_place(&self, written: Written) -> CompactedHistory {
        let (ctx, history) = (self.ctx.as_ref(), self.request.history);
        let cut = balanced_content_cut(history, written.kept_from);
        let recorded = ctx.session().compaction_cut(history, cut);
        let cut = recorded.as_ref().map_or(cut, |(cut, _)| *cut);
        if let Some((_, span)) = &recorded {
            wait_until_after(span.end_timestamp).await;
        }
        let kept = &history[cut..];
        let restored = self.request.restored(&self.ctx, kept, &written.raw).await;
        let compacted: Vec<_> =
            [&written.content].into_iter().chain(kept).chain(&restored).cloned().collect();

        let (counted, estimated) = (self.tokens(), self.estimate());
        let left = estimated.saturating_sub(tokens(history)) + tokens(&compacted);
        let mut details = CompactionDetails::default();
        details.requested = self.request.trigger == CompactionTrigger::Requested;
        details.tokens_before = counted;
        details.tokens_after = in_proportion(left, counted, estimated);
        details.entries_summarized = cut;
        details.duration_ms = u64::try_from(written.took.as_millis()).unwrap_or(u64::MAX);
        tracing::info!(
            agent.name = %ctx.agent_name(),
            summarized.entries = cut,
            kept.entries = kept.len(),
            restored.entries = restored.len(),
            tokens.before = details.tokens_before,
            tokens.after = details.tokens_after,
            "the conversation was compacted"
        );
        let event = recorded.map(|(_, span)| {
            let mut event = Event::new(ctx.invocation_id());
            event.author = ctx.agent_name().to_owned();
            event.branch = ctx.branch().to_owned();
            event.llm_response.provider_metadata =
                Some(serde_json::json!({ KEEPS_THINKING_KEY: true }));
            event.actions.compaction = Some(EventCompaction {
                compacted_content: written.content,
                restored_content: restored,
                details: Some(details),
                ..span
            });
            event
        });
        CompactedHistory { history: compacted, event }
    }

    /// The instructions for the summary with what the hooks add, or why there may be none.
    async fn ask_hooks(&self) -> std::result::Result<Option<Json>, String> {
        Ok(self.request.ask_hooks(&self.ctx).await?.map(Json::from))
    }

    /// How a conversation is summarized that has become long.
    fn way(
        &self,
        tokens: u64,
        threshold: u64,
        exceeded: bool,
        tracking: &AutoCompactTrackingState,
    ) -> Way {
        if !self.budget.keeps_last_round() {
            return Way::All { tokens, threshold };
        }
        // When the last summary did not help for long, the next one stands for all of it.
        let refilled = rapid_refill_count(tracking) > 0;
        let keep_no_round = refilled && !exceeded && !was_spoken_to(self.open);
        let options = ReactiveCompactOptions { allow_last_resort: exceeded, keep_no_round };
        Way::ButLastRounds { too_long_by: None, options }
    }

    /// The summary of `open`.
    fn job(
        &self,
        open: &[Content],
        way: Way,
        instructions: Option<Json>,
        tracking: AutoCompactTrackingState,
    ) -> Job {
        let history = Arc::new(History::new(open));
        let client = ModelClient::new(Arc::clone(&self.model), self.request, Arc::clone(&history));
        let model = self.model.name().to_owned();
        Job { way, model, client: Arc::new(client), history, instructions, tracking }
    }

    /// The tokens of the next request: what the provider counted, and what has come since.
    fn tokens(&self) -> u64 {
        let request = self.request;
        let counted = match request.measured {
            Some(MeasuredHistory { entries, tokens: counted })
                if entries <= request.history.len() =>
            {
                counted + tokens(&request.history[entries..])
            }
            _ => self.estimate(),
        };
        counted.max(request.reported_prompt_tokens.unwrap_or(0))
    }

    /// The tokens of the next request as the engine estimates them.
    fn estimate(&self) -> u64 {
        let tools = self.request.tools.into_iter().flat_map(ToolDeclarations::values);
        tokens(self.request.preamble)
            + tools.map(|tool| tokens_of_text(&tool.to_string())).sum::<u64>()
            + tokens(self.request.history)
    }

    /// By how many tokens the next request is too long, for which the provider counted so many
    /// and which may have `most`. They are the engine's: it estimates one for four characters,
    /// which are several in Chinese.
    fn excess(&self, counted: u64, most: u64) -> Option<u64> {
        let excess = in_proportion(counted.saturating_sub(most), self.estimate(), counted);
        (excess > 0).then_some(excess)
    }

    fn warn_of_instructions(&self, all: u64, threshold: u64) {
        let messages = tokens(self.request.history);
        if let Some(fixed) = compaction_prefix_overflow(all, messages, threshold, 0, 0, 0) {
            tracing::warn!(
                agent.name = %self.ctx.agent_name(),
                tokens = fixed.prefix_tokens,
                threshold,
                "the instructions and the tools alone are too long, so a summary cannot help"
            );
        }
    }

    /// The calls of the model count for the run.
    fn scope(&self) -> ModelCallScope {
        ModelCallScope::for_run(self.ctx.run_config(), self.ctx.app_name(), self.ctx.agent_name())
    }
}

/// Waits for the millisecond after `end`. What follows a summary has to be later than what it
/// stands for, and a store may keep milliseconds only.
async fn wait_until_after(end: DateTime<Utc>) {
    while Utc::now().timestamp_millis() <= end.timestamp_millis() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// `tokens` out of a count of `of`, when the whole is counted as `whole` instead.
fn in_proportion(tokens: u64, whole: u64, of: u64) -> u64 {
    tokens.saturating_mul(whole).div_ceil(of.max(1))
}

fn has_failed_too_often(tracking: &AutoCompactTrackingState) -> bool {
    tracking.consecutive_failures >= MAX_CONSECUTIVE_AUTOCOMPACT_FAILURES
}

/// Whether a person said something while the agent worked on its last round.
fn was_spoken_to(contents: &[Content]) -> bool {
    let history = History::new(contents);
    let rounds = group_messages_by_api_round(history.messages());
    let Some(last) = rounds.last().map(|round| &history.messages()[round.start..round.end]) else {
        return false;
    };
    let is_result = |message: &ConversationMessage| {
        matches!(message, ConversationMessage::User { content, .. }
            if content.iter().any(|block| matches!(block, ContentBlock::ToolResult { .. })))
    };
    let said = |message: &ConversationMessage| {
        matches!(
            message,
            ConversationMessage::User { is_meta: false, is_compact_summary: false, .. }
        ) && !is_result(message)
    };
    last.iter().any(is_result) && last.iter().any(said)
}

/// The provider's error, and why there is no summary that would help.
fn still_too_long(rejection: &AdkError, reason: &str) -> AdkError {
    let message = if reason == RAPID_REFILL_THRASHING_MESSAGE {
        reason.to_owned()
    } else {
        let mut lines = reason.lines();
        let mut line: String = lines.next().unwrap_or_default().chars().take(300).collect();
        if lines.next().is_some() {
            line.push('…');
        }
        format!("{} · automatic compaction failed: {line}", rejection.message)
    };
    let mut error = AdkError::new(rejection.component, rejection.category, rejection.code, message);
    error.retry = rejection.retry.clone();
    error.details = rejection.details.clone();
    error
}

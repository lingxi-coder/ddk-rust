// Modified for DDK from ADK-Rust 77ec8a22 (crate name, LingXi's compaction as the default, what is
// kept of a history the model rejected, compactions recorded in the session an agent reads,
// compactors for runs without a runner).
//! Auto-compaction during a run.
//!
//! [`IntraInvocationCompactor`] is the runner's [`HistoryCompactor`]: before each model call an
//! agent asks it to compact its history. By default LingXi's compaction does it, with the model
//! the agent is calling ([`Compactor`]). A [`BaseEventsSummarizer`] or, with the
//! `context-compaction` feature, a `CompactionStrategy` (`compaction::CompactionStrategy`) can
//! take its place, and so does the compaction of a provider that has one of its own. These
//! summarize all but the most recent entries once the request passes the
//! [`IntraCompactionConfig`] threshold.
//!
//! Each compaction is also recorded as a compaction event in the session the agent reads, when
//! that session can place it ([`Session::compaction_cut`](ddk_core::Session::compaction_cut)),
//! so later runs start from the summary. The runner installs one compactor per run.

use async_trait::async_trait;
use ddk_compaction::{CompactionMemory, Compactor};
use ddk_core::history::ProviderOrigin;
use ddk_core::history::{
    balanced_content_cut, held_call_content_limit, is_other_agent_context, other_agent_context,
};
use ddk_core::intra_compaction::{
    CompactedHistory, CompactionTrigger, HistoryCompactionRequest, HistoryCompactor,
    IntraCompactionConfig, KEEPS_THINKING_KEY, NativeCompactionRequest, compaction_not_possible,
    compaction_summary, estimate_content_tokens, estimate_tokens, is_compaction_summary,
    is_native_compaction,
};
use ddk_core::{
    BaseEventsSummarizer, Content, Event, EventCompaction, GenerateContentConfig,
    InvocationContext, Llm, LlmRequest, NativeCompaction, Part, Result, ToolDeclarations,
};
use futures::StreamExt;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// The runner's auto-compaction: summarizes an agent's history once a request nears the
/// model's context window.
///
/// Before each model call, `LlmAgent` passes its history to the run's [`HistoryCompactor`].
/// [`with_model_summary`](Self::with_model_summary), the runner's default, is LingXi's
/// compaction ([`Compactor`]), which decides itself when to compact and what stays.
///
/// With a summarizer of the application, or a model whose provider compacts conversations itself,
/// the rules are these. Once the estimated request, or the prompt size the provider reported
/// for the agent's previous call, passes [`IntraCompactionConfig::threshold_for`] the model's
/// [`context_window`](Llm::context_window), all but the most recent entries are summarized — at
/// most `overlap_event_count` of them stay, within half the threshold — and one
/// [summary notice](ddk_core::intra_compaction::compaction_summary) takes their place. Of a
/// history the model rejected as too long, whatever the estimate says, at most half stays. A
/// summary that is not smaller than what it replaces is not used. A summarizer that fails leaves
/// the history as it is. It is not told what the summary has to pay attention to.
///
/// Either way, the cut never separates a function response from its call, a call held for
/// confirmation and everything after it stay, and the summary call counts against the run's
/// budget and spend ledger. The hooks of the run and the agent's toolsets have their say
/// ([`before_compaction`](ddk_core::InvocationHooks::before_compaction),
/// [`after_compaction`](ddk_core::Toolset::after_compaction)).
///
/// [`maybe_compact`](Self::maybe_compact) applies a summarizer to a list of session events.
///
/// # Example
///
/// ```rust
/// use ddk_core::IntraCompactionConfig;
/// use ddk_runner::IntraInvocationCompactor;
///
/// // Summarizes with the model each agent calls, past 50,000 estimated tokens.
/// let compactor = IntraInvocationCompactor::with_model_summary(
///     IntraCompactionConfig::at_tokens(50_000),
/// );
/// assert_eq!(compactor.config().threshold_for(None), 50_000);
/// ```
pub struct IntraInvocationCompactor {
    config: IntraCompactionConfig,
    /// LingXi's compaction, when the application brought nothing of its own.
    engine: Option<Compactor>,
    summarizer: Option<Arc<dyn BaseEventsSummarizer>>,
    #[cfg(feature = "context-compaction")]
    strategy: Option<Arc<crate::compaction::CompactionConfig>>,
    /// Track whether compaction already ran this LLM call cycle.
    compacted_this_cycle: AtomicBool,
}

impl std::fmt::Debug for IntraInvocationCompactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntraInvocationCompactor")
            .field("config", &self.config)
            .field("summarizer", &self.summarizer.as_ref().map(|_| "<dyn BaseEventsSummarizer>"))
            .finish_non_exhaustive()
    }
}

impl IntraInvocationCompactor {
    /// A compactor that summarizes with `summarizer`.
    pub fn new(config: IntraCompactionConfig, summarizer: Arc<dyn BaseEventsSummarizer>) -> Self {
        Self {
            config,
            engine: None,
            summarizer: Some(summarizer),
            #[cfg(feature = "context-compaction")]
            strategy: None,
            compacted_this_cycle: AtomicBool::new(false),
        }
    }

    /// A compactor that summarizes with the model the agent is calling, as LingXi does it
    /// ([`Compactor`]). This is the runner's default.
    pub fn with_model_summary(config: IntraCompactionConfig) -> Self {
        Self {
            engine: Some(Compactor::new(config.clone())),
            config,
            summarizer: None,
            #[cfg(feature = "context-compaction")]
            strategy: None,
            compacted_this_cycle: AtomicBool::new(false),
        }
    }

    /// Goes on with what the compactors of earlier runs knew of their conversations.
    #[must_use]
    pub fn with_memory(mut self, memory: Arc<CompactionMemory>) -> Self {
        self.engine = self.engine.map(|engine| engine.with_memory(memory));
        self
    }

    /// A compactor that shortens a history with `config.strategy` once a request passes
    /// `config.context_budget` estimated tokens, applying it up to `config.max_retries`
    /// times. `overlap_event_count` and `chars_per_token` come from `base`.
    #[cfg(feature = "context-compaction")]
    pub fn with_strategy(
        base: IntraCompactionConfig,
        config: Arc<crate::compaction::CompactionConfig>,
    ) -> Self {
        Self {
            config: IntraCompactionConfig {
                token_threshold: Some(config.context_budget as u64),
                ..base
            },
            engine: None,
            summarizer: None,
            strategy: Some(config),
            compacted_this_cycle: AtomicBool::new(false),
        }
    }

    /// This compactor for the agents of one run. LingXi's compaction knows by itself when to stop
    /// trying. After any other that failed or did not help, an agent's history has to grow before
    /// the next one is tried.
    ///
    /// The runner installs its own this way. Set on a [`RunConfig`](ddk_core::RunConfig) as it
    /// is, a compactor tries before each model call.
    pub fn for_run(self) -> Arc<dyn HistoryCompactor> {
        Arc::new(RunCompactor::new(Arc::new(self)))
    }

    /// The threshold and overlap this compactor applies.
    pub fn config(&self) -> &IntraCompactionConfig {
        &self.config
    }

    /// Check if compaction is needed and perform it if so.
    ///
    /// Returns `Some(compacted_events)` if compaction was triggered, or `None`
    /// if no compaction was needed (below threshold or already compacted this cycle),
    /// or the compactor summarizes with the agent's model, which a list of events does not
    /// name.
    ///
    /// On summarizer error, logs a warning and returns `None` (uncompacted history
    /// is used).
    ///
    /// # Errors
    ///
    /// Returns none today; a failed summary leaves the events as they are.
    pub async fn maybe_compact(&self, events: &[Event]) -> Result<Option<Vec<Event>>> {
        let Some(summarizer) = self.summarizer.as_ref() else {
            return Ok(None);
        };
        // Guard: at most once per cycle
        if self
            .compacted_this_cycle
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Ok(None);
        }

        let estimated = estimate_tokens(events, self.config.chars_per_token);
        if estimated <= self.config.threshold_for(None) {
            // Below threshold — reset the guard so a future call in the same
            // cycle can still trigger if tokens grow.
            self.compacted_this_cycle.store(false, Ordering::SeqCst);
            return Ok(None);
        }

        // Determine which events to summarize vs. preserve. A held call and everything after
        // it stay, so its approval can still resume it, and the cut never separates a function
        // response from its call.
        let overlap = self.config.overlap_event_count.min(events.len());
        let summarize_end = ddk_core::history::balanced_cut(
            events,
            ddk_core::held_call_compaction_limit(events, events.len().saturating_sub(overlap)),
        );

        if summarize_end == 0 {
            // All events are in the overlap window — nothing to summarize
            self.compacted_this_cycle.store(false, Ordering::SeqCst);
            return Ok(None);
        }

        let events_to_summarize = &events[..summarize_end];
        let overlap_events = &events[summarize_end..];

        // Call the summarizer — on error, log and return uncompacted
        match summarizer.summarize_events(events_to_summarize).await {
            Ok(Some(summary_event)) => {
                // A summary that is not smaller than what it replaces would not shrink the
                // request.
                let summary_tokens = estimate_tokens(
                    std::slice::from_ref(&summary_event),
                    self.config.chars_per_token,
                );
                let replaced_tokens =
                    estimate_tokens(events_to_summarize, self.config.chars_per_token);
                if summary_tokens >= replaced_tokens {
                    tracing::info!(
                        summary.tokens = summary_tokens,
                        replaced.tokens = replaced_tokens,
                        "intra-invocation summary is not smaller than the history it replaces; keeping the history"
                    );
                    return Ok(None);
                }
                let mut compacted = Vec::with_capacity(1 + overlap_events.len());
                compacted.push(summary_event);
                compacted.extend_from_slice(overlap_events);
                Ok(Some(compacted))
            }
            Ok(None) => {
                // Summarizer returned None (e.g., empty input) — no compaction
                Ok(None)
            }
            Err(e) => {
                // A summarizer's model error can echo the history it was given.
                tracing::warn!(
                    error = %e.diagnostics(),
                    "intra-invocation compaction failed, continuing with uncompacted history"
                );
                Ok(None)
            }
        }
    }

    /// Reset the per-cycle guard. Call this at the start of each LLM call.
    pub fn reset_cycle(&self) {
        self.compacted_this_cycle.store(false, Ordering::SeqCst);
    }

    /// LingXi's compaction, unless the provider of `model` has one of its own. It also writes
    /// every summary that a person asks for.
    fn engine(&self, model: &dyn Llm, trigger: CompactionTrigger) -> Option<&Compactor> {
        let engine = self.engine.as_ref()?;
        let is_asked = trigger == CompactionTrigger::Requested;
        (is_asked || self.native(model).is_none()).then_some(engine)
    }

    /// The history compaction both hooks share.
    async fn compact_history(
        &self,
        ctx: Arc<dyn InvocationContext>,
        model: Arc<dyn Llm>,
        request: HistoryCompactionRequest<'_>,
    ) -> Result<Outcome> {
        if let Some(engine) = self.engine(model.as_ref(), request.trigger) {
            return Outcome::of_engine(engine, ctx, model, request).await;
        }
        let outcome = self.compact_own_way(Arc::clone(&ctx), Arc::clone(&model), &request).await?;
        let (Outcome::Kept, Some(engine)) = (&outcome, &self.engine) else {
            return Ok(outcome);
        };
        // The provider's own compaction did not work out, so it is not tried again soon.
        match Outcome::of_engine(engine, ctx, model, request).await? {
            Outcome::BelowThreshold => Ok(Outcome::Kept),
            outcome => Ok(outcome),
        }
    }

    /// Compacts with the application's summarizer or strategy, or as the provider does it.
    async fn compact_own_way(
        &self,
        ctx: Arc<dyn InvocationContext>,
        model: Arc<dyn Llm>,
        request: &HistoryCompactionRequest<'_>,
    ) -> Result<Outcome> {
        let chars_per_token = self.config.chars_per_token;
        let history_tokens = estimate_content_tokens(request.history, chars_per_token);
        let estimated = estimate_content_tokens(request.preamble, chars_per_token) + history_tokens;
        let size = estimated.max(request.reported_prompt_tokens.unwrap_or(0));
        let mut threshold = self.config.threshold_for(model.context_window());
        match request.trigger {
            CompactionTrigger::BeforeModelCall if size <= threshold => {
                return Ok(Outcome::BelowThreshold);
            }
            CompactionTrigger::BeforeModelCall => {}
            // The model takes in less than the threshold or the estimate says. What it rejected
            // is the measure then, so that at most half of it stays. The same goes for a summary
            // that a person asks for.
            CompactionTrigger::ContextLimitExceeded | CompactionTrigger::Requested => {
                threshold = threshold.min(history_tokens);
            }
        }
        if let Err(reason) = request.ask_hooks(&ctx).await {
            tracing::warn!(reason, "a hook prevents the compaction");
            return if request.trigger == CompactionTrigger::Requested {
                Err(compaction_not_possible(format!(
                    "Compaction blocked by PreCompact hook: {reason}"
                )))
            } else {
                Ok(Outcome::Blocked)
            };
        }
        tracing::info!(
            agent.name = %ctx.agent_name(),
            history.entries = request.history.len(),
            history.tokens = size,
            threshold,
            trigger = ?request.trigger,
            "compacting the agent's history"
        );
        // The summary call counts against the run's budget and spend ledger.
        let scope =
            ddk_core::ModelCallScope::for_run(ctx.run_config(), ctx.app_name(), ctx.agent_name());
        #[cfg(feature = "context-compaction")]
        if let Some(strategy) = &self.strategy {
            return Ok(scope
                .within(self.compact_with_strategy(ctx.as_ref(), strategy, request.history))
                .await);
        }
        Ok(scope.within(self.summarize(&ctx, model, request, threshold)).await)
    }

    /// Compaction off the critical path: swaps in a summary written in the background once it
    /// is ready, waits for it once the request is due, and otherwise starts one when the
    /// request passes the background threshold.
    ///
    /// No summary starts while a call is held for confirmation, while a kill switch is frozen,
    /// or when `may_start` is false; the summary call runs in the run's scope, so it counts
    /// against its budget and spend ledger and a freeze refuses it. A summary is swapped in only
    /// when the history still starts with the entries it covers.
    async fn compact_in_background(
        self: &Arc<Self>,
        ctx: Arc<dyn InvocationContext>,
        model: Arc<dyn Llm>,
        request: HistoryCompactionRequest<'_>,
        background: &BackgroundCompactions,
        may_start: bool,
    ) -> Result<Outcome> {
        let key = BackgroundKey::of(ctx.as_ref());
        let history = request.history;
        let chars_per_token = self.config.chars_per_token;
        let window = model.context_window();
        let threshold = self.config.threshold_for(window);
        let size = (estimate_content_tokens(request.preamble, chars_per_token)
            + estimate_content_tokens(history, chars_per_token))
        .max(request.reported_prompt_tokens.unwrap_or(0));
        let due = request.trigger == CompactionTrigger::ContextLimitExceeded || size > threshold;
        if let Some(pending) = background.take(&key, |pending| due || pending.task.is_finished()) {
            let waited = !pending.task.is_finished();
            let cut = pending.summarized.len();
            let covers =
                history.len() > cut && ddk_core::history::begins_with(history, &pending.summarized);
            let elapsed = pending.started.elapsed();
            match pending.task.await {
                Ok(Some(summary)) if covers => {
                    tracing::info!(
                        agent.name = %ctx.agent_name(),
                        summarized.entries = cut,
                        compaction.waited = waited,
                        compaction.elapsed_ms = elapsed.as_millis() as u64,
                        "swapping in a summary written in the background"
                    );
                    let compacted = self.swap_in(&ctx, summary, &request, cut).await;
                    return Ok(Outcome::Compacted(Box::new(compacted)));
                }
                Ok(Some(_)) => tracing::info!(
                    agent.name = %ctx.agent_name(),
                    "the history changed while the summary was written; discarding it"
                ),
                Ok(None) => {}
                Err(error) => tracing::warn!(error = %error, "background compaction stopped"),
            }
        }
        if due {
            return self.compact_history(ctx, model, request).await;
        }
        if !may_start
            || size <= self.config.background_threshold_for(window)
            || background.contains(&key)
        {
            return Ok(Outcome::BelowThreshold);
        }
        // Nothing starts while a call waits for approval: the summary would be stale once the
        // decision lands, and the held call must stay as it is to resume.
        if held_call_content_limit(history, history.len()) < history.len() {
            tracing::debug!(agent.name = %ctx.agent_name(), "a held call defers background compaction");
            return Ok(Outcome::BelowThreshold);
        }
        let scope =
            ddk_core::ModelCallScope::for_run(ctx.run_config(), ctx.app_name(), ctx.agent_name());
        if scope.check_governance().is_err() {
            return Ok(Outcome::BelowThreshold);
        }
        let Some(cut) = self.cut(ctx.as_ref(), history, threshold) else {
            return Ok(Outcome::NothingToCompact);
        };
        if let Err(reason) = request.ask_hooks(&ctx).await {
            tracing::warn!(reason, "a hook prevents the compaction");
            return Ok(Outcome::Blocked);
        }
        let summarized = history[..cut].to_vec();
        let events = as_events(ctx.as_ref(), &summarized);
        let template = Template::of(&request);
        let native = self.native(model.as_ref());
        let compactor = Arc::clone(self);
        let entries = summarized.clone();
        let task = tokio::spawn(scope.within(async move {
            compactor.write_summary(model, native, &template, &entries, events).await
        }));
        tracing::info!(
            agent.name = %ctx.agent_name(),
            summarized.entries = cut,
            history.tokens = size,
            threshold,
            "started a compaction in the background"
        );
        background.insert(
            key,
            PendingCompaction { summarized, started: std::time::Instant::now(), task },
        );
        Ok(Outcome::BelowThreshold)
    }

    /// Summarizes all but the most recent entries of `history`: at most `overlap_event_count`
    /// of them, and no more than half of `threshold`, so the compacted history has room to
    /// grow.
    async fn summarize(
        &self,
        ctx: &Arc<dyn InvocationContext>,
        model: Arc<dyn Llm>,
        request: &HistoryCompactionRequest<'_>,
        threshold: u64,
    ) -> Outcome {
        let history = request.history;
        let Some(cut) = self.cut(ctx.as_ref(), history, threshold) else {
            return Outcome::NothingToCompact;
        };
        let native = self.native(model.as_ref());
        let events = as_events(ctx.as_ref(), &history[..cut]);
        let template = Template::of(request);
        match self.write_summary(model, native, &template, &history[..cut], events).await {
            Some(summary) => {
                Outcome::Compacted(Box::new(self.swap_in(ctx, summary, request, cut).await))
            }
            None => Outcome::Kept,
        }
    }

    /// Where a compaction of `history` cuts: all but the most recent entries, at most
    /// `overlap_event_count` of them and within half of `threshold`, never separating a function
    /// response from its call or covering a held call, and moved back to an entry the session
    /// can place when it records the compaction. `None` when nothing but an earlier summary is
    /// left to summarize.
    fn cut(
        &self,
        ctx: &dyn InvocationContext,
        history: &[Content],
        threshold: u64,
    ) -> Option<usize> {
        let chars_per_token = self.config.chars_per_token;
        let overlap = self.config.overlap_event_count.min(history.len());
        let mut within_budget = history.len();
        let mut kept_tokens = 0;
        for (index, content) in history.iter().enumerate().rev() {
            kept_tokens += estimate_content_tokens(std::slice::from_ref(content), chars_per_token);
            // The latest entry stays whatever its size.
            if kept_tokens > threshold / 2 && index + 1 < history.len() {
                break;
            }
            within_budget = index;
        }
        let cut = balanced_content_cut(
            history,
            held_call_content_limit(
                history,
                history.len().saturating_sub(overlap).max(within_budget),
            ),
        );
        let cut = recorded_cut(ctx, history, cut).map_or(cut, |(recorded, _)| recorded);
        (!history[..cut].iter().all(is_compaction_summary)).then_some(cut)
    }

    /// The model's own compaction, when its provider has one and the runner was given no
    /// summarizer of its own.
    fn native(&self, model: &dyn Llm) -> Option<NativeCompaction> {
        if self.summarizer.is_some() || !self.config.native {
            return None;
        }
        model.native_compaction()
    }

    /// Writes the summary of `summarized` (`events` is the same entries as events): the
    /// provider's own when `native` is set, otherwise that of the application's summarizer.
    ///
    /// `None` when the summary fails or is not smaller than what it replaces. Any model call
    /// is metered against the current scope.
    async fn write_summary(
        &self,
        model: Arc<dyn Llm>,
        native: Option<NativeCompaction>,
        template: &Template,
        summarized: &[Content],
        events: Vec<Event>,
    ) -> Option<Summary> {
        let chars_per_token = self.config.chars_per_token;
        let replaced_tokens = estimate_content_tokens(summarized, chars_per_token);
        if let Some(native) = native
            && let Some(compaction) = native_summary(model.as_ref(), template, summarized).await
        {
            let summary_tokens = text_tokens(&compaction.content, chars_per_token);
            if summary_tokens >= replaced_tokens {
                tracing::info!(
                    summary.tokens = summary_tokens,
                    replaced.tokens = replaced_tokens,
                    "provider summary is not smaller than the history it replaces; keeping the history"
                );
                return None;
            }
            return Some(Summary {
                content: compaction.content,
                origin: compaction.origin,
                native: Some(native),
                tokens: summary_tokens,
                replaced_tokens,
            });
        }
        let text = match self.summarizer.as_ref()?.summarize_events(&events).await {
            Ok(Some(event)) => summary_text(&event),
            Ok(None) => return None,
            Err(error) => {
                // A summarizer's model error can echo the history it was given.
                tracing::warn!(
                    error = %error.diagnostics(),
                    "history compaction failed; continuing with the history as it is"
                );
                return None;
            }
        };
        if text.trim().is_empty() {
            return None;
        }
        let content = compaction_summary(&text);
        let summary_tokens =
            estimate_content_tokens(std::slice::from_ref(&content), chars_per_token);
        if summary_tokens >= replaced_tokens {
            tracing::info!(
                summary.tokens = summary_tokens,
                replaced.tokens = replaced_tokens,
                "history summary is not smaller than the history it replaces; keeping the history"
            );
            return None;
        }
        Some(Summary {
            content,
            origin: None,
            native: None,
            tokens: summary_tokens,
            replaced_tokens,
        })
    }

    /// The history of `request` with `summary` in place of its first `cut` entries, and the
    /// event that records it in the session when the session can place the cut.
    async fn swap_in(
        &self,
        ctx: &Arc<dyn InvocationContext>,
        summary: Summary,
        request: &HistoryCompactionRequest<'_>,
        cut: usize,
    ) -> CompactedHistory {
        let history = request.history;
        // A provider that wrote the summary itself accepts the kept turns' thinking when the
        // turns follow the summarized ones unchanged and the cut changes speaker.
        let keep_thinking = summary.native.is_some_and(|native| native.keeps_thinking)
            && history.get(cut).is_some_and(|first| speaks(&history[cut - 1]) != speaks(first))
            && !history.iter().any(has_requested_call);
        let kept: Vec<Content> = if keep_thinking {
            history[cut..].to_vec()
        } else {
            without_thinking(&history[cut..]).collect()
        };
        let restored = request.restored(ctx, &kept, &text_of(&summary.content)).await;
        let recorded =
            recorded_cut(ctx.as_ref(), history, cut).filter(|(recorded, _)| *recorded == cut);
        let event = recorded.map(|(_, span)| {
            let mut event = Event::new(ctx.invocation_id());
            event.author = ctx.agent_name().to_string();
            event.branch = ctx.branch().to_string();
            // The origin is recorded where only the runner writes, so later runs replay the
            // signed copy to the provider that wrote it.
            if let Some(origin) = &summary.origin {
                origin.record(&mut event.llm_response.provider_metadata);
                if keep_thinking
                    && let Some(metadata) = event.llm_response.provider_metadata.as_mut()
                {
                    metadata[KEEPS_THINKING_KEY] = serde_json::Value::Bool(true);
                }
            }
            event.actions.compaction = Some(EventCompaction {
                compacted_content: summary.content.clone(),
                restored_content: restored.clone(),
                ..span
            });
            event
        });
        tracing::info!(
            agent.name = %ctx.agent_name(),
            compaction.provider = summary.native.map(|native| native.provider).unwrap_or("runner"),
            summarized.entries = cut,
            kept.entries = history.len() - cut,
            kept.thinking = keep_thinking,
            summary.tokens = summary.tokens,
            replaced.tokens = summary.replaced_tokens,
            recorded = event.is_some(),
            "history compacted"
        );
        let history = std::iter::once(summary.content).chain(kept).chain(restored).collect();
        CompactedHistory { history, event }
    }

    /// Shortens `history` with a compaction strategy, keeping a held call and everything
    /// after it.
    #[cfg(feature = "context-compaction")]
    async fn compact_with_strategy(
        &self,
        ctx: &dyn InvocationContext,
        config: &crate::compaction::CompactionConfig,
        history: &[Content],
    ) -> Outcome {
        let held_from = held_call_content_limit(history, history.len());
        let events = as_events(ctx, &history[..held_from]);
        let ids: HashMap<String, usize> =
            events.iter().enumerate().map(|(index, event)| (event.id.clone(), index)).collect();
        let compacted = match crate::compaction::apply_compaction_with_retry(config, events).await {
            Ok(compacted) => compacted,
            Err(error) => {
                tracing::warn!(
                    error = %error.diagnostics(),
                    "history compaction failed; continuing with the history as it is"
                );
                return Outcome::Kept;
            }
        };
        // The strategy keeps a tail of the history as it was; whatever comes before that
        // tail stands in for the rest.
        let mut tail_from = compacted.len();
        let mut next = held_from;
        while tail_from > 0
            && next > 0
            && ids.get(&compacted[tail_from - 1].id) == Some(&(next - 1))
        {
            tail_from -= 1;
            next -= 1;
        }
        let mut shortened: Vec<Content> = compacted[..tail_from]
            .iter()
            .filter_map(|event| {
                let content = event.content()?;
                // A summary the strategy wrote reaches the model as a summary notice.
                Some(if ids.contains_key(&event.id) {
                    content.clone()
                } else {
                    compaction_summary(&text_of(content))
                })
            })
            .collect();
        let kept: Vec<Content> = compacted[tail_from..]
            .iter()
            .filter_map(|event| event.content().cloned())
            .chain(history[held_from..].iter().cloned())
            .collect();
        shortened.extend(without_thinking(&kept));
        let chars_per_token = self.config.chars_per_token;
        if estimate_content_tokens(&shortened, chars_per_token)
            >= estimate_content_tokens(history, chars_per_token)
        {
            return Outcome::Kept;
        }
        Outcome::Compacted(Box::new(CompactedHistory { history: shortened, event: None }))
    }
}

#[async_trait]
impl HistoryCompactor for IntraInvocationCompactor {
    async fn compact(
        &self,
        ctx: Arc<dyn InvocationContext>,
        model: Arc<dyn Llm>,
        request: HistoryCompactionRequest<'_>,
    ) -> Result<Option<CompactedHistory>> {
        let trigger = request.trigger;
        self.compact_history(ctx, model, request).await?.answer(trigger)
    }
}

/// What one compaction request came to.
enum Outcome {
    /// The request was below the threshold.
    BelowThreshold,
    /// Every entry is among the most recent ones kept, or after a held call.
    NothingToCompact,
    /// A summary or strategy ran but failed or would not have shrunk the history.
    Kept,
    /// A hook of the run does not want it.
    Blocked,
    /// The history was compacted.
    Compacted(Box<CompactedHistory>),
}

impl Outcome {
    /// What LingXi's compaction makes of `request`. It counts its failures itself.
    async fn of_engine(
        engine: &Compactor,
        ctx: Arc<dyn InvocationContext>,
        model: Arc<dyn Llm>,
        request: HistoryCompactionRequest<'_>,
    ) -> Result<Self> {
        let compacted = engine.compact(ctx, model, request).await?;
        Ok(compacted.map_or(Self::BelowThreshold, |compacted| Self::Compacted(compacted.into())))
    }

    /// What the agent gets. A person who asked for a summary is told why there is none.
    fn answer(self, trigger: CompactionTrigger) -> Result<Option<CompactedHistory>> {
        let is_requested = trigger == CompactionTrigger::Requested;
        match self {
            Self::Compacted(compacted) => Ok(Some(*compacted)),
            Self::NothingToCompact if is_requested => {
                Err(compaction_not_possible("Not enough messages to compact."))
            }
            Self::Kept if is_requested => Err(compaction_not_possible(
                "Compaction failed · there is no summary that is shorter than the conversation",
            )),
            Self::BelowThreshold | Self::NothingToCompact | Self::Kept | Self::Blocked => Ok(None),
        }
    }
}

/// The compactor a runner installs on a run's config: [`IntraInvocationCompactor`] with a pause
/// after a compaction that did not help.
pub(crate) struct RunCompactor {
    compactor: Arc<IntraInvocationCompactor>,
    /// Per agent, the history length below which no compaction is tried again, set when one
    /// failed or did not shrink the history, so a run does not pay for a summary every call.
    retry_from: Mutex<HashMap<String, usize>>,
    /// Where summaries written off the critical path wait, when compaction runs in the
    /// background.
    background: Option<Arc<BackgroundCompactions>>,
}

impl RunCompactor {
    pub(crate) fn new(compactor: Arc<IntraInvocationCompactor>) -> Self {
        Self { compactor, retry_from: Mutex::new(HashMap::new()), background: None }
    }

    /// Writes summaries off the critical path, keeping them in `background` until they are
    /// swapped in.
    pub(crate) fn with_background(
        mut self,
        background: Option<Arc<BackgroundCompactions>>,
    ) -> Self {
        self.background = background;
        self
    }
}

/// How long a background summary waits to be swapped in before it is dropped: past the
/// lifetime of a prompt cache entry, a session that has not continued is unlikely to.
const BACKGROUND_SUMMARY_TTL: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// Summaries written off the critical path, one per session, agent and branch, kept across
/// runs so a session's next turn swaps in the summary its last turn started.
#[derive(Default)]
pub(crate) struct BackgroundCompactions {
    pending: Mutex<HashMap<BackgroundKey, PendingCompaction>>,
}

/// Whose history a background summary covers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BackgroundKey {
    app: String,
    user: String,
    session: String,
    agent: String,
    branch: String,
}

impl BackgroundKey {
    fn of(ctx: &dyn InvocationContext) -> Self {
        Self {
            app: ctx.app_name().to_string(),
            user: ctx.user_id().to_string(),
            session: ctx.session_id().to_string(),
            agent: ctx.agent_name().to_string(),
            branch: ctx.branch().to_string(),
        }
    }
}

/// A summary being written of a history's first `cut` entries.
struct PendingCompaction {
    /// The entries the summary covers, as they were when it started.
    summarized: Vec<Content>,
    started: std::time::Instant,
    task: tokio::task::JoinHandle<Option<Summary>>,
}

impl BackgroundCompactions {
    /// Takes the summary pending for `key` when `ready` says so.
    fn take(
        &self,
        key: &BackgroundKey,
        ready: impl FnOnce(&PendingCompaction) -> bool,
    ) -> Option<PendingCompaction> {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if !pending.get(key).is_some_and(ready) {
            return None;
        }
        pending.remove(key)
    }

    fn contains(&self, key: &BackgroundKey) -> bool {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner).contains_key(key)
    }

    /// Keeps `compaction` for `key`, dropping summaries no session took in time.
    fn insert(&self, key: BackgroundKey, compaction: PendingCompaction) {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        pending.retain(|_, waiting| {
            let fresh = waiting.started.elapsed() < BACKGROUND_SUMMARY_TTL;
            if !fresh {
                waiting.task.abort();
            }
            fresh
        });
        pending.insert(key, compaction);
    }
}

impl std::fmt::Debug for RunCompactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunCompactor").field("compactor", &self.compactor).finish_non_exhaustive()
    }
}

#[async_trait]
impl HistoryCompactor for RunCompactor {
    async fn compact(
        &self,
        ctx: Arc<dyn InvocationContext>,
        model: Arc<dyn Llm>,
        request: HistoryCompactionRequest<'_>,
    ) -> Result<Option<CompactedHistory>> {
        if self.compactor.engine(model.as_ref(), request.trigger).is_some() {
            return self.compactor.compact(ctx, model, request).await;
        }
        let (agent, trigger) = (ctx.agent_name().to_string(), request.trigger);
        let retry_from =
            || self.retry_from.lock().unwrap_or_else(PoisonError::into_inner).get(&agent).copied();
        let paused = trigger == CompactionTrigger::BeforeModelCall
            && retry_from().is_some_and(|from| request.history.len() < from);
        if paused && let Some(engine) = &self.compactor.engine {
            return engine.compact(ctx, model, request).await;
        }
        if paused && self.background.is_none() {
            return Ok(None);
        }
        let history_len = request.history.len();
        let outcome = match &self.background {
            // A finished background summary is still swapped in while new ones are paused.
            Some(background) => {
                self.compactor
                    .compact_in_background(ctx, model, request, background, !paused)
                    .await?
            }
            None => self.compactor.compact_history(ctx, model, request).await?,
        };
        let mut retry_from = self.retry_from.lock().unwrap_or_else(PoisonError::into_inner);
        match &outcome {
            Outcome::BelowThreshold | Outcome::NothingToCompact => {}
            Outcome::Compacted(_) => {
                retry_from.remove(&agent);
            }
            Outcome::Kept | Outcome::Blocked => {
                let step = self.compactor.config.overlap_event_count.max(1);
                retry_from.insert(agent, history_len + step);
            }
        }
        outcome.answer(trigger)
    }
}

/// `kept` without thinking: a provider binds a turn's thinking to the history it was produced
/// with, and rejects it replayed after a summary.
fn without_thinking(kept: &[Content]) -> impl Iterator<Item = Content> + '_ {
    kept.iter().filter_map(|content| {
        let mut content = content.clone();
        content.parts.retain(|part| !matches!(part, Part::Thinking { .. }));
        (!content.parts.is_empty()).then_some(content)
    })
}

/// The output room a provider-native compaction gets at least: the summary, and any thinking
/// the model does before writing it.
const NATIVE_SUMMARY_MAX_TOKENS: i32 = 16_384;

/// A compaction the provider wrote, and the origin whose model reads its signed copy back.
struct NativeSummary {
    content: Content,
    origin: Option<ProviderOrigin>,
}

/// A summary ready to take the place of the entries it covers.
struct Summary {
    /// The history entry that replaces them.
    content: Content,
    /// The provider and model that read its signed copy back, for a native summary.
    origin: Option<ProviderOrigin>,
    /// The provider's own compaction that wrote it, if any.
    native: Option<NativeCompaction>,
    tokens: u64,
    replaced_tokens: u64,
}

/// What a compaction request carries besides the entries it summarizes: the agent's
/// instructions, tools and generation config, owned so a summary can be written after the
/// agent's request is gone.
#[derive(Clone, Default)]
struct Template {
    preamble: Vec<Content>,
    tools: Option<ToolDeclarations>,
    config: Option<GenerateContentConfig>,
}

impl Template {
    fn of(request: &HistoryCompactionRequest<'_>) -> Self {
        Self {
            preamble: request.preamble.to_vec(),
            tools: request.tools.cloned(),
            config: request.config.cloned(),
        }
    }
}

/// The estimated tokens of `content`'s text parts: what every provider reads of a summary.
fn text_tokens(content: &Content, chars_per_token: u32) -> u64 {
    let text = Content {
        role: content.role.clone(),
        parts: content
            .parts
            .iter()
            .filter(|part| matches!(part, Part::Text { .. }))
            .cloned()
            .collect(),
    };
    estimate_content_tokens(std::slice::from_ref(&text), chars_per_token)
}

/// Where the session the agent reads records a compaction that cuts `history` at `cut`, unless
/// the agent runs in a parallel branch: a session's compaction applies to every branch.
fn recorded_cut(
    ctx: &dyn InvocationContext,
    history: &[Content],
    cut: usize,
) -> Option<(usize, EventCompaction)> {
    if ctx.branch().is_empty() { ctx.session().compaction_cut(history, cut) } else { None }
}

/// Asks `model` for its provider's own compaction of `summarized`, with the agent's
/// instructions, tools and config, so the provider reads the conversation as the agent sends
/// it. `None` when the call fails or returns no compaction; the call is metered against the
/// current scope.
async fn native_summary(
    model: &dyn Llm,
    template: &Template,
    summarized: &[Content],
) -> Option<NativeSummary> {
    let contents = template.preamble.iter().chain(summarized).cloned().collect();
    let contents = ddk_core::history::for_model(contents);
    let mut llm_request = LlmRequest::new(model.name(), contents);
    if let Some(tools) = &template.tools {
        llm_request.tools = tools.clone();
    }
    let config = llm_request.config.insert(template.config.clone().unwrap_or_default());
    config.max_output_tokens =
        Some(config.max_output_tokens.unwrap_or(0).max(NATIVE_SUMMARY_MAX_TOKENS));
    config.response_schema = None;
    config.stop_sequences.clear();
    NativeCompactionRequest::new().apply(&mut llm_request);

    let mut responses = match ddk_core::generate_metered(model, llm_request, false).await {
        Ok(responses) => responses,
        Err(error) => {
            tracing::warn!(
                error = %error.diagnostics(),
                "provider compaction failed; summarizing with the runner's summarizer"
            );
            return None;
        }
    };
    let mut compaction = None;
    while let Some(response) = responses.next().await {
        match response {
            Ok(response) if response.error_code.is_some() => {
                tracing::warn!(
                    error.code = response.error_code.as_deref().unwrap_or_default(),
                    "provider compaction was declined; summarizing with the runner's summarizer"
                );
                return None;
            }
            Ok(response) => {
                if let Some(content) = response.content.filter(is_native_compaction) {
                    let origin = ProviderOrigin::of_response(response.provider_metadata.as_ref());
                    compaction = Some((content, origin));
                }
            }
            Err(error) => {
                tracing::warn!(
                    error = %error.diagnostics(),
                    "provider compaction failed; summarizing with the runner's summarizer"
                );
                return None;
            }
        }
    }
    let Some((mut content, origin)) = compaction else {
        tracing::warn!(
            "the provider returned no compaction; summarizing with the runner's summarizer"
        );
        return None;
    };
    ddk_core::history::mark_origin(&mut content, origin.as_ref());
    Some(NativeSummary { content, origin })
}

/// Whether `content` is a model turn: the speaker a provider sees.
fn speaks(content: &Content) -> bool {
    matches!(content.role.as_str(), "model" | "assistant")
}

/// Whether `content` holds a call the person asked for, which an agent rewrites before the
/// model reads it, so the turns around it are not sent as the provider produced them.
fn has_requested_call(content: &Content) -> bool {
    content.parts.iter().any(|part| match part {
        Part::FunctionCall { id: Some(id), .. } | Part::FunctionResponse { id: Some(id), .. } => {
            ddk_core::RequestedCall::is_requested_id(id)
        }
        _ => false,
    })
}

/// `contents` as session-like events for a summarizer: the user's turns authored by the user,
/// the rest by the agent.
fn as_events(ctx: &dyn InvocationContext, contents: &[Content]) -> Vec<Event> {
    contents
        .iter()
        .map(|content| {
            let mut event = Event::new(ctx.invocation_id());
            event.author = match content.role.as_str() {
                "user" => "user".to_string(),
                _ => ctx.agent_name().to_string(),
            };
            event.set_content(content.clone());
            event
        })
        .collect()
}

/// The text of a summarizer's event: its compaction's content, or its own.
fn summary_text(event: &Event) -> String {
    event
        .actions
        .compaction
        .as_ref()
        .map(|compaction| &compaction.compacted_content)
        .or(event.llm_response.content.as_ref())
        .map(text_of)
        .unwrap_or_default()
}

fn text_of(content: &Content) -> String {
    content.parts.iter().filter_map(Part::text).collect::<Vec<_>>().join("\n")
}

/// The latest cut at or before `cut`, in the later half, whose first kept entry is certainly one
/// of the session's events, with the compaction span that hides every event before it and none
/// after. The span's content is the summary, filled in once written. When nothing is kept, the
/// last entry of `history` has to be the last one of the session.
///
/// The span ends at the last event before that one, a whole millisecond earlier, so it holds
/// in a store that keeps milliseconds only. After a span of the whole session the next event
/// has to be as much later.
pub(crate) fn session_cut(
    events: &[Event],
    history: &[Content],
    cut: usize,
) -> Option<(usize, EventCompaction)> {
    let earlier = events.iter().rev().find_map(|event| event.actions.compaction.as_ref());
    let visible = |event: &&Event| {
        event.actions.compaction.is_none()
            && !event.llm_response.partial
            && earlier.is_none_or(|compaction| event.timestamp > compaction.end_timestamp)
    };
    let first = events.first().map(|event| event.timestamp);
    let start =
        first.into_iter().chain(earlier.map(|compaction| compaction.start_timestamp)).min()?;
    let span = |end| EventCompaction::new(start, end, Content::new("model"));
    (cut.div_ceil(2).max(1)..=cut).rev().find_map(|at| {
        if at > history.len() || balanced_content_cut(history, at) != at {
            return None;
        }
        let Some(first_kept) = history.get(at) else {
            let end = events.iter().map(|event| event.timestamp).max()?;
            let is_whole = ends_with(events, history.last()?) && end <= chrono::Utc::now();
            return is_whole.then(|| (at, span(end)));
        };
        let matches = events
            .iter()
            .enumerate()
            .filter(|(_, event)| visible(event) && same_turn(event, first_kept));
        let matches: Vec<_> = matches.collect();
        // The same can be said again and again. Then the history has it as often as the session,
        // or it is not clear which one this is.
        let (_, one) = matches.first()?;
        let times =
            |history: &[Content]| history.iter().filter(|said| same_turn(one, said)).count();
        if times(history) != matches.len() {
            return None;
        }
        let (index, anchor) = matches[times(&history[..at])];
        let end = events[..index]
            .iter()
            .map(|event| event.timestamp)
            .filter(|timestamp| *timestamp < anchor.timestamp)
            .max()?;
        if events[index..]
            .iter()
            .any(|event| event.timestamp.timestamp_millis() <= end.timestamp_millis())
        {
            return None;
        }
        Some((at, span(end)))
    })
}

/// Whether `last` is the last that an agent reads of `events`.
fn ends_with(events: &[Event], last: &Content) -> bool {
    let calls = ddk_core::history::function_call_ids(events);
    for event in events.iter().rev() {
        if let Some(compaction) = &event.actions.compaction {
            if let Some(restored) = compaction.restored_content.last() {
                return restored == last;
            }
        } else if event.content().is_some_and(|content| !is_blank(content))
            && !event.llm_response.partial
            && event.actions.tool_confirmation.is_none()
            && !ddk_core::history::is_tool_branch_event("", &event.branch, &calls)
        {
            return same_turn(event, last);
        }
    }
    false
}

/// Whether `content` is the turn of a run that brings no message, which no history shows.
fn is_blank(content: &Content) -> bool {
    content.role == "user"
        && content
            .parts
            .iter()
            .all(|part| matches!(part, Part::Text { text } if text.trim().is_empty()))
}

/// Whether `event` recorded `content`: the same role as history gives it, and the same text,
/// calls and responses.
fn same_turn(event: &Event, content: &Content) -> bool {
    let Some(recorded) = &event.llm_response.content else {
        return false;
    };
    if is_other_agent_context(content) {
        return other_agent_context(&event.author, recorded).as_ref() == Some(content);
    }
    if event.actions.steering.is_some() {
        return ddk_core::mid_turn_content(recorded) == *content;
    }
    let role = match (event.author.as_str(), recorded.role.as_str()) {
        ("user", _) => "user",
        _ if ddk_core::history::is_system_notice_event(event) => "user",
        (_, role @ ("function" | "tool")) => role,
        _ => "model",
    };
    let key = |content: &Content| -> Vec<String> {
        content
            .parts
            .iter()
            .filter_map(|part| match part {
                Part::Text { text } => Some(format!("text:{text}")),
                Part::FunctionCall { name, id, .. } => {
                    Some(format!("call:{}", id.as_deref().unwrap_or(name)))
                }
                Part::FunctionResponse { function_response, id, .. } => {
                    Some(format!("response:{}", id.as_deref().unwrap_or(&function_response.name)))
                }
                _ => None,
            })
            .collect()
    };
    let wanted = key(content);
    role == content.role && !wanted.is_empty() && key(recorded) == wanted
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use ddk_core::{
        Content, EventActions, EventCompaction, FunctionResponseData, Part,
        ToolConfirmationRequest, confirmation_pending_response, held_tool_calls,
    };
    use serde_json::json;

    struct Summary;

    #[async_trait]
    impl BaseEventsSummarizer for Summary {
        async fn summarize_events(&self, events: &[Event]) -> Result<Option<Event>> {
            let mut event = Event::new("compaction");
            event.actions = EventActions {
                compaction: Some(EventCompaction::new(
                    events[0].timestamp,
                    events[events.len() - 1].timestamp,
                    Content::new("model").with_text("summary"),
                )),
                ..Default::default()
            };
            Ok(Some(event))
        }
    }

    fn event(author: &str, parts: Vec<Part>) -> Event {
        let mut event = Event::new("inv-1");
        event.author = author.to_string();
        event.set_content(Content { role: "model".to_string(), parts });
        event
    }

    fn config(
        token_threshold: u64,
        overlap_event_count: usize,
        chars_per_token: u32,
    ) -> IntraCompactionConfig {
        IntraCompactionConfig {
            token_threshold: Some(token_threshold),
            overlap_event_count,
            chars_per_token,
            ..IntraCompactionConfig::default()
        }
    }

    #[tokio::test]
    async fn a_held_call_and_the_events_after_it_are_never_summarized() {
        let mut events: Vec<Event> = (0..6)
            .map(|index| {
                event("user", vec![Part::Text { text: format!("message {index} ").repeat(50) }])
            })
            .collect();
        events.push(event(
            "ops",
            vec![Part::FunctionCall {
                name: "transfer".to_string(),
                args: json!({ "amount": 10 }),
                id: Some("c1".to_string()),
                thought_signature: None,
            }],
        ));
        events.push(event(
            "ops",
            vec![Part::FunctionResponse {
                function_response: FunctionResponseData::new(
                    "transfer",
                    confirmation_pending_response("held"),
                ),
                id: Some("c1".to_string()),
                annotations: None,
            }],
        ));
        let mut hold = Event::new("inv-1");
        hold.author = "ops".to_string();
        hold.actions.tool_confirmation = Some(ToolConfirmationRequest {
            tool_name: "transfer".to_string(),
            function_call_id: Some("c1".to_string()),
            args: json!({ "amount": 10 }),
            acting: None,
            origin: None,
            evidence: Vec::new(),
        });
        events.push(hold);
        let start = chrono::Utc::now();
        for (index, event) in events.iter_mut().enumerate() {
            event.timestamp = start + chrono::Duration::milliseconds(index as i64);
        }

        let compactor = IntraInvocationCompactor::new(config(1, 0, 4), Arc::new(Summary));
        let compacted = compactor.maybe_compact(&events).await.unwrap().expect("compacted");
        assert_eq!(compacted.len(), 4, "the summary, then the held call's three events");
        assert_eq!(held_tool_calls(&compacted, "ops", "").len(), 1);
    }

    fn call_and_result(id: &str) -> [Event; 2] {
        [
            event(
                "desk",
                vec![Part::FunctionCall {
                    name: "lookup".to_string(),
                    args: json!({}),
                    id: Some(id.to_string()),
                    thought_signature: None,
                }],
            ),
            event(
                "desk",
                vec![Part::FunctionResponse {
                    function_response: FunctionResponseData::new("lookup", json!({"ok": true})),
                    id: Some(id.to_string()),
                    annotations: None,
                }],
            ),
        ]
    }

    #[tokio::test]
    async fn the_kept_events_never_start_on_a_result_whose_call_was_summarized() {
        let mut events = vec![event("user", vec![Part::Text { text: "background ".repeat(100) }])];
        events.extend(call_and_result("c1"));
        events.push(event("desk", vec![Part::Text { text: "a1".to_string() }]));
        events.push(event("user", vec![Part::Text { text: "q2".to_string() }]));

        // Keeping three events would cut between the call and its result.
        let compactor = IntraInvocationCompactor::new(config(1, 3, 4), Arc::new(Summary));
        let compacted = compactor.maybe_compact(&events).await.unwrap().expect("compacted");
        assert_eq!(compacted.len(), 5, "the summary, then the call, its result, a1 and q2");
        assert_eq!(compacted[1].id, events[1].id);
    }

    #[tokio::test]
    async fn a_summary_that_does_not_shrink_the_history_is_not_used() {
        let mut events = vec![event("user", vec![Part::Text { text: "q".to_string() }])];
        events.push(event("desk", vec![Part::Text { text: "a".to_string() }]));
        events.push(event("user", vec![Part::Text { text: "q2".to_string() }]));
        let compactor = IntraInvocationCompactor::new(config(0, 1, 1), Arc::new(Summary));
        // "summary" is longer than the two one-character events it would replace.
        assert!(compactor.maybe_compact(&events).await.unwrap().is_none());
    }

    fn recorded(author: &str, content: Content, at: chrono::DateTime<chrono::Utc>) -> Event {
        let mut event = Event::new("inv-1");
        event.author = author.to_string();
        event.timestamp = at;
        event.set_content(content);
        event
    }

    fn call(id: &str) -> Content {
        Content {
            role: "model".to_string(),
            parts: vec![Part::FunctionCall {
                name: "lookup".to_string(),
                args: json!({}),
                id: Some(id.to_string()),
                thought_signature: None,
            }],
        }
    }

    fn result(id: &str) -> Content {
        Content {
            role: "function".to_string(),
            parts: vec![Part::FunctionResponse {
                function_response: FunctionResponseData::new("lookup", json!({"ok": true})),
                id: Some(id.to_string()),
                annotations: None,
            }],
        }
    }

    #[test]
    fn a_compaction_is_recorded_up_to_the_event_before_the_first_kept_entry() {
        let history = vec![
            Content::new("user").with_text("find A1"),
            call("c1"),
            result("c1"),
            call("c2"),
            result("c2"),
        ];
        let start = chrono::Utc::now();
        let ms = |n: i64| start + chrono::Duration::milliseconds(n);
        let events = vec![
            recorded("user", history[0].clone(), ms(0)),
            recorded("desk", history[1].clone(), ms(10)),
            recorded("desk", history[2].clone(), ms(20)),
            recorded("desk", history[3].clone(), ms(30)),
            recorded("desk", history[4].clone(), ms(40)),
        ];
        let (cut, span) = session_cut(&events, &history, 3).expect("placed");
        assert_eq!((cut, span.start_timestamp, span.end_timestamp), (3, ms(0), ms(20)));

        // The same text can come twice.
        let mut repeated = history.clone();
        repeated[4] = Content::new("user").with_text("find A1");
        let mut events = events;
        events[4] = recorded("user", repeated[4].clone(), ms(40));
        let (cut, span) = session_cut(&events, &repeated, 4).expect("placed");
        assert_eq!((cut, span.end_timestamp), (4, ms(30)));

        // One of them is left out of the history, so the cut moves to the call before it.
        let mut shortened = repeated.clone();
        shortened[0] = Content::new("user").with_text("find …");
        let (cut, span) = session_cut(&events, &shortened, 4).expect("placed earlier");
        assert_eq!((cut, span.end_timestamp), (3, ms(20)));

        // What another agent said is context in the history.
        let mut quoted = repeated.clone();
        quoted[3] = other_agent_context("clerk", &repeated[4]).unwrap();
        events[3] = recorded("clerk", repeated[4].clone(), ms(30));
        let (cut, span) = session_cut(&events, &quoted, 3).expect("placed");
        assert_eq!((cut, span.end_timestamp), (3, ms(20)));
        events[3] = recorded("desk", history[3].clone(), ms(30));

        // Events in the same millisecond cannot be told apart by every store.
        events[3].timestamp = ms(20) + chrono::Duration::microseconds(5);
        assert!(session_cut(&events, &repeated, 3).is_none());
    }
}

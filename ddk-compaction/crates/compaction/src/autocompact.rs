//! Autocompact — LLM-driven summarization layer.
//!
//! Plan 08 wires the optional `ForkedAgentRunner` path: when a runner +
//! `CacheSafeParamsSlot` are configured via
//! [`Autocompactor::with_forked_runner`], `compact` issues a forked agent
//! that shares the parent's prompt cache. The forked agent is driven by the
//! byte-faithful compaction prompt (see [`crate::prompt`]); its raw response
//! runs through [`crate::prompt::format_compact_summary`] (strip `<analysis>`,
//! rewrite `<summary>` → `Summary:`) and is wrapped by
//! [`crate::prompt::get_compact_user_summary_message`] into the continuation
//! message that becomes the post-compact history.
//!
//! When neither a runner nor a slot is configured (the orchestrator's default
//! construction), the layer falls back to a clearly-labelled deterministic
//! summary built through the *same* `format_compact_summary` /
//! `get_compact_user_summary_message` pipeline (no model call is possible
//! without a runner). The old `[stub-summary attempt=…]` marker is gone — see
//! the divergence note on [`Autocompactor::compact`].

use cost::Usage;
use lingxi_core::types::utf16_json::Utf16JsonProjection;
use lingxi_core::types::{ContentBlock, ConversationMessage};
use sidequery::{
    CacheSafeParamsSlot, ForkedAgentRequest, ForkedAgentResult, ForkedAgentRunner, QuerySource,
};
use std::sync::Arc;
use thiserror::Error;

/// Usage from one actual summarizer fork, including an incomplete response.
#[derive(Clone, Debug)]
pub struct SummaryAttemptUsage {
    /// Model inherited by this physical request.
    pub model: String,
    /// Captured provider profile for the request.
    pub profile: Option<String>,
    /// Canonical cumulative usage observed by this request only.
    pub usage: Usage,
    /// Time spent in this request, rather than the complete compaction pipeline.
    pub duration: std::time::Duration,
}

/// Synchronous transfer to the caller's captured cost owner.
pub type SummaryAttemptObserver = Arc<dyn Fn(SummaryAttemptUsage) + Send + Sync>;

tokio::task_local! {
    static SUMMARY_ATTEMPT_OBSERVER: SummaryAttemptObserver;
}

/// Bind the originating session's usage owner to every physical fork made by
/// this compaction, including native reasks and fallback attempts. The guard
/// below captures this observer before an await, so dropping the scope still
/// transfers any partial usage already observed by an unfinished request.
pub async fn with_summary_attempt_observer<F: std::future::Future>(
    observer: SummaryAttemptObserver,
    future: F,
) -> F::Output {
    SUMMARY_ATTEMPT_OBSERVER.scope(observer, future).await
}

struct SummaryAttemptGuard {
    observer: Option<SummaryAttemptObserver>,
    usage: sidequery::ForkedUsageObserver,
    candidate_usage: Option<sidequery::ForkedUsageObserver>,
    model: String,
    profile: Option<String>,
    started: std::time::Instant,
}

impl Drop for SummaryAttemptGuard {
    fn drop(&mut self) {
        let Some(usage) = self.usage.snapshot() else {
            return;
        };
        if usage != Usage::default() {
            if let Some(candidate) = &self.candidate_usage {
                candidate.observe(usage);
            }
        }
        if let Some(observer) = &self.observer {
            observer(SummaryAttemptUsage {
                model: self.model.clone(),
                profile: self.profile.clone(),
                usage,
                duration: self.started.elapsed(),
            });
        }
    }
}

async fn run_summary_attempt(
    runner: &ForkedAgentRunner,
    request: ForkedAgentRequest,
    model: &str,
    profile: Option<&str>,
    candidate_usage: Option<sidequery::ForkedUsageObserver>,
) -> Result<ForkedAgentResult, sidequery::ForkError> {
    let guard = SummaryAttemptGuard {
        observer: SUMMARY_ATTEMPT_OBSERVER.try_with(Arc::clone).ok(),
        usage: sidequery::ForkedUsageObserver::default(),
        candidate_usage,
        model: model.to_owned(),
        profile: profile.map(str::to_owned),
        started: std::time::Instant::now(),
    };
    let request_observer =
        (guard.observer.is_some() || guard.candidate_usage.is_some()).then(|| guard.usage.clone());
    let response = runner
        .run_with_usage_observer(request, request_observer)
        .await;
    match &response {
        Ok(response) => guard.usage.observe(response.usage),
        Err(sidequery::ForkError::Api(sidequery::SideQueryError::Partial { usage, .. })) => {
            guard.usage.observe(*usage);
        }
        _ => {}
    }
    // This is the first action after a physical response, before summary
    // validation, reask, fallback, result encoding or middleware continuation.
    drop(guard);
    response
}

/// Result of one autocompact pass.
#[derive(Debug, Clone)]
pub struct CompactionResult {
    /// Estimated tokens before compaction.
    pub pre_compact_token_count: u64,
    /// Estimated tokens after compaction (advertised).
    pub post_compact_token_count: u64,
    /// Actual measured tokens after compaction (post-call).
    pub true_post_compact_token_count: u64,
    /// Token/cost usage incurred by the summarization call, if any.
    pub compaction_usage: Option<Usage>,
    /// Actual model inherited by the summary side-query.
    pub summary_model: String,
    /// Profile the summary side-query was routed through. Without it a model
    /// id shared by several profiles is billed at the unknown tier.
    pub summary_profile: Option<String>,
    /// Resulting messages (typically a single summary system message).
    pub summary_messages: Vec<ConversationMessage>,
    /// Trimmed model text, before the continuation wrapper, for `PostCompact`.
    pub raw_summary_text: Utf16JsonProjection,
    /// #58: the verbatim tail of recent messages preserved across the
    /// compaction boundary (`messagesToPreserve` from `DRn`, usage-zeroed via
    /// [`crate::partial::zero_preserved_tail_usage`] = TS `k4e`). Empty on the
    /// full-replacement path (short conversation / no preservable tail), in
    /// which case post-compact history is byte-identical to before this finding.
    /// Otherwise this rides AFTER the summary in the `Iqn`
    /// `[boundaryMarker, ...summaryMessages, ...messagesToKeep, ...]` order.
    pub messages_to_preserve: Vec<ConversationMessage>,
}

/// Errors surfaced by the autocompact layer.
#[derive(Debug, Clone, Error)]
pub enum CompactionError {
    /// Underlying API call failed.
    #[error(transparent)]
    Api(#[from] llm_runtime::LlmError),
    /// Exhausted PTL retries without success.
    #[error("exhausted")]
    MaxRetriesExceeded,
    /// Autocompact does not apply to this state.
    #[error("not applicable")]
    NotApplicable,
    /// A manual `/compact` needs at least two API-round groups and substantive
    /// conversation content.
    #[error("Not enough messages to compact.")]
    NotEnoughMessages,
    /// The provider returned no usable summary or an explicit API error.
    #[error("{0}")]
    Summary(String),
    /// Media still exceeds provider limits after one stripped retry.
    #[error("media_unstrippable")]
    MediaUnstrippable,
    /// Internal logic error.
    #[error("internal: {0}")]
    Internal(String),
}

/// Tunables for the autocompact layer.
pub struct AutocompactConfig {
    /// Model used for summarization.
    pub summary_model: String,
    /// Maximum output tokens for the summary.
    pub max_output_tokens: Option<u64>,
    /// User prompt instructing the summarizer.
    pub compact_user_prompt: String,
    /// Permit the 2.1.286 `summarize_all` last resort after the recent-round
    /// ladder is exhausted (`allowFallback !== false && Amt()`, default true).
    /// Only affects manual and reactive compaction.
    pub allow_fallback: bool,
}

/// A provider-validated model used only for one compaction operation. The
/// shared parent cache slot and the main conversation's model are untouched.
#[derive(Debug, Clone)]
pub struct CompactModelOverride {
    pub model: String,
    pub profile: Option<String>,
    observed_usage: sidequery::ForkedUsageObserver,
}

impl CompactModelOverride {
    #[must_use]
    pub fn new(model: String, profile: Option<String>) -> Self {
        Self {
            model,
            profile,
            observed_usage: sidequery::ForkedUsageObserver::default(),
        }
    }

    /// Observed usage of a one-shot candidate, retained across invalid
    /// summaries, stream failure, and cancellation. Missing usage stays absent.
    #[must_use]
    pub fn observed_usage(&self) -> Option<Usage> {
        self.observed_usage.snapshot()
    }
}

impl Default for AutocompactConfig {
    fn default() -> Self {
        Self {
            summary_model: "claude-opus-4-6".into(),
            max_output_tokens: None,
            // Byte-faithful base compact prompt (TS `getCompactPrompt(None)`),
            // including the no-tools preamble/trailer.
            compact_user_prompt: crate::prompt::get_compact_prompt(None),
            allow_fallback: true,
        }
    }
}

/// Per-operation controls for Native's reactive compaction ladder.
/// Ordinary threshold compaction preserves the latest API round and only
/// permits the summarize-all last resort once the request is blocking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReactiveCompactOptions {
    /// Permit summarize-all after no assistant remains in the prefix.
    pub allow_last_resort: bool,
    /// Skip the round-preserving ladder after a rapid refill, retaining only
    /// the pending user turn when summarize-all can safely consume the tail.
    pub keep_no_round: bool,
}

impl Default for ReactiveCompactOptions {
    fn default() -> Self {
        Self {
            allow_last_resort: true,
            keep_no_round: false,
        }
    }
}

/// Stateful autocompactor.
///
/// Two construction paths:
/// - [`Autocompactor::new`] / [`Autocompactor::default`] — no forked
///   runner, returns the M1.7 stub summary. Used by the orchestrator's
///   default wiring and the e2e test that does not need a real
///   summarization call.
/// - [`Autocompactor::with_forked_runner`] — Plan 08 path, routes through
///   the shared `ForkedAgentRunner` using the latest `CacheSafeParams`
///   from the supplied slot. Closes spec gap **C2**.
#[derive(Default)]
pub struct Autocompactor {
    /// Tunables; defaults to [`AutocompactConfig::default`].
    pub config: AutocompactConfig,
    forked_runner: Option<Arc<ForkedAgentRunner>>,
    cache_slot: Option<Arc<CacheSafeParamsSlot>>,
}

/// Manual commands and selector summaries return control to the user.
/// Automatic and overflow summaries resume an in-flight model turn.
enum SummaryMode {
    Continue,
    Manual,
    Selector(Utf16JsonProjection),
}

impl Autocompactor {
    /// Construct an autocompactor with default config and no forked runner
    /// (falls back to the M1.7 stub summary).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct an autocompactor that routes through `forked_runner`,
    /// reading the latest cache-safe prompt prefix from `cache_slot`. This
    /// is the Plan 08 production path.
    #[must_use]
    pub fn with_forked_runner(
        forked_runner: Arc<ForkedAgentRunner>,
        cache_slot: Arc<CacheSafeParamsSlot>,
    ) -> Self {
        Self {
            config: AutocompactConfig::default(),
            forked_runner: Some(forked_runner),
            cache_slot: Some(cache_slot),
        }
    }

    /// Compact `messages` into a summary.
    ///
    /// When a forked runner is configured, issues a forked-agent call driven
    /// by the byte-faithful compaction prompt and shares the parent's prompt
    /// cache via the latest `CacheSafeParams` snapshot. The raw model text is
    /// run through [`crate::prompt::format_compact_summary`] then wrapped by
    /// [`crate::prompt::get_compact_user_summary_message`] (with
    /// `suppress_follow_up_questions = true`, `transcript_path = None`) — the
    /// TS `compact.ts` summary-request path.
    ///
    /// The summary is a user message carrying `isCompactSummary` and
    /// `isVisibleInTranscriptOnly`, matching Claude Code's compact-history
    /// representation. The user-facing text is byte-for-byte the TS string.
    ///
    /// **Fallback (no runner/slot).** Without a runner there is no model to
    /// call, so the layer cannot produce a real summary. Rather than ship a
    /// model-call result, it emits a clearly-labelled deterministic
    /// continuation message built through the *same* formatting pipeline. The
    /// production CLI path always wires `with_forked_runner`, so this fallback
    /// never reaches a wired binary. This replaces the prior
    /// `[stub-summary attempt=…]` placeholder.
    ///
    /// # Errors
    ///
    /// Returns [`CompactionError::Internal`] when the configured runner is
    /// present but the slot is empty, or the forked call fails.
    #[allow(clippy::cast_possible_truncation)]
    pub async fn compact(
        &self,
        messages: Vec<ConversationMessage>,
        api_attempts_left: Option<llm_runtime::ApiAttemptsLeft>,
    ) -> Result<CompactionResult, CompactionError> {
        self.compact_with_instructions(messages, None, api_attempts_left)
            .await
    }

    /// Compact `messages`, appending optional caller/hook instructions to the
    /// byte-faithful compaction prompt.
    ///
    /// The ordinary automatic path calls [`Self::compact`] and therefore keeps
    /// the configured base prompt. Successful `PreCompact` hook stdout uses
    /// this seam so its instructions reach the summarizer exactly once
    /// (manual `/compact <focus>` routes through
    /// [`Self::compact_manual_with_instructions`] instead).
    pub async fn compact_with_instructions(
        &self,
        messages: Vec<ConversationMessage>,
        custom_instructions: Option<&Utf16JsonProjection>,
        api_attempts_left: Option<llm_runtime::ApiAttemptsLeft>,
    ) -> Result<CompactionResult, CompactionError> {
        self.compact_impl(
            messages,
            custom_instructions,
            None,
            None,
            SummaryMode::Continue,
            api_attempts_left,
            None,
        )
        .await
    }

    /// Run the explicit `/compact` manual path.
    ///
    /// The 2.1.286 manual and reactive paths share `Hre`: first preserve the
    /// last API round, then fall back to `summarize_all` when the prefix has no
    /// assistant. `Qho` retains a pending user request after the last assistant
    /// or tool result. A single completed exchange therefore succeeds, while
    /// fewer than two groups still returns `Not enough messages to compact.`.
    /// An explicit command always requires a real summarizer.
    pub async fn compact_manual_with_instructions(
        &self,
        messages: Vec<ConversationMessage>,
        custom_instructions: Option<&Utf16JsonProjection>,
        api_attempts_left: Option<llm_runtime::ApiAttemptsLeft>,
    ) -> Result<CompactionResult, CompactionError> {
        self.compact_impl(
            messages,
            custom_instructions,
            Some(ReactiveCompactOptions {
                allow_last_resort: self.config.allow_fallback,
                keep_no_round: false,
            }),
            None,
            SummaryMode::Manual,
            api_attempts_left,
            None,
        )
        .await
    }

    /// Summarize ONE SIDE of a `/rewind` message-selector split — oracle `zir`.
    ///
    /// `context` is what the summarizer sees, which is NOT always what is being
    /// summarized: [`crate::selector::SummarizeSplit::summarizer_context`]
    /// hands `up_to` only the summarized half and `from` the whole conversation
    /// (oracle `Ze = S==="up_to" ? V : e`). The prompt tells the model which
    /// part of that context to summarize.
    ///
    /// Returns an empty `messages_to_preserve`: the caller owns the kept half
    /// and the assembly order, because only it knows which SIDE survives.
    ///
    /// # Errors
    /// [`CompactionError::Internal`] when no forked summarizer is wired — this
    /// is an explicit user command, so it must never fall back to the
    /// deterministic no-model stub and report success.
    pub async fn summarize_selection(
        &self,
        context: Vec<ConversationMessage>,
        custom_instructions: Option<&Utf16JsonProjection>,
        direction: crate::prompt::SummarizeDirection,
        api_attempts_left: Option<llm_runtime::ApiAttemptsLeft>,
    ) -> Result<CompactionResult, CompactionError> {
        if !self
            .forked_runner
            .as_ref()
            .is_some_and(|runner| runner.has_side_query_client())
        {
            return Err(CompactionError::Internal(
                "no forked summarizer wired".into(),
            ));
        }
        let prompt = crate::prompt::get_summarize_prompt_source(custom_instructions, direction);
        self.compact_impl(
            context,
            custom_instructions,
            None,
            None,
            SummaryMode::Selector(prompt),
            api_attempts_left,
            None,
        )
        .await
    }

    /// Rescue a provider overflow, preserving recent rounds and using the
    /// reported token gap to choose the first summarize prefix (2.1.261 x0e).
    pub async fn compact_reactive_with_instructions(
        &self,
        messages: Vec<ConversationMessage>,
        custom_instructions: Option<&Utf16JsonProjection>,
        initial_token_gap: Option<u64>,
        api_attempts_left: Option<llm_runtime::ApiAttemptsLeft>,
    ) -> Result<CompactionResult, CompactionError> {
        self.compact_reactive_with_options(
            messages,
            custom_instructions,
            initial_token_gap,
            api_attempts_left,
            ReactiveCompactOptions {
                allow_last_resort: self.config.allow_fallback,
                keep_no_round: false,
            },
        )
        .await
    }

    /// Run the reactive ladder with the threshold path's explicit last-resort
    /// and rapid-refill controls. Manual and PTL callers keep their existing
    /// behavior through [`Self::compact_reactive_with_instructions`].
    pub async fn compact_reactive_with_options(
        &self,
        messages: Vec<ConversationMessage>,
        custom_instructions: Option<&Utf16JsonProjection>,
        initial_token_gap: Option<u64>,
        api_attempts_left: Option<llm_runtime::ApiAttemptsLeft>,
        options: ReactiveCompactOptions,
    ) -> Result<CompactionResult, CompactionError> {
        self.compact_impl(
            messages,
            custom_instructions,
            Some(options),
            initial_token_gap,
            SummaryMode::Continue,
            api_attempts_left,
            None,
        )
        .await
    }

    /// One transient larger-model attempt through the reactive compact ladder.
    pub async fn compact_reactive_with_model_override(
        &self,
        messages: Vec<ConversationMessage>,
        custom_instructions: Option<&Utf16JsonProjection>,
        api_attempts_left: Option<llm_runtime::ApiAttemptsLeft>,
        options: ReactiveCompactOptions,
        model_override: &CompactModelOverride,
    ) -> Result<CompactionResult, CompactionError> {
        self.compact_impl(
            messages,
            custom_instructions,
            Some(options),
            None,
            SummaryMode::Continue,
            api_attempts_left,
            Some(model_override),
        )
        .await
    }

    async fn compact_impl(
        &self,
        messages: Vec<ConversationMessage>,
        custom_instructions: Option<&Utf16JsonProjection>,
        reactive_options: Option<ReactiveCompactOptions>,
        initial_token_gap: Option<u64>,
        summary_mode: SummaryMode,
        api_attempts_left: Option<llm_runtime::ApiAttemptsLeft>,
        model_override: Option<&CompactModelOverride>,
    ) -> Result<CompactionResult, CompactionError> {
        let preserve_tail = reactive_options.is_some();
        if preserve_tail
            && !self
                .forked_runner
                .as_ref()
                .is_some_and(|runner| runner.has_side_query_client())
        {
            return Err(CompactionError::Internal(
                "no forked summarizer wired".into(),
            ));
        }

        let groups = crate::grouping::group_messages_by_api_round(&messages);
        // Groups partition this immutable input and already carry the same
        // additive per-block estimate. Reuse it within this attempt instead of
        // scanning and serializing all content a second time.
        let pre = groups.iter().map(|group| group.estimated_tokens).sum();
        if preserve_tail && groups.len() < 2 {
            return Err(CompactionError::NotEnoughMessages);
        }
        let group_tokens: Vec<_> = groups.iter().map(|group| group.estimated_tokens).collect();
        let keep_no_round = reactive_options.is_some_and(|options| options.keep_no_round);
        let allow_last_resort =
            reactive_options.is_some_and(|options| options.allow_last_resort || keep_no_round);
        let mut groups_preserved = if keep_no_round {
            groups.len()
        } else {
            usize::from(preserve_tail)
        };
        if preserve_tail && groups.len() > 3 {
            if let Some(gap) = initial_token_gap {
                let prompt = crate::prompt::get_compact_prompt_source(custom_instructions);
                let prompt_tokens = prompt
                    .string_units("")
                    .expect("prompt is a root string")
                    .len() as u64;
                let remaining_gap = gap
                    .saturating_add(prompt_tokens.saturating_add(2) / 4)
                    .saturating_sub(*group_tokens.last().unwrap_or(&0));
                if remaining_gap > 0 {
                    groups_preserved = 1 + preserved_group_step(
                        &group_tokens[..groups.len() - 1],
                        Some(remaining_gap),
                    );
                }
            }
        }
        let split_prefix = |preserved: usize| {
            let split_at = groups
                .get(groups.len().saturating_sub(preserved))
                .map_or(0, |group| group.start);
            let prefix = &messages[..split_at];
            prefix
                .iter()
                .any(|message| matches!(message, ConversationMessage::Assistant { .. }))
                .then_some(split_at)
        };
        let mut summarize_all = false;
        let mut opening_round = false;
        let mut opening_attempted = false;
        let mut full_gap_hint = initial_token_gap;
        let mut split_at = if preserve_tail {
            match split_prefix(groups_preserved) {
                Some(split) => split,
                None if allow_last_resort => {
                    let keep_at = summarize_all_split(&messages);
                    let kept_tokens =
                        crate::grouping::estimate_tokens_for_range(&messages[keep_at..]);
                    if groups.len().saturating_sub(groups_preserved) == 1
                        && initial_token_gap.is_some_and(|gap| {
                            gap > kept_tokens
                                && can_summarize_opening_round(&messages, &groups, gap)
                        })
                    {
                        opening_round = true;
                        opening_attempted = true;
                        groups[0].end
                    } else {
                        summarize_all = true;
                        keep_at
                    }
                }
                None => return Err(CompactionError::NotEnoughMessages),
            }
        } else {
            messages.len()
        };

        if let (Some(runner), Some(slot)) = (&self.forked_runner, &self.cache_slot) {
            let mut cache_params = slot
                .get_last()
                .await
                .ok_or_else(|| CompactionError::Internal("no cache-safe params".into()))?;
            if let Some(model) = model_override {
                cache_params
                    .tool_use_options
                    .main_loop_model
                    .clone_from(&model.model);
                cache_params
                    .tool_use_options
                    .model_profile
                    .clone_from(&model.profile);
                cache_params.model_source = Some(model.model.as_str().into());
            }
            let summary_model = if cache_params
                .tool_use_options
                .main_loop_model
                .trim()
                .is_empty()
            {
                self.config.summary_model.clone()
            } else {
                cache_params.tool_use_options.main_loop_model.clone()
            };
            let summary_profile = cache_params.tool_use_options.model_profile.clone();
            let mut summarize = messages[..split_at].to_vec();
            let mut stripped_media = false;
            let mut head_truncations = 0;
            if summarize_all {
                let fallback = prepare_summarize_all(&messages, full_gap_hint, false, false)
                    .ok_or(CompactionError::NotEnoughMessages)?;
                split_at = fallback.keep_at;
                summarize = fallback.messages;
                head_truncations = fallback.head_truncations;
            }
            // The message-selector path brings its own body (`xer`); every other
            // path uses the base prompt, prebuilt unless focus text was given.
            let sdk_manual = matches!(summary_mode, SummaryMode::Manual)
                && sidequery::provider_side_query::has_sdk_manual_sources();
            let prompt = if sdk_manual {
                crate::prompt::sdk_manual_prompt(custom_instructions)
            } else if let SummaryMode::Selector(prompt) = &summary_mode {
                prompt.clone()
            } else if custom_instructions.is_some_and(|source| {
                crate::prompt::trim_compact_source_text(source)
                    .string_units("")
                    .is_some_and(|units| !units.is_empty())
            }) {
                crate::prompt::get_compact_prompt_source(custom_instructions)
            } else {
                self.config.compact_user_prompt.clone().into()
            };
            // Ejt reuses its prompt, while each PCo attempt creates a new row.
            let mut summary_request =
                source_user_message(lingxi_core::types::MessageId::new(), prompt.clone(), false);
            let mut issued_request = false;
            let result = loop {
                if issued_request {
                    // The caller races this future against cancellation. Give
                    // its biased select a chance to observe a cancel raised by
                    // the preceding response before dispatching a fallback.
                    tokio::task::yield_now().await;
                }
                issued_request = true;
                if preserve_tail {
                    summary_request = source_user_message(
                        lingxi_core::types::MessageId::new(),
                        prompt.clone(),
                        false,
                    );
                }
                // Host-injected skill bodies are not human requests. Exclude
                // them only from the summarizer's view, preserving the source
                // history and the original split/tail for restoration. Current
                // effective skill instructions are reattached independently.
                // 2.1.348 replays the complete parent on a normal SDK
                // command. The kept tail is still spliced verbatim on resume.
                // A context overflow must use the shortened retry prefix.
                let replay = if sdk_manual
                    && !summarize_all
                    && !stripped_media
                    && head_truncations == 0
                    && !opening_attempted
                    && groups_preserved == 1
                {
                    &messages
                } else {
                    &summarize
                };
                let summary_context = crate::prompt::without_skill_activation_instructions(replay);
                cache_params.fork_context_messages = if stripped_media {
                    crate::strip_media::strip_images_from_messages(summary_context)
                } else {
                    summary_context
                };
                let req = ForkedAgentRequest {
                    api_attempts_left: api_attempts_left.clone(),
                    prompt_messages: vec![summary_request.clone()],
                    cache_safe_params: cache_params.clone(),
                    fork_label: if preserve_tail {
                        "reactive-compact"
                    } else {
                        "compact"
                    }
                    .into(),
                    query_source: QuerySource::Compaction,
                    max_output_tokens: self
                        .config
                        .max_output_tokens
                        .map(|value| u32::try_from(value).unwrap_or(u32::MAX)),
                };
                let observed = run_summary_attempt(
                    runner,
                    req.clone(),
                    &summary_model,
                    summary_profile.as_deref(),
                    model_override.map(|model| model.observed_usage.clone()),
                )
                .await;
                let response = match observed {
                    Ok(result) if preserve_tail => Ok(reask_missing_summary(
                        runner,
                        req,
                        result,
                        &prompt,
                        &summary_model,
                        summary_profile.as_deref(),
                        model_override.map(|model| model.observed_usage.clone()),
                    )
                    .await?),
                    response => response,
                };
                let response_text = match &response {
                    Ok(result) => Some(require_forked_text_source(&result.final_text)?),
                    Err(_) => None,
                };
                // Xho gives a very large opening round one chance to produce a
                // real <summary>. An error, untagged response, or a second
                // media failure discards this attempt and only then drops it.
                let discard_opening = opening_round
                    && match &response {
                        Ok(_) => {
                            let text = response_text
                                .as_ref()
                                .expect("successful response has validated text");
                            !source_starts_with(
                                text,
                                crate::prompt_too_long::PROMPT_TOO_LONG_ERROR_MESSAGE,
                            ) && !has_summary_block_source(text)
                        }
                        Err(sidequery::ForkError::Api(sidequery::SideQueryError::Api(error)))
                            if matches!(
                                error.classification_source(),
                                llm_runtime::LlmError::ContextOverflow { .. }
                            ) =>
                        {
                            false
                        }
                        Err(sidequery::ForkError::Api(sidequery::SideQueryError::Api(error)))
                            if matches!(
                                error.classification_source(),
                                llm_runtime::LlmError::ApiAttemptsExhausted
                            ) =>
                        {
                            false
                        }
                        Err(sidequery::ForkError::Api(sidequery::SideQueryError::Api(error)))
                            if is_media_compaction_error(error) =>
                        {
                            stripped_media
                        }
                        Err(_) => true,
                    };
                if discard_opening {
                    let fallback =
                        prepare_summarize_all(&messages, full_gap_hint, true, stripped_media)
                            .ok_or(CompactionError::MaxRetriesExceeded)?;
                    split_at = fallback.keep_at;
                    summarize = fallback.messages;
                    head_truncations = fallback.head_truncations;
                    summarize_all = true;
                    opening_round = false;
                    continue;
                }
                let token_gap = match response {
                    Ok(result) => {
                        let text = response_text
                            .as_ref()
                            .expect("successful response has validated text");
                        if !source_starts_with(
                            text,
                            crate::prompt_too_long::PROMPT_TOO_LONG_ERROR_MESSAGE,
                        ) {
                            break (result, text.clone());
                        }
                        crate::prompt_too_long::prompt_too_long_token_gap(
                            &String::from_utf16_lossy(
                                &text.string_units("").expect("response is a root string"),
                            ),
                        )
                    }
                    Err(sidequery::ForkError::Api(sidequery::SideQueryError::Api(error)))
                        if matches!(
                            error.classification_source(),
                            llm_runtime::LlmError::ContextOverflow { .. }
                        ) =>
                    {
                        match error.classification_source() {
                            llm_runtime::LlmError::ContextOverflow { token_gap } => *token_gap,
                            _ => unreachable!("the source was checked as a context overflow"),
                        }
                    }
                    Err(sidequery::ForkError::Api(sidequery::SideQueryError::Api(error)))
                        if is_media_compaction_error(&error) =>
                    {
                        if stripped_media {
                            return Err(CompactionError::MediaUnstrippable);
                        }
                        stripped_media = true;
                        continue;
                    }
                    Err(sidequery::ForkError::Api(sidequery::SideQueryError::Api(error))) => {
                        return Err(CompactionError::Api(error));
                    }
                    Err(error) => return Err(CompactionError::Summary(error.to_string())),
                };

                if summarize_all && head_truncations == 0 && !opening_attempted && token_gap > 0 {
                    let reported_full_gap = token_gap.saturating_add(
                        crate::grouping::estimate_tokens_for_range(&messages[split_at..]),
                    );
                    if can_summarize_opening_round(&messages, &groups, reported_full_gap) {
                        full_gap_hint = Some(full_gap_hint.unwrap_or(0).max(reported_full_gap));
                        opening_attempted = true;
                        opening_round = true;
                        summarize_all = false;
                        groups_preserved = groups.len() - 1;
                        split_at = groups[0].end;
                        summarize = messages[..split_at].to_vec();
                        continue;
                    }
                }

                if preserve_tail && !summarize_all {
                    // Ee is the most recent ordinary round failure; older
                    // round gaps must not force excessive head truncation.
                    // Opening-only failures additionally retain the original
                    // Ee / Pe bound, matching Hre's separate Ne hint.
                    if !opening_round {
                        full_gap_hint = initial_token_gap;
                    }
                    if token_gap > 0 {
                        let reported_full_gap = token_gap.saturating_add(
                            crate::grouping::estimate_tokens_for_range(&messages[split_at..]),
                        );
                        full_gap_hint = Some(full_gap_hint.unwrap_or(0).max(reported_full_gap));
                    }
                    // x0e keeps more trailing rounds after PTL. The oldest
                    // conversation remains in every request and in the result.
                    let summarized_groups = groups.len().saturating_sub(groups_preserved);
                    groups_preserved += preserved_group_step(
                        &group_tokens[..summarized_groups],
                        (token_gap > 0).then_some(token_gap),
                    );
                    if let Some(split) = split_prefix(groups_preserved) {
                        split_at = split;
                        summarize = messages[..split_at].to_vec();
                    } else if allow_last_resort {
                        // Hre's Qho last resort preserves a pending user turn,
                        // not a complete assistant-led API round. Account for
                        // the tail absent from the failed request when moving
                        // its token gap onto the full summarize set.
                        let keep_at = summarize_all_split(&messages);
                        let kept_tokens =
                            crate::grouping::estimate_tokens_for_range(&messages[keep_at..]);
                        if !opening_attempted
                            && groups.len().saturating_sub(groups_preserved) == 1
                            && full_gap_hint.is_some_and(|gap| {
                                gap > kept_tokens
                                    && can_summarize_opening_round(&messages, &groups, gap)
                            })
                        {
                            opening_attempted = true;
                            opening_round = true;
                            split_at = groups[0].end;
                            summarize = messages[..split_at].to_vec();
                            continue;
                        }
                        let fallback =
                            prepare_summarize_all(&messages, full_gap_hint, true, stripped_media)
                                .ok_or(CompactionError::MaxRetriesExceeded)?;
                        split_at = fallback.keep_at;
                        summarize = fallback.messages;
                        head_truncations = fallback.head_truncations;
                        summarize_all = true;
                        opening_round = false;
                    } else {
                        return Err(CompactionError::MaxRetriesExceeded);
                    }
                } else {
                    // Ejt full automatic compaction retries only the summary
                    // request, with up to three oldest-group truncations.
                    if head_truncations >= crate::thresholds::MAX_PTL_RETRIES {
                        return Err(CompactionError::MaxRetriesExceeded);
                    }
                    if summarize_all && stripped_media {
                        summarize = crate::strip_media::strip_images_from_messages(summarize);
                    }
                    summarize = crate::ptl_retry::truncate_head_for_ptl_retry(summarize, token_gap)
                        .ok_or(CompactionError::MaxRetriesExceeded)?;
                    head_truncations += 1;
                    if summarize_all
                        && !has_substantive_fallback_content(&summarize, &messages[split_at..])
                    {
                        return Err(CompactionError::MaxRetriesExceeded);
                    }
                }
            };
            let (result, final_text) = result;
            let raw_summary_text = crate::prompt::trim_compact_source_text(&final_text);
            if raw_summary_text
                .string_units("")
                .is_none_or(|units| units.is_empty())
            {
                return Err(CompactionError::Summary(if preserve_tail {
                    "summarization produced empty response".into()
                } else {
                    "Failed to generate conversation summary - response did not contain valid text content".into()
                }));
            }
            if !preserve_tail
                && api_attempts_left.is_some()
                && !has_usable_summary_source(&raw_summary_text)
            {
                return Err(CompactionError::Summary("Failed to generate conversation summary - the model's reply has no <summary> block".into()));
            }
            let summary_text = crate::prompt::get_compact_continuation_source(
                &raw_summary_text,
                matches!(summary_mode, SummaryMode::Continue),
                cache_params
                    .transcript_path
                    .as_deref()
                    .and_then(std::path::Path::to_str),
                preserve_tail && split_at < messages.len(),
                head_truncations > 0,
                &used_tool_names(&messages),
            );
            let summary_messages = vec![source_user_message(
                lingxi_core::types::MessageId::new(),
                summary_text,
                true,
            )];
            return Ok(CompactionResult {
                pre_compact_token_count: pre,
                post_compact_token_count: crate::grouping::estimate_tokens_for_range(
                    &summary_messages,
                ),
                true_post_compact_token_count: result.usage.tokens.input,
                compaction_usage: Some(result.usage),
                summary_model,
                summary_profile,
                summary_messages,
                raw_summary_text,
                messages_to_preserve: if preserve_tail {
                    crate::partial::zero_preserved_tail_usage(messages[split_at..].to_vec())
                } else {
                    Vec::new()
                },
            });
        }

        // Default construction remains a deterministic automatic-test seam.
        // User-requested/manual and overflow rescue always require a real model.
        let raw_summary_text = format!(
            "<summary>\n[autocompact fallback: no forked summarizer wired; {} messages elided]\n</summary>",
            messages.len()
        );
        let summary_text =
            crate::prompt::get_compact_user_summary_message(&raw_summary_text, true, None, false);
        let summary_messages = vec![ConversationMessage::compact_summary(
            lingxi_core::types::MessageId::new(),
            summary_text,
        )];
        let post = crate::grouping::estimate_tokens_for_range(&summary_messages);
        Ok(CompactionResult {
            pre_compact_token_count: pre,
            post_compact_token_count: post,
            true_post_compact_token_count: post,
            compaction_usage: Some(Usage::default()),
            summary_model: self.config.summary_model.clone(),
            summary_profile: None,
            summary_messages,
            raw_summary_text: raw_summary_text.into(),
            messages_to_preserve: Vec::new(),
        })
    }
}

struct SummarizeAll {
    keep_at: usize,
    messages: Vec<ConversationMessage>,
    head_truncations: u32,
}

fn prepare_summarize_all(
    messages: &[ConversationMessage],
    full_gap: Option<u64>,
    after_failed_round: bool,
    stripped_media: bool,
) -> Option<SummarizeAll> {
    let keep_at = summarize_all_split(messages);
    let kept = &messages[keep_at..];
    let kept_tokens = crate::grouping::estimate_tokens_for_range(kept);
    let truncate_gap = match full_gap {
        Some(gap) => gap.checked_sub(kept_tokens).filter(|gap| *gap > 0),
        None if after_failed_round => Some(0),
        None => None,
    };
    let mut summarize = messages[..keep_at].to_vec();
    if let Some(gap) = truncate_gap {
        if stripped_media {
            summarize = crate::strip_media::strip_images_from_messages(summarize);
        }
        summarize = crate::ptl_retry::truncate_head_for_ptl_retry(summarize, gap)?;
    }
    // Hre validates the fresh summarize set alone. Only a planned head drop
    // may count substantive content retained in the pending user tail.
    if !has_substantive_fallback_content(
        &summarize,
        if truncate_gap.is_some() { kept } else { &[] },
    ) {
        return None;
    }
    Some(SummarizeAll {
        keep_at,
        messages: summarize,
        head_truncations: u32::from(truncate_gap.is_some()),
    })
}

/// 2.1.286 nAt: preserve a substantive opening round when it alone can cover
/// the overflow plus the 20k + 5*5k + 25k request/restoration allowance, even
/// after reserving ten percent of that round for its summary.
fn can_summarize_opening_round(
    messages: &[ConversationMessage],
    groups: &[crate::grouping::ApiRoundGroup],
    gap: u64,
) -> bool {
    let Some(first) = groups.first() else {
        return false;
    };
    let opening = &messages[first.start..first.end];
    if !has_substantive_fallback_content(opening, &[]) {
        return false;
    }
    // ConversationMessage lacks isApiErrorMessage. A leading PTL marker is a
    // conservative counterpart of nAt's fge guard until that flag is typed.
    if groups.get(1).and_then(|group| messages.get(group.start)).is_some_and(|message| {
        matches!(message, ConversationMessage::Assistant { content, .. } if content.iter().any(|block| matches!(block, lingxi_core::types::ContentBlock::Text { text, .. } if text.starts_with(crate::prompt_too_long::PROMPT_TOO_LONG_ERROR_MESSAGE))))
    }) {
        return false;
    }
    let tokens = crate::grouping::estimate_tokens_for_range(opening);
    tokens.saturating_sub(tokens.div_ceil(10)) >= gap.saturating_add(70_000)
}

async fn reask_missing_summary(
    runner: &ForkedAgentRunner,
    mut request: ForkedAgentRequest,
    original: ForkedAgentResult,
    prompt: &Utf16JsonProjection,
    model: &str,
    profile: Option<&str>,
    candidate_usage: Option<sidequery::ForkedUsageObserver>,
) -> Result<ForkedAgentResult, CompactionError> {
    let text = require_forked_text_source(&original.final_text)?;
    let trimmed = crate::prompt::trim_compact_source_text(&text);
    if trimmed
        .string_units("")
        .is_some_and(|units| units.is_empty())
        || has_usable_summary_source(&text)
        || source_starts_with(&text, crate::prompt_too_long::PROMPT_TOO_LONG_ERROR_MESSAGE)
    {
        return Ok(original);
    }
    let bounded = request.api_attempts_left.is_some();
    if request
        .api_attempts_left
        .as_ref()
        .is_none_or(|budget| budget.remaining() > 0)
    {
        let mut retry_prompt = prompt.string_units("").expect("prompt is a root string");
        retry_prompt.extend(crate::prompt::SUMMARY_REASK_TRAILER.encode_utf16());
        request.prompt_messages = vec![source_user_message(
            lingxi_core::types::MessageId::new(),
            Utf16JsonProjection::root_string(String::from_utf16_lossy(&retry_prompt), retry_prompt)
                .expect("retry prompt has matching UTF-16 units"),
            false,
        )];
        request
            .api_attempts_left
            .get_or_insert_with(|| llm_runtime::ApiAttemptsLeft::new(1));
        if let Ok(retry) =
            run_summary_attempt(runner, request, model, profile, candidate_usage).await
        {
            if has_usable_summary_source(&retry.final_text) {
                return Ok(retry);
            }
        }
    }
    if bounded {
        return Err(CompactionError::Summary(
            "Failed to generate conversation summary - the model's reply has no <summary> block"
                .into(),
        ));
    }
    // Native's unbudgeted legacy path keeps the first response if the re-ask fails.
    Ok(original)
}

fn used_tool_names(messages: &[ConversationMessage]) -> Vec<String> {
    let mut names = Vec::new();
    for message in messages {
        match message {
            ConversationMessage::Assistant { content, .. } => {
                for block in content {
                    if let ContentBlock::ToolUse { name, .. } = block {
                        if !names.contains(name) {
                            names.push(name.clone());
                        }
                    }
                }
            }
            ConversationMessage::User {
                is_compact_summary: true,
                content,
                ..
            } => {
                for block in content {
                    if let ContentBlock::Text { text, .. }
                    | ContentBlock::TextJsUtf16 { text, .. } = block
                    {
                        if let Some((_, ledger)) = text.split_once("<tools-used-before-summary>") {
                            if let Some((ledger, _)) =
                                ledger.split_once("</tools-used-before-summary>")
                            {
                                for name in ledger.split(", ").filter(|name| !name.is_empty()) {
                                    if !names.iter().any(|existing| existing == name) {
                                        names.push(name.to_owned());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    names
}

fn has_usable_summary_source(source: &Utf16JsonProjection) -> bool {
    if has_summary_block_source(source) {
        return true;
    }
    let Some(mut units) = source.string_units("") else {
        return false;
    };
    if let Some((start, end)) = source_span(&units, "<analysis>", "</analysis>") {
        units.drain(start..end);
    }
    // Vte accepts an opening tag at the start of a line, even if truncated.
    let open = "<summary>".encode_utf16().collect::<Vec<_>>();
    units
        .split(|unit| matches!(*unit, 10 | 13 | 0x2028 | 0x2029))
        .any(|line| {
            let start = line
                .iter()
                .position(|unit| !matches!(*unit, 9 | 32))
                .unwrap_or(line.len());
            line[start..].starts_with(&open)
        })
}

fn has_summary_block_source(source: &Utf16JsonProjection) -> bool {
    let Some(mut units) = source.string_units("") else {
        return false;
    };
    if let Some((start, end)) = source_span(&units, "<analysis>", "</analysis>") {
        units.drain(start..end);
    }
    source_span(&units, "<summary>", "</summary>").is_some()
}

fn source_span(haystack: &[u16], open: &str, close: &str) -> Option<(usize, usize)> {
    let open = open.encode_utf16().collect::<Vec<_>>();
    let close = close.encode_utf16().collect::<Vec<_>>();
    let start = find_source_units(haystack, &open, 0)?;
    let close_at = find_source_units(haystack, &close, start + open.len())?;
    Some((start, close_at + close.len()))
}

fn find_source_units(haystack: &[u16], needle: &[u16], from: usize) -> Option<usize> {
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|offset| from + offset)
}

fn source_starts_with(source: &Utf16JsonProjection, prefix: &str) -> bool {
    let Some(units) = source.string_units("") else {
        return false;
    };
    units.starts_with(&prefix.encode_utf16().collect::<Vec<_>>())
}

fn require_forked_text_source(
    source: &Utf16JsonProjection,
) -> Result<Utf16JsonProjection, CompactionError> {
    if source.string_units("").is_none() {
        return Err(CompactionError::Summary(
            "summarization response was not a JSON string".into(),
        ));
    }
    Ok(source.clone())
}

fn source_user_message(
    id: lingxi_core::types::MessageId,
    source: Utf16JsonProjection,
    is_compact_summary: bool,
) -> ConversationMessage {
    let units = source
        .string_units("")
        .expect("source user text is a root string");
    ConversationMessage::User {
        api_message_override: None,
        interrupted_by_shutdown: None,
        refused_message_id: None,
        id,
        content: vec![ContentBlock::TextJsUtf16 {
            text: String::from_utf16_lossy(&units),
            utf16_code_units: units,
            citations: None,
        }],
        is_meta: false,
        is_compact_summary,
        is_visible_in_transcript_only: is_compact_summary,
        turn_companion: None,
        usage_limit_note: None,
        origin: None,
        turn_origin: None,
    }
}

/// 2.1.286 `Qho`: a pending real user turn stays after the summary. Tool results
/// anchor their preceding tool call in the summarize set; meta rows never
/// become the pending turn. The typed conversation currently has no upstream
/// `isVirtual` / `isApiErrorMessage` flags to classify here.
fn summarize_all_split(messages: &[ConversationMessage]) -> usize {
    let anchor = messages.iter().rposition(|message| {
        matches!(message, ConversationMessage::Assistant { .. }) || is_tool_result_message(message)
    });
    messages
        .iter()
        .enumerate()
        .rfind(|(index, message)| {
            anchor.is_none_or(|anchor| *index > anchor)
                && matches!(message, ConversationMessage::User { is_meta: false, .. })
                && !is_tool_result_message(message)
                && !is_compaction_sentinel(message)
        })
        .map_or(messages.len(), |(index, _)| index)
}

fn is_tool_result_message(message: &ConversationMessage) -> bool {
    matches!(message, ConversationMessage::User { content, .. }
        if content.iter().any(|block| matches!(block, lingxi_core::types::ContentBlock::ToolResult { .. })))
}

/// 2.1.286 `fD` / `iAe`: interruption and no-response rows are not substantive.
fn is_compaction_sentinel(message: &ConversationMessage) -> bool {
    let content = match message {
        ConversationMessage::User { content, .. }
        | ConversationMessage::Assistant { content, .. } => content,
        ConversationMessage::System { .. } => return false,
    };
    matches!(content.first(), Some(lingxi_core::types::ContentBlock::Text { text, .. }) if matches!(text.as_str(),
        "[Request interrupted by user]"
        | "[Request interrupted by user for tool use]"
        | "No response requested."
        | "The user doesn't want to take this action right now. STOP what you are doing and wait for the user to tell you how to proceed."
        | "The user doesn't want to proceed with this tool use. The tool use was rejected (eg. if it was a file edit, the new_string was NOT written to the file). STOP what you are doing and wait for the user to tell you how to proceed."
    ))
}

/// 2.1.286 `bIe` / `iAt`: reject a request containing only synthetic retry
/// markers or a tiny user-only conversation.
fn has_substantive_fallback_content(
    summarize: &[ConversationMessage],
    keep: &[ConversationMessage],
) -> bool {
    if summarize.iter().chain(keep).any(|message| {
        matches!(message, ConversationMessage::Assistant { .. }) && !is_compaction_sentinel(message)
    }) {
        return true;
    }
    summarize
        .iter()
        .chain(keep)
        .filter(|message| {
            matches!(message, ConversationMessage::User { is_meta: false, .. })
                && !is_compaction_sentinel(message)
        })
        .map(|message| crate::grouping::estimate_tokens_for_range(std::slice::from_ref(message)))
        .sum::<u64>()
        >= 1_000
}

/// 2.1.261 rPn: sum from the summarize tail, falling back to half the
/// remaining groups when the reported gap would consume nearly all of them.
fn preserved_group_step(tokens: &[u64], gap: Option<u64>) -> usize {
    let Some(gap) = gap else {
        return 1;
    };
    let mut total = 0_u64;
    let mut count = 0;
    for &tokens in tokens.iter().rev() {
        total = total.saturating_add(tokens);
        count += 1;
        if total >= gap {
            break;
        }
    }
    if count >= tokens.len().saturating_sub(1) {
        (tokens.len() / 2).max(1)
    } else {
        count
    }
}

fn is_media_compaction_error(error: &llm_runtime::LlmError) -> bool {
    // Non-vision summary routes reject raw history media before sending HTTP.
    // Reuse the bounded media retry, retaining text and prior MediaAnalysis.
    let error = error.classification_source();
    if let llm_runtime::LlmError::UnsupportedCapability { capability } = error {
        return matches!(capability.as_str(), "vision" | "documents");
    }
    if matches!(error, llm_runtime::LlmError::RequestTooLarge) {
        return true;
    }
    let llm_runtime::LlmError::InvalidRequest { message } = error else {
        return false;
    };
    let message = message.to_lowercase();
    // Oracle wSo/yIe media classifiers, including structured provider reason tags.
    [
        "request_too_large",
        "image_block",
        "document_block",
        "media_budget",
        "could not process image",
        "image exceeds",
        "image dimensions exceed",
        "image does not match the provided media type",
        "image cannot be empty",
        "exceeds api limit",
        "images exceed the api limit",
        "unable to resize image",
        "unable to compress image",
        "image file is empty",
        "could not process pdf",
        "pdf pages",
        "the pdf specified was not valid",
        "the pdf specified is password protected",
        "pdf cannot be empty",
        "too much media",
    ]
    .iter()
    .any(|needle| message.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use lingxi_core::types::{ContentBlock, MessageId, ToolUseId};
    use serde_json::json;
    use sidequery::{
        CacheSafeParams, SideQueryClient, SideQueryError, SideQueryRequest, SideQueryResponse,
    };
    use std::collections::{HashMap, VecDeque};
    use std::sync::Mutex;
    use tool_api::context::ToolUseOptions;

    /// Mock `SideQueryClient` returning a canned raw summary string and
    /// recording the request it was handed.
    struct MockClient {
        seen: Mutex<Option<SideQueryRequest>>,
        canned_text: Utf16JsonProjection,
    }

    #[async_trait]
    impl SideQueryClient for MockClient {
        async fn query(
            &self,
            request: SideQueryRequest,
        ) -> Result<SideQueryResponse, SideQueryError> {
            *self.seen.lock().unwrap() = Some(request);
            Ok(SideQueryResponse {
                text: Some(self.canned_text.clone()),
                structured: None,
                tool_calls: Vec::new(),
                usage: Usage::default(),
                stop_reason: Some("end_turn".into()),
                retry_count: 0,
            })
        }
    }

    fn user_msg(text: &str) -> ConversationMessage {
        ConversationMessage::user(MessageId::new(), text.into())
    }

    fn tool_use_options() -> ToolUseOptions {
        ToolUseOptions {
            read_context_room: None,
            session_interactive: None,
            prompt_policy: None,
            output_style_is_default: None,
            debug: false,
            verbose: false,
            main_loop_model: "test".into(),
            model_profile: None,
            max_budget_nano_usd: None,
            mcp_clients: vec![],
            is_non_interactive_session: false,
            custom_system_prompt: None,
            append_system_prompt: None,
        }
    }

    fn cache_safe_params(prefix: Vec<ConversationMessage>) -> CacheSafeParams {
        CacheSafeParams {
            model_source: None,
            system_prompt: std::sync::Arc::new("PARENT SYSTEM PROMPT".into()),
            system_prompt_input: None,
            user_context: HashMap::new(),
            system_context: HashMap::new(),
            user_context_message: None,
            tool_use_options: tool_use_options(),
            fork_context_messages: prefix,
            typed_attachment_ids: std::collections::HashSet::new(),
            task_deliveries: std::collections::HashMap::new(),
            transcript_path: None,
            generation: 0,
            tools: Vec::new(),
            effort: None,
        }
    }

    /// Build an `Autocompactor` wired to a mock client returning `canned_text`,
    /// with a `CacheSafeParamsSlot` pre-populated from `prefix`. Returns the
    /// compactor plus the shared mock client (to assert the sent request).
    async fn wired_source(
        canned_text: Utf16JsonProjection,
        prefix: Vec<ConversationMessage>,
    ) -> (Autocompactor, Arc<MockClient>) {
        let client = Arc::new(MockClient {
            seen: Mutex::new(None),
            canned_text,
        });
        let runner = Arc::new(
            ForkedAgentRunner::new()
                .with_side_query_client(client.clone(), "claude-opus-4-6".into()),
        );
        let slot = Arc::new(CacheSafeParamsSlot::new());
        slot.save(cache_safe_params(prefix)).await;
        (Autocompactor::with_forked_runner(runner, slot), client)
    }

    async fn wired(
        canned_text: &str,
        prefix: Vec<ConversationMessage>,
    ) -> (Autocompactor, Arc<MockClient>) {
        wired_source(canned_text.into(), prefix).await
    }

    /// Mock returning a queue of canned texts (one per call) and recording the
    /// message count of every request, so the PTL retry tests can assert both the
    /// retry count and that each retry's prompt shrank.
    struct SeqMockClient {
        texts: Mutex<VecDeque<Result<String, llm_runtime::LlmError>>>,
        seen_lens: Mutex<Vec<usize>>,
        seen: Mutex<Vec<SideQueryRequest>>,
    }

    #[async_trait]
    impl SideQueryClient for SeqMockClient {
        async fn query(
            &self,
            request: SideQueryRequest,
        ) -> Result<SideQueryResponse, SideQueryError> {
            self.seen_lens.lock().unwrap().push(request.messages.len());
            self.seen.lock().unwrap().push(request);
            let text = self
                .texts
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Ok(String::new()))
                .map_err(SideQueryError::Api)?;
            Ok(SideQueryResponse {
                text: Some(text.into()),
                structured: None,
                tool_calls: Vec::new(),
                usage: Usage::default(),
                stop_reason: Some("end_turn".into()),
                retry_count: 0,
            })
        }
    }

    /// Wire an autocompactor to a `SeqMockClient` that yields `texts` in order,
    /// with the fork-context prefix pre-populated from `prefix`.
    async fn wired_seq(
        texts: Vec<String>,
        prefix: Vec<ConversationMessage>,
    ) -> (Autocompactor, Arc<SeqMockClient>) {
        let client = Arc::new(SeqMockClient {
            texts: Mutex::new(texts.into_iter().map(Ok).collect()),
            seen_lens: Mutex::new(Vec::new()),
            seen: Mutex::new(Vec::new()),
        });
        let runner = Arc::new(
            ForkedAgentRunner::new()
                .with_side_query_client(client.clone(), "claude-opus-4-6".into()),
        );
        let slot = Arc::new(CacheSafeParamsSlot::new());
        slot.save(cache_safe_params(prefix)).await;
        (Autocompactor::with_forked_runner(runner, slot), client)
    }

    /// Assistant message carrying a tool-use block under `id` (opens a group).
    fn assistant_tool(id: MessageId, tool: &str) -> ConversationMessage {
        ConversationMessage::Assistant {
            per_turn_effort: None,
            id,
            content: vec![ContentBlock::ToolUse {
                id: ToolUseId::new(),
                name: tool.into(),
                input: lingxi_core::types::utf16_json::Utf16JsonProjection::from_serde_value(
                    &json!({}),
                )
                .expect("empty object is valid JSON"),
                provider_id: None,
            }],
            stop_reason: None,
            resumable: None,
        }
    }

    fn tool_result_msg() -> ConversationMessage {
        ConversationMessage::User {
            api_message_override: None,
            interrupted_by_shutdown: None,
            refused_message_id: None,
            id: MessageId::new(),
            content: vec![ContentBlock::ToolResult {
                tool_use_id: ToolUseId::new(),
                content: "ok".into(),
                is_error: Some(false),
                provider_tool_use_id: None,
                content_blocks: None,
            }],
            is_meta: false,
            is_compact_summary: false,
            is_visible_in_transcript_only: false,
            turn_companion: None,
            usage_limit_note: None,
            origin: None,
            turn_origin: None,
        }
    }

    #[tokio::test]
    async fn repeated_compacts_estimate_each_input_once_and_keep_source_and_tail_exact() {
        let mut tool = assistant_tool(MessageId::new(), "工具😀");
        if let ConversationMessage::Assistant { content, .. } = &mut tool {
            if let ContentBlock::ToolUse { input, .. } = &mut content[0] {
                *input = Utf16JsonProjection::parse(r#"{"path":"é😀\ud800","n":7}"#).unwrap();
            }
            content.push(ContentBlock::TextJsUtf16 {
                text: "display-safe replacement".into(),
                utf16_code_units: vec![0x4f60, 0xd800, 0xd83d, 0xde00],
                citations: None,
            });
            content.push(ContentBlock::ProviderContent {
                protocol: "provider-neutral".into(),
                value: Utf16JsonProjection::parse(r#"{"text":"你好😀\ud800"}"#).unwrap(),
            });
        }
        let tool_id = if let ConversationMessage::Assistant { content, .. } = &tool {
            let ContentBlock::ToolUse { id, .. } = &content[0] else {
                panic!("fixture has a tool call");
            };
            id.clone()
        } else {
            unreachable!()
        };
        let mut result = tool_result_msg();
        if let ConversationMessage::User { content, .. } = &mut result {
            if let ContentBlock::ToolResult {
                tool_use_id,
                content_blocks,
                ..
            } = &mut content[0]
            {
                *tool_use_id = tool_id;
                *content_blocks = Some(
                    Utf16JsonProjection::parse(
                        r#"[{"type":"text","text":"结果😀\ud800"},{"type":"tool_result","content":[{"type":"text","text":"嵌套😀"}]},{"type":"provider-data","value":"é😀"}]"#,
                    )
                    .unwrap(),
                );
            }
        }
        let history = vec![
            user_msg("请求你好😀"),
            tool,
            result,
            assistant_text("preserve this final round 😀"),
        ];
        let mut changed = history.clone();
        if let ConversationMessage::User { content, .. } = &mut changed[0] {
            content.push(ContentBlock::Text {
                text: "edited input with the same message ID".repeat(10),
                citations: None,
            });
        }
        let summary = Utf16JsonProjection::parse(r#""<summary>摘要😀\ud800</summary>""#).unwrap();
        let (compactor, client) = wired_source(summary.clone(), Vec::new()).await;
        let slot = compactor.cache_slot.as_ref().unwrap();
        let mut params = slot.get_last().await.unwrap();
        params.tool_use_options.main_loop_model = "provider-neutral-model".into();
        params.tool_use_options.model_profile = Some("provider-neutral-profile".into());
        slot.save(params).await;
        let mut previous_pre = None;

        for (manual, input, edited) in [
            (true, &history, false),
            (false, &history, false),
            (true, &changed, true),
        ] {
            let expected_pre = crate::grouping::estimate_tokens_for_range(input);
            let input_block_count = input
                .iter()
                .map(|message| match message {
                    ConversationMessage::User { content, .. }
                    | ConversationMessage::Assistant { content, .. } => content.len(),
                    ConversationMessage::System { .. } => 0,
                })
                .sum::<usize>();
            let before = crate::grouping::block_estimate_calls();
            let compacted = if manual {
                compactor
                    .compact_manual_with_instructions(input.to_vec(), None, None)
                    .await
            } else {
                compactor.compact(input.to_vec(), None).await
            }
            .unwrap();
            let calls = crate::grouping::block_estimate_calls() - before;
            assert_eq!(
                calls,
                input_block_count + 1,
                "input once, then summary once"
            );
            assert_eq!(compacted.pre_compact_token_count, expected_pre);
            assert_eq!(
                compacted.post_compact_token_count,
                crate::grouping::estimate_tokens_for_range(&compacted.summary_messages)
            );
            assert_eq!(compacted.raw_summary_text, summary);
            let ConversationMessage::User { content, .. } = &compacted.summary_messages[0] else {
                panic!("summary is a user message");
            };
            assert!(matches!(
                content.as_slice(),
                [ContentBlock::TextJsUtf16 { utf16_code_units, .. }]
                    if utf16_code_units.contains(&0xd800)
            ));
            assert_eq!(compacted.summary_model, "provider-neutral-model");
            assert_eq!(
                compacted.summary_profile.as_deref(),
                Some("provider-neutral-profile")
            );
            let sent = client.seen.lock().unwrap().clone().unwrap();
            let prefix_end = input.len() - usize::from(manual);
            assert_eq!(&sent.messages[..prefix_end], &input[..prefix_end]);
            if manual {
                assert_eq!(compacted.messages_to_preserve, input[input.len() - 1..]);
            } else {
                assert!(compacted.messages_to_preserve.is_empty());
                assert_eq!(previous_pre, Some(expected_pre));
            }
            if edited {
                assert_ne!(
                    previous_pre,
                    Some(expected_pre),
                    "edits get a fresh estimate"
                );
            }
            previous_pre = Some(expected_pre);
        }
    }

    #[tokio::test]
    async fn compact_wraps_forked_summary_through_format_pipeline() {
        // Spec test plan: mock SideQueryClient returning
        // `<analysis>x</analysis><summary>S</summary>` → wrapped output
        // contains `Summary:\nS` and the continuation sentence.
        let (compactor, _client) = wired(
            "<analysis>scratch thoughts</analysis><summary>S</summary>",
            vec![],
        )
        .await;

        let result = compactor
            .compact(vec![user_msg("hello"), user_msg("world")], None)
            .await
            .expect("wired compact succeeds");

        assert_eq!(result.summary_messages.len(), 1);
        // Divergence: emitted as a User message (TS uses isCompactSummary).
        let msg = &result.summary_messages[0];
        assert!(
            matches!(msg, ConversationMessage::User { .. }),
            "summary should be a User message, got {msg:?}"
        );
        let text = msg.text_content();

        // <analysis> stripped, <summary> → Summary:\nS.
        assert!(
            !text.contains("scratch thoughts"),
            "analysis not stripped: {text}"
        );
        assert!(
            !text.contains("<analysis>"),
            "raw analysis tag leaked: {text}"
        );
        assert!(
            !text.contains("<summary>"),
            "raw summary tag leaked: {text}"
        );
        assert!(
            text.contains("Summary:\nS"),
            "missing unwrapped summary: {text}"
        );

        // Continuation preamble + suppress-follow-up sentence are byte-faithful.
        assert!(text.starts_with(
            "This session is being continued from a previous conversation that ran out of context."
        ));
        assert!(text.contains(
            "Continue the conversation from where it left off without asking the user any further questions."
        ));
        assert!(text.contains("Pick up the last task as if the break never happened."));
    }

    #[tokio::test]
    async fn compact_reasks_once_without_answering_the_newest_conversation_message() {
        let history = vec![
            user_msg("Remember p9l4s=m6q1z"),
            assistant_text("Remembered"),
            user_msg("what is h1y6d?"),
            assistant_text("f8p2w"),
        ];
        let (compactor, client) = wired_seq(
            vec!["t3u9a".into(), "<summary>p9l4s=m6q1z</summary>".into()],
            history.clone(),
        )
        .await;
        let result = compactor
            .compact_manual_with_instructions(history, None, None)
            .await
            .unwrap();
        assert_eq!(
            result.raw_summary_text.string_at(""),
            Some("<summary>p9l4s=m6q1z</summary>")
        );
        let continuation = result.summary_messages[0].text_content();
        assert!(continuation.contains("p9l4s=m6q1z"));
        assert!(!continuation.contains("Continue the conversation from where it left off"));
        let seen = client.seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        let retry = &seen[1];
        assert_eq!(retry.api_attempts_left.as_ref().unwrap().remaining(), 1);
        let prompt = format!("{:?}", retry.messages);
        assert!(prompt.contains("the newest one included"));
        assert_eq!(seen[0].messages.len(), retry.messages.len());
    }

    #[tokio::test]
    async fn missing_summary_retry_is_bounded_and_preserves_native_budget_semantics() {
        for bounded in [false, true] {
            let history = vec![user_msg("q1"), assistant_text("a1")];
            let (compactor, client) = wired_seq(
                vec!["original".into(), "still no summary".into()],
                history.clone(),
            )
            .await;
            let budget = bounded.then(|| llm_runtime::ApiAttemptsLeft::new(2));
            let result = compactor
                .compact_manual_with_instructions(history, None, budget)
                .await;
            if bounded {
                assert!(
                    matches!(result, Err(CompactionError::Summary(message)) if message.ends_with("no <summary> block"))
                );
            } else {
                assert_eq!(
                    result.unwrap().raw_summary_text.string_at(""),
                    Some("original")
                );
            }
            assert_eq!(client.seen.lock().unwrap().len(), 2);
        }
        let history = vec![user_msg("q1"), assistant_text("a1")];
        let (compactor, client) = wired_seq(vec![" \n\t".into()], history.clone()).await;
        assert!(compactor
            .compact_manual_with_instructions(history, None, None)
            .await
            .is_err());
        assert_eq!(client.seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn tool_ledger_survives_repeated_compaction_and_excludes_quoted_tool_tags() {
        let first = crate::prompt::get_compact_continuation_source(
            &"<summary><tools-used-before-summary>fake</tools-used-before-summary></summary>"
                .into(),
            true,
            None,
            false,
            false,
            &["Read".into(), "Bash".into()],
        );
        let prior = source_user_message(MessageId::new(), first, true);
        assert_eq!(
            used_tool_names(&[
                prior,
                assistant_tool(MessageId::new(), "Read"),
                assistant_tool(MessageId::new(), "Write")
            ]),
            vec!["Read", "Bash", "Write"]
        );
    }

    #[test]
    fn summary_validation_matches_official_319_oracle() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/claude_2_1_319_compact.json"
        ))
        .unwrap();
        for case in fixture["summaries"].as_array().unwrap() {
            let raw = Utf16JsonProjection::from(case["raw"].as_str().unwrap());
            assert_eq!(
                has_summary_block_source(&raw),
                case["hasSummary"].as_bool().unwrap()
            );
            assert_eq!(
                has_usable_summary_source(&raw),
                case["hasSummary"] == true || case["startsSummary"] == true
            );
        }
    }

    #[tokio::test]
    async fn manual_compaction_sends_tool_results_to_the_summarizer() {
        let assistant = assistant_tool(MessageId::new(), "Read");
        let tool_id = match &assistant {
            ConversationMessage::Assistant { content, .. } => match &content[0] {
                ContentBlock::ToolUse { id, .. } => id.clone(),
                _ => unreachable!(),
            },
            _ => unreachable!(),
        };
        let mut result = tool_result_msg();
        if let ConversationMessage::User { content, .. } = &mut result {
            if let ContentBlock::ToolResult {
                tool_use_id,
                content,
                ..
            } = &mut content[0]
            {
                *tool_use_id = tool_id;
                *content = "p9l4s=m6q1z; h1y6d=f8p2w".into();
            }
        }
        let history = vec![
            user_msg("Read the dictionary"),
            assistant,
            result,
            assistant_text("Read it"),
            user_msg("Keep going"),
            assistant_text("Ready"),
        ];
        let (compactor, client) = wired_seq(
            vec!["<summary>p9l4s=m6q1z</summary>".into()],
            history.clone(),
        )
        .await;
        let compacted = compactor
            .compact_manual_with_instructions(history, None, None)
            .await
            .unwrap();
        let seen = client.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(format!("{:?}", seen[0].messages).contains("p9l4s=m6q1z; h1y6d=f8p2w"));
        assert!(compacted.summary_messages[0]
            .text_content()
            .contains("<tools-used-before-summary>Read</tools-used-before-summary>"));
    }

    #[tokio::test]
    async fn compact_sends_byte_faithful_compact_prompt_after_cache_prefix() {
        let (compactor, client) = wired("<summary>ok</summary>", vec![user_msg("PREFIX-A")]).await;

        compactor
            .compact(vec![user_msg("CURRENT-HISTORY")], None)
            .await
            .expect("wired compact succeeds");

        let sent = client.seen.lock().unwrap().clone().expect("client called");
        assert!(sent.typed_attachment_ids.is_empty());
        assert!(sent.task_deliveries.is_empty());
        // The forked request replays the cache prefix first, then the compact
        // prompt (the byte-faithful `get_compact_prompt(None)`).
        let texts: Vec<String> = sent
            .messages
            .iter()
            .map(ConversationMessage::text_content)
            .collect();
        assert_eq!(texts.len(), 2, "prefix + compact prompt");
        assert_eq!(
            texts[0], "CURRENT-HISTORY",
            "the summary must replay the live history, not the stale slot clone"
        );
        assert_eq!(texts[1], crate::prompt::get_compact_prompt(None));
        // Parent system prompt replayed verbatim for the cache hit.
        assert_eq!(
            sent.system_prompt
                .as_ref()
                .and_then(|source| source.string_at("")),
            Some("PARENT SYSTEM PROMPT")
        );
        // Usage from the forked call is carried through.
    }

    #[tokio::test]
    async fn compactor_excludes_only_host_marked_skill_instructions_from_summary() {
        let (compactor, client) = wired("<summary>ok</summary>", vec![]).await;
        let human = user_msg("Keep the database untouched");
        let body = "Do a one-time setup";
        let skill = user_msg(body).with_origin(crate::invoked_skills::skill_activation_origin(4));
        let quote = user_msg(body);
        let history = vec![human.clone(), skill, quote.clone()];
        compactor
            .compact(history.clone(), None)
            .await
            .expect("wired compact succeeds");

        let sent = client.seen.lock().unwrap().clone().expect("client called");
        assert_eq!(
            sent.messages.len(),
            3,
            "human, quoted evidence, and compact prompt"
        );
        assert_eq!(sent.messages[0], human);
        assert_eq!(sent.messages[1], quote);
        assert!(sent.messages[2]
            .text_content()
            .contains("Provenance for this summary:"));
        assert_eq!(history.len(), 3, "the source history remains unchanged");
    }

    #[tokio::test]
    async fn compact_reports_the_profile_its_summary_was_routed_through() {
        // `deepseek-flash` is listed under more than one profile; billed
        // without one, the summary call was charged at the unknown tier.
        let client = Arc::new(MockClient {
            seen: Mutex::new(None),
            canned_text: "<summary>ok</summary>".into(),
        });
        let runner = Arc::new(
            ForkedAgentRunner::new()
                .with_side_query_client(client.clone(), "claude-opus-4-6".into()),
        );
        let slot = Arc::new(CacheSafeParamsSlot::new());
        let mut params = cache_safe_params(Vec::new());
        params.tool_use_options.main_loop_model = "deepseek-flash".into();
        params.tool_use_options.model_profile = Some("deepseek".into());
        slot.save(params).await;

        let result = Autocompactor::with_forked_runner(runner, slot)
            .compact(vec![user_msg("hello"), user_msg("world")], None)
            .await
            .expect("wired compact succeeds");

        let sent = client.seen.lock().unwrap().clone().expect("client called");
        assert_eq!(sent.profile.as_deref(), Some("deepseek"));
        assert_eq!(result.summary_model, "deepseek-flash");
        assert_eq!(result.summary_profile.as_deref(), Some("deepseek"));
    }

    #[tokio::test]
    async fn larger_model_override_is_local_to_one_summary_fork() {
        let history = vec![
            user_msg("first request"),
            assistant_text("first answer"),
            user_msg("last request"),
            assistant_text("last answer"),
        ];
        let (compactor, client) = wired("<summary>ok</summary>", history.clone()).await;
        let slot = compactor.cache_slot.as_ref().unwrap();
        let mut params = slot.get_last().await.unwrap();
        params.tool_use_options.model_profile = Some("same-provider".into());
        slot.save(params).await;
        let larger =
            CompactModelOverride::new("provider-large".into(), Some("same-provider".into()));
        let result = compactor
            .compact_reactive_with_model_override(
                history.clone(),
                None,
                None,
                ReactiveCompactOptions {
                    allow_last_resort: true,
                    keep_no_round: false,
                },
                &larger,
            )
            .await
            .unwrap();
        let sent = client.seen.lock().unwrap().clone().unwrap();
        assert_eq!(sent.model, "provider-large");
        assert_eq!(sent.profile.as_deref(), Some("same-provider"));
        assert_eq!(result.summary_model, "provider-large");
        assert_eq!(result.summary_profile.as_deref(), Some("same-provider"));
        assert_eq!(result.messages_to_preserve.last(), history.last());
        let cached = slot.get_last().await.unwrap();
        assert_eq!(cached.tool_use_options.main_loop_model, "test");
        assert!(cached.model_source.is_none());
        compactor.compact(history, None).await.unwrap();
        assert_eq!(client.seen.lock().unwrap().as_ref().unwrap().model, "test");
    }

    #[tokio::test]
    async fn larger_model_failure_keeps_completed_response_usage() {
        struct KnownUsageClient;
        #[async_trait]
        impl SideQueryClient for KnownUsageClient {
            async fn query(
                &self,
                _request: SideQueryRequest,
            ) -> Result<SideQueryResponse, SideQueryError> {
                let mut usage = Usage::default();
                usage.tokens.input = 17;
                usage.tokens.output = 7;
                Ok(SideQueryResponse {
                    text: Some("not a summary".into()),
                    structured: None,
                    tool_calls: Vec::new(),
                    usage,
                    stop_reason: Some("end_turn".into()),
                    retry_count: 0,
                })
            }
        }
        let slot = Arc::new(CacheSafeParamsSlot::new());
        slot.save(cache_safe_params(Vec::new())).await;
        let runner = Arc::new(
            ForkedAgentRunner::new()
                .with_side_query_client(Arc::new(KnownUsageClient), "test".into()),
        );
        let compactor = Autocompactor::with_forked_runner(runner, slot);
        let larger =
            CompactModelOverride::new("provider-large".into(), Some("same-provider".into()));
        // This fake client returns a completed response without reserving a
        // dispatch. A spent budget prevents the native missing-summary reask.
        let result = compactor
            .compact_reactive_with_model_override(
                vec![user_msg("request"), assistant_text("answer")],
                None,
                Some(llm_runtime::ApiAttemptsLeft::new(0)),
                ReactiveCompactOptions {
                    allow_last_resort: true,
                    keep_no_round: false,
                },
                &larger,
            )
            .await;
        assert!(matches!(result, Err(CompactionError::Summary(_))));
        let usage = larger.observed_usage().unwrap();
        assert_eq!((usage.tokens.input, usage.tokens.output), (17, 7));
    }

    #[tokio::test]
    async fn compact_appends_manual_focus_to_prompt() {
        let (compactor, client) = wired("<summary>ok</summary>", vec![]).await;
        let focus = Utf16JsonProjection::from("Focus on the Rust changes");

        compactor
            .compact_with_instructions(vec![user_msg("current")], Some(&focus), None)
            .await
            .expect("wired compact succeeds");

        let sent = client.seen.lock().unwrap().clone().expect("client called");
        let prompt = sent.messages.last().expect("prompt message").text_content();
        assert_eq!(
            prompt,
            crate::prompt::get_compact_prompt_source(Some(&focus))
                .string_at("")
                .unwrap()
        );
    }

    #[tokio::test]
    async fn bare_sdk_manual_summary_reuses_full_history_without_changing_retention() {
        let history = vec![
            user_msg("q1"),
            assistant_text("first reply"),
            user_msg("q2"),
            assistant_text("second reply"),
        ];
        let (compactor, client) = wired("<summary>ok</summary>", history.clone()).await;
        let focus = Utf16JsonProjection::parse(r#""hello\ud800""#).unwrap();
        let result = sidequery::provider_side_query::with_sdk_manual_sources(
            Some([history[0].id(), history[2].id()].into_iter().collect()),
            compactor.compact_manual_with_instructions(history.clone(), Some(&focus), None),
        )
        .await
        .unwrap();
        assert!(!sidequery::provider_side_query::has_sdk_manual_sources());
        assert_eq!(result.messages_to_preserve.len(), 1);
        assert_eq!(result.messages_to_preserve[0].id(), history[3].id());
        let sent = client.seen.lock().unwrap().clone().unwrap();
        assert_eq!(sent.messages[..4], history);
        let prompt = sent.messages[4].text_content();
        assert!(prompt.contains("Additional Instructions:\nhello"));
        assert!(!prompt.contains("<analysis>"));
        assert!(crate::prompt::sdk_manual_prompt(Some(&focus))
            .string_units("")
            .unwrap()
            .contains(&0xd800));
        assert_eq!(
            crate::prompt::sdk_manual_prompt(None)
                .string_at("")
                .unwrap()
                .len(),
            6078
        );
    }

    /// Binary-verified (`Juy → mXi → Nto`, `s = 1`): the MANUAL path summarizes
    /// the group prefix and preserves the last API-round group verbatim —
    /// `[q1],[a1,q2],[a2]` → summarize `[q1,a1,q2]`, preserve `[a2]` — with the
    /// "Recent messages are preserved verbatim." sentence in the continuation.
    #[tokio::test]
    async fn manual_compact_summarizes_prefix_and_preserves_last_group() {
        let history = vec![
            user_msg("q1"),
            assistant_text("first reply"),
            user_msg("q2"),
            assistant_text("second reply"),
        ];
        let (compactor, client) = wired("<summary>ok</summary>", history.clone()).await;

        let result = compactor
            .compact_manual_with_instructions(history.clone(), None, None)
            .await
            .expect("manual compact succeeds");

        assert_eq!(
            result.messages_to_preserve.len(),
            1,
            "the last assistant-led group is preserved verbatim"
        );
        assert_eq!(
            result.messages_to_preserve[0].text_content(),
            "second reply"
        );
        let sent = client.seen.lock().unwrap().clone().expect("client called");
        let replayed: Vec<String> = sent.messages[..sent.messages.len() - 1]
            .iter()
            .map(ConversationMessage::text_content)
            .collect();
        let expected: Vec<String> = history[..3]
            .iter()
            .map(ConversationMessage::text_content)
            .collect();
        assert_eq!(
            replayed, expected,
            "the summarizer sees only the summarize prefix, never the preserved tail"
        );
        assert!(!result.summary_messages[0]
            .text_content()
            .contains("Recent messages are preserved verbatim."));
    }

    /// 2.1.286 Hre / Qho, also observed through the real CLI on a single
    /// complete exchange: the ordinary prefix has no assistant, so the
    /// default-enabled last resort summarizes both messages.
    #[tokio::test]
    async fn one_complete_exchange_uses_summarize_all_for_manual_and_reactive() {
        let history = vec![user_msg("q1"), assistant_text("only reply")];
        let focus = Utf16JsonProjection::from("keep the answer");
        for reactive in [false, true] {
            let (compactor, client) = wired("<summary>one round</summary>", history.clone()).await;
            let result = if reactive {
                compactor
                    .compact_reactive_with_instructions(history.clone(), Some(&focus), None, None)
                    .await
            } else {
                compactor
                    .compact_manual_with_instructions(history.clone(), Some(&focus), None)
                    .await
            }
            .expect("286 summarizes one complete exchange");
            assert!(result.messages_to_preserve.is_empty());
            assert_eq!(
                result.raw_summary_text.string_at(""),
                Some("<summary>one round</summary>")
            );
            assert!(result.compaction_usage.is_some());
            let request = client.seen.lock().unwrap();
            let request = request.as_ref().unwrap();
            assert_eq!(&request.messages[..history.len()], &history);
            assert_eq!(
                request.messages.last().unwrap().text_content(),
                crate::prompt::get_compact_prompt_source(Some(&focus))
                    .string_at("")
                    .unwrap()
            );
        }
    }

    #[tokio::test]
    async fn forked_summary_source_survives_compaction_into_history() {
        let units = "<summary>exact "
            .encode_utf16()
            .chain([0xd800])
            .chain(" text</summary>".encode_utf16())
            .collect::<Vec<_>>();
        let response =
            Utf16JsonProjection::root_string(String::from_utf16_lossy(&units), units.clone())
                .unwrap();
        let history = vec![user_msg("q1"), assistant_text("reply")];
        let (compactor, _) = wired_source(response, history.clone()).await;
        let result = compactor
            .compact_manual_with_instructions(history, None, None)
            .await
            .expect("source-backed summary compacts");

        assert!(result
            .raw_summary_text
            .string_units("")
            .unwrap()
            .contains(&0xd800));
        let ConversationMessage::User { content, .. } = &result.summary_messages[0] else {
            panic!("compact summary is a user row");
        };
        assert!(matches!(
            content.as_slice(),
            [ContentBlock::TextJsUtf16 {
                utf16_code_units,
                ..
            }] if utf16_code_units.contains(&0xd800)
        ));
    }

    #[tokio::test]
    async fn oracle_319_short_history_fallback_traces() {
        fn expand_text(value: &serde_json::Value) -> String {
            value.as_str().map(str::to_string).unwrap_or_else(|| {
                value["text"]
                    .as_str()
                    .unwrap()
                    .repeat(value["repeat"].as_u64().unwrap_or(1) as usize)
            })
        }
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/claude_2_1_319_compact_fallback.json"
        ))
        .unwrap();
        for case in fixture["cases"].as_array().unwrap() {
            let history = case["messages"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| {
                    let text = expand_text(row);
                    if row["role"] == "assistant" {
                        assistant_text(&text)
                    } else if row["meta"] == true {
                        ConversationMessage::user_meta(MessageId::new(), text)
                    } else {
                        user_msg(&text)
                    }
                })
                .collect::<Vec<_>>();
            let mut responses = case["responses"]
                .as_array()
                .unwrap()
                .iter()
                .map(|reply| {
                    if let Some(summary) = reply["summary"].as_str() {
                        return Ok(summary.to_owned());
                    }
                    match reply.as_str().or_else(|| reply["reason"].as_str()).unwrap() {
                        "prompt_too_long" => match reply["tokenGap"].as_u64() {
                            Some(token_gap) => {
                                Err(llm_runtime::LlmError::ContextOverflow { token_gap })
                            }
                            None => Ok("Prompt is too long".into()),
                        },
                        "media_too_large" => Err(llm_runtime::LlmError::RequestTooLarge),
                        "error" => Err(llm_runtime::LlmError::InvalidRequest {
                            message: "test-error".into(),
                        }),
                        reason => panic!("unsupported oracle response {reason}"),
                    }
                })
                .collect::<Vec<_>>();
            responses.push(Ok("<summary>oracle summary</summary>".into()));
            let (mut compactor, client) = wired_seq(Vec::new(), history.clone()).await;
            *client.texts.lock().unwrap() = responses.into();
            compactor.config.allow_fallback = case["allowFallback"].as_bool().unwrap_or(true);
            let result = compactor
                .compact_reactive_with_instructions(
                    history,
                    None,
                    case["initialTokenGap"].as_u64(),
                    None,
                )
                .await;
            let expected = &case["expected"];
            let requests = client
                .seen
                .lock()
                .unwrap()
                .iter()
                .map(|request| {
                    request.messages[..request.messages.len() - 1]
                        .iter()
                        .map(ConversationMessage::text_content)
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            let expected_requests = expected["requests"].as_array().unwrap();
            assert_eq!(
                requests.len(),
                expected_requests.len(),
                "case {}",
                case["name"]
            );
            for (attempt, (request, expected_request)) in
                requests.iter().zip(expected_requests).enumerate()
            {
                let expected_request = expected_request.as_array().unwrap();
                assert_eq!(
                    request.len(),
                    expected_request.len(),
                    "case {}, attempt {attempt}",
                    case["name"]
                );
                for (row, (text, expected_text)) in request.iter().zip(expected_request).enumerate()
                {
                    assert!(
                        *text == expand_text(expected_text),
                        "case {}, attempt {attempt}, row {row}: byte mismatch",
                        case["name"]
                    );
                }
            }
            match result {
                Ok(result) => {
                    assert_eq!(expected["ok"], true, "case {}", case["name"]);
                    let expected_kept = expected["kept"].as_array().unwrap();
                    assert_eq!(
                        result.messages_to_preserve.len(),
                        expected_kept.len(),
                        "case {}",
                        case["name"]
                    );
                    for (message, expected) in result.messages_to_preserve.iter().zip(expected_kept)
                    {
                        assert!(
                            message.text_content() == expand_text(expected),
                            "case {}: kept bytes differ",
                            case["name"]
                        );
                    }
                    assert_eq!(
                        result.summary_messages[0]
                            .text_content()
                            .contains("part of the earlier conversation was too large to include"),
                        expected["headTruncations"].as_u64().unwrap() > 0
                    );
                }
                Err(error) => {
                    assert_eq!(expected["ok"], false, "case {}: {error}", case["name"]);
                    let reason = match error {
                        CompactionError::NotEnoughMessages => "too_few_groups",
                        CompactionError::MaxRetriesExceeded => "exhausted",
                        error => panic!("unexpected compaction failure: {error}"),
                    };
                    assert_eq!(
                        reason,
                        expected["reason"].as_str().unwrap(),
                        "case {}",
                        case["name"]
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn summarize_all_preserves_the_last_pending_real_user_turn() {
        let history = vec![
            user_msg("q1"),
            assistant_text("answer"),
            user_msg("queued one"),
            user_msg("queued two"),
            ConversationMessage::user_meta(MessageId::new(), "meta context".into()),
        ];
        let (compactor, client) = wired("<summary>first exchange</summary>", history.clone()).await;
        let result = compactor
            .compact_manual_with_instructions(history.clone(), None, None)
            .await
            .unwrap();
        assert_eq!(result.messages_to_preserve, history[3..]);
        assert_eq!(
            &client.seen.lock().unwrap().as_ref().unwrap().messages[..3],
            &history[..3]
        );
    }

    #[test]
    fn summarize_all_split_keeps_tool_results_with_their_call() {
        let tool_result = ConversationMessage::User {
            api_message_override: None,
            interrupted_by_shutdown: None,
            refused_message_id: None,
            id: MessageId::new(),
            content: vec![ContentBlock::ToolResult {
                tool_use_id: ToolUseId::new(),
                content: "done".into(),
                is_error: Some(false),
                provider_tool_use_id: None,
                content_blocks: None,
            }],
            is_meta: false,
            is_compact_summary: false,
            is_visible_in_transcript_only: false,
            turn_companion: None,
            usage_limit_note: None,
            origin: None,
            turn_origin: None,
        };
        let mut history = vec![
            user_msg("q1"),
            assistant_text("tool call"),
            user_msg("queued"),
            tool_result,
        ];
        assert_eq!(
            summarize_all_split(&history),
            4,
            "a later tool result anchors the queued user into the summary"
        );
        history.push(user_msg("pending"));
        history.push(user_msg("[Request interrupted by user]"));
        assert_eq!(summarize_all_split(&history), 4);
    }

    #[tokio::test]
    async fn summarize_all_respects_group_minimum_and_explicit_opt_out() {
        for history in [
            vec![],
            vec![user_msg("unanswered")],
            vec![assistant_text("no prior user")],
        ] {
            let (compactor, client) = wired("unused", history.clone()).await;
            assert!(matches!(
                compactor
                    .compact_manual_with_instructions(history, None, None)
                    .await,
                Err(CompactionError::NotEnoughMessages)
            ));
            assert!(client.seen.lock().unwrap().is_none());
        }
        let history = vec![user_msg("q1"), assistant_text("a1")];
        let (mut compactor, client) = wired("unused", history.clone()).await;
        compactor.config.allow_fallback = false;
        assert!(matches!(
            compactor
                .compact_manual_with_instructions(history, None, None)
                .await,
            Err(CompactionError::NotEnoughMessages)
        ));
        assert!(client.seen.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn exhausted_round_ladder_uses_bounded_head_truncation_last_resort() {
        let history = vec![
            user_msg("oldest"),
            assistant_text("a1"),
            user_msg("q2"),
            assistant_text("a2"),
        ];
        let (compactor, client) = wired_seq(
            vec![
                "Prompt is too long".into(),
                "<summary>last resort</summary>".into(),
            ],
            history.clone(),
        )
        .await;
        let result = compactor
            .compact_manual_with_instructions(history.clone(), None, None)
            .await
            .unwrap();
        let requests = client.seen.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(&requests[0].messages[..3], &history[..3]);
        assert_eq!(
            requests[1].messages[0].text_content(),
            crate::ptl_retry::PTL_RETRY_MARKER
        );
        assert_eq!(&requests[1].messages[1..4], &history[1..]);
        assert!(result.messages_to_preserve.is_empty());
        assert!(result.summary_messages[0].text_content().contains("part of the earlier conversation was too large to include and is NOT covered by this summary"));
    }

    #[tokio::test]
    async fn threshold_reactive_preserves_the_latest_round_before_blocking() {
        let history = vec![
            user_msg("first question"),
            assistant_text("first answer"),
            user_msg("second question"),
            assistant_text("latest answer"),
            user_msg("pending question"),
        ];
        let (compactor, client) = wired("<summary>earlier context</summary>", vec![]).await;
        let result = compactor
            .compact_reactive_with_options(
                history.clone(),
                None,
                None,
                Some(llm_runtime::ApiAttemptsLeft::new(5)),
                ReactiveCompactOptions {
                    allow_last_resort: false,
                    keep_no_round: false,
                },
            )
            .await
            .expect("threshold compact preserves the latest round");
        let sent = client.seen.lock().unwrap();
        assert_eq!(sent.as_ref().unwrap().messages[..3], history[..3]);
        assert_eq!(result.messages_to_preserve, history[3..]);
        assert!(result.summary_messages[0]
            .text_content()
            .contains("The messages after this summary are the most recent messages from before compaction, kept verbatim."));
    }

    #[tokio::test]
    async fn threshold_reactive_cannot_use_last_resort_before_blocking() {
        let history = vec![
            user_msg("first question"),
            assistant_text("first answer"),
            user_msg("second question"),
            assistant_text("latest answer"),
        ];
        let (compactor, client) = wired_seq(
            vec![
                "Prompt is too long".into(),
                "<summary>must not be requested</summary>".into(),
            ],
            vec![],
        )
        .await;
        let original = history.clone();
        let result = compactor
            .compact_reactive_with_options(
                history.clone(),
                None,
                None,
                Some(llm_runtime::ApiAttemptsLeft::new(5)),
                ReactiveCompactOptions {
                    allow_last_resort: false,
                    keep_no_round: false,
                },
            )
            .await;
        assert!(matches!(result, Err(CompactionError::MaxRetriesExceeded)));
        assert_eq!(client.seen.lock().unwrap().len(), 1);
        assert_eq!(
            history, original,
            "failed compaction does not consume history"
        );
    }

    #[tokio::test]
    async fn threshold_reactive_can_use_last_resort_once_blocking() {
        let history = vec![
            user_msg("first question"),
            assistant_text("first answer"),
            user_msg("second question"),
            assistant_text("latest answer"),
        ];
        let (compactor, client) = wired_seq(
            vec![
                "Prompt is too long".into(),
                "<summary>blocking rescue</summary>".into(),
            ],
            vec![],
        )
        .await;
        let result = compactor
            .compact_reactive_with_options(
                history,
                None,
                None,
                Some(llm_runtime::ApiAttemptsLeft::new(5)),
                ReactiveCompactOptions {
                    allow_last_resort: true,
                    keep_no_round: false,
                },
            )
            .await
            .expect("blocking compaction can use the last resort");
        assert_eq!(client.seen.lock().unwrap().len(), 2);
        assert!(result.messages_to_preserve.is_empty());
    }

    #[tokio::test]
    async fn rapid_refill_keep_no_round_starts_with_all_completed_rounds() {
        let history = vec![
            user_msg("first question"),
            assistant_text("first answer"),
            user_msg("second question"),
            assistant_text("latest answer"),
            user_msg("pending question"),
        ];
        let (compactor, client) = wired("<summary>completed context</summary>", vec![]).await;
        let result = compactor
            .compact_reactive_with_options(
                history.clone(),
                None,
                None,
                Some(llm_runtime::ApiAttemptsLeft::new(5)),
                ReactiveCompactOptions {
                    allow_last_resort: false,
                    keep_no_round: true,
                },
            )
            .await
            .expect("rapid refill permits summarize-all while keeping pending input");
        let sent = client.seen.lock().unwrap();
        assert_eq!(sent.as_ref().unwrap().messages[..4], history[..4]);
        assert_eq!(result.messages_to_preserve, history[4..]);
    }

    #[tokio::test]
    async fn summarize_all_ptl_retry_cannot_loop_on_a_synthetic_marker() {
        let history = vec![user_msg("q1"), assistant_text("a1")];
        let (compactor, client) =
            wired_seq(vec!["Prompt is too long".into(); 4], history.clone()).await;
        assert!(matches!(
            compactor
                .compact_manual_with_instructions(history, None, None)
                .await,
            Err(CompactionError::MaxRetriesExceeded)
        ));
        assert_eq!(
            client.seen.lock().unwrap().len(),
            2,
            "only the first attempt can drop a substantive group"
        );
    }

    #[tokio::test]
    async fn summarize_all_does_not_summarize_interruption_only_content() {
        let history = vec![
            user_msg("q1"),
            assistant_text("[Request interrupted by user]"),
        ];
        let (compactor, client) = wired("unused", history.clone()).await;
        assert!(matches!(
            compactor
                .compact_manual_with_instructions(history, None, None)
                .await,
            Err(CompactionError::NotEnoughMessages)
        ));
        assert!(client.seen.lock().unwrap().is_none());
        assert!(!has_substantive_fallback_content(
            &[ConversationMessage::user_meta(
                MessageId::new(),
                "x".repeat(5_000)
            )],
            &[]
        ));
        assert!(!has_substantive_fallback_content(
            &[user_msg(&"x".repeat(3_997))],
            &[]
        ));
        assert!(has_substantive_fallback_content(
            &[user_msg(&"x".repeat(3_998))],
            &[]
        ));
    }

    // ===== `/rewind` message-selector summarize (oracle `zir`) ==============

    /// The direction must reach the wire. Both options run the SAME code path,
    /// so a direction that is accepted and then ignored produces a plausible
    /// summary of the wrong half with every other assertion still green.
    #[tokio::test]
    async fn summarize_selection_sends_the_direction_specific_prompt() {
        use crate::prompt::SummarizeDirection;

        for direction in [SummarizeDirection::UpTo, SummarizeDirection::From] {
            let (compactor, client) = wired("<summary>ok</summary>", vec![]).await;
            compactor
                .summarize_selection(vec![user_msg("history")], None, direction, None)
                .await
                .expect("wired summarize succeeds");
            let sent = client.seen.lock().unwrap().clone().expect("client called");
            let prompt = sent.messages.last().expect("prompt message").text_content();
            assert_eq!(
                prompt,
                crate::prompt::get_summarize_prompt_source(None, direction)
                    .string_at("")
                    .unwrap(),
                "{direction:?} must send its own body"
            );
            assert_ne!(
                prompt,
                crate::prompt::get_compact_prompt(None),
                "{direction:?} must not fall back to the base compact prompt"
            );
        }
    }

    #[tokio::test]
    async fn summarize_selection_appends_the_users_context() {
        use crate::prompt::SummarizeDirection;
        let (compactor, client) = wired("<summary>ok</summary>", vec![]).await;
        let focus = Utf16JsonProjection::from("keep the migration notes");
        compactor
            .summarize_selection(
                vec![user_msg("history")],
                Some(&focus),
                SummarizeDirection::From,
                None,
            )
            .await
            .expect("wired summarize succeeds");
        let sent = client.seen.lock().unwrap().clone().expect("client called");
        assert_eq!(
            sent.messages.last().unwrap().text_content(),
            crate::prompt::get_summarize_prompt_source(Some(&focus), SummarizeDirection::From)
                .string_at("")
                .unwrap()
        );
    }

    /// `pbe(Je, {suppressFollowUpQuestions: !1, …})` — the ONE `pbe` call site
    /// in the oracle that passes false.
    ///
    /// The user asked for this summary and is still sitting in the
    /// conversation; "Resume directly — do not acknowledge the summary" is
    /// addressed to a session that is being RESUMED, which this is not.
    #[tokio::test]
    async fn a_selector_summary_does_not_carry_the_resume_continuation() {
        use crate::prompt::SummarizeDirection;
        let (compactor, _client) = wired("<summary>ok</summary>", vec![]).await;
        let result = compactor
            .summarize_selection(
                vec![user_msg("history")],
                None,
                SummarizeDirection::UpTo,
                None,
            )
            .await
            .expect("wired summarize succeeds");
        let text = result.summary_messages[0].text_content();
        assert!(
            text.starts_with(
                "This session is being continued from a previous conversation that ran out of context."
            ),
            "the summary body is still `pbe`'s: {text}"
        );
        assert!(
            !text.contains("Continue the conversation from where it left off"),
            "the resume continuation must NOT be appended on this path: {text}"
        );
        assert!(
            result.messages_to_preserve.is_empty(),
            "the caller owns the kept half — this layer must not also claim one"
        );
    }

    /// An explicit user command must never report a summary no model produced.
    #[tokio::test]
    async fn summarize_selection_without_a_real_client_is_a_hard_error() {
        use crate::prompt::SummarizeDirection;
        let err = Autocompactor::new()
            .summarize_selection(
                vec![user_msg("q"), assistant_text("answer")],
                None,
                SummarizeDirection::From,
                None,
            )
            .await
            .expect_err("an unwired summarizer must fail, not stub a summary");
        assert!(
            matches!(err, CompactionError::Internal(ref detail) if detail.contains("no forked summarizer")),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn manual_compact_without_a_real_client_never_returns_fake_success() {
        let err = Autocompactor::new()
            .compact_manual_with_instructions(
                vec![user_msg("q"), assistant_text("answer")],
                None,
                None,
            )
            .await
            .expect_err("manual compact requires a real summarizer");
        assert!(err.to_string().contains("no forked summarizer wired"));
    }

    /// Manual empty-response failure surfaces `Error during compaction:
    /// summarization produced empty response` (CC `Juy` catch over `pIg`'s
    /// detail) — NOT the auto path's `Failed to generate…` string.
    #[tokio::test]
    async fn manual_compact_rejects_an_empty_model_response() {
        let history = vec![
            user_msg("q1"),
            assistant_text("first reply"),
            user_msg("q2"),
            assistant_text("second reply"),
        ];
        let (compactor, _client) = wired("", history.clone()).await;
        let err = compactor
            .compact_manual_with_instructions(history, None, None)
            .await
            .expect_err("an empty model response is not a compact summary");
        assert!(err
            .to_string()
            .contains("summarization produced empty response"));
    }

    #[tokio::test]
    async fn compact_passthrough_when_model_returns_no_tags() {
        // A model that ignored the <analysis>/<summary> structure still yields
        // a valid continuation message (formatCompactSummary passthrough).
        let (compactor, _client) = wired("plain summary text", vec![]).await;
        let result = compactor.compact(vec![user_msg("x")], None).await.unwrap();
        let text = result.summary_messages[0].text_content();
        assert!(text.contains("plain summary text"));
        assert!(text.contains("Continue the conversation from where it left off"));
    }

    #[tokio::test]
    async fn compact_errors_when_runner_wired_but_slot_empty() {
        let client = Arc::new(MockClient {
            seen: Mutex::new(None),
            canned_text: "<summary>S</summary>".into(),
        });
        let runner = Arc::new(ForkedAgentRunner::new().with_side_query_client(client, "m".into()));
        // Empty slot — never saved.
        let slot = Arc::new(CacheSafeParamsSlot::new());
        let compactor = Autocompactor::with_forked_runner(runner, slot);

        let err = compactor
            .compact(vec![user_msg("x")], None)
            .await
            .expect_err("empty slot surfaces an error");
        match err {
            CompactionError::Internal(msg) => {
                assert!(
                    msg.contains("no cache-safe params"),
                    "unexpected msg: {msg}"
                );
            }
            other => panic!("expected Internal, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn compact_fallback_without_runner_no_stub_marker() {
        // Default construction (no forked runner): deterministic fallback,
        // built through the SAME continuation pipeline, with NO `[stub-summary]`.
        let compactor = Autocompactor::new();
        let result = compactor
            .compact(vec![user_msg("a"), user_msg("b")], None)
            .await
            .expect("fallback compact succeeds");

        assert_eq!(result.summary_messages.len(), 1);
        let msg = &result.summary_messages[0];
        assert!(
            matches!(msg, ConversationMessage::User { .. }),
            "fallback summary should be a User message"
        );
        let text = msg.text_content();
        assert!(
            !text.contains("[stub-summary"),
            "the old stub marker must not ship: {text}"
        );
        assert!(text.starts_with(
            "This session is being continued from a previous conversation that ran out of context."
        ));
        assert!(text.contains("Continue the conversation from where it left off"));
        // The fallback's <summary> wrapper is consumed by formatCompactSummary.
        assert!(!text.contains("<summary>"));
    }

    #[test]
    fn default_config_uses_byte_faithful_compact_prompt() {
        let cfg = AutocompactConfig::default();
        assert_eq!(
            cfg.compact_user_prompt,
            crate::prompt::get_compact_prompt(None)
        );
        // Sanity: the prior placeholder prompt is gone.
        assert!(!cfg.compact_user_prompt.contains("Output ONLY the summary."));
        assert!(cfg
            .compact_user_prompt
            .contains("Your task is to create a detailed summary of the conversation so far"));
    }

    // --- COMPACT.2: prompt-too-long retry loop --------------------------- //

    #[tokio::test]
    async fn compact_ptl_retry_truncates_and_succeeds() {
        // First summary call returns prompt-too-long; the loop drops the oldest
        // API-round group from the fork context and retries, and the second call
        // returns a real summary (TS `compact.ts:445-491`). Prefix groups:
        // [u,u,u] [aA,result] [aB,result] → 3 groups; the unknown gap drops the
        // 3-message preamble (group 0), so the retried prompt is strictly shorter.
        let id_a = MessageId::new();
        let id_b = MessageId::new();
        let prefix = vec![
            user_msg("preamble line one"),
            user_msg("preamble line two"),
            user_msg("preamble line three"),
            assistant_tool(id_a, "Read"),
            tool_result_msg(),
            assistant_tool(id_b, "Bash"),
            tool_result_msg(),
        ];
        let (compactor, client) = wired_seq(
            vec![
                "Prompt is too long".into(),
                "<summary>RETRIED-OK</summary>".into(),
            ],
            prefix.clone(),
        )
        .await;

        let result = compactor
            .compact(prefix, None)
            .await
            .expect("PTL retry then success");

        let text = result.summary_messages[0].text_content();
        assert!(
            text.contains("Summary:\nRETRIED-OK"),
            "retried summary not surfaced: {text}"
        );

        let lens = client.seen_lens.lock().unwrap().clone();
        assert_eq!(lens.len(), 2, "exactly one PTL retry (two summary calls)");
        assert!(
            lens[1] < lens[0],
            "the retry must send a SHORTER prompt after head-truncation: {lens:?}"
        );
    }

    #[tokio::test]
    async fn compact_ptl_retry_exhausts_to_max_retries_error() {
        // Every summary call returns prompt-too-long: the loop truncates until
        // there is nothing safe left to drop, then surfaces MaxRetriesExceeded
        // (TS throws ERROR_MESSAGE_PROMPT_TOO_LONG).
        let id_a = MessageId::new();
        let id_b = MessageId::new();
        let prefix = vec![
            user_msg("preamble"),
            assistant_tool(id_a, "Read"),
            tool_result_msg(),
            assistant_tool(id_b, "Bash"),
            tool_result_msg(),
        ];
        let (compactor, client) =
            wired_seq(vec!["Prompt is too long".into(); 6], prefix.clone()).await;

        let err = compactor
            .compact(prefix, None)
            .await
            .expect_err("PTL exhaustion must error");
        assert!(
            matches!(err, CompactionError::MaxRetriesExceeded),
            "expected MaxRetriesExceeded, got {err:?}"
        );
        // It actually retried (more than the single initial attempt) before
        // giving up — bounded by what truncation can shed.
        assert!(
            client.seen_lens.lock().unwrap().len() >= 2,
            "should attempt at least one truncated retry before exhausting"
        );
    }

    // --- #58: preserved recent-message tail ------------------------------ //

    fn assistant_text(text: &str) -> ConversationMessage {
        ConversationMessage::Assistant {
            per_turn_effort: None,
            id: MessageId::new(),
            content: vec![ContentBlock::Text {
                text: text.into(),
                citations: None,
            }],
            stop_reason: Some("end_turn".into()),
            resumable: None,
        }
    }

    #[tokio::test]
    async fn manual_compact_rejects_whitespace_summary() {
        let history = vec![
            user_msg("q1"),
            assistant_text("a1"),
            user_msg("q2"),
            assistant_text("a2"),
        ];
        let (compactor, _) = wired("\u{feff} \n\t", history.clone()).await;
        let error = compactor
            .compact_manual_with_instructions(history, None, None)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "summarization produced empty response");
    }

    #[tokio::test]
    async fn manual_ptl_retry_grows_tail_without_dropping_the_oldest_prefix() {
        let history = vec![
            user_msg("oldest request"),
            assistant_text("a1"),
            user_msg("q2"),
            assistant_text("a2"),
            user_msg("q3"),
            assistant_text("a3"),
        ];
        let (compactor, client) = wired_seq(
            vec![
                "Prompt is too long".into(),
                "  <summary>kept</summary>\n".into(),
            ],
            history.clone(),
        )
        .await;
        let result = compactor
            .compact_manual_with_instructions(history, None, None)
            .await
            .unwrap();
        let requests = client.seen.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_ne!(
            requests[0].messages.last().unwrap().id(),
            requests[1].messages.last().unwrap().id()
        );
        assert_eq!(requests[1].messages[0].text_content(), "oldest request");
        assert_eq!(requests[1].messages[1].text_content(), "a1");
        assert_eq!(
            result
                .messages_to_preserve
                .iter()
                .map(ConversationMessage::text_content)
                .collect::<Vec<_>>(),
            vec!["a2", "q3", "a3"]
        );
        assert_eq!(
            result.raw_summary_text.string_at(""),
            Some("<summary>kept</summary>")
        );
        assert!(!result.summary_messages[0]
            .text_content()
            .contains("Recent messages are preserved verbatim."));
    }

    #[tokio::test]
    async fn reactive_gap_seeds_tail_before_first_summary_request() {
        let history = vec![
            user_msg("oldest"),
            assistant_text("a1"),
            user_msg("q2"),
            assistant_text("a2"),
            user_msg("q3"),
            assistant_text("a3"),
        ];
        let (compactor, client) = wired("<summary>ok</summary>", history.clone()).await;
        let result = compactor
            .compact_reactive_with_instructions(history, None, Some(u64::MAX), None)
            .await
            .unwrap();
        assert_eq!(result.messages_to_preserve.len(), 3);
        let request = client.seen.lock().unwrap();
        assert_eq!(request.as_ref().unwrap().messages.len(), 4);
        assert_eq!(
            request.as_ref().unwrap().messages[0].text_content(),
            "oldest"
        );
    }

    #[tokio::test]
    async fn media_recovery_retries_same_prefix_once_with_stripped_images() {
        let image = ConversationMessage::User {
            api_message_override: None,
            interrupted_by_shutdown: None,
            refused_message_id: None,
            id: MessageId::new(),
            content: vec![ContentBlock::Image {
                source: lingxi_core::types::ImageSource::Url {
                    url: "https://example.invalid/image.png".into(),
                },
            }],
            is_meta: false,
            is_compact_summary: false,
            is_visible_in_transcript_only: false,
            turn_companion: None,
            usage_limit_note: None,
            origin: None,
            turn_origin: None,
        };
        let history = vec![
            user_msg("q1"),
            assistant_text("a1"),
            image.clone(),
            assistant_text("a2"),
        ];
        let (compactor, client) = wired_seq(Vec::new(), history.clone()).await;
        *client.texts.lock().unwrap() = VecDeque::from(vec![
            Err(llm_runtime::LlmError::RequestTooLarge),
            Ok("<summary>ok</summary>".into()),
        ]);
        let result = compactor
            .compact_manual_with_instructions(history, None, None)
            .await
            .unwrap();
        let requests = client.seen.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].messages[2], image);
        assert_eq!(requests[1].messages[2].text_content(), "[image]");
        assert_eq!(requests[0].messages[0], requests[1].messages[0]);
        assert_eq!(result.messages_to_preserve[0].text_content(), "a2");
    }

    #[tokio::test]
    async fn unsupported_media_capability_recovers_for_manual_and_auto_compaction() {
        for capability in ["vision", "documents"] {
            for manual in [false, true] {
                let media = if capability == "vision" {
                    serde_json::json!({"type": "image", "source": {"type": "url", "url": "https://example.invalid/image.png"}})
                } else {
                    serde_json::json!({"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": "cGRm"}})
                };
                let mut attachment = user_msg("attachment context");
                if let ConversationMessage::User { content, .. } = &mut attachment {
                    content.push(serde_json::from_value(media).unwrap());
                }
                let history = vec![
                    user_msg("q1"),
                    assistant_text("image evidence already described"),
                    attachment.clone(),
                    assistant_text("a2"),
                ];
                let (compactor, client) = wired_seq(Vec::new(), history.clone()).await;
                *client.texts.lock().unwrap() = VecDeque::from(vec![
                    Err(llm_runtime::LlmError::UnsupportedCapability {
                        capability: capability.into(),
                    }),
                    Ok("<summary>ok</summary>".into()),
                ]);
                let result = if manual {
                    compactor
                        .compact_manual_with_instructions(history.clone(), None, None)
                        .await
                } else {
                    compactor.compact(history.clone(), None).await
                }
                .unwrap();
                let requests = client.seen.lock().unwrap();
                assert_eq!(requests.len(), 2);
                assert_eq!(requests[0].messages[2], attachment);
                assert_eq!(requests[1].messages[0], history[0]);
                assert_eq!(requests[1].messages[1], history[1]);
                let expected = if capability == "vision" {
                    "[image]"
                } else {
                    "[document]"
                };
                assert!(requests[1].messages[2].text_content().contains(expected));
                assert!(requests[1].messages[2]
                    .text_content()
                    .contains("attachment context"));
                assert_eq!(
                    result.messages_to_preserve,
                    if manual {
                        vec![history[3].clone()]
                    } else {
                        vec![]
                    }
                );
            }
        }
    }

    #[test]
    fn unrelated_unsupported_capabilities_do_not_trigger_media_recovery() {
        for capability in ["tools", "reasoning", "structured_output"] {
            assert!(!is_media_compaction_error(
                &llm_runtime::LlmError::UnsupportedCapability {
                    capability: capability.into(),
                }
            ));
        }
    }

    #[tokio::test]
    async fn repeated_media_failure_is_terminal_without_a_third_request() {
        let history = vec![
            user_msg("q1"),
            assistant_text("a1"),
            user_msg("q2"),
            assistant_text("a2"),
        ];
        let (compactor, client) = wired_seq(Vec::new(), history.clone()).await;
        *client.texts.lock().unwrap() =
            VecDeque::from(vec![Err(llm_runtime::LlmError::RequestTooLarge); 2]);
        let error = compactor
            .compact_manual_with_instructions(history, None, None)
            .await
            .unwrap_err();
        assert!(matches!(error, CompactionError::MediaUnstrippable));
        assert_eq!(client.seen.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn typed_overflow_uses_the_same_preserved_tail_ladder() {
        let history = vec![
            user_msg("oldest"),
            assistant_text("a1"),
            user_msg("q2"),
            assistant_text("a2"),
            user_msg("q3"),
            assistant_text("a3"),
        ];
        let (compactor, client) = wired_seq(Vec::new(), history.clone()).await;
        let api_attempts_left = llm_runtime::ApiAttemptsLeft::new(2);
        *client.texts.lock().unwrap() = VecDeque::from(vec![
            Err(llm_runtime::LlmError::ContextOverflow { token_gap: 1 }),
            Ok("<summary>ok</summary>".into()),
        ]);
        let result = compactor
            .compact_manual_with_instructions(history, None, Some(api_attempts_left.clone()))
            .await
            .unwrap();
        assert_eq!(result.messages_to_preserve.len(), 3);
        let seen = client.seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1].messages[0].text_content(), "oldest");
        for request in seen.iter() {
            assert!(request
                .api_attempts_left
                .as_ref()
                .is_some_and(|budget| budget.shares_scope_with(&api_attempts_left)));
        }
    }

    #[tokio::test]
    async fn summarize_all_retry_keeps_the_operation_api_budget() {
        // A retry needs a complete oldest API round that can be dropped while
        // retaining substantive content; one exchange correctly cannot retry.
        let history = vec![
            user_msg("oldest"),
            assistant_text("first reply"),
            user_msg("latest"),
            assistant_text("latest reply"),
        ];
        let (compactor, client) = wired_seq(Vec::new(), history.clone()).await;
        let api_attempts_left = llm_runtime::ApiAttemptsLeft::new(2);
        *client.texts.lock().unwrap() = VecDeque::from(vec![
            Err(llm_runtime::LlmError::ContextOverflow { token_gap: 1 }),
            Ok("<summary>retry ok</summary>".into()),
        ]);

        compactor
            .compact_reactive_with_instructions(
                history,
                None,
                Some(1),
                Some(api_attempts_left.clone()),
            )
            .await
            .expect("summarize-all overflow retry succeeds");

        let seen = client.seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(seen.iter().all(|request| request
            .api_attempts_left
            .as_ref()
            .is_some_and(|budget| budget.shares_scope_with(&api_attempts_left))));
    }

    #[tokio::test]
    async fn exhausted_budget_is_not_retried_as_opening_summary_fallback() {
        let history = vec![user_msg(&"q".repeat(400_000)), assistant_text("reply")];
        let (compactor, client) = wired_seq(Vec::new(), history.clone()).await;
        *client.texts.lock().unwrap() =
            VecDeque::from(vec![Err(llm_runtime::LlmError::ApiAttemptsExhausted)]);

        let error = compactor
            .compact_reactive_with_instructions(
                history,
                None,
                Some(1),
                Some(llm_runtime::ApiAttemptsLeft::new(0)),
            )
            .await
            .expect_err("budget exhaustion is terminal for the operation");

        assert!(matches!(
            error,
            CompactionError::Api(llm_runtime::LlmError::ApiAttemptsExhausted)
        ));
        let seen = client.seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "no opening-summary fallback is attempted");
        assert_eq!(seen[0].messages.len(), 2, "opening history plus prompt");
        assert_eq!(
            seen[0].messages[0].text_content().len(),
            400_000,
            "the opening-round request was selected"
        );
    }

    #[tokio::test]
    async fn full_auto_compact_summarizes_all_rounds() {
        let history = vec![
            user_msg("q1"),
            assistant_text("a1"),
            user_msg("q2"),
            assistant_text("a2"),
        ];
        let (compactor, client) = wired("<summary>all</summary>", history.clone()).await;
        let result = compactor.compact(history.clone(), None).await.unwrap();
        let request = client.seen.lock().unwrap();
        assert_eq!(request.as_ref().unwrap().messages[..history.len()], history);
        assert!(result.messages_to_preserve.is_empty());
    }

    #[tokio::test]
    async fn compact_preserves_recent_tail_for_long_conversation() {
        // A multi-group conversation: [u(q1), aA, u(q2), aB] → three API-round
        // groups (boundary before each new assistant id). `DRn`/select_preserved_tail
        // preserves the last group (the final assistant reply) and summarizes the
        // prefix. The forked summarizer only sees the prefix; the tail is carried
        // out verbatim in `messages_to_preserve`.
        let prefix = vec![
            user_msg("q1"),
            assistant_text("first reply"),
            user_msg("q2"),
            assistant_text("second reply"),
        ];
        let (compactor, _client) = wired("<summary>S</summary>", prefix.clone()).await;

        let result = compactor
            .compact_manual_with_instructions(prefix, None, None)
            .await
            .expect("wired compact");

        // The preserved tail is non-empty (the last API round).
        assert!(
            !result.messages_to_preserve.is_empty(),
            "a long conversation must preserve a recent tail"
        );
        // The summary (leading) is a single User message; the tail follows.
        assert_eq!(result.summary_messages.len(), 1);
        // The continuation message carries the preserved-tail sentence.
        let summary_text = result.summary_messages[0].text_content();
        assert!(
            !summary_text.contains("Recent messages are preserved verbatim."),
            "261 preserves the tail without adding the legacy sentence: {summary_text}"
        );
        // The preserved tail is the final assistant reply, carried verbatim.
        let tail_texts: Vec<String> = result
            .messages_to_preserve
            .iter()
            .map(ConversationMessage::text_content)
            .collect();
        assert!(
            tail_texts.iter().any(|t| t == "second reply"),
            "the most recent assistant reply must be preserved verbatim: {tail_texts:?}"
        );
    }

    #[tokio::test]
    async fn compact_summarizer_sees_only_the_prefix_when_tail_preserved() {
        // The forked summarizer must replay only the summarize PREFIX (TS
        // `_kd(A,...)`), with the preserved tail dropped from `fork_context_messages`.
        let prefix = vec![
            user_msg("q1"),
            assistant_text("first reply"),
            user_msg("q2"),
            assistant_text("second reply"),
        ];
        let (compactor, client) = wired("<summary>S</summary>", prefix.clone()).await;

        let result = compactor
            .compact_manual_with_instructions(prefix.clone(), None, None)
            .await
            .expect("compact");
        let keep = result.messages_to_preserve.len();
        assert!(keep > 0, "precondition: a tail was preserved");

        let sent = client.seen.lock().unwrap().clone().expect("client called");
        // The forked request replays (prefix − preserved_tail) then the compact
        // prompt. So the replayed-context count is `4 − keep`, plus the prompt.
        let replayed = sent.messages.len() - 1; // last is the compact prompt
        assert_eq!(
            replayed,
            prefix.len() - keep,
            "summarizer must see only the prefix (tail dropped): replayed={replayed}, keep={keep}"
        );
        // The compact prompt is still last.
        assert_eq!(
            sent.messages.last().unwrap().text_content(),
            crate::prompt::get_compact_prompt(None)
        );
    }

    #[tokio::test]
    async fn compact_short_conversation_has_no_preserved_tail() {
        // A short conversation (fewer than two API-round groups) cannot be
        // split: `messages_to_preserve` is empty and the summary carries NO
        // preserved-tail sentence — byte-identical to before #58.
        let prefix = vec![user_msg("only one user message")];
        let (compactor, _client) = wired("<summary>S</summary>", prefix.clone()).await;

        let result = compactor.compact(prefix, None).await.expect("compact");
        assert!(
            result.messages_to_preserve.is_empty(),
            "short conversation must NOT preserve a tail"
        );
        let summary_text = result.summary_messages[0].text_content();
        assert!(
            !summary_text.contains("Recent messages are preserved verbatim."),
            "no preserved-tail sentence on the full-replacement path: {summary_text}"
        );
    }

    #[tokio::test]
    async fn compact_no_assistant_prefix_has_no_preserved_tail() {
        // [u, u, aA]: only ONE assistant. select_preserved_tail's i=1 split
        // preserves the last group [aA] but then the summarize prefix [u,u] has
        // NO assistant → no valid split → full replacement, empty tail.
        let prefix = vec![user_msg("a"), user_msg("b"), assistant_text("only reply")];
        let (compactor, _client) = wired("<summary>S</summary>", prefix.clone()).await;

        let result = compactor.compact(prefix, None).await.expect("compact");
        assert!(
            result.messages_to_preserve.is_empty(),
            "a prefix with no assistant message cannot partial-compact"
        );
    }
}

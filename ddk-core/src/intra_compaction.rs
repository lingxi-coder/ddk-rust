// Modified for DDK from ADK-Rust 77ec8a22 (crate name, a provider's copy of a turn not counted,
// the limits of a model, what LingXi's compaction needs to know and tells).
//! Auto-compaction: when an agent's history is compacted during a run, what a compactor is told
//! of it, and the hook an agent calls before each model call.
//!
//! [`HistoryCompactor`] is the hook: the runner installs one on
//! [`RunConfig::history_compactor`](crate::RunConfig::history_compactor) at the start of each
//! run. `LlmAgent` calls it before every model call, again when the model rejects a request as
//! longer than its context window
//! ([`is_context_limit_error`](crate::intra_compaction::is_context_limit_error)), and when a
//! person asks for a summary ([`RunConfig::compact`](crate::RunConfig::compact)). By default it
//! is LingXi's compaction, the crate `ddk-compaction`. [`IntraCompactionConfig`] sets when it
//! starts.
//!
//! The session-level [`EventsCompactionConfig`](crate::EventsCompactionConfig) compacts after
//! every N invocations instead; both summarize through
//! [`BaseEventsSummarizer`](crate::BaseEventsSummarizer).

use std::sync::Arc;

use async_trait::async_trait;

use crate::{
    AdkError, BeforeCompactionResult, Content, ErrorCategory, ErrorComponent, Event,
    GenerateContentConfig, InvocationContext, Llm, LlmRequest, Part, ToolDeclarations, Toolset,
};

/// The threshold, in tokens, when nothing is known of the model's limits.
///
/// The smallest context window of a current hosted model is about 128,000 tokens; this stays
/// below it.
pub const DEFAULT_TOKEN_THRESHOLD: u64 = 100_000;

/// The share of the model's context window a request may reach before a summarizer or a strategy
/// of the application, or the provider's own compaction, shortens it.
///
/// The rest leaves room for the response and for the error of a character-based estimate.
/// LingXi's compaction uses more of the window ([`IntraCompactionConfig`]).
pub const DEFAULT_CONTEXT_WINDOW_FRACTION: f64 = 0.8;

/// The share of the threshold at which a background compaction starts
/// ([`IntraCompactionConfig::background`]).
pub const DEFAULT_BACKGROUND_FRACTION: f64 = 0.7;

/// When an agent's history is compacted during a run.
///
/// Before each model call, `LlmAgent` asks the run's [`HistoryCompactor`] to compact its history,
/// which it does once the request has become too long. The default is on.
///
/// The runner's own compactor, LingXi's, goes by the [limits](ContextLimits) of the model: a
/// request may have 13,000 tokens less than the model takes in, or a tenth less where that is
/// fewer, and [`DEFAULT_TOKEN_THRESHOLD`] when nothing is known of the model. A
/// `token_threshold` below that takes precedence. What stays beside the summary is its own
/// decision too.
///
/// A summarizer or a strategy of the application, and a provider that compacts conversations
/// itself, take their turn at [`threshold_for`](Self::threshold_for) the model's window. They
/// leave at most `overlap_event_count` of the most recent entries as they are, within half the
/// threshold.
///
/// # Example
///
/// ```rust
/// use ddk_core::IntraCompactionConfig;
///
/// assert!(IntraCompactionConfig::default().enabled);
/// assert!(!IntraCompactionConfig::disabled().enabled);
///
/// // Earlier than the model would require it.
/// let config = IntraCompactionConfig::at_tokens(50_000);
/// assert_eq!(config.threshold_for(Some(1_000_000)), 50_000);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct IntraCompactionConfig {
    /// Whether history is compacted during a run. A summary that a person asks for is written
    /// all the same.
    pub enabled: bool,
    /// A fixed threshold in tokens. `None` derives it from the limits of the model.
    pub token_threshold: Option<u64>,
    /// The share of the model's context window a request may reach, when `token_threshold`
    /// is `None` and the model reports its window. Values outside `(0, 1]` use
    /// [`DEFAULT_CONTEXT_WINDOW_FRACTION`]. LingXi's compaction goes by it only when it is not
    /// that default.
    pub context_window_fraction: f64,
    /// The most recent history entries kept as they are, within half the threshold. LingXi's
    /// compaction has a rule of its own.
    pub overlap_event_count: usize,
    /// Characters per token for the estimate (default: 4). LingXi's compaction has its own.
    pub chars_per_token: u32,
    /// Whether a model whose provider compacts conversations itself
    /// ([`Llm::native_compaction`]) writes the summary, in place of the runner's summarizer
    /// (default: `true`). A summarizer or strategy configured on the runner takes precedence.
    pub native: bool,
    /// Whether the summary is written off the critical path (default: `false`): once a request
    /// passes `background_fraction` of the threshold, the runner starts the summary while the
    /// agent goes on, and swaps it in before a later model call, in this run or the session's
    /// next. A request that reaches the threshold first waits for it.
    pub background: bool,
    /// The share of the threshold at which a background compaction starts. Values outside
    /// `(0, 1)` use [`DEFAULT_BACKGROUND_FRACTION`].
    pub background_fraction: f64,
}

impl Default for IntraCompactionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            token_threshold: None,
            context_window_fraction: DEFAULT_CONTEXT_WINDOW_FRACTION,
            overlap_event_count: 10,
            chars_per_token: 4,
            native: true,
            background: false,
            background_fraction: DEFAULT_BACKGROUND_FRACTION,
        }
    }
}

impl IntraCompactionConfig {
    /// Compaction turned off.
    pub fn disabled() -> Self {
        Self { enabled: false, ..Self::default() }
    }

    /// Compaction once a request passes `threshold` estimated tokens, whatever the model's
    /// window.
    pub fn at_tokens(threshold: u64) -> Self {
        Self { token_threshold: Some(threshold), ..Self::default() }
    }

    /// Compaction once a request passes `fraction` of the model's context window.
    pub fn at_window_fraction(fraction: f64) -> Self {
        Self { context_window_fraction: fraction, ..Self::default() }
    }

    /// Keeps the `count` most recent history entries as they are.
    pub fn with_overlap_event_count(mut self, count: usize) -> Self {
        self.overlap_event_count = count;
        self
    }

    /// Whether a model whose provider compacts conversations itself writes the summary.
    ///
    /// # Example
    ///
    /// ```rust
    /// use ddk_core::IntraCompactionConfig;
    ///
    /// // Always summarize with the runner's summarizer, even on a model that compacts natively.
    /// let config = IntraCompactionConfig::default().with_native(false);
    /// assert!(!config.native);
    /// ```
    pub fn with_native(mut self, native: bool) -> Self {
        self.native = native;
        self
    }

    /// Writes summaries off the critical path, starting each once a request passes `fraction`
    /// of the threshold.
    ///
    /// The summary costs a model call that may come earlier than the threshold requires, and
    /// it is swapped in only when the history still starts with the entries it covers.
    ///
    /// # Example
    ///
    /// ```rust
    /// use ddk_core::IntraCompactionConfig;
    ///
    /// // Start summarizing at 60% of the threshold, so the next turn rarely waits for it.
    /// let config = IntraCompactionConfig::default().in_background(0.6);
    /// assert!(config.background);
    /// assert_eq!(config.background_threshold_for(Some(1_000_000)), 480_000);
    /// ```
    pub fn in_background(mut self, fraction: f64) -> Self {
        self.background = true;
        self.background_fraction = fraction;
        self
    }

    /// The estimated tokens at which a background compaction starts, for a model with
    /// `context_window` tokens: `background_fraction` of [`threshold_for`](Self::threshold_for).
    pub fn background_threshold_for(&self, context_window: Option<u64>) -> u64 {
        let fraction = if self.background_fraction > 0.0 && self.background_fraction < 1.0 {
            self.background_fraction
        } else {
            DEFAULT_BACKGROUND_FRACTION
        };
        (self.threshold_for(context_window) as f64 * fraction) as u64
    }

    /// The threshold, in estimated tokens, for a model with `context_window` tokens, where not
    /// LingXi's compaction but something else shortens the history.
    ///
    /// A fixed `token_threshold` wins; otherwise the window times
    /// `context_window_fraction`, or [`DEFAULT_TOKEN_THRESHOLD`] for an unknown window.
    ///
    /// # Example
    ///
    /// ```rust
    /// use ddk_core::IntraCompactionConfig;
    /// use ddk_core::intra_compaction::DEFAULT_TOKEN_THRESHOLD;
    ///
    /// let config = IntraCompactionConfig::default();
    /// assert_eq!(config.threshold_for(Some(1_000_000)), 800_000);
    /// assert_eq!(config.threshold_for(None), DEFAULT_TOKEN_THRESHOLD);
    /// ```
    pub fn threshold_for(&self, context_window: Option<u64>) -> u64 {
        if let Some(threshold) = self.token_threshold {
            return threshold;
        }
        let Some(window) = context_window else {
            return DEFAULT_TOKEN_THRESHOLD;
        };
        let fraction = if self.context_window_fraction > 0.0 && self.context_window_fraction <= 1.0
        {
            self.context_window_fraction
        } else {
            DEFAULT_CONTEXT_WINDOW_FRACTION
        };
        (window as f64 * fraction) as u64
    }
}

/// What is known of the tokens a request to a model may have ([`Llm::context_limits`]).
///
/// # Example
///
/// ```rust
/// use ddk_core::ContextLimits;
///
/// let mut limits = ContextLimits::of_window(Some(400_000));
/// assert_eq!(limits.input_budget, Some(400_000));
/// // Longer prompts cost twice as much.
/// limits.input_budget = Some(272_000);
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ContextLimits {
    /// The model's context window.
    pub window: Option<u64>,
    /// Whether the application set the window, rather than reading it from a list of models.
    pub window_is_set: bool,
    /// The most tokens the provider takes as input, where it says so apart from the window.
    pub max_input: Option<u64>,
    /// The input tokens beyond which the provider turns a request down.
    pub hard_input: Option<u64>,
    /// The input tokens to stay within. Fewer than [`hard_input`](Self::hard_input) when more
    /// would cost a higher price or are not recommended.
    pub input_budget: Option<u64>,
    /// The tokens set aside for the answer, where it shares the window with the input.
    pub output_reserve: u64,
    /// The name of a Claude model that Anthropic serves itself.
    pub claude: Option<String>,
}

impl ContextLimits {
    /// The limits of a model of which only the window is known, or nothing at all.
    pub fn of_window(window: Option<u64>) -> Self {
        Self { window, hard_input: window, input_budget: window, ..Self::default() }
    }
}

/// Why an agent asks its run's [`HistoryCompactor`] to compact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactionTrigger {
    /// Before a model call: compacts when the request has passed the threshold.
    BeforeModelCall,
    /// The model rejected the request as longer than its context window
    /// ([`is_context_limit_error`]): compacts whatever the estimate says, so the call can be
    /// sent again.
    ContextLimitExceeded,
    /// A person asked for it ([`RunConfig::compact`](crate::RunConfig::compact)): compacts
    /// however short the history is.
    Requested,
}

/// What the provider counted for an agent's last request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeasuredHistory {
    /// The entries of the history that the request and its answer cover.
    pub entries: usize,
    /// The tokens of both, with those of the instructions and the tools.
    pub tokens: u64,
}

/// What an agent asks its run's [`HistoryCompactor`] to compact.
///
/// # Example
///
/// ```rust
/// use ddk_core::{CompactionTrigger, Content, HistoryCompactionRequest, ToolDeclarations};
///
/// let instructions = [Content::new("system").with_text("You are a release assistant.")];
/// let history = [Content::new("user").with_text("Draft the release notes.")];
/// let tools = ToolDeclarations::new();
/// let request = HistoryCompactionRequest::new(&history, CompactionTrigger::BeforeModelCall)
///     .with_preamble(&instructions)
///     .with_tools(&tools)
///     .with_reported_prompt_tokens(Some(12_000));
/// assert_eq!(request.preamble.len(), 1);
/// assert_eq!(request.reported_prompt_tokens, Some(12_000));
/// ```
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct HistoryCompactionRequest<'a> {
    /// Contents sent with every request and never compacted, such as the agent's
    /// instructions. They count toward the estimate.
    pub preamble: &'a [Content],
    /// The conversation the agent continues from, which compaction may shorten.
    pub history: &'a [Content],
    /// The prompt tokens the provider reported for the agent's previous request in this run,
    /// a lower bound on the size of the next one until the history is compacted.
    pub reported_prompt_tokens: Option<u64>,
    /// Why compaction is asked for.
    pub trigger: CompactionTrigger,
    /// The tools the agent's next request declares. A provider that compacts natively reads
    /// them with the conversation, and binds the kept turns' thinking to them.
    pub tools: Option<&'a ToolDeclarations>,
    /// The generation config of the agent's next request: its thinking and output settings.
    pub config: Option<&'a GenerateContentConfig>,
    /// What the provider counted for the agent's last request, if the history still begins with
    /// what it held.
    pub measured: Option<MeasuredHistory>,
    /// The error with which the model turned the last request down as too long.
    pub rejection: Option<&'a AdkError>,
    /// What the summary has to pay attention to, in the words of the person who asked for it.
    pub instructions: Option<&'a str>,
    /// The agent's toolsets, which know what to put back after a compaction
    /// ([`Toolset::after_compaction`]).
    pub toolsets: &'a [Arc<dyn Toolset>],
}

impl std::fmt::Debug for HistoryCompactionRequest<'_> {
    /// Tells the sizes: the texts are the conversation's.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistoryCompactionRequest")
            .field("trigger", &self.trigger)
            .field("preamble", &self.preamble.len())
            .field("history", &self.history.len())
            .field("measured", &self.measured)
            .finish_non_exhaustive()
    }
}

impl<'a> HistoryCompactionRequest<'a> {
    /// A request to compact `history`, with no preamble, tools or config.
    pub fn new(history: &'a [Content], trigger: CompactionTrigger) -> Self {
        Self {
            preamble: &[],
            history,
            reported_prompt_tokens: None,
            trigger,
            tools: None,
            config: None,
            measured: None,
            rejection: None,
            instructions: None,
            toolsets: &[],
        }
    }

    /// Contents sent ahead of the history and never compacted, such as instructions.
    pub fn with_preamble(mut self, preamble: &'a [Content]) -> Self {
        self.preamble = preamble;
        self
    }

    /// The prompt tokens the provider reported for the agent's previous request.
    pub fn with_reported_prompt_tokens(mut self, tokens: Option<u64>) -> Self {
        self.reported_prompt_tokens = tokens;
        self
    }

    /// The tools the agent's next request declares.
    pub fn with_tools(mut self, tools: &'a ToolDeclarations) -> Self {
        self.tools = Some(tools);
        self
    }

    /// The generation config of the agent's next request.
    pub fn with_config(mut self, config: Option<&'a GenerateContentConfig>) -> Self {
        self.config = config;
        self
    }

    /// What the provider counted for the agent's last request.
    pub fn with_measured(mut self, measured: Option<MeasuredHistory>) -> Self {
        self.measured = measured;
        self
    }

    /// The error with which the model turned the last request down.
    pub fn with_rejection(mut self, error: Option<&'a AdkError>) -> Self {
        self.rejection = error;
        self
    }

    /// What the summary has to pay attention to.
    pub fn with_instructions(mut self, instructions: Option<&'a str>) -> Self {
        self.instructions = instructions;
        self
    }

    /// The agent's toolsets.
    pub fn with_toolsets(mut self, toolsets: &'a [Arc<dyn Toolset>]) -> Self {
        self.toolsets = toolsets;
        self
    }

    /// Asks the [hooks](crate::InvocationHooks::before_compaction) of the run that `ctx` belongs
    /// to. Returns [`instructions`](Self::instructions) with what the hooks add to them, or why
    /// one of them wants no compaction. A hook that fails has no say.
    pub async fn ask_hooks(
        &self,
        ctx: &Arc<dyn InvocationContext>,
    ) -> std::result::Result<Option<String>, String> {
        let mut instructions: Vec<_> = self.instructions.map(str::to_owned).into_iter().collect();
        for hook in &ctx.run_config().invocation_hooks {
            match hook.before_compaction(ctx.clone(), self.trigger, self.instructions).await {
                Ok(BeforeCompactionResult::Continue(more)) => instructions.extend(more),
                Ok(BeforeCompactionResult::Block(reason)) => return Err(reason),
                Err(error) => tracing::warn!(
                    error = %error.diagnostics(),
                    "a hook before a compaction failed"
                ),
            }
        }
        instructions.retain(|text| !text.trim().is_empty());
        Ok((!instructions.is_empty()).then(|| instructions.join("\n\n")))
    }

    /// What goes after `kept`, the entries that stay beside `summary`: what the
    /// [toolsets](Toolset::after_compaction) give back, then what the
    /// [hooks](crate::InvocationHooks::after_compaction) of the run say.
    pub async fn restored(
        &self,
        ctx: &Arc<dyn InvocationContext>,
        kept: &[Content],
        summary: &str,
    ) -> Vec<Content> {
        let config = ctx.run_config();
        let mut restored = Vec::new();
        let given = config.runtime_toolsets.iter().map(|given| given.toolset());
        for toolset in self.toolsets.iter().chain(given) {
            match toolset.after_compaction(ctx.as_ref(), kept).await {
                Ok(contents) => restored.extend(contents),
                Err(error) => tracing::warn!(
                    toolset.name = %toolset.name(),
                    error = %error.diagnostics(),
                    "a toolset could not give back what the agent needs"
                ),
            }
        }
        for hook in &config.invocation_hooks {
            match hook.after_compaction(ctx.clone(), self.trigger, summary).await {
                Ok(text) => {
                    restored.extend(text.map(|text| crate::history::system_notice(&text)));
                }
                Err(error) => tracing::warn!(
                    error = %error.diagnostics(),
                    "a hook after a compaction failed"
                ),
            }
        }
        restored
    }
}

/// A compacted history.
#[derive(Debug, Clone)]
pub struct CompactedHistory {
    /// What replaces [`HistoryCompactionRequest::history`]: a summary, then the most recent
    /// entries as they were, then what was put back.
    pub history: Vec<Content>,
    /// The event that records the compaction in the session
    /// ([`EventActions::compaction`](crate::EventActions::compaction)), so later runs start
    /// from the summary. The agent yields it. `None` when the compaction is kept to this
    /// agent's working history.
    pub event: Option<Event>,
}

/// Compacts an agent's history before a model call.
///
/// The runner installs one on [`RunConfig::history_compactor`](crate::RunConfig::history_compactor)
/// at the start of each run: LingXi's, or one that uses the application's summarizer or
/// compaction strategy. `LlmAgent` calls it before every model call
/// ([`CompactionTrigger::BeforeModelCall`]), after a model rejects a request as too long
/// ([`CompactionTrigger::ContextLimitExceeded`]), up to three times in a row, and when a person
/// asks for a summary ([`CompactionTrigger::Requested`]); an agent that calls a model itself does
/// the same. `Ok(None)` leaves the history as it is.
///
/// A compactor never separates a function response from its call
/// ([`balanced_content_cut`](crate::history::balanced_content_cut)), keeps a call still held
/// for confirmation and everything after it
/// ([`held_call_content_limit`](crate::history::held_call_content_limit)), and makes any model
/// call inside a [`ModelCallScope`](crate::ModelCallScope) for `ctx`, so it counts against the
/// run's budget and spend ledger.
///
/// # Example
///
/// ```rust
/// use ddk_core::intra_compaction::{
///     CompactedHistory, HistoryCompactionRequest, HistoryCompactor,
/// };
/// use ddk_core::{InvocationContext, Llm, Result, async_trait};
/// use std::sync::Arc;
///
/// /// Keeps the 20 most recent entries once there are more than 40.
/// #[derive(Debug)]
/// struct KeepRecent;
///
/// #[async_trait]
/// impl HistoryCompactor for KeepRecent {
///     async fn compact(
///         &self,
///         _ctx: Arc<dyn InvocationContext>,
///         _model: Arc<dyn Llm>,
///         request: HistoryCompactionRequest<'_>,
///     ) -> Result<Option<CompactedHistory>> {
///         let history = request.history;
///         if history.len() <= 40 {
///             return Ok(None);
///         }
///         let cut = ddk_core::history::balanced_content_cut(history, history.len() - 20);
///         let note = ddk_core::history::system_notice("Earlier turns were removed.");
///         let kept = std::iter::once(note).chain(history[cut..].iter().cloned()).collect();
///         Ok(Some(CompactedHistory { history: kept, event: None }))
///     }
/// }
/// # let _: Arc<dyn HistoryCompactor> = Arc::new(KeepRecent);
/// ```
#[async_trait]
pub trait HistoryCompactor: Send + Sync + std::fmt::Debug {
    /// Compacts `request.history` for a call to `model` by the agent `ctx` runs, or returns
    /// `Ok(None)` to leave it as it is.
    ///
    /// # Errors
    ///
    /// An error ends the agent's turn with it. The runner's compactor returns none before a model
    /// call: a summary that fails leaves the history as it is. After a request that was too long
    /// it tells why there is no summary, and so it does when a person asked for one.
    async fn compact(
        &self,
        ctx: Arc<dyn InvocationContext>,
        model: Arc<dyn Llm>,
        request: HistoryCompactionRequest<'_>,
    ) -> crate::Result<Option<CompactedHistory>>;
}

/// How the summary begins with which an agent goes on in a new context. LingXi's compaction, the
/// runner's own, writes it.
pub const CONTINUED_CONVERSATION_OPENING: &str =
    "This session is being continued from a previous conversation that ran out of context.";

/// Whether `content` is a summary that stands for the earlier part of a conversation, whoever
/// wrote it.
///
/// # Example
///
/// ```rust
/// use ddk_core::Content;
/// use ddk_core::intra_compaction::{compaction_summary, is_compaction_summary};
///
/// assert!(is_compaction_summary(&compaction_summary("Two invoices were found.")));
/// assert!(!is_compaction_summary(&Content::new("user").with_text("Find the invoices.")));
/// ```
pub fn is_compaction_summary(content: &Content) -> bool {
    is_native_compaction(content)
        || content.parts.iter().filter_map(Part::text).any(|text| {
            text.starts_with(CONTINUED_CONVERSATION_OPENING)
                || text.contains(COMPACTION_SUMMARY_HEADING)
        })
}

/// The first line of every compaction summary [`compaction_summary`] builds.
pub const COMPACTION_SUMMARY_HEADING: &str =
    "The earlier conversation was compacted to fit the model's context window. Summary:";

/// The history entry a compaction summary takes: a
/// [system notice](crate::history::system_notice) headed [`COMPACTION_SUMMARY_HEADING`].
///
/// A user-role notice, so a request that starts with it is valid on every provider, and it
/// never stands in for the person's last message.
///
/// # Example
///
/// ```rust
/// use ddk_core::history::is_system_notice;
/// use ddk_core::intra_compaction::compaction_summary;
///
/// let summary = compaction_summary("The user asked for the Q3 figures; two were found.");
/// assert!(is_system_notice(&summary));
/// ```
pub fn compaction_summary(summary: &str) -> Content {
    crate::history::system_notice(&format!("{COMPACTION_SUMMARY_HEADING}\n{summary}"))
}

/// The text of a compaction summary: [`COMPACTION_SUMMARY_HEADING`], then `summary`.
///
/// A provider-native compaction ([`is_native_compaction`]) carries it as the text every
/// provider reads, next to the signed copy only its own provider reads.
///
/// # Example
///
/// ```rust
/// use ddk_core::intra_compaction::{COMPACTION_SUMMARY_HEADING, compaction_summary_text};
///
/// let text = compaction_summary_text("Two invoices were found.");
/// assert_eq!(text, format!("{COMPACTION_SUMMARY_HEADING}\nTwo invoices were found."));
/// ```
pub fn compaction_summary_text(summary: &str) -> String {
    format!("{COMPACTION_SUMMARY_HEADING}\n{summary}")
}

/// Key a provider sets to `true` in the replay-only copy
/// ([`REPLAY_ONLY_KEY`](crate::history::REPLAY_ONLY_KEY)) of a compaction it wrote itself.
pub const NATIVE_COMPACTION_KEY: &str = "adk_native_compaction";

/// Key of the flag that a compaction event carries in its response metadata when the turns that
/// stay after the summary keep their thinking.
pub const KEEPS_THINKING_KEY: &str = "adk_compaction_keeps_thinking";

/// Whether `content` is a compaction a provider wrote itself: a model turn holding the
/// summary as text ([`compaction_summary_text`]) and the provider's signed copy, flagged
/// [`NATIVE_COMPACTION_KEY`].
///
/// The copy is a native item: it reaches only the provider and model that wrote it
/// ([`retain_replayable`](crate::history::retain_replayable)); every other provider reads
/// the text.
///
/// # Example
///
/// ```rust
/// use ddk_core::intra_compaction::{compaction_summary_text, is_native_compaction};
/// use ddk_core::{Content, Part};
///
/// let mut compaction = Content::new("model").with_text(compaction_summary_text("Done so far."));
/// assert!(!is_native_compaction(&compaction));
/// compaction.parts.push(Part::ServerToolResponse {
///     server_tool_response: serde_json::json!({
///         "type": "anthropic_message",
///         "adk_replay_only": true,
///         "adk_native_compaction": true,
///         "content": [{"type": "compaction", "content": "Done so far.", "signature": "sig"}],
///     }),
/// });
/// assert!(is_native_compaction(&compaction));
/// ```
pub fn is_native_compaction(content: &Content) -> bool {
    matches!(content.role.as_str(), "model" | "assistant")
        && content.parts.iter().any(|part| {
            let (Part::ServerToolCall { server_tool_call: payload }
            | Part::ServerToolResponse { server_tool_response: payload }) = part
            else {
                return false;
            };
            payload.get(NATIVE_COMPACTION_KEY).and_then(serde_json::Value::as_bool) == Some(true)
        })
}

/// Asks a model for its provider's own compaction of a request's conversation, in place of
/// a reply.
///
/// The runner's auto-compaction sends it to a model that reports
/// [`Llm::native_compaction`]: the request carries the conversation to summarize with the
/// agent's instructions, tools and config, and the response's content is the compaction
/// ([`is_native_compaction`]). A model that does not compact natively ignores it.
///
/// Carried in the request's `config.extensions` under [`EXTENSION_KEY`](Self::EXTENSION_KEY).
///
/// # Example
///
/// ```rust
/// use ddk_core::LlmRequest;
/// use ddk_core::intra_compaction::NativeCompactionRequest;
///
/// let mut request = LlmRequest::new("claude-sonnet-5-5", vec![]);
/// assert_eq!(NativeCompactionRequest::of(&request), None);
/// NativeCompactionRequest::new().with_instructions("Keep every order number.").apply(&mut request);
/// assert_eq!(
///     NativeCompactionRequest::of(&request).and_then(|ask| ask.instructions),
///     Some("Keep every order number.".to_string())
/// );
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct NativeCompactionRequest {
    /// A summarization prompt that replaces the provider's own.
    pub instructions: Option<String>,
}

impl NativeCompactionRequest {
    /// Key of the request in `GenerateContentConfig::extensions`.
    pub const EXTENSION_KEY: &'static str = "adk_native_compaction";

    /// A compaction with the provider's own summarization prompt.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the provider's summarization prompt with `instructions`.
    pub fn with_instructions(mut self, instructions: impl Into<String>) -> Self {
        self.instructions = Some(instructions.into());
        self
    }

    /// Marks `request` as asking for this compaction.
    pub fn apply(&self, request: &mut LlmRequest) {
        let mut ask = serde_json::Map::new();
        if let Some(instructions) = &self.instructions {
            ask.insert("instructions".to_string(), serde_json::Value::from(instructions.clone()));
        }
        request
            .config
            .get_or_insert_with(GenerateContentConfig::default)
            .extensions
            .insert(Self::EXTENSION_KEY.to_string(), serde_json::Value::Object(ask));
    }

    /// The compaction `request` asks for, if any.
    pub fn of(request: &LlmRequest) -> Option<Self> {
        let ask = request.config.as_ref()?.extensions.get(Self::EXTENSION_KEY)?.as_object()?;
        Some(Self {
            instructions: ask
                .get("instructions")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
        })
    }
}

/// The error with which a [requested](CompactionTrigger::Requested) compaction ends that is not
/// possible.
pub fn compaction_not_possible(reason: impl Into<String>) -> AdkError {
    AdkError::new(
        ErrorComponent::Agent,
        ErrorCategory::InvalidInput,
        "agent.compaction.not_possible",
        reason,
    )
}

/// Key in [`GenerateContentConfig::extensions`] of a request that asks for a summary of its
/// conversation instead of the agent's next answer. A model may think less about it.
pub const COMPACTION_REQUEST_KEY: &str = "adk_compaction";

/// Whether `err` is a model's refusal of a request longer than its context window.
///
/// Providers report it as a client error (`InvalidInput`) with their own wording: Anthropic's
/// "prompt is too long", OpenAI's `context_length_exceeded` ("maximum context length"),
/// Gemini's "input token count exceeds the maximum number of tokens allowed", and the
/// runner's own `runner.context_overflow`.
///
/// # Example
///
/// ```rust
/// use ddk_core::{AdkError, ErrorCategory, ErrorComponent};
/// use ddk_core::intra_compaction::is_context_limit_error;
///
/// let too_long = AdkError::new(
///     ErrorComponent::Model,
///     ErrorCategory::InvalidInput,
///     "model.anthropic.api_error",
///     "400: prompt is too long: 1048577 tokens > 1000000 maximum (invalid_request_error)",
/// );
/// assert!(is_context_limit_error(&too_long));
/// assert!(!is_context_limit_error(&AdkError::model("connection refused")));
/// ```
pub fn is_context_limit_error(err: &AdkError) -> bool {
    if err.component != ErrorComponent::Model || err.category != ErrorCategory::InvalidInput {
        return false;
    }
    if err.code == "runner.context_overflow" {
        return true;
    }
    let message = err.message.to_lowercase();
    [
        "prompt is too long",
        "context length",
        "context_length_exceeded",
        "context window",
        "context limit",
        "maximum context",
        "too many tokens",
        "input is too long",
        "input too long",
        "input token count",
        "exceeds the maximum number of tokens",
        "request payload size exceeds",
        "reduce the length of the messages",
    ]
    .iter()
    .any(|pattern| message.contains(pattern))
}

/// Estimate token count from a list of events using a character heuristic.
///
/// Sums the character lengths of all text parts and serialized function call/response
/// actions across all events, then divides by `chars_per_token` (integer division).
///
/// # Arguments
///
/// * `events` - The conversation events to estimate tokens for.
/// * `chars_per_token` - The character-to-token ratio (e.g., 4 means ~4 chars per token).
///
/// # Returns
///
/// Estimated token count. Returns 0 if `chars_per_token` is 0 or events are empty.
///
/// # Example
///
/// ```rust
/// use ddk_core::intra_compaction::estimate_tokens;
/// use ddk_core::{Event, Content, Part};
///
/// let mut event = Event::new("inv-1");
/// event.set_content(Content::new("user").with_text("Hello, world!"));
/// let tokens = estimate_tokens(&[event], 4);
/// assert_eq!(tokens, 3); // 13 chars / 4 = 3
/// ```
pub fn estimate_tokens(events: &[Event], chars_per_token: u32) -> u64 {
    if chars_per_token == 0 {
        return 0;
    }
    let total_chars: u64 = events.iter().map(|e| estimate_event_chars(e) as u64).sum();
    total_chars / chars_per_token as u64
}

/// Estimate the token count of model contents with the [`estimate_tokens`] heuristic.
///
/// # Example
///
/// ```rust
/// use ddk_core::Content;
/// use ddk_core::intra_compaction::estimate_content_tokens;
///
/// let history = [Content::new("user").with_text("Hello, world!")];
/// assert_eq!(estimate_content_tokens(&history, 4), 3);
/// ```
pub fn estimate_content_tokens(contents: &[Content], chars_per_token: u32) -> u64 {
    if chars_per_token == 0 {
        return 0;
    }
    let chars: u64 = contents
        .iter()
        .flat_map(|content| &content.parts)
        .map(|part| estimate_part_chars(part) as u64)
        .sum();
    chars / chars_per_token as u64
}

/// Estimate the character count of a single event.
///
/// Counts characters from:
/// - Text parts (text length)
/// - Thinking parts (thinking text length)
/// - Function call parts (serialized args length + name length)
/// - Function response parts (serialized response length + name length)
/// - A compaction event's summary, which stands in for the events it covers
/// - Serialized actions (state_delta as JSON)
fn estimate_event_chars(event: &Event) -> usize {
    let mut chars = 0;

    let summary = event.actions.compaction.as_ref().map(|compaction| &compaction.compacted_content);
    for content in event.llm_response.content.iter().chain(summary) {
        for part in &content.parts {
            chars += estimate_part_chars(part);
        }
    }

    // Count serialized actions (state_delta)
    if !event.actions.state_delta.is_empty() {
        chars += json_len(&event.actions.state_delta);
    }

    chars
}

/// Estimate the character count of a single content part.
fn estimate_part_chars(part: &Part) -> usize {
    match part {
        Part::Text { text } => text.len(),
        Part::Thinking { thinking, .. } => thinking.len(),
        Part::FunctionCall { name, args, .. } => name.len() + json_len(args),
        Part::FunctionResponse { function_response, .. } => {
            function_response.name.len() + json_len(&function_response.response)
        }
        // Binary/file data and server tool calls contribute minimally to text token count
        Part::InlineData { .. } | Part::FileData { .. } => 0,
        // The turn's own parts say the same.
        copy if crate::history::is_replay_only(copy) => 0,
        Part::ServerToolCall { server_tool_call } => json_len(server_tool_call),
        Part::ServerToolResponse { server_tool_response } => json_len(server_tool_response),
        Part::EmbeddedResource { resource } => json_len(resource),
    }
}

/// The serialized JSON length of `value`, counted without building the string, since the
/// estimate runs before every model call.
fn json_len<T: serde::Serialize + ?Sized>(value: &T) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, value).map_or(0, |()| count.0)
}

/// A one-line rendering of `part` for a summarizer prompt; `None` for thinking and for
/// provider-native items (server-side tool calls and results).
///
/// Text is kept as it is. Function calls and responses keep their name and JSON payload,
/// data and file parts their type and reference, and embedded resources their URI, so a
/// summary keeps the facts a tool returned. The session compaction summarizer
/// (`LlmEventSummarizer`) and the runner's `SummarisationCompaction` both render events with
/// it.
///
/// # Example
///
/// ```rust
/// use ddk_core::intra_compaction::render_part_for_summary;
/// use ddk_core::{FunctionResponseData, Part};
/// use serde_json::json;
///
/// let result = Part::FunctionResponse {
///     function_response: FunctionResponseData::new("lookup", json!({"status": "shipped"})),
///     id: None,
///     annotations: None,
/// };
/// assert_eq!(
///     render_part_for_summary(&result).as_deref(),
///     Some(r#"[function response] lookup: {"status":"shipped"}"#)
/// );
/// let thought = Part::Thinking { thinking: "hmm".into(), signature: None };
/// assert_eq!(render_part_for_summary(&thought), None);
/// let native = Part::ServerToolResponse { server_tool_response: json!({"type": "anthropic_message"}) };
/// assert_eq!(render_part_for_summary(&native), None);
/// ```
pub fn render_part_for_summary(part: &Part) -> Option<String> {
    let json = |value: &serde_json::Value| value.to_string();
    Some(match part {
        Part::Text { text } => text.clone(),
        // Provider-native items are private to the provider that produced them; a payload can
        // hold its reasoning, and the summary is sent to whichever model summarizes.
        Part::Thinking { .. } | Part::ServerToolCall { .. } | Part::ServerToolResponse { .. } => {
            return None;
        }
        Part::FunctionCall { name, args, .. } => format!("[function call] {name}({})", json(args)),
        Part::FunctionResponse { function_response, .. } => {
            let mut rendered = format!(
                "[function response] {}: {}",
                function_response.name,
                json(&function_response.response)
            );
            for data in &function_response.inline_data {
                rendered.push_str(&format!(" [inline data: {}]", data.mime_type));
            }
            for file in &function_response.file_data {
                rendered.push_str(&format!(" [file: {} ({})]", file.file_uri, file.mime_type));
            }
            rendered
        }
        Part::InlineData { mime_type, data, .. } => {
            format!("[inline data: {mime_type}, {} bytes]", data.len())
        }
        Part::FileData { mime_type, file_uri, .. } => format!("[file: {file_uri} ({mime_type})]"),
        Part::EmbeddedResource { resource } => match resource {
            crate::EmbeddedResource::Text(text) => format!("[resource {}] {}", text.uri, text.text),
            crate::EmbeddedResource::Blob(blob) => format!(
                "[resource {}: {}, {} bytes]",
                blob.uri,
                blob.mime_type.as_deref().unwrap_or("application/octet-stream"),
                blob.data.len()
            ),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Content, FunctionResponseData};

    #[test]
    fn the_default_is_on_at_a_fraction_of_the_window() {
        assert_eq!(
            IntraCompactionConfig::default(),
            IntraCompactionConfig {
                enabled: true,
                token_threshold: None,
                context_window_fraction: 0.8,
                overlap_event_count: 10,
                chars_per_token: 4,
                native: true,
                background: false,
                background_fraction: DEFAULT_BACKGROUND_FRACTION,
            }
        );
    }

    #[test]
    fn a_fixed_threshold_wins_and_a_bad_fraction_falls_back() {
        let config = IntraCompactionConfig::default();
        assert_eq!(config.threshold_for(Some(200_000)), 160_000);
        assert_eq!(config.threshold_for(None), DEFAULT_TOKEN_THRESHOLD);
        assert_eq!(IntraCompactionConfig::at_tokens(5).threshold_for(Some(200_000)), 5);
        for fraction in [0.0, -1.0, 1.5, f64::NAN] {
            let config = IntraCompactionConfig::at_window_fraction(fraction);
            assert_eq!(config.threshold_for(Some(100)), 80, "fraction {fraction}");
        }
        assert_eq!(IntraCompactionConfig::at_window_fraction(0.5).threshold_for(Some(100)), 50);
    }

    #[test]
    fn context_limit_errors_are_told_from_other_client_errors() {
        let model_error = |message: &str| {
            AdkError::new(
                ErrorComponent::Model,
                ErrorCategory::InvalidInput,
                "model.api_error",
                message.to_string(),
            )
        };
        for message in [
            "400: prompt is too long: 1048577 tokens > 1000000 maximum (invalid_request_error)",
            "This model's maximum context length is 128000 tokens",
            "context_length_exceeded",
            "input length and `max_tokens` exceed context limit: 190000 + 32000 > 200000",
            "The input token count (1100000) exceeds the maximum number of tokens allowed (1048576).",
        ] {
            assert!(is_context_limit_error(&model_error(message)), "{message}");
        }
        for message in [
            "max_tokens: 200000 > 128000, which is the maximum allowed number of output tokens",
            "invalid x-api-key",
            "tools.0.name: String should match pattern",
        ] {
            assert!(!is_context_limit_error(&model_error(message)), "{message}");
        }
        let unavailable = AdkError::new(
            ErrorComponent::Model,
            ErrorCategory::Unavailable,
            "model.api_error",
            "prompt is too long",
        );
        assert!(!is_context_limit_error(&unavailable));
    }

    #[test]
    fn contents_are_estimated_like_events() {
        let call = Content {
            role: "model".to_string(),
            parts: vec![Part::FunctionCall {
                name: "get_weather".to_string(),
                args: serde_json::json!({"city": "NYC"}),
                id: None,
                thought_signature: None,
            }],
        };
        let mut event = Event::new("inv-1");
        event.set_content(call.clone());
        // "get_weather" (11) + {"city":"NYC"} (14) = 25 chars.
        assert_eq!(estimate_content_tokens(&[call], 1), 25);
        assert_eq!(estimate_tokens(&[event], 1), 25);
    }

    #[test]
    fn a_turn_is_counted_once_beside_its_providers_copy() {
        let mut turn = Content::new("model").with_text("Hello, world!");
        let copy = |marked: bool| Part::ServerToolResponse {
            server_tool_response: serde_json::json!({
                "type": "anthropic_message", "content": "Hello, world!",
                crate::history::REPLAY_ONLY_KEY: marked,
            }),
        };
        turn.parts.push(copy(true));
        assert_eq!(estimate_content_tokens(std::slice::from_ref(&turn), 1), 13);
        turn.parts.push(copy(false));
        assert!(estimate_content_tokens(&[turn], 1) > 26, "a tool's result is counted");
    }

    #[test]
    fn test_estimate_tokens_empty() {
        assert_eq!(estimate_tokens(&[], 4), 0);
    }

    #[test]
    fn test_estimate_tokens_zero_ratio() {
        let mut event = Event::new("inv-1");
        event.set_content(Content::new("user").with_text("Hello"));
        assert_eq!(estimate_tokens(&[event], 0), 0);
    }

    #[test]
    fn test_estimate_tokens_text_only() {
        let mut event = Event::new("inv-1");
        // "Hello" = 5 chars, 5 / 4 = 1
        event.set_content(Content::new("user").with_text("Hello"));
        assert_eq!(estimate_tokens(&[event], 4), 1);
    }

    #[test]
    fn test_estimate_tokens_multiple_events() {
        let mut e1 = Event::new("inv-1");
        e1.set_content(Content::new("user").with_text("Hello")); // 5 chars
        let mut e2 = Event::new("inv-1");
        e2.set_content(Content::new("model").with_text("World!")); // 6 chars
        // Total: 11 chars / 4 = 2
        assert_eq!(estimate_tokens(&[e1, e2], 4), 2);
    }

    #[test]
    fn test_estimate_tokens_with_function_call() {
        let mut event = Event::new("inv-1");
        event.llm_response.content = Some(Content {
            role: "model".to_string(),
            parts: vec![Part::FunctionCall {
                name: "get_weather".to_string(),
                args: serde_json::json!({"city": "NYC"}),
                id: None,
                thought_signature: None,
            }],
        });
        let tokens = estimate_tokens(&[event], 4);
        // "get_weather" = 11 chars + {"city":"NYC"} serialized
        assert!(tokens > 0);
    }

    #[test]
    fn a_compaction_summary_counts_toward_the_estimate() {
        let mut event = Event::new("inv-1");
        event.actions.compaction = Some(crate::EventCompaction::new(
            chrono::Utc::now(),
            chrono::Utc::now(),
            Content::new("model").with_text("a".repeat(40)),
        ));
        assert_eq!(estimate_tokens(&[event], 4), 10);
    }

    #[test]
    fn test_estimate_tokens_with_function_response() {
        let mut event = Event::new("inv-1");
        event.llm_response.content = Some(Content {
            role: "function".to_string(),
            parts: vec![Part::FunctionResponse {
                function_response: FunctionResponseData::new(
                    "get_weather",
                    serde_json::json!({"temp": 72}),
                ),
                id: None,
                annotations: None,
            }],
        });
        let tokens = estimate_tokens(&[event], 4);
        assert!(tokens > 0);
    }
}

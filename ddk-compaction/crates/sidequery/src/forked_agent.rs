// Reduced from LingXi `harness-runtime/crates/sidequery/src/forked_agent.rs`: one request, as a
// compaction issues it, without the denial loop of prompt suggestions.
//! Isolated auxiliary forks rooted in the parent's cache-safe prompt prefix.
//!
//! Summarization-shaped callers issue one model request. This runner never
//! executes tools or writes the parent transcript/cache snapshot.

use crate::cache_safe_params::CacheSafeParams;
use crate::provider_input::TaskDeliveryRequest;
use crate::purposes::QuerySource;
use crate::side_query::{SideQueryClient, SideQueryError, SideQueryRequest};
use lingxi_core::types::{utf16_json::Utf16JsonProjection, ConversationMessage, MessageId};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use thiserror::Error;

fn is_empty_instruction_projection(message: &ConversationMessage) -> bool {
    matches!(message, ConversationMessage::System { content, subtype, .. }
        if content.string_at("").is_some_and(str::is_empty) && subtype.as_deref() == Some("model_reminder_attachment"))
}

fn task_deliveries_for_messages(
    messages: &[ConversationMessage],
    task_deliveries: &HashMap<MessageId, TaskDeliveryRequest>,
) -> HashMap<MessageId, TaskDeliveryRequest> {
    let retained_ids = messages
        .iter()
        .map(ConversationMessage::id)
        .collect::<HashSet<_>>();
    task_deliveries
        .iter()
        .filter(|(id, _)| retained_ids.contains(id))
        .map(|(id, delivery)| (*id, delivery.clone()))
        .collect()
}

/// Input to one forked-agent run.
#[derive(Clone)]
pub struct ForkedAgentRequest {
    /// Prompt messages appended after the cache-safe prefix.
    pub prompt_messages: Vec<ConversationMessage>,
    /// Native operation budget shared across every compaction prefix and
    /// summary fallback request issued by this forked operation.
    pub api_attempts_left: Option<llm_runtime::ApiAttemptsLeft>,
    /// Snapshot of the parent's prompt prefix to replay verbatim.
    pub cache_safe_params: CacheSafeParams,
    /// Free-form label used in logs (`compaction`, `supervisor`, ...).
    pub fork_label: String,
    /// COGS tag.
    pub query_source: QuerySource,
    /// Override output cap; `None` lets the engine pick a default.
    pub max_output_tokens: Option<u32>,
}

/// Decoded outcome of one forked-agent run.
#[derive(Debug, Clone)]
pub struct ForkedAgentResult {
    /// Aggregated final assistant text.
    pub final_text: Utf16JsonProjection,
    /// Native text candidates, in assistant emission order. Prompt-suggestion
    /// normalization selects the first non-empty normalized candidate before
    /// the separate suppression classifier runs.
    pub candidates: Vec<Utf16JsonProjection>,
    /// HTTP request id of the first assistant, not its provider message id.
    pub generation_request_id: Option<String>,
    /// Tool calls emitted by the one-shot provider response. The runner does
    /// not execute them, but callers such as `/btw` must be able to render an
    /// explicit denial instead of silently turning a tool-only response into
    /// an empty answer.
    pub tool_calls: Vec<Utf16JsonProjection>,
    /// Token / cost usage for COGS attribution.
    pub usage: cost::Usage,
}

/// Forked-agent failure surface.
#[derive(Debug, Clone, Error)]
pub enum ForkError {
    /// No single-turn model backend has been configured on the runner.
    #[error("no forked-agent backend configured")]
    MissingBackend,
    /// The shared [`crate::CacheSafeParamsSlot`] is empty — the parent has
    /// not completed a turn yet.
    #[error("no cache-safe params available")]
    NoCacheSafeParams,
    /// Provider failure, retained for compaction's overflow and media retries.
    #[error(transparent)]
    Api(#[from] SideQueryError),
    /// Internal logic error.
    #[error("internal: {0}")]
    Internal(String),
}

/// Runs isolated auxiliary forks.
///
/// When a [`SideQueryClient`] is wired via [`Self::with_side_query_client`],
/// [`Self::run`] performs a real single-turn forked call; otherwise it fails
/// with [`ForkError::MissingBackend`].
#[derive(Default)]
pub struct ForkedAgentRunner {
    /// Optional single-turn backend: `(client, model)`. `None` until a caller
    /// configures it via [`Self::with_side_query_client`].
    side_query: Option<(Arc<dyn SideQueryClient>, String)>,
}

impl ForkedAgentRunner {
    /// Build a runner with no single-turn backend; call
    /// [`Self::with_side_query_client`] before running a single-turn request.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Wire a real single-turn forked path backed by `client`, calling `model`.
    ///
    /// `model` is the fallback for a parent snapshot with no main-loop model.
    /// Each fork prefers the snapshot's current model and provider profile so
    /// model switches retain the owning provider instead of using the startup
    /// selection or an unrelated provider's small model.
    #[must_use]
    pub fn with_side_query_client(
        mut self,
        client: Arc<dyn SideQueryClient>,
        model: String,
    ) -> Self {
        self.side_query = Some((client, model));
        self
    }

    /// Whether this runner can issue a real single-turn model request.
    #[must_use]
    pub fn has_side_query_client(&self) -> bool {
        self.side_query.is_some()
    }

    /// Run one forked agent and return its final assistant text + usage.
    ///
    /// 1. Replay the parent's cache-safe prefix
    ///    (`cache_safe_params.fork_context_messages`) *first*, then append the
    ///    fork's own `prompt_messages`, so the shared prefix is byte-identical
    ///    to the parent's and Anthropic's prompt cache hits.
    /// 2. Reuse the parent's already-rendered `system_prompt` verbatim.
    /// 3. Preserve the parent's tool schemas: tools are part of the cache key.
    ///    A tool the model calls here is never executed.
    ///
    /// # Errors
    ///
    /// Returns [`ForkError::MissingBackend`] when no backend is configured,
    /// or [`ForkError::Api`] when the wired [`SideQueryClient::query`] fails.
    pub async fn run(&self, req: ForkedAgentRequest) -> Result<ForkedAgentResult, ForkError> {
        self.run_with_usage_observer(req, None).await
    }

    /// Observe a one-shot fork's canonical usage before terminal stream
    /// completion, so a cancellation cannot discard already-received facts.
    pub async fn run_with_usage_observer(
        &self,
        req: ForkedAgentRequest,
        usage_observer: Option<crate::side_query::ForkedUsageObserver>,
    ) -> Result<ForkedAgentResult, ForkError> {
        let Some((client, model)) = &self.side_query else {
            return Err(ForkError::MissingBackend);
        };
        let cp = &req.cache_safe_params;

        // Replay the cache-safe PREFIX first, then the fork's own prompt, so
        // Anthropic's prompt cache hits on the shared, byte-identical prefix.
        let user_context_count = usize::from(cp.user_context_message.is_some());
        let mut messages = Vec::with_capacity(
            user_context_count + cp.fork_context_messages.len() + req.prompt_messages.len(),
        );
        if let Some(message) = &cp.user_context_message {
            messages.push(message.clone());
        }
        messages.extend(cp.fork_context_messages.iter().cloned());
        messages.extend(req.prompt_messages.iter().cloned());
        // Empty announcement projections carry a raw durable cursor, but the
        // native renderer contributes no API message (or model tokens).
        messages.retain(|message| !is_empty_instruction_projection(message));
        let task_deliveries = task_deliveries_for_messages(&messages, &cp.task_deliveries);

        // Inherit the live parent's model so /model switches affect later forks.
        let model = if cp.tool_use_options.main_loop_model.trim().is_empty() {
            model.clone()
        } else {
            cp.tool_use_options.main_loop_model.clone()
        };
        let request = SideQueryRequest {
            api_attempts_left: req.api_attempts_left.clone(),
            model,
            profile: cp.tool_use_options.model_profile.clone(),
            model_source: cp.model_source.clone(),
            // Replay the parent's already-rendered system prompt verbatim;
            // `user_context` / `system_context` were inputs the parent used to
            // render it and must NOT be re-applied here (double-rendering would
            // break the byte-identical layout the cache relies on).
            system_prompt: Some(cp.system_prompt.as_ref().clone()),
            typed_attachment_ids: cp.typed_attachment_ids.clone(),
            task_deliveries,
            messages,
            tools: cp.tools.clone(),
            // cc 2.1.261 PCo supplies no max_tokens override to the compaction
            // fork. The 20k threshold reserve is not a summarization output cap.
            max_tokens: req.max_output_tokens,
            effort: cp.effort.clone(),
            query_source: req.query_source.clone(),
        };
        let options = crate::side_query::ForkedSideQueryOptions {
            fork_point_message_id: cp.fork_context_messages.last().map(ConversationMessage::id),
            usage_observer,
        };
        let fork = client
            .query_fork(request, options)
            .await
            .map_err(ForkError::Api)?;
        let mut usage = cost::Usage::default();
        usage.add(&fork.response.usage);
        Ok(ForkedAgentResult {
            final_text: fork
                .response
                .text
                .unwrap_or_else(|| Utf16JsonProjection::from("")),
            candidates: fork.candidates,
            generation_request_id: fork.request_id,
            tool_calls: fork.response.tool_calls,
            usage,
        })
    }
}

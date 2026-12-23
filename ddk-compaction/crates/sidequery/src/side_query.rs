// Reduced from LingXi `harness-runtime/crates/sidequery/src/side_query.rs`: one plain query and the
// fork of a conversation. The request keeps what a compaction sets.
//! `SideQueryClient` trait and request/response DTOs.
//!
//! A side query is a stateless, one-shot LLM call: no tool loop, no state
//! machine slot. The host owns lifetimes and timeouts.

use crate::provider_input::TaskDeliveryRequest;
use crate::purposes::QuerySource;
use async_trait::async_trait;
use lingxi_core::types::{utf16_json::Utf16JsonProjection, ConversationMessage, MessageId};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use thiserror::Error;

/// Parameters for one side-query LLM call.
#[derive(Debug, Clone)]
pub struct SideQueryRequest {
    /// Operation-scoped physical API attempt budget. It is consumed by the
    /// runtime dispatch path and never serialized into side-query JSON.
    pub api_attempts_left: Option<llm_runtime::ApiAttemptsLeft>,
    /// Model id (e.g. `claude-haiku-4-5`).
    pub model: String,
    /// Host-local exact Native model source used only when the parent route
    /// could not represent its configured model id. It never enters side-query
    /// JSON; the provider adapter applies it to the SDK request body.
    pub model_source: Option<Utf16JsonProjection>,
    /// Optional provider profile that owns `model`.
    ///
    /// Compaction inherits this from the live session so a model id shared by
    /// multiple providers is routed through the same provider as the parent
    /// turn instead of falling back to registry-first resolution.
    pub profile: Option<String>,
    /// Optional system prompt; when `None` the provider default applies.
    pub system_prompt: Option<Utf16JsonProjection>,
    /// Host-local identities of typed attachments whose exact text boundaries
    /// must survive provider normalization. This sidecar is not serialized
    /// into the model-facing request or canonical size estimate.
    pub typed_attachment_ids: HashSet<MessageId>,
    /// Host-local Native task-delivery snapshots plus the placement facts for
    /// this request, keyed by their source user-row identity. This sidecar is
    /// not serialized into side-query JSON.
    pub task_deliveries: HashMap<MessageId, TaskDeliveryRequest>,
    /// Conversation messages to feed the model.
    pub messages: Vec<ConversationMessage>,
    /// Tool schemas exposed to the model (may be empty).
    pub tools: Vec<lingxi_core::host::SourceToolWireDefinition>,
    /// Output cap.
    pub max_tokens: Option<u32>,
    /// Output effort inherited by compaction from the live parent request.
    pub effort: Option<Value>,
    /// COGS tag — see [`QuerySource`].
    pub query_source: QuerySource,
}

/// Decoded outcome of one side-query call.
#[derive(Debug, Clone)]
pub struct SideQueryResponse {
    /// Best-effort flattened plain-text response when present, retaining exact
    /// provider UTF-16 units through downstream WebFetch/tool consumers.
    pub text: Option<Utf16JsonProjection>,
    /// Structured-output payload when the model returned JSON.
    pub structured: Option<Utf16JsonProjection>,
    /// Tool calls emitted by the model (typically empty for side queries).
    pub tool_calls: Vec<Utf16JsonProjection>,
    /// Token / cost usage for COGS attribution.
    pub usage: cost::Usage,
    /// Stop-reason as reported by the provider (`end_turn`, `tool_use`, ...).
    pub stop_reason: Option<String>,
    /// Budget-consuming retries performed by this specific provider call.
    pub retry_count: u32,
}

/// A response retained by an isolated fork, including replayable assistant
/// blocks and the HTTP request id. Neither field is a session-global snapshot.
#[derive(Debug, Clone)]
pub struct ForkedSideQueryResponse {
    /// Ordinary side-query result.
    pub response: SideQueryResponse,
    /// Complete assistant blocks for a denied-tool continuation.
    pub assistant_content: Vec<lingxi_core::types::ContentBlock>,
    /// Native assistant text candidates in their emission order.
    pub candidates: Vec<Utf16JsonProjection>,
    /// HTTP request id, distinct from the assistant's message id.
    pub request_id: Option<String>,
}

/// Host-owned fork identity, retained across denied-tool continuations.
#[derive(Debug, Clone, Default)]
pub struct ForkedSideQueryOptions {
    /// Parent's last assistant group (or last message for an unfinished turn).
    pub fork_point_message_id: Option<lingxi_core::types::MessageId>,
    /// Optional host accounting sink for a one-shot fork. Snapshots survive
    /// dropping the stream future after usage has already been observed.
    pub usage_observer: Option<ForkedUsageObserver>,
}

/// Latest canonical usage snapshot for one physical one-shot fork. Updates
/// replace cumulative counters; streaming deltas are never added twice.
#[derive(Debug, Clone, Default)]
pub struct ForkedUsageObserver(std::sync::Arc<std::sync::Mutex<Option<cost::Usage>>>);

impl ForkedUsageObserver {
    /// Replace the one-shot fork's cumulative provider usage snapshot.
    pub fn observe(&self, usage: cost::Usage) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(usage);
    }

    #[must_use]
    /// Read facts retained so far, including an unfinished stream's usage.
    pub fn snapshot(&self) -> Option<cost::Usage> {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Side-query failure surface.
#[derive(Debug, Clone, Error)]
pub enum SideQueryError {
    /// Underlying API call failed (transport, 4xx/5xx, malformed stream).
    #[error(transparent)]
    Api(#[from] llm_runtime::LlmError),
    /// Provider returned a response we could not decode into a
    /// [`SideQueryResponse`].
    #[error("invalid response: {0}")]
    InvalidResponse(String),
    /// One or more batches completed before a later batch failed. The partial
    /// accounting must still be charged, while the incomplete analysis is not
    /// safe to persist.
    #[error("{source}")]
    Partial {
        /// Underlying failure that stopped the delegation.
        #[source]
        source: Box<SideQueryError>,
        /// Usage from completed provider calls.
        usage: cost::Usage,
        /// Wall-clock time spent before the failure was observed.
        elapsed: Duration,
        /// Retries reported by completed provider calls.
        retry_count: u32,
        /// Provider batches that were started.
        api_calls: u32,
    },
}

/// One-shot LLM client.
#[async_trait]
pub trait SideQueryClient: Send + Sync {
    /// Issue one side query and return the decoded response.
    async fn query(&self, request: SideQueryRequest) -> Result<SideQueryResponse, SideQueryError>;

    /// Retain a call's native assistant blocks for a cache-prefix fork.
    /// The default lets in-memory clients exercise the same path.
    async fn query_fork(
        &self,
        request: SideQueryRequest,
        _options: ForkedSideQueryOptions,
    ) -> Result<ForkedSideQueryResponse, SideQueryError> {
        let response = self.query(request).await?;
        Ok(crate::fork_response::synthesize(response))
    }
}

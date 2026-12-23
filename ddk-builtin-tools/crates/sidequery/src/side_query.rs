// Reduced from LingXi `harness-runtime/crates/sidequery/src/side_query.rs`: only what the tools here use.
//! `SideQueryClient` trait and request/response DTOs.
//!
//! A side query is a stateless, one-shot LLM call: no tool loop, no state
//! machine slot, no shared cache prefix with the parent. The host owns
//! lifetimes and timeouts. Side queries power §6.3 memory selection,
//! §7.4 permission explanations, §6.5 session search, lightweight
//! classifiers, and prompt suggestions.
//!
//! For full-loop spawns that need to share the parent's prompt cache, use
//! [`crate::forked_agent::ForkedAgentRunner`] instead.

use crate::purposes::QuerySource;
use async_trait::async_trait;
use lingxi_core::host::task_delivery::TaskDeliveryRequest;
use lingxi_core::types::{utf16_json::Utf16JsonProjection, ConversationMessage, MessageId};
use lingxi_llm_client::providers::anthropic::system_prompt::{
    NativePromptAttribution, NativeSystemPrefix, SystemPromptInput,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use thiserror::Error;

fn deserialize_optional_string_source<'de, D>(
    deserializer: D,
) -> Result<Option<Utf16JsonProjection>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let source = Option::<Box<serde_json::value::RawValue>>::deserialize(deserializer)?
        .map(|raw| Utf16JsonProjection::parse(raw.get()).map_err(serde::de::Error::custom))
        .transpose()?;
    if source
        .as_ref()
        .is_some_and(|value| value.string_units("").is_none())
    {
        return Err(serde::de::Error::custom(
            "system_prompt must be a JSON string",
        ));
    }
    Ok(source)
}
/// Host-only Native system context for a deliberately opted-in side query.
/// This is never serialized into side-query JSON; `ProviderSideQueryClient`
/// projects it into the existing SDK prompt-cache context.
#[derive(Clone)]
pub struct NativeSideQueryPromptContext {
    /// Captured SDK prefix with the role appropriate for the resolved provider.
    pub prefix: NativeSystemPrefix,
    /// Source attribution facts for this particular request.
    pub attribution: NativePromptAttribution,
    /// Only the Insights host call opts into the SDK's full Native prefix.
    pub include_host_identity: bool,
}

impl std::fmt::Debug for NativeSideQueryPromptContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeSideQueryPromptContext")
            .field("prefix", &"<redacted>")
            .field("attribution", &"<redacted>")
            .field("include_host_identity", &self.include_host_identity)
            .finish()
    }
}

/// Parameters for one side-query LLM call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SideQueryRequest {
    /// Host-owned registered logical call; request JSON cannot supply it.
    #[serde(skip)]
    pub model_attempt: Option<lingxi_core::host::ModelAttemptContext>,
    /// Operation-scoped physical API attempt budget. It is consumed by the
    /// runtime dispatch path and never serialized into side-query JSON.
    #[serde(skip)]
    pub api_attempts_left: Option<llm_runtime::ApiAttemptsLeft>,
    /// Model id (e.g. `claude-haiku-4-5`).
    pub model: String,
    /// Host-local exact Native model source used only when the parent route
    /// could not represent its configured model id. It never enters side-query
    /// JSON; the provider adapter applies it to the SDK request body.
    #[serde(skip)]
    pub model_source: Option<Utf16JsonProjection>,
    /// Optional provider profile that owns `model`.
    ///
    /// Compaction inherits this from the live session so a model id shared by
    /// multiple providers is routed through the same provider as the parent
    /// turn instead of falling back to registry-first resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Optional system prompt; when `None` the provider default applies.
    #[serde(
        default,
        serialize_with = "lingxi_core::types::utf16_json::raw_json_serde::serialize_option",
        deserialize_with = "deserialize_optional_string_source"
    )]
    pub system_prompt: Option<Utf16JsonProjection>,
    /// Host-local identities of typed attachments whose exact text boundaries
    /// must survive provider normalization. This sidecar is not serialized
    /// into the model-facing request or canonical size estimate.
    #[serde(skip)]
    pub typed_attachment_ids: HashSet<MessageId>,
    /// Host-local Native task-delivery snapshots plus the placement facts for
    /// this request, keyed by their source user-row identity. This sidecar is
    /// not serialized into side-query JSON.
    #[serde(skip)]
    pub task_deliveries: HashMap<MessageId, TaskDeliveryRequest>,
    /// Host-captured Native system prefix and attribution for an explicitly
    /// opted-in side query. This is never part of the serialized payload.
    #[serde(skip)]
    pub native_prompt_context: Option<NativeSideQueryPromptContext>,
    /// Host-captured provider system structure for forked requests; not part of
    /// the serialized model-facing side-query payload.
    #[serde(skip)]
    pub system_prompt_input: Option<SystemPromptInput>,
    /// Whether this side-query call explicitly enables automatic Native
    /// prompt-cache markers. Native's `bze` option defaults to false; cache-safe
    /// fork callers opt in when they intentionally reuse the parent cache.
    #[serde(skip)]
    pub enable_prompt_caching: bool,
    /// Conversation messages to feed the model.
    pub messages: Vec<ConversationMessage>,
    /// Tool schemas exposed to the model (may be empty).
    pub tools: Vec<llm_runtime::ToolDeclaration>,
    /// Tool-choice control (e.g. force a specific tool / json mode).
    pub tool_choice: Option<Value>,
    /// Structured-output schema (e.g. JSON Schema for `response_format`).
    pub output_format: Option<Value>,
    /// Output cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    /// Caller-side retry budget for transient API errors.
    pub max_retries: u32,
    /// Sampling temperature; defaults to provider default when `None`.
    pub temperature: Option<f32>,
    /// Session thinking configuration to INHERIT on this call (cc 2.1.198
    /// "Subagents + compaction inherit extended thinking config"; binary: the
    /// compaction summarizer passes `thinkingConfig: mXt(r)` — the session
    /// `options.thinkingConfig` — @216945141). `None` = legacy: no `thinking`
    /// field on the wire (utility side queries — memory selection, `WebFetch`
    /// summarization — match the binary's explicit `{type:"disabled"}`
    /// callers). Replaces the never-forwarded `thinking_budget` knob.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking: Option<llm_runtime::model::thinking::ThinkingConfig>,
    /// Output effort inherited by compaction from the live parent request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<Value>,
    /// Stop sequences.
    pub stop_sequences: Vec<String>,
    /// COGS tag — see [`QuerySource`].
    pub query_source: QuerySource,
    /// Skip the engine-injected system-prompt prefix (e.g. LINGXI.md preamble).
    pub skip_system_prompt_prefix: bool,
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
    /// Provider / codec cannot constrain the response to a JSON schema.
    #[error("structured output is unsupported")]
    StructuredOutputUnsupported,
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

/// One-shot LLM client. Implementations route to `AnthropicProvider` (M1)
/// and to other providers in Plan 04 follow-ups.
#[async_trait]
pub trait SideQueryClient: Send + Sync {
    /// Issue one side query and return the decoded response.
    async fn query(&self, request: SideQueryRequest) -> Result<SideQueryResponse, SideQueryError>;
}

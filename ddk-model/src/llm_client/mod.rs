//! [`LlmClientModel`]: a model that llm-client serves, behind [`Llm`].
mod error;
mod limits;
mod reasoning;
mod replay;
mod request;
mod response;
mod retry;
mod search;

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use ddk_core::history::{ProviderOrigin, retain_replayable};
use ddk_core::intra_compaction::COMPACTION_REQUEST_KEY;
use ddk_core::{
    AdkError, Content, ContextLimits, DataDestination, DataLocality, ErrorCategory, ErrorComponent,
    Llm, LlmRequest, LlmResponse, LlmResponseStream, Part, Result,
};
use lingxi_llm_client::client::ClientSnapshot;
use lingxi_llm_client::protocol::{
    CacheTtl, ChatRequest, LlmError, ModelProfile, ProtocolFamily, ProviderProfile, Region,
    Submission,
};
use lingxi_llm_client::reasoning::ReasoningSelection;
use lingxi_llm_client::{
    LlmClient, LlmClientBuilder, ModelStream, RequestOptions, ResolvedRoute, StreamAccumulator,
};
use serde_json::json;
use tokio::task::JoinHandle;
use tracing::Instrument;

pub use retry::RetryPolicy;
pub use search::WebSearchResults;

/// A model from an llm-client configuration, for an agent.
///
/// The client carries the providers, their credentials and the transport; this type adds what
/// an agent loop needs on top: retries, and history that keeps the model's sealed reasoning and
/// signatures across tool calls.
///
/// ```
/// use ddk_model::LlmClientModel;
/// use ddk_model::client::LlmClientBuilder;
/// use ddk_model::client::protocol::Region;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let mut builder = LlmClientBuilder::new(&[])?.with_region(Region::International);
/// builder.add_builtin_profile("anthropic")?;
/// let model = LlmClientModel::new(builder.build()?, "claude-sonnet-5-6")?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct LlmClientModel {
    client: LlmClient,
    model: String,
    profile: Option<String>,
    prompt_cache: Option<CacheTtl>,
    context_window: Option<u64>,
    reasoning: ReasoningSelection,
    refused: reasoning::Refused,
    retry: RetryPolicy,
    options: RequestOptions,
}

impl LlmClientModel {
    /// Serves `model` from an OpenAI-compatible server that asks for no key, such as one on this
    /// computer. `base_url` is the address that `/chat/completions` follows.
    ///
    /// # Errors
    ///
    /// Fails when `base_url` does not start with `http://` or `https://`.
    ///
    /// # Example
    ///
    /// ```
    /// use ddk_model::LlmClientModel;
    ///
    /// # fn main() -> ddk_core::Result<()> {
    /// let model = LlmClientModel::openai_compatible("http://127.0.0.1:11434/v1", "qwen3:4b")?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn openai_compatible(base_url: &str, model: &str) -> Result<Self> {
        let profile = json!({
            "provider_id": "local",
            "profile_name": "local",
            "protocol": ProtocolFamily::OpenAiChat,
            "base_url": base_url,
            "auth": "none",
            "models": [{ "display_model": model, "request_model": model, "billing_model": model }],
            // Without it a streamed answer says nothing of the tokens it took.
            "extra": { "stream_usage_opt_in": true },
        });
        let unusable = |error: &dyn std::fmt::Display| {
            AdkError::config(format!("llm-client cannot use a server at '{base_url}': {error}"))
        };
        if !request::is_web(base_url) {
            return Err(unusable(&"the address starts with neither http:// nor https://"));
        }
        let profile = serde_json::from_value(profile).map_err(|error| unusable(&error))?;
        let builder = LlmClientBuilder::new(&[profile]).map_err(|error| unusable(&error))?;
        let client = builder.with_region(Region::International).build();
        Self::new(client.map_err(|error| unusable(&error))?, model)
    }

    /// Serves `model`, the name the client's configuration lists it under.
    ///
    /// # Errors
    ///
    /// Fails when the client offers no such model.
    pub fn new(client: LlmClient, model: impl Into<String>) -> Result<Self> {
        Self::build(client, None, model.into())
    }

    /// Serves `model` through the connection `profile`, for a model several connections offer.
    ///
    /// # Errors
    ///
    /// Fails when that connection offers no such model.
    pub fn on_profile(
        client: LlmClient,
        profile: impl Into<String>,
        model: impl Into<String>,
    ) -> Result<Self> {
        Self::build(client, Some(profile.into()), model.into())
    }

    fn build(client: LlmClient, profile: Option<String>, model: String) -> Result<Self> {
        let mut built = Self {
            client,
            model,
            profile,
            prompt_cache: None,
            context_window: None,
            reasoning: ReasoningSelection::Automatic,
            refused: reasoning::Refused::default(),
            retry: RetryPolicy::default(),
            options: RequestOptions::default(),
        };
        let client = built.client.snapshot();
        let route = built.route(&client)?;
        // Anthropic caches only what a request marks; the other providers cache on their own.
        let anthropic = client.profile(&route.profile_name).is_some_and(is_anthropics_own);
        built.prompt_cache = anthropic.then_some(CacheTtl::FiveMinutes);
        Ok(built)
    }

    /// Sets how long the provider keeps the prompt cached, or `None` to mark nothing for
    /// caching. Anthropic models start at five minutes, others at `None`.
    #[must_use]
    pub fn with_prompt_cache(mut self, ttl: Option<CacheTtl>) -> Self {
        self.prompt_cache = ttl;
        self
    }

    /// Sets how many tokens the model takes in, for a server that was started with a limit of
    /// its own. Unless this is set, it is what the client's configuration says of the model,
    /// which is nothing for one on this computer.
    ///
    /// An agent summarizes a long conversation before it reaches the limit. Without knowing it,
    /// that happens at 100,000 tokens, or once the server turns a request down. Ollama turns
    /// none down, and leaves out the oldest messages instead. Where the configuration also says
    /// how long the input may be, or that a longer one costs more, the conversation stays within
    /// that too ([`context_limits`](Llm::context_limits)).
    ///
    /// # Example
    ///
    /// ```
    /// use ddk_core::Llm;
    /// use ddk_model::LlmClientModel;
    ///
    /// # fn main() -> ddk_core::Result<()> {
    /// let model = LlmClientModel::openai_compatible("http://127.0.0.1:11434/v1", "qwen3:4b")?;
    /// assert_eq!(model.context_window(), None);
    /// assert_eq!(model.with_context_window(32_768).context_window(), Some(32_768));
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn with_context_window(mut self, tokens: u64) -> Self {
        self.context_window = Some(tokens);
        self
    }

    /// Sets how the model thinks: off, on, at a level such as `xhigh`, or within a number of
    /// tokens. The effort a request asks for wins over it, when the model has that effort. Unless
    /// this is set, the provider decides.
    ///
    /// # Errors
    ///
    /// Fails when the model does not offer `selection`. Which it offers differs by provider and
    /// by model.
    ///
    /// # Example
    ///
    /// ```
    /// use ddk_model::LlmClientModel;
    /// use ddk_model::client::reasoning::ReasoningSelection;
    ///
    /// # fn main() -> ddk_core::Result<()> {
    /// let model = LlmClientModel::openai_compatible("http://127.0.0.1:11434/v1", "qwen3:4b")?
    ///     .with_reasoning(ReasoningSelection::Disabled)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_reasoning(mut self, selection: ReasoningSelection) -> Result<Self> {
        let client = self.client.snapshot();
        for way in ways(&client, &self.route(&client)?) {
            reasoning::setting(way, &selection).map_err(AdkError::config)?;
        }
        self.reasoning = selection;
        Ok(self)
    }

    /// Sets when a failed call is sent again.
    #[must_use]
    pub fn with_retry(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    /// Sets the credential, deadline and other options every call is sent with.
    #[must_use]
    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.options = options;
        self
    }

    fn route(&self, client: &ClientSnapshot) -> Result<ResolvedRoute> {
        client.resolve_in(&self.model, self.profile.as_deref()).map_err(|error| {
            AdkError::new(
                ErrorComponent::Model,
                ErrorCategory::NotFound,
                "model.llm_client.unknown_model",
                format!("llm-client does not offer '{}': {error}", self.model),
            )
        })
    }

    /// Sends `chat`, on a task of its own: in a debug build llm-client takes about 1 MiB of stack
    /// for it, and the agent that waits leaves not much more of the 2 MiB of a tokio thread.
    fn open(&self, client: &ClientSnapshot, chat: &Arc<ChatRequest>) -> Opening {
        let (model, client, chat) = (self.clone(), client.clone(), Arc::clone(chat));
        let call = async move {
            match &model.profile {
                Some(profile) => client.chat().stream_in(profile, &chat, &model.options).await,
                None => client.chat().stream(&chat, &model.options).await,
            }
        };
        Opening(tokio::spawn(call.in_current_span()))
    }
}

type Opened = std::result::Result<ModelStream, LlmError>;

/// A call that has not been answered yet. Dropping it breaks the call off.
struct Opening(JoinHandle<Opened>);

impl Future for Opening {
    type Output = Opened;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Opened> {
        Pin::new(&mut self.0).poll(cx).map(|opened| {
            opened.unwrap_or_else(|stopped| match stopped.try_into_panic() {
                Ok(panic) => std::panic::resume_unwind(panic),
                Err(stopped) => Err(LlmError::Transport { message: stopped.to_string() }),
            })
        })
    }
}

impl Drop for Opening {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl std::fmt::Debug for LlmClientModel {
    /// Names the model only: the options can hold a credential.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LlmClientModel")
            .field("model", &self.model)
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

/// The connections a call on `route` may use, each with its name for the model: the model's own,
/// then those it falls back to.
fn ways<'a>(
    client: &'a ClientSnapshot,
    route: &'a ResolvedRoute,
) -> impl Iterator<Item = reasoning::Way<'a>> {
    let others = route.connection_chain.iter().map(|hop| (&hop.profile_name, &hop.request_model));
    std::iter::once((&route.profile_name, &route.request_model))
        .chain(others)
        .filter_map(|(name, model)| Some((client.profile(name)?, model.as_str())))
}

/// Whether the connection leads to Anthropic's own service.
fn is_anthropics_own(connection: &ProviderProfile) -> bool {
    connection.provider_id.as_str() == "anthropic"
        && connection.protocol == ProtocolFamily::AnthropicMessages
}

/// What the client's configuration says about the model `route` leads to.
fn listed<'a>(client: &'a ClientSnapshot, route: &ResolvedRoute) -> Option<&'a ModelProfile> {
    client.profile(&route.profile_name)?.models.iter().find(|model| {
        model.display_model == route.display_model && model.request_model == route.request_model
    })
}

fn answered(parts: Vec<Part>) -> LlmResponse {
    LlmResponse::new(Content { role: "model".to_owned(), parts })
}

#[async_trait]
impl Llm for LlmClientModel {
    fn name(&self) -> &str {
        &self.model
    }

    async fn generate_content(
        &self,
        mut request: LlmRequest,
        stream: bool,
    ) -> Result<LlmResponseStream> {
        // One configuration for the whole call, even when a new one is published meanwhile.
        let client = self.client.snapshot();
        let route = self.route(&client)?;
        let provider = route.provider_id.to_string();
        let origin = ProviderOrigin::new(&provider, &route.request_model);
        retain_replayable(&mut request.contents, &origin);
        let mut chat = request::chat_request(&self.model, &request)?;
        let ways = || ways(&client, &route);
        let config = request.config.unwrap_or_default();
        let is_summary = config.extensions.contains_key(COMPACTION_REQUEST_KEY);
        let thinks = |asked: &ReasoningSelection| match is_summary {
            true => reasoning::shared(ways(), &reasoning::for_summary(ways, asked)),
            false => reasoning::shared(ways(), asked),
        };
        chat.thinking = config
            .effort
            .and_then(|effort| thinks(&ReasoningSelection::Level(effort.to_string())))
            .or_else(|| thinks(&self.reasoning));
        if ways().all(reasoning::is_kept_away) {
            reasoning::ask_for_all(&mut chat);
        }
        if ways().any(reasoning::wants_signatures) {
            reasoning::leave_out_unsigned(&mut chat);
        }
        self.refused.leave_out(&mut chat);
        chat.prompt_cache.automatic = self.prompt_cache;
        let mut chat = Arc::new(chat);
        let model = self.clone();
        Ok(Box::pin(async_stream::try_stream! {
            let mut retries = 0;
            let (answer, events) = loop {
                // Whether the caller has part of this attempt's answer already.
                let mut shown = false;
                let error = match model.open(&client, &chat).await {
                    Err(error) => error,
                    Ok(mut events) => {
                        let mut answer = StreamAccumulator::new();
                        let mut call_ids = response::CallIds::default();
                        let broken = loop {
                            let mut event = match events.next().await {
                                None => break None,
                                Some(Err(error)) => break Some(error),
                                Some(Ok(event)) => event,
                            };
                            call_ids.fill_in(&mut event);
                            answer.observe(&event);
                            if stream && let Some(part) = response::delta(&event) {
                                shown = true;
                                let mut delta = answered(vec![part]);
                                delta.partial = true;
                                delta.turn_complete = false;
                                yield delta;
                            }
                        };
                        match broken.map_or_else(|| answer.finish().map_err(|e| e.source), Err) {
                            Ok(answer) => break (answer.response, events),
                            Err(error) => error,
                        }
                    }
                };
                if !shown && model.refused.learn(&error, Arc::make_mut(&mut chat)) {
                    tracing::warn!(
                        model.name = %model.model, %error,
                        "the provider does not take the model's earlier thinking back, because the \
                         instructions, the tools or the history before it changed; that thinking is \
                         left out from now on"
                    );
                    continue;
                }
                match model.retry.delay(&error, retries).filter(|_| !shown) {
                    Some(wait) => {
                        retries += 1;
                        tracing::warn!(
                            model.name = %model.model, retries, wait_ms = wait.as_millis(),
                            error.kind = ?error.kind(), "the model call failed; sending it again"
                        );
                        tokio::time::sleep(wait).await;
                    }
                    None => Err(error::convert(error, &provider))?,
                }
            };
            let blocks = &answer.message.content;
            let mut last = answered(response::parts(blocks));
            last.partial = false;
            last.turn_complete = true;
            last.finish_reason = Some(response::finish_reason(&answer.stop_reason));
            last.citation_metadata = response::citations(blocks);
            last.usage_metadata = answer.usage.usage.as_ref().map(|usage| {
                let estimate = client
                    .estimate_stream_cost(&route, &events, Submission::Interactive)
                    .ok()
                    .filter(|estimate| estimate.currency.eq_ignore_ascii_case("usd"));
                response::usage(usage, estimate.map(|estimate| estimate.total_cost))
            });
            last.model = Some(if answer.model.is_empty() {
                route.request_model.clone()
            } else {
                answer.model.clone()
            });
            last.provider = Some(provider);
            // The deltas already hold this answer's text, so it replaces them.
            let mut metadata = json!({
                "content_complete": true,
                "connection": events.executed_profile(),
            });
            if let Some(id) = &answer.response_id {
                metadata["response_id"] = json!(id);
            }
            last.provider_metadata = Some(metadata);
            origin.record(&mut last.provider_metadata);
            yield last;
        }))
    }

    fn context_window(&self) -> Option<u64> {
        if self.context_window.is_some() {
            return self.context_window;
        }
        let client = self.client.snapshot();
        listed(&client, &self.route(&client).ok()?)?.metadata.context_window_tokens
    }

    fn context_limits(&self) -> ContextLimits {
        let client = self.client.snapshot();
        let limits = self.route(&client).ok().and_then(|route| limits::of(self, &client, &route));
        limits.unwrap_or_else(|| ContextLimits::of_window(self.context_window()))
    }

    fn data_locality(&self) -> DataLocality {
        let client = self.client.snapshot();
        let Ok(route) = self.route(&client) else { return DataLocality::Remote };
        let mut places = ways(&client, &route).map(|(one, _)| DataLocality::of_url(&one.base_url));
        // The model's own connection is always among them.
        if places.all(|place| place == DataLocality::Loopback) {
            DataLocality::Loopback
        } else {
            DataLocality::Remote
        }
    }

    fn data_destinations(&self) -> Vec<DataDestination> {
        let client = self.client.snapshot();
        let Ok(route) = self.route(&client) else { return Vec::new() };
        ways(&client, &route)
            .map(|(one, _)| DataDestination::of_url(one.provider_id.as_str(), &one.base_url))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[should_panic(expected = "a bug of the client")]
    async fn a_call_that_breaks_down_does_so_for_its_caller() {
        let opening = Opening(tokio::spawn(async { panic!("a bug of the client") }));
        drop(opening.await);
    }
}

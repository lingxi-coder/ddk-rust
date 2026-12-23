//! Web search by the model's provider, asked for the way LingXi's `WebSearch` tool does.
use ddk_core::{MeteredUsage, Result, UsageCall, UsageUnit, UsageVector, meter_usage};
use lingxi_llm_client::ResolvedRoute;
use lingxi_llm_client::client::ClientSnapshot;
use lingxi_llm_client::hosted_search::{
    SearchProgress, SearchResultEntry, append_citations, parse_response_content, search_started,
    supports_model_with_config,
};
use lingxi_llm_client::protocol::{
    ChatRequest, ChatResponse, ContentBlock, ConversationMessage, JsonPayload, LlmError,
    MessageRole, NativeExtension, ProviderProfile, Submission, SystemBlock, WebSearchConfig,
};
use lingxi_llm_client::providers::DeepSeekClient;
use lingxi_llm_client::providers::deepseek::web::{self as deepseek, DeepSeekSearchRequest};
use lingxi_llm_client::providers::openai::codex_search::{self as codex, CodexSearchRequest};
use serde_json::json;

use super::replay::block_text;
use super::request::{payload, text_block};
use super::{LlmClientModel, error};

/// What a provider's web search found. See [`LlmClientModel::search_web`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct WebSearchResults {
    /// The provider's texts and the pages it found, in its order.
    pub entries: Vec<SearchResultEntry>,
    /// How many searches the provider ran.
    pub searches: u64,
    /// The tokens the provider read.
    pub input_tokens: u64,
    /// The tokens the provider wrote, without its thinking.
    pub output_tokens: u64,
}

impl LlmClientModel {
    /// Whether the model's provider can search the web within the limits of `search`.
    #[must_use]
    pub fn searches_web(&self, search: &WebSearchConfig) -> bool {
        let client = self.client.snapshot();
        let Ok(route) = self.route(&client) else { return false };
        let Some(profile) = client.profile(&route.profile_name) else { return false };
        if deepseek::supports(profile) {
            return search.max_uses.is_none() && deepseek_request("web", search).is_ok();
        }
        supports_model_with_config(profile, &route.request_model, &limited(profile, search))
    }

    /// Has the model's provider search the web for `query`, in a call of its own. A search made
    /// inside a tool counts against the run the tool belongs to.
    ///
    /// DeepSeek searches without a model. With the other providers the model decides what to
    /// look up, and its texts come with the pages.
    ///
    /// # Errors
    ///
    /// Fails when the provider cannot search within the limits of `search`, which
    /// [`searches_web`](Self::searches_web) tells before, and when the call fails.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use ddk_model::LlmClientModel;
    /// use ddk_model::client::protocol::WebSearchConfig;
    ///
    /// # async fn demo(model: LlmClientModel) -> ddk_core::Result<()> {
    /// let found = model.search_web("Rust 1.95 release notes", &WebSearchConfig::default()).await?;
    /// println!("{} searches, {} results", found.searches, found.entries.len());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn search_web(
        &self,
        query: &str,
        search: &WebSearchConfig,
    ) -> Result<WebSearchResults> {
        let client = self.client.snapshot();
        let route = self.route(&client)?;
        let provider = route.provider_id.to_string();
        let profile = client.profile(&route.profile_name);
        let call = UsageCall::new(&provider, &route.request_model);
        meter_usage(call, async {
            let mut retries = 0;
            loop {
                let answer = match profile {
                    Some(profile) if deepseek::supports(profile) => {
                        self.search_deepseek(&client, &route, query, search).await
                    }
                    Some(profile) => {
                        self.search_hosted(&client, &route, profile, query, search).await
                    }
                    None => Err(LlmError::ModelUnavailable {
                        message: format!("no connection is called '{}'", route.profile_name),
                    }),
                };
                let failed = match answer {
                    Ok(found) => return Ok(found),
                    Err(failed) => failed,
                };
                let Some(wait) = self.retry.delay(&failed, retries) else {
                    return Err(error::convert(failed, &provider));
                };
                retries += 1;
                tokio::time::sleep(wait).await;
            }
        })
        .await
    }

    async fn search_hosted(
        &self,
        client: &ClientSnapshot,
        route: &ResolvedRoute,
        profile: &ProviderProfile,
        query: &str,
        search: &WebSearchConfig,
    ) -> std::result::Result<(WebSearchResults, MeteredUsage), LlmError> {
        let mut chat = ChatRequest::new(&self.model);
        chat.system =
            vec![SystemBlock::new("You are an assistant for performing a web search tool use")];
        chat.max_tokens = Some(4096);
        // Codex takes the query itself, not a message about it.
        let codex = codex::supports(profile);
        if codex {
            chat.native_options.push(NativeExtension::from_typed(CodexSearchRequest {
                id: uuid::Uuid::new_v4().to_string(),
                query: JsonPayload::string(query),
            })?);
        } else {
            chat.messages.push(ConversationMessage {
                role: MessageRole::User,
                content: vec![text_block(format!("Perform a web search for the query: {query}"))],
                native_options: Vec::new(),
            });
        }
        let search = limited(profile, search);
        let chats = client.chat();
        let answer = match &self.profile {
            Some(profile) => chats.web_search_in(profile, &chat, search, &self.options).await,
            None => chats.web_search(&chat, search, &self.options).await,
        }?;
        let mut found = read(&answer);
        if codex {
            found.searches = 1;
        }
        // Its chat endpoint can answer from memory when it does not search.
        if route.provider_id.as_str() == "deepseek"
            && !found.entries.iter().any(|entry| matches!(entry, SearchResultEntry::Hit(_)))
        {
            return Err(LlmError::InvalidRequest {
                message: "DeepSeek returned no structured web_search_tool_result; native search \
                          did not complete"
                    .into(),
            });
        }
        let units = UsageVector::new().with(UsageUnit::InputTokens, found.input_tokens).with(
            UsageUnit::OutputTokens,
            answer.usage.usage.as_ref().map_or(0, |u| u.output_tokens),
        );
        let usage = MeteredUsage::new(units);
        let price = client
            .estimate_actual_cost(route, &answer, Submission::Interactive)
            .ok()
            .filter(|price| price.currency.eq_ignore_ascii_case("usd"));
        Ok((
            found,
            match price {
                Some(price) => usage.with_cost_micro_usd(micro_usd(price.total_cost)),
                None => usage,
            },
        ))
    }

    async fn search_deepseek(
        &self,
        client: &ClientSnapshot,
        route: &ResolvedRoute,
        query: &str,
        search: &WebSearchConfig,
    ) -> std::result::Result<(WebSearchResults, MeteredUsage), LlmError> {
        let request = deepseek_request(query, search)?;
        let service = client
            .provider::<DeepSeekClient>(&route.profile_name)
            .map_err(|error| LlmError::InvalidRequest { message: error.to_string() })?;
        let answer = service.web().search(&request, &self.options).await?;
        let usage = MeteredUsage::new(UsageVector::new().with(UsageUnit::Requests, 1))
            .with_cost_micro_usd(micro_usd(answer.cost_usd()));
        let searches = answer.billable_requests();
        let hits: Vec<_> =
            answer.results.into_iter().filter(|hit| is_within(&hit.url, search)).collect();
        let entries = if hits.is_empty() {
            Vec::new()
        } else {
            let hits = json!({"tool_use_id": "deepseek-search", "content": hits});
            vec![SearchResultEntry::Hit(payload(&hits))]
        };
        Ok((WebSearchResults { entries, searches, input_tokens: 0, output_tokens: 0 }, usage))
    }
}

/// `search` with the number of searches that LingXi allows Anthropic, which takes a limit.
fn limited(profile: &ProviderProfile, search: &WebSearchConfig) -> WebSearchConfig {
    let anthropic = profile.extra.get("web_search").and_then(|kind| kind.as_str());
    let own = (anthropic == Some("anthropic")).then_some(8);
    WebSearchConfig { max_uses: search.max_uses.or(own), ..search.clone() }
}

fn micro_usd(usd: f64) -> u64 {
    (usd * 1e6).ceil() as u64
}

fn read(answer: &ChatResponse) -> WebSearchResults {
    let blocks: Vec<_> = answer.message.content.iter().filter_map(source).collect();
    let mut entries = parse_response_content(&blocks);
    let mut searches = blocks.iter().filter(|block| search_started(block)).count() as u64;
    if let Some(found) = &answer.web_search {
        let calls = found.metadata.array_len("/web_search_calls").unwrap_or_default();
        searches = searches.max(calls as u64) + SearchProgress::default().observe(found);
        append_citations(&mut entries, Some(&payload(&json!([found]))));
    }
    let usage = answer.usage.usage.unwrap_or_default();
    let counted = usage.server_tool_usage.as_ref().and_then(|tools| tools.web_search_requests);
    WebSearchResults {
        entries,
        searches: counted.unwrap_or(searches),
        input_tokens: usage.input_tokens + usage.cache_read_tokens + usage.cache_write_tokens,
        output_tokens: usage.output_tokens.saturating_sub(usage.reasoning_tokens),
    }
}

/// `block` as the provider sent it.
fn source(block: &ContentBlock) -> Option<JsonPayload> {
    match block {
        ContentBlock::ProviderContent { value, .. } => Some(value.clone()),
        _ => block_text(block).map(|text| payload(&json!({"type": "text", "text": text}))),
    }
}

fn deepseek_request(
    query: &str,
    search: &WebSearchConfig,
) -> std::result::Result<DeepSeekSearchRequest, LlmError> {
    DeepSeekSearchRequest::new(query)
        .with_domains(&domains(&search.allowed_domains), &domains(&search.blocked_domains))
}

fn domains(listed: &[JsonPayload]) -> Vec<String> {
    listed.iter().filter_map(|name| name.string_at("")).map(|name| domain(&name)).collect()
}

fn domain(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// Whether the page at `url` belongs to what `search` asks for: DeepSeek takes the domains as
/// part of the query and may return others.
fn is_within(url: &str, search: &WebSearchConfig) -> bool {
    let Ok(url) = url::Url::parse(url) else { return false };
    let Some(host) = url.host_str().map(domain) else { return false };
    let is_in = |name: &String| host == *name || host.ends_with(&format!(".{name}"));
    let (allowed, blocked) = (domains(&search.allowed_domains), domains(&search.blocked_domains));
    matches!(url.scheme(), "http" | "https")
        && (allowed.is_empty() || allowed.iter().any(is_in))
        && !blocked.iter().any(is_in)
}

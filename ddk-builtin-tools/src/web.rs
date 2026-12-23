//! Web search, and the small model that reads web pages.

use std::sync::Arc;

use async_trait::async_trait;
use ddk_core::{
    Content, ErrorCategory, GenerateContentConfig, Llm, LlmRequest, Part, Result, generate_metered,
};
use ddk_model::LlmClientModel;
use ddk_model::client::protocol::WebSearchConfig;
use futures::StreamExt;
use lingxi_core::types::{ContentBlock, ConversationMessage};
use serde_json::json;
use sidequery::{SideQueryClient, SideQueryError, SideQueryRequest, SideQueryResponse};
use tool_api::hosted_search::{JsonPayload, SearchResultEntry};
use tool_api::{HostedSearchError, HostedSearchOutput, HostedSearchRequest, HostedWebSearchClient};

use crate::json::text;

/// Searches the web for the `WebSearch` tool.
///
/// [`LlmClientModel`] does it with the search of its provider. Implement it for another service:
///
/// ```
/// use async_trait::async_trait;
/// use ddk_builtin_tools::{WebPage, WebSearch, WebSearchAnswer, WebSearchFinding, WebSearchQuery};
///
/// struct Handbook;
///
/// #[async_trait]
/// impl WebSearch for Handbook {
///     async fn search(&self, query: &WebSearchQuery) -> ddk_core::Result<WebSearchAnswer> {
///         let page = WebPage::new("Handbook", format!("https://example.com/?q={}", query.text));
///         Ok(WebSearchAnswer::new([WebSearchFinding::Pages(vec![page])]))
///     }
/// }
/// ```
#[async_trait]
pub trait WebSearch: Send + Sync {
    /// Whether the service can keep to the domains of `query`. When not, the model is told so
    /// and nothing is searched.
    fn supports(&self, _query: &WebSearchQuery) -> bool {
        true
    }

    /// Searches the web.
    async fn search(&self, query: &WebSearchQuery) -> Result<WebSearchAnswer>;
}

/// What the model wants to find.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct WebSearchQuery {
    /// The words to search for.
    pub text: String,
    /// When there are any, only pages of these domains count.
    pub allowed_domains: Vec<String>,
    /// Pages of these domains do not count. There are none when `allowed_domains` has any.
    pub blocked_domains: Vec<String>,
}

impl WebSearchQuery {
    /// A search for `text` in the whole web.
    pub fn new(text: impl Into<String>) -> Self {
        Self { text: text.into(), allowed_domains: Vec::new(), blocked_domains: Vec::new() }
    }
}

/// What a search found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct WebSearchAnswer {
    /// In the order the model reads it.
    pub findings: Vec<WebSearchFinding>,
    /// How many searches it took.
    pub searches: u64,
}

impl WebSearchAnswer {
    /// What one search found.
    pub fn new(findings: impl IntoIterator<Item = WebSearchFinding>) -> Self {
        Self { findings: findings.into_iter().collect(), searches: 1 }
    }
}

/// A part of what a search found.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WebSearchFinding {
    /// What is known about the pages, such as an excerpt or a summary.
    Text(String),
    /// Pages.
    Pages(Vec<WebPage>),
}

/// A page a search found.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct WebPage {
    /// The title of the page.
    pub title: String,
    /// The address of the page.
    pub url: String,
}

impl WebPage {
    /// The page `title` at `url`.
    pub fn new(title: impl Into<String>, url: impl Into<String>) -> Self {
        Self { title: title.into(), url: url.into() }
    }
}

#[async_trait]
impl WebSearch for LlmClientModel {
    fn supports(&self, query: &WebSearchQuery) -> bool {
        self.searches_web(&limits(query))
    }

    async fn search(&self, query: &WebSearchQuery) -> Result<WebSearchAnswer> {
        let found = self.search_web(&query.text, &limits(query)).await?;
        let findings = found.entries.iter().map(|entry| match entry {
            SearchResultEntry::Text(text) => {
                WebSearchFinding::Text(text.string_at("").unwrap_or_default())
            }
            SearchResultEntry::Hit(hit) => {
                let count = hit.array_len("/content").unwrap_or_default();
                let text = |at, name| hit.string_at(&format!("/content/{at}/{name}"));
                WebSearchFinding::Pages(
                    (0..count)
                        .filter_map(|at| {
                            Some(WebPage::new(
                                text(at, "title").unwrap_or_default(),
                                text(at, "url")?,
                            ))
                        })
                        .collect(),
                )
            }
        });
        Ok(WebSearchAnswer { findings: findings.collect(), searches: found.searches })
    }
}

fn limits(query: &WebSearchQuery) -> WebSearchConfig {
    let domains = |names: &[String]| names.iter().map(|name| JsonPayload::string(name)).collect();
    WebSearchConfig {
        allowed_domains: domains(&query.allowed_domains),
        blocked_domains: domains(&query.blocked_domains),
        max_uses: None,
    }
}

/// A search service as LingXi's tool calls it.
pub(crate) struct WebSearchService(pub(crate) Arc<dyn WebSearch>);

#[async_trait]
impl HostedWebSearchClient for WebSearchService {
    fn supports(&self, _model: &str, _profile: Option<&str>) -> bool {
        true
    }

    fn supports_request(&self, request: &HostedSearchRequest) -> bool {
        self.0.supports(&query(request))
    }

    async fn search(
        &self,
        request: HostedSearchRequest,
        progress: tokio::sync::mpsc::UnboundedSender<()>,
    ) -> std::result::Result<HostedSearchOutput, HostedSearchError> {
        let answer = self.0.search(&query(&request)).await.map_err(|error| HostedSearchError {
            timeout: error.category == ErrorCategory::Timeout,
            http_status: error.details.upstream_status_code,
            message: error.message.into(),
        })?;
        // Nobody listens once the call was cancelled.
        let _ = progress.send(());
        let results = answer.findings.into_iter().map(|finding| match finding {
            WebSearchFinding::Text(text) => SearchResultEntry::Text(JsonPayload::string(&text)),
            WebSearchFinding::Pages(pages) => {
                let pages: Vec<_> = pages
                    .iter()
                    .map(|page| json!({"title": page.title, "url": page.url}))
                    .collect();
                let hit = json!({"tool_use_id": "search", "content": pages});
                SearchResultEntry::Hit(
                    JsonPayload::from_generated_value(&hit).expect("a JSON value serializes"),
                )
            }
        });
        Ok(HostedSearchOutput {
            results: results.collect(),
            searches: answer.searches,
            input_tokens: 0,
            output_tokens: 0,
        })
    }
}

fn query(request: &HostedSearchRequest) -> WebSearchQuery {
    WebSearchQuery {
        text: text(&request.query),
        allowed_domains: request.allowed_domains.iter().map(text).collect(),
        blocked_domains: request.blocked_domains.iter().map(text).collect(),
    }
}

/// The model that reads a page for `WebFetch`.
pub(crate) struct SmallModel(pub(crate) Arc<dyn Llm>);

#[async_trait]
impl SideQueryClient for SmallModel {
    async fn query(
        &self,
        request: SideQueryRequest,
    ) -> std::result::Result<SideQueryResponse, SideQueryError> {
        let contents = request.messages.into_iter().filter_map(|message| match message {
            ConversationMessage::User { content, .. } => {
                let texts = content.into_iter().filter_map(|block| match block {
                    ContentBlock::Text { text, .. } | ContentBlock::TextJsUtf16 { text, .. } => {
                        Some(Part::Text { text })
                    }
                    _ => None,
                });
                Some(Content { role: "user".into(), parts: texts.collect() })
            }
            _ => None,
        });
        let limit = request.max_tokens.and_then(|tokens| i32::try_from(tokens).ok());
        let config = GenerateContentConfig { max_output_tokens: limit, ..Default::default() };
        let mut ask = LlmRequest::new(self.0.name(), contents.collect());
        ask.config = Some(config);
        let text = self.answer(ask).await.map_err(|error| {
            // The tool then hands the page over as it is, and says nothing of this.
            tracing::warn!(model = self.0.name(), %error, "the page could not be summarized");
            SideQueryError::InvalidResponse(error.to_string())
        })?;
        Ok(SideQueryResponse {
            text: Some(text.into()),
            structured: None,
            tool_calls: Vec::new(),
            // DDK counts it where it calls the model.
            usage: cost::Usage::default(),
            stop_reason: None,
            retry_count: 0,
        })
    }
}

impl SmallModel {
    async fn answer(&self, request: LlmRequest) -> Result<String> {
        let mut answers = generate_metered(self.0.as_ref(), request, false).await?;
        let mut text = String::new();
        while let Some(answer) = answers.next().await {
            let answer = answer?;
            if let Some(error) = answer.error_message {
                return Err(ddk_core::AdkError::model(error));
            }
            for part in answer.content.into_iter().flat_map(|content| content.parts) {
                if let Part::Text { text: more } = part {
                    text.push_str(&more);
                }
            }
        }
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::result::Result;
    use std::sync::Mutex;

    use ddk_agent::LlmAgentBuilder;
    use ddk_core::{AdkError, Agent, RunConfig, SessionId, UserId};
    use ddk_model::client::protocol::{LlmError, ProviderProfile, Region};
    use ddk_model::client::{LlmClientBuilder, StreamResponse, Transport};
    use ddk_model::{ScriptedLlm, ScriptedResponse};
    use ddk_runner::Runner;
    use ddk_session::{CreateRequest, InMemorySessionService, SessionService};
    use lingxi_core::host::HttpError;
    use lingxi_core::host::http::{HttpTransport, ResolvedAddressOverride, SseStream};
    use lingxi_core::types::{HttpRequest, HttpResponse};
    use serde_json::Value;

    use super::*;
    use crate::{BuiltinTools, BuiltinToolsBuilder};

    /// A web in which each address has a page about itself.
    #[derive(Default)]
    struct Pages(Mutex<Vec<String>>);

    #[async_trait]
    impl HttpTransport for Pages {
        async fn request(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
            self.0.lock().unwrap().push(request.url.clone());
            let body = format!("<h1>Welcome</h1><p>This is {}</p>", request.url);
            Ok(HttpResponse {
                status: 200,
                headers: vec![("content-type".into(), "text/html".into())],
                body_bytes: body.clone().into_bytes(),
                body,
            })
        }

        async fn request_no_follow_with_resolved_addrs(
            &self,
            request: HttpRequest,
            _resolved: Option<ResolvedAddressOverride>,
        ) -> Result<HttpResponse, HttpError> {
            self.request(request).await
        }

        async fn stream_sse(&self, _request: HttpRequest) -> Result<SseStream, HttpError> {
            unreachable!("a page is no stream of events")
        }
    }

    /// Has an agent fetch `page`, and returns what it reads and which addresses were opened. A page
    /// that was read once is kept for the whole process.
    async fn fetched(
        page: &str,
        set: impl Fn(BuiltinToolsBuilder) -> BuiltinToolsBuilder,
    ) -> (String, String) {
        let dir = tempfile::tempdir().unwrap();
        let pages = Arc::new(Pages::default());
        let builder = BuiltinTools::builder(dir.path()).allow("WebFetch(domain:93.184.215.14)");
        let mut engine = set(builder).engine().unwrap();
        engine.http = pages.clone();
        let url = format!("http://93.184.215.14/{page}");
        let args = json!({"url": url, "prompt": "What is this?"});
        let script = [ScriptedResponse::function_call("WebFetch", args)];
        let script = script.into_iter().chain([ScriptedResponse::text("done")]);
        let model = Arc::new(ScriptedLlm::new("scripted", script.collect::<Vec<_>>()));
        let agent = LlmAgentBuilder::new("reader")
            .model(model.clone())
            .toolset(Arc::new(BuiltinTools::new(engine).unwrap()))
            .build()
            .unwrap();
        run(Arc::new(agent)).await;
        let asked = model.last_request().unwrap();
        let answer = asked.contents.iter().flat_map(|content| &content.parts).find_map(|part| {
            let Part::FunctionResponse { function_response, .. } = part else { return None };
            function_response.response.as_str().map(str::to_owned)
        });
        let opened = pages.0.lock().unwrap().join(" ");
        (answer.unwrap(), opened)
    }

    async fn run(agent: Arc<dyn Agent>) {
        let sessions = InMemorySessionService::new();
        let session = CreateRequest {
            app_name: "app".into(),
            user_id: "ana".into(),
            session_id: Some("s1".into()),
            state: Default::default(),
        };
        sessions.create(session).await.unwrap();
        let runner = Runner::builder().app_name("app").agent(agent);
        let runner = runner.session_service(Arc::new(sessions)).build().unwrap();
        let (user, session) = (UserId::new("ana").unwrap(), SessionId::new("s1").unwrap());
        let go = Content::new("user").with_text("go");
        let events = runner.run_with_config(user, session, go, Some(RunConfig::default())).await;
        let events: Vec<_> = events.unwrap().collect().await;
        assert!(events.iter().all(Result::is_ok), "{events:?}");
    }

    #[tokio::test]
    async fn a_page_is_read_by_the_small_model() {
        let (page, opened) = fetched("a", |tools| tools).await;
        assert!(page.contains("Welcome") && page.contains("This is https://93.184.215.14/a"));
        assert_eq!(opened, "https://93.184.215.14/a");

        let small = Arc::new(ScriptedLlm::new("small", vec![ScriptedResponse::text("A page.")]));
        let (answer, _) = fetched("a", |tools| tools.small_model(small.clone())).await;
        assert!(answer.contains("A page.") && !answer.contains("Welcome"), "{answer}");
        let asked = small.last_request().unwrap();
        let question = asked.contents[0].parts[0].text().unwrap();
        assert!(question.contains("Welcome") && question.contains("What is this?"), "{question}");
        assert_eq!(asked.config.unwrap().max_output_tokens, Some(8000));

        // The agent then reads the page itself.
        let down = ScriptedResponse::error(AdkError::model("down"));
        let down = Arc::new(ScriptedLlm::new("small", vec![down]));
        let (page, _) = fetched("a", |tools| tools.small_model(down.clone())).await;
        assert!(page.contains("Welcome"), "{page}");
    }

    #[tokio::test]
    async fn anthropic_is_asked_about_a_site_only_when_the_application_wants_it() {
        let (_, opened) = fetched("b", BuiltinToolsBuilder::check_domains).await;
        let asked = "https://api.anthropic.com/api/web/domain_info?domain=93.184.215.14";
        assert!(opened.starts_with(asked), "{opened}");
    }

    /// A provider that answers each request with the next reply.
    struct Provider(Mutex<VecDeque<Value>>);

    #[async_trait]
    impl Transport for Provider {
        async fn send(
            &self,
            _request: ddk_model::client::HttpRequest,
        ) -> Result<StreamResponse, LlmError> {
            let reply = self.0.lock().unwrap().pop_front().unwrap().to_string();
            Ok(StreamResponse {
                status: 200,
                headers: vec![("content-type".into(), "application/json".into())],
                body: futures::stream::iter([Ok(reply.into())]).boxed(),
            })
        }
    }

    #[tokio::test]
    async fn a_model_searches_with_its_provider() {
        let found = json!({"id": "msg_1", "type": "message", "role": "assistant", "model": "m",
            "content": [
                {"type": "server_tool_use", "id": "s1", "name": "web_search",
                    "input": {"query": "rust"}},
                {"type": "web_search_tool_result", "tool_use_id": "s1", "content": [
                    {"type": "web_search_result", "title": "Rust", "url": "https://rust-lang.org/",
                        "encrypted_content": "x"}]},
                {"type": "text", "text": "Found it."}],
            "stop_reason": "end_turn", "stop_sequence": null,
            "usage": {"input_tokens": 20, "output_tokens": 7,
                "server_tool_use": {"web_search_requests": 1}}});
        let profile = |search: Value| -> ProviderProfile {
            serde_json::from_value(json!({
                "provider_id": "anthropic", "profile_name": "anthropic",
                "protocol": "anthropic_messages", "base_url": "https://api.anthropic.com",
                "auth": "none", "extra": {"web_search": search},
                "models": [{"display_model": "m", "request_model": "m", "billing_model": "m"}]
            }))
            .unwrap()
        };
        let model = |search| {
            let provider = Arc::new(Provider(Mutex::new([found.clone()].into())));
            let client = LlmClientBuilder::with_transport(provider, &[profile(search)])
                .with_region(Region::International);
            LlmClientModel::new(client.build().unwrap(), "m").unwrap()
        };
        let answer = model(json!("anthropic")).search(&WebSearchQuery::new("rust")).await.unwrap();
        let page = WebPage::new("Rust", "https://rust-lang.org/");
        assert_eq!(
            answer.findings,
            [WebSearchFinding::Pages(vec![page]), WebSearchFinding::Text("Found it.".into())]
        );
        assert_eq!(answer.searches, 1);

        let without = Arc::new(model(Value::Null));
        let error = BuiltinTools::builder(".").web_search(without).build().err().unwrap();
        assert!(error.message.contains("cannot search the web"), "{error}");
    }
}

use crate::HttpActionPolicy;
use axum::http::HeaderValue;
use data_graph::{
    GraphError, Node, NodeContext, NodeKind, NodeOutput, Result,
    action::{ActionNodeExecutor, http::HttpAuthorization},
    actions::*,
    governed::GovernedError,
};
use ddk_auth::AuthNode;
use ddk_core::{ActingContext, CredentialBroker, Url};
use serde_json::{Value, json};
use std::sync::Arc;

struct Binding {
    broker: Arc<dyn CredentialBroker>,
    acting: ActingContext,
    resource: Url,
    scopes: Vec<String>,
}

#[async_trait::async_trait]
impl HttpAuthorization for Binding {
    async fn authorization(&self, url: &Url) -> Option<HeaderValue> {
        let token = self.broker.token_for(&self.acting, &self.resource, &self.scopes).await.ok()?;
        if token.agent != self.acting.agent.id
            || token.audience != self.resource
            || !self.scopes.iter().all(|s| token.scopes.contains(s))
            || !token.covers(url)
        {
            return None;
        }
        let secret = token.authorize_for(url).ok()?.expose();
        if secret.is_empty() {
            return None;
        }
        HeaderValue::from_str(&format!("Bearer {secret}")).ok()
    }
}

/// Outbound HTTP action. Use `new` for the full Data Graph HTTP configuration.
pub struct HttpNode {
    executor: ActionNodeExecutor,
    guard: Option<AuthNode>,
    binding: Option<Arc<Binding>>,
    policy: HttpActionPolicy,
}

impl HttpNode {
    pub fn new(config: HttpNodeConfig) -> Self {
        Self {
            executor: ActionNodeExecutor::new(ActionNodeConfig::Http(config)),
            guard: None,
            binding: None,
            policy: HttpActionPolicy::default(),
        }
        .refresh_policy()
    }

    /// JSON GET with a 30 second timeout and 2xx status validation.
    pub fn get(name: &str, url: &str, output: &str) -> Self {
        Self::new(Self::config(name, HttpMethod::Get, url, output))
    }

    /// Start with JSON response handling and override request fields as needed.
    pub fn config(name: &str, method: HttpMethod, url: &str, output: &str) -> HttpNodeConfig {
        HttpNodeConfig {
            standard: StandardProperties {
                id: name.into(),
                name: name.into(),
                description: None,
                position: None,
                error_handling: ErrorHandling {
                    mode: ErrorMode::Stop,
                    retry_count: None,
                    retry_delay: None,
                    fallback_value: None,
                },
                tracing: Tracing { enabled: false, log_level: LogLevel::None },
                callbacks: Callbacks::default(),
                execution: ExecutionControl { timeout: 30_000, condition: None },
                mapping: InputOutputMapping { input_mapping: None, output_key: output.into() },
            },
            method,
            url: url.into(),
            headers: Default::default(),
            auth: HttpAuth::None,
            body: HttpBody::None,
            response: HttpResponse {
                response_type: "json".into(),
                status_validation: Some("200-299".into()),
            },
            rate_limit: None,
        }
    }

    pub fn with_policy(mut self, policy: HttpActionPolicy) -> Self {
        self.policy = policy;
        self.refresh_policy()
    }

    pub fn with_auth(mut self, guard: AuthNode) -> Self {
        self.guard = Some(guard);
        self
    }

    /// Bind the host's agent and resource. Never accept an audience from graph state.
    pub fn with_broker(
        mut self,
        broker: Arc<dyn CredentialBroker>,
        acting: ActingContext,
        resource: Url,
        scopes: Vec<String>,
    ) -> Self {
        self.binding = Some(Arc::new(Binding { broker, acting, resource, scopes }));
        self.refresh_policy()
    }

    fn refresh_policy(mut self) -> Self {
        let mut policy = self.policy.clone();
        if let Some(binding) = &self.binding {
            policy = policy.with_authorization(binding.clone());
        } else if let ActionNodeConfig::Http(config) = self.executor.config()
            && (!matches!(config.auth, HttpAuth::None) || !config.headers.is_empty())
        {
            // Custom API-key headers may otherwise be forwarded to a different resource.
            policy = policy.max_redirects(0);
        }
        self.executor = self.executor.with_http_policy(policy);
        self
    }

    async fn run(&self, ctx: &NodeContext, args: Option<Value>) -> Result<NodeOutput> {
        let elapsed =
            std::time::Duration::from_millis(self.executor.config().standard().execution.timeout);
        let token = ctx.config.cancellation_token.clone().unwrap_or_default();
        tokio::select! {
            biased;
            _ = token.cancelled() => Err(GraphError::Cancelled),
            result = tokio::time::timeout(elapsed, self.dispatch(ctx, args)) => {
                result.unwrap_or_else(|_| Err(GraphError::NodeTimedOut {node:self.name().into(),elapsed}))
            },
        }
    }

    async fn dispatch(&self, ctx: &NodeContext, args: Option<Value>) -> Result<NodeOutput> {
        if !self.will_act(ctx)? {
            return Ok(NodeOutput::new());
        }
        if let Some(guard) = &self.guard {
            let subject = guard.authorize(&ctx.config).await?;
            if let Some(binding) = &self.binding
                && let Some(principal) = &binding.acting.on_behalf_of
                && principal.id != subject
            {
                return Err(GovernedError::Refused {
                    node: self.name().into(),
                    reason: "broker subject mismatch".into(),
                }
                .into());
            }
        }
        if let Some(mut args) = args {
            if self.guard.is_some() || self.binding.is_some() {
                if self.call_args(ctx).as_ref() != Some(&args) {
                    return Err(GovernedError::EditUnsupported { node: self.name().into() }.into());
                }
                args = args["request"].take();
            }
            self.executor.run_call(ctx, args).await
        } else {
            self.executor.execute(ctx).await
        }
    }
}

#[async_trait::async_trait]
impl Node for HttpNode {
    fn name(&self) -> &str {
        self.executor.name()
    }
    fn kind(&self) -> NodeKind {
        NodeKind::HttpCall
    }
    fn is_stateful(&self) -> bool {
        true
    }
    fn validate(&self) -> Result<()> {
        if let Some(b) = &self.binding {
            let ActionNodeConfig::Http(config) = self.executor.config() else { unreachable!() };
            if !matches!(config.auth, HttpAuth::None)
                || b.resource.query().is_some()
                || b.resource.fragment().is_some()
                || b.resource.password().is_some()
                || !b.resource.username().is_empty()
                || !matches!(b.resource.scheme(), "http" | "https")
            {
                return Err(GraphError::InvalidGraph(
                    "broker requires a clean HTTP resource and no inline auth".into(),
                ));
            }
        }
        self.executor.validate()
    }
    fn will_act(&self, ctx: &NodeContext) -> Result<bool> {
        self.validate()?;
        self.executor.will_act(ctx)
    }
    fn call_args(&self, ctx: &NodeContext) -> Option<Value> {
        let request = self.executor.call_args(ctx)?;
        if self.guard.is_none() && self.binding.is_none() {
            return Some(request);
        }
        let auth = self.guard.as_ref().map(|g| g.decision_args(&ctx.config));
        let binding = self.binding.as_ref().map(|b| {
            json!({
                "agent": b.acting.agent.id,
                "subject": b.acting.on_behalf_of,
                "resource": b.resource,
                "scopes": b.scopes,
            })
        });
        Some(json!({"request":request,"auth":auth,"binding":binding}))
    }
    async fn execute(&self, ctx: &NodeContext) -> Result<NodeOutput> {
        self.run(ctx, None).await
    }
    async fn run_call(&self, ctx: &NodeContext, args: Value) -> Result<NodeOutput> {
        self.run(ctx, Some(args)).await
    }
}

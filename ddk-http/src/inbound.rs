use crate::{RequestContextError, RequestContextExtractor};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::Request,
    http::StatusCode,
    routing::{MethodFilter, on},
};
use data_graph::{
    DataGraph, ExecutionConfig, GraphError, Node, NodeContext, NodeKind, NodeOutput, State,
};
use ddk_auth::{AuthNode, with_identity};
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Clone into the graph at START, then mount its router in the host.
/// Only the JSON body enters the input channel. Only the reply channel is returned.
#[derive(Clone)]
pub struct HttpTriggerNode {
    name: String,
    route_id: String,
    input: String,
    reply: String,
    auth: Option<(Arc<dyn RequestContextExtractor>, AuthNode)>,
    timeout: Duration,
    limit: usize,
}

impl HttpTriggerNode {
    pub fn public(name: &str, input: &str, reply: &str) -> Self {
        Self {
            route_id: Uuid::new_v4().to_string(),
            name: name.into(),
            input: input.into(),
            reply: reply.into(),
            auth: None,
            timeout: Duration::from_secs(30),
            limit: 1024 * 1024,
        }
    }

    pub fn protected(
        name: &str,
        input: &str,
        reply: &str,
        extractor: Arc<dyn RequestContextExtractor>,
        guard: AuthNode,
    ) -> Self {
        Self { auth: Some((extractor, guard)), ..Self::public(name, input, reply) }
    }

    pub fn with_limits(mut self, bytes: usize, timeout: Duration) -> Self {
        self.limit = bytes;
        self.timeout = timeout;
        self
    }

    /// Start an independent graph invocation for each matching request.
    pub fn router(self, path: &str, method: MethodFilter, graph: Arc<DataGraph>) -> Router {
        let node = Arc::new(self);
        Router::new().route(
            path,
            on(method, move |request: Request| {
                let node = node.clone();
                let graph = graph.clone();
                async move {
                    tokio::time::timeout(node.timeout, node.invoke(request, &graph))
                        .await
                        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
                }
            }),
        )
    }

    async fn invoke(&self, request: Request, graph: &DataGraph) -> Result<Json<Value>, StatusCode> {
        let (parts, body) = request.into_parts();
        let token = CancellationToken::new();
        let _cancel = token.clone().drop_guard();
        let mut config = ExecutionConfig::new(&Uuid::new_v4().to_string())
            .with_cancellation_token(token)
            .with_metadata("ddk.http.trigger", Value::String(self.route_id.clone()));
        if let Some((extractor, guard)) = &self.auth {
            let claims = extractor.extract(&parts).await.map_err(|e| match e {
                RequestContextError::ExtractionFailed(_) => StatusCode::INTERNAL_SERVER_ERROR,
                _ => StatusCode::UNAUTHORIZED,
            })?;
            config = with_identity(config, &claims);
            guard.authorize(&config).await.map_err(|_| StatusCode::FORBIDDEN)?;
        }
        let bytes = to_bytes(body, self.limit).await.map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).map_err(|_| StatusCode::BAD_REQUEST)?
        };
        let mut state = graph
            .invoke(State::from([(self.input.clone(), body)]), config)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        state.remove(&self.reply).map(Json).ok_or(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

#[async_trait::async_trait]
impl Node for HttpTriggerNode {
    fn name(&self) -> &str {
        &self.name
    }
    fn kind(&self) -> NodeKind {
        NodeKind::Trigger
    }
    fn is_stateful(&self) -> bool {
        true
    }
    async fn execute(&self, ctx: &NodeContext) -> data_graph::Result<NodeOutput> {
        if ctx.config.metadata.get("ddk.http.trigger").and_then(Value::as_str)
            != Some(self.route_id.as_str())
            || ctx.get(&self.input).is_none()
        {
            return Err(GraphError::NodeExecutionFailed {
                node: self.name.clone(),
                message: "expected HTTP trigger input".into(),
            });
        }
        Ok(NodeOutput::new())
    }
}

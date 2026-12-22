//! Graph authorization using identity supplied by the host, never graph input.
use crate::{AccessControl, Permission, check_scopes};
use data_graph::{ExecutionConfig, GraphError, Node, NodeContext, NodeOutput, Result};
use ddk_core::RequestContext;
use serde_json::{Value, json};

const IDENTITY: &str = "ddk.auth.identity";

/// Attach verified claims only. Do not pass tokens or arbitrary extractor metadata.
pub fn with_identity(config: ExecutionConfig, identity: &RequestContext) -> ExecutionConfig {
    config.with_metadata(IDENTITY, json!({"subject":identity.user_id, "scopes":identity.scopes}))
}

/// A fail-closed graph gate. Clone it into protected actions to enforce the
/// same policy even when the graph starts or resumes after the gate.
#[derive(Clone)]
pub struct AuthNode {
    name: String,
    access: std::sync::Arc<AccessControl>,
    permission: Permission,
    scopes: Vec<String>,
    output: String,
}

impl AuthNode {
    pub fn new(
        name: impl Into<String>,
        access: AccessControl,
        permission: Permission,
        output: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            access: access.into(),
            permission,
            scopes: Vec::new(),
            output: output.into(),
        }
    }

    pub fn require_scopes(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Bind approval to the calling identity and requested permission.
    pub fn decision_args(&self, config: &ExecutionConfig) -> Value {
        json!({"subject":config.metadata.get(IDENTITY).and_then(|v|v.get("subject")),
               "permission": self.permission.to_string(), "requiredScopes": self.scopes})
    }

    /// Returns the verified subject on success.
    pub async fn authorize(&self, config: &ExecutionConfig) -> Result<String> {
        let denied = || GraphError::NodeExecutionFailed {
            node: self.name.clone(),
            message: "authorization denied".into(),
        };
        let claims = config.metadata.get(IDENTITY).ok_or_else(denied)?;
        let subject =
            claims["subject"].as_str().filter(|s| !s.trim().is_empty()).ok_or_else(denied)?;
        let granted: Vec<String> =
            serde_json::from_value(claims["scopes"].clone()).map_err(|_| denied())?;
        let required: Vec<_> = self.scopes.iter().map(String::as_str).collect();
        let scoped = check_scopes(&required, &granted).is_ok();
        self.access
            .check_scoped_and_audit(subject, &self.permission, scoped)
            .await
            .map_err(|_| denied())?;
        Ok(subject.to_owned())
    }
}

#[async_trait::async_trait]
impl Node for AuthNode {
    fn name(&self) -> &str {
        &self.name
    }
    fn is_stateful(&self) -> bool {
        true
    }
    fn call_args(&self, ctx: &NodeContext) -> Option<Value> {
        Some(self.decision_args(&ctx.config))
    }
    async fn execute(&self, ctx: &NodeContext) -> Result<NodeOutput> {
        let subject = self.authorize(&ctx.config).await?;
        Ok(NodeOutput::new().with_update(&self.output, json!({"allowed":true,"subject":subject})))
    }
}

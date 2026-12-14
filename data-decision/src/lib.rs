//! Structured decisions using the host's configured Decision service.

use std::{sync::Arc, time::Duration};

use data_graph::{GraphError, Node, NodeContext, NodeOutput, Result};
pub use decision_api;
use decision_api::{DecisionService, Error, Input, InvocationContext};
use serde::Deserialize;
use serde_json::Value;
use tokio::time::Instant;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Evaluates a [`decision_api::Input`] read from a graph channel.
///
/// Writes the validated [`decision_api::Response`] to the output channel. The
/// host selects the service and provider. Conditional edges can use the answers
/// to choose a branch.
pub struct DecisionNode {
    name: String,
    service: Arc<dyn DecisionService>,
    input: String,
    output: String,
    timeout: Duration,
}

impl DecisionNode {
    /// Creates a node with a 30-second deadline and explicit channel bindings.
    pub fn new(
        name: impl Into<String>,
        service: Arc<dyn DecisionService>,
        input: impl Into<String>,
        output: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            service,
            input: input.into(),
            output: output.into(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Sets the node's deadline and the time budget passed to the host.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn error(&self, message: impl Into<String>) -> GraphError {
        GraphError::NodeExecutionFailed {
            node: self.name.clone(),
            message: message.into(),
        }
    }

    fn parse_input(&self, value: &Value) -> Result<Input> {
        let input = Input::deserialize(value).map_err(|_| {
            self.error(format!(
                "Decision input channel '{}' expects state, questions and optional inline images",
                self.input
            ))
        })?;
        input
            .validate()
            .map_err(|error| self.error(error.to_string()))?;
        Ok(input)
    }

    fn read_input(&self, ctx: &NodeContext) -> Result<Input> {
        let value = ctx.get(&self.input).ok_or_else(|| {
            self.error(format!("missing Decision input channel '{}'", self.input))
        })?;
        self.parse_input(value)
    }

    async fn evaluate(&self, ctx: &NodeContext, input: Input) -> Result<NodeOutput> {
        let cancellation = ctx
            .config
            .cancellation_token
            .as_ref()
            .map(|token| token.child_token())
            .unwrap_or_default();
        let _cancel_on_drop = cancellation.clone().drop_guard();
        let context = InvocationContext {
            timeout: self.timeout,
            cancellation: cancellation.clone(),
        };
        let questions = input.questions.clone();
        let started = Instant::now();
        let response = tokio::select! {
            biased;
            () = cancellation.cancelled() => Err(Error::Cancelled),
            result = tokio::time::timeout(self.timeout, self.service.evaluate(input, context)) => {
                result.unwrap_or(Err(Error::Timeout))
            }
        }
        .map_err(|error| match error {
            Error::Cancelled => GraphError::Cancelled,
            Error::Timeout => GraphError::NodeTimedOut {
                node: self.name.clone(),
                elapsed: started.elapsed(),
            },
            other => self.error(other.to_string()),
        })?;

        // The host-bound Input uses revision zero, as in LingXi's Decision tool.
        response
            .validate_for_questions(0, &questions)
            .map_err(|error| self.error(error.to_string()))?;
        Ok(NodeOutput::new().with_update(&self.output, serde_json::to_value(response)?))
    }
}

#[async_trait::async_trait]
impl Node for DecisionNode {
    fn name(&self) -> &str {
        &self.name
    }

    fn description(&self) -> &str {
        "Evaluate supplied evidence with the host's Decision service"
    }

    fn validate(&self) -> Result<()> {
        if self.timeout.is_zero() {
            return Err(GraphError::InvalidGraph(format!(
                "Decision node '{}' requires a positive timeout",
                self.name
            )));
        }
        Ok(())
    }

    fn will_act(&self, ctx: &NodeContext) -> Result<bool> {
        self.read_input(ctx).map(|_| true)
    }

    fn call_args(&self, ctx: &NodeContext) -> Option<Value> {
        ctx.get(&self.input).cloned()
    }

    async fn execute(&self, ctx: &NodeContext) -> Result<NodeOutput> {
        self.evaluate(ctx, self.read_input(ctx)?).await
    }

    async fn run_call(&self, ctx: &NodeContext, args: Value) -> Result<NodeOutput> {
        self.evaluate(ctx, self.parse_input(&args)?).await
    }
}

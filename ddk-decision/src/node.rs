use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use data_graph::{GraphError, Node, NodeContext, NodeOutput, Result};
use serde::Deserialize;
use serde_json::Value;
use tokio::time::Instant;

use crate::{DecisionCall, DecisionError, DecisionService, Input};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// A graph node that asks a [`DecisionService`] about evidence in one channel and writes the
/// checked [`Response`](crate::Response) to another.
///
/// ```
/// use std::sync::Arc;
///
/// use data_graph::{DataGraph, END, START};
/// use ddk_decision::{DecisionNode, DecisionService};
///
/// fn review(service: Arc<dyn DecisionService>) -> data_graph::Result<DataGraph> {
///     DataGraph::builder("review")
///         .channels(&["evidence", "decision"])
///         .node(DecisionNode::new("judge", service, "evidence", "decision"))
///         .edge(START, "judge")
///         .edge("judge", END)
///         .build()
/// }
/// ```
pub struct DecisionNode {
    name: String,
    service: Arc<dyn DecisionService>,
    input: String,
    output: String,
    timeout: Duration,
}

impl DecisionNode {
    /// Creates a node that reads an [`Input`] from channel `input` and writes to `output`. A
    /// call may take 30 seconds.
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

    /// Sets how long a call may take.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn error(&self, message: impl Into<String>) -> GraphError {
        GraphError::NodeExecutionFailed { node: self.name.clone(), message: message.into() }
    }

    fn parse(&self, value: &Value) -> Result<Input> {
        let input = Input::deserialize(value).map_err(|error| {
            self.error(format!("channel '{}' does not hold a decision input: {error}", self.input))
        })?;
        input.validate().map_err(|error| self.error(error.to_string()))?;
        Ok(input)
    }

    fn read(&self, ctx: &NodeContext) -> Result<Input> {
        let value = ctx
            .get(&self.input)
            .ok_or_else(|| self.error(format!("channel '{}' is empty", self.input)))?;
        self.parse(value)
    }

    async fn evaluate(&self, ctx: &NodeContext, input: Input) -> Result<NodeOutput> {
        // A child, so ending this call early leaves the rest of the run alone.
        let cancellation = ctx
            .config
            .cancellation_token
            .as_ref()
            .map(|token| token.child_token())
            .unwrap_or_default();
        let _cancel_on_drop = cancellation.clone().drop_guard();
        let call = DecisionCall { timeout: self.timeout, cancellation: cancellation.clone() };
        let questions = input.questions.clone();
        let started = Instant::now();
        let response = tokio::select! {
            biased;
            () = cancellation.cancelled() => Err(DecisionError::Cancelled),
            result = tokio::time::timeout(self.timeout, self.service.evaluate(input, call)) => {
                result.unwrap_or(Err(DecisionError::Timeout))
            }
        }
        .map_err(|error| match error {
            DecisionError::Cancelled => GraphError::Cancelled,
            DecisionError::Timeout => {
                GraphError::NodeTimedOut { node: self.name.clone(), elapsed: started.elapsed() }
            }
            other => self.error(other.to_string()),
        })?;
        response.validate_for(&questions).map_err(|error| self.error(error.to_string()))?;
        Ok(NodeOutput::new().with_update(&self.output, serde_json::to_value(response)?))
    }
}

#[async_trait]
impl Node for DecisionNode {
    fn name(&self) -> &str {
        &self.name
    }

    fn description(&self) -> &str {
        "Answers typed questions about supplied evidence"
    }

    fn validate(&self) -> Result<()> {
        if self.timeout.is_zero() {
            return Err(GraphError::InvalidGraph(format!(
                "decision node '{}' needs a positive timeout",
                self.name
            )));
        }
        Ok(())
    }

    fn will_act(&self, ctx: &NodeContext) -> Result<bool> {
        self.read(ctx).map(|_| true)
    }

    fn call_args(&self, ctx: &NodeContext) -> Option<Value> {
        ctx.get(&self.input).cloned()
    }

    async fn execute(&self, ctx: &NodeContext) -> Result<NodeOutput> {
        self.evaluate(ctx, self.read(ctx)?).await
    }

    async fn run_call(&self, ctx: &NodeContext, args: Value) -> Result<NodeOutput> {
        self.evaluate(ctx, self.parse(&args)?).await
    }
}

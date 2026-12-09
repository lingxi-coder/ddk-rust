use crate::{Agent, AgentError, RunInput, TurnOutcome};
use data_graph::{GraphError, Node, NodeContext, NodeOutput, Result};
use serde_json::Value;
use std::sync::Arc;

/// A Data Graph node that submits a text prompt to an agent's Harness session.
///
/// The node reads a JSON string from the input channel and writes the accepted
/// reply string (or `null` for a completed turn without text) to the output
/// channel. Cancellation and exhausted turn limits stop graph execution.
pub struct AgentNode {
    name: String,
    agent: Arc<Agent>,
    input: String,
    output: String,
}

impl AgentNode {
    pub fn new(
        name: impl Into<String>,
        agent: Arc<Agent>,
        input: impl Into<String>,
        output: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            agent,
            input: input.into(),
            output: output.into(),
        }
    }

    fn error(&self, message: impl Into<String>) -> GraphError {
        GraphError::NodeExecutionFailed {
            node: self.name.clone(),
            message: message.into(),
        }
    }

    fn prompt<'a>(&self, args: Option<&'a Value>) -> Result<&'a str> {
        args.and_then(Value::as_str)
            .ok_or_else(|| self.error(format!("expected text in input channel '{}'", self.input)))
    }

    async fn invoke(&self, ctx: &NodeContext, prompt: &str) -> Result<NodeOutput> {
        let input = RunInput {
            prompt: prompt.to_owned(),
            ..RunInput::default()
        };
        let cancel = ctx.config.cancellation_token.clone().unwrap_or_default();
        let progress = ctx.progress_handle().cloned().map(|progress| {
            std::sync::Arc::new(move || progress.report_progress())
                as crate::output::ProgressObserver
        });
        let result = self
            .agent
            .invoke_with_progress(input, cancel, progress)
            .await
            .map_err(|error| match error {
                AgentError::CancelledBeforeStart => GraphError::Cancelled,
                other => self.error(other.to_string()),
            })?;

        match result.outcome {
            TurnOutcome::EndTurn => {
                let reply = result.reply.map_or(Value::Null, Value::String);
                Ok(NodeOutput::new().with_update(&self.output, reply))
            }
            TurnOutcome::Cancelled => Err(GraphError::Cancelled),
            TurnOutcome::MaxTurns => Err(self.error("Harness turn limit reached")),
        }
    }
}

#[async_trait::async_trait]
impl Node for AgentNode {
    fn name(&self) -> &str {
        &self.name
    }

    fn description(&self) -> &str {
        self.agent.description()
    }

    fn is_stateful(&self) -> bool {
        true
    }

    fn will_act(&self, ctx: &NodeContext) -> Result<bool> {
        self.prompt(ctx.get(&self.input)).map(|_| true)
    }

    fn call_args(&self, ctx: &NodeContext) -> Option<Value> {
        ctx.get(&self.input).cloned()
    }

    async fn execute(&self, ctx: &NodeContext) -> Result<NodeOutput> {
        self.invoke(ctx, self.prompt(ctx.get(&self.input))?).await
    }

    async fn run_call(&self, ctx: &NodeContext, args: Value) -> Result<NodeOutput> {
        self.invoke(ctx, self.prompt(Some(&args))?).await
    }
}

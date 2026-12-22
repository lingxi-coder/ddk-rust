// Modified for DDK from ADK-Rust 77ec8a22 (crate name).
use async_trait::async_trait;
use ddk_core::{Result, Tool, ToolContext};
use serde_json::{Value, json};
use std::sync::Arc;

/// A control-flow tool that signals a loop agent to exit its iteration cycle.
#[derive(Default)]
pub struct ExitLoopTool;

impl ExitLoopTool {
    /// Create a new `ExitLoopTool`.
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl Tool for ExitLoopTool {
    fn name(&self) -> &str {
        "exit_loop"
    }

    fn description(&self) -> &str {
        "Exits the loop.\nCall this function only when you are instructed to do so."
    }

    async fn execute(&self, ctx: Arc<dyn ToolContext>, _args: Value) -> Result<Value> {
        let mut actions = ctx.actions();
        actions.escalate = true;
        actions.skip_summarization = true;
        ctx.set_actions(actions);
        Ok(json!({}))
    }
}

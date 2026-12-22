//! The sandbox as a tool for agents.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ddk_core::{AdkError, ErrorComponent, Tool, ToolContext};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Sandbox, SandboxError, ShellCommand};

/// The longest timeout a model may ask for.
const MAX_TIMEOUT: Duration = Duration::from_secs(600);

/// Lets a model run shell commands in a [`Sandbox`].
///
/// The result is `{"exit_code", "stdout", "stderr"}`, with `"timed_out": true` or
/// `"truncated": true` when they apply. A command that fails is a result, not a tool error, so
/// the model sees why. Commands may have side effects, so the tool counts as non-idempotent: the
/// runtime never retries it.
pub struct ShellTool {
    sandbox: Arc<Sandbox>,
    cwd: PathBuf,
    description: String,
}

impl ShellTool {
    /// Runs commands in `cwd`, an absolute directory.
    pub fn new(sandbox: Arc<Sandbox>, cwd: impl Into<PathBuf>) -> Self {
        let cwd = cwd.into();
        let policy = sandbox.policy();
        let list = |items: &[String], none: &str| match items {
            [] => none.to_owned(),
            items => items.join(", "),
        };
        let description = format!(
            "Runs a bash command in {} and returns its exit code, stdout and stderr. \
             The command runs in a sandbox. It can write only to: {}. \
             It can reach only these network hosts: {}. \
             Each call starts a new shell, and background processes end with it.",
            cwd.display(),
            list(&policy.filesystem.allow_write, "nothing"),
            list(&policy.network.allowed_domains, "none"),
        );
        Self { sandbox, cwd, description }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    command: String,
    timeout_seconds: Option<u64>,
}

#[async_trait]
impl Tool for ShellTool {
    fn name(&self) -> &str {
        "shell"
    }

    fn description(&self) -> &str {
        &self.description
    }

    fn parameters_schema(&self) -> Option<Value> {
        Some(json!({
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "The bash command to run"},
                "timeout_seconds": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_TIMEOUT.as_secs(),
                    "description": "Seconds until the command is killed. 120 by default"
                }
            },
            "required": ["command"],
            "additionalProperties": false
        }))
    }

    async fn execute(&self, _ctx: Arc<dyn ToolContext>, args: Value) -> ddk_core::Result<Value> {
        let arguments: Arguments = serde_json::from_value(args)
            .map_err(|error| AdkError::tool(format!("invalid shell arguments: {error}")))?;
        let mut command = ShellCommand::new(arguments.command, &self.cwd);
        if let Some(seconds) = arguments.timeout_seconds {
            command.timeout = Duration::from_secs(seconds.max(1)).min(MAX_TIMEOUT);
        }
        let output = self.sandbox.run(command).await.map_err(|error| match error {
            SandboxError::Unavailable(_) => AdkError::unavailable(
                ErrorComponent::Tool,
                "tool.sandbox_unavailable",
                error.to_string(),
            ),
            error => AdkError::tool(error.to_string()),
        })?;
        let mut result = json!({
            "exit_code": output.exit_code,
            "stdout": output.stdout,
            "stderr": output.stderr,
        });
        if output.timed_out {
            result["timed_out"] = true.into();
        }
        if output.truncated {
            result["truncated"] = true.into();
        }
        Ok(result)
    }
}

// Modified for DDK from ADK-Rust 77ec8a22 (crate name, servers at a URL, variables).
//! MCP server configuration types.
//!
//! Defines [`McpServerConfig`], [`RestartPolicy`], and the internal [`McpJsonFile`]
//! for parsing Kiro's `mcp.json` format.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::mcp::McpTaskConfig;

/// MCP client lifecycle used for a managed server connection.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum McpLifecycleMode {
    /// Maximum compatibility: use the pre-2026 initialization handshake.
    #[default]
    Initialize,
    /// Probe with `server/discover`, falling back to `initialize` when the server answers with a
    /// JSON-RPC error other than a 2026 rejection (missing client capability, header mismatch),
    /// or does not answer within 10 seconds.
    Auto,
    /// Require the stateless 2026-07-28 discovery lifecycle.
    Discover,
}

impl McpLifecycleMode {
    pub(crate) fn to_rmcp(self) -> rmcp::ClientLifecycleMode {
        use rmcp::model::ProtocolVersion;
        match self {
            Self::Initialize => rmcp::ClientLifecycleMode::Initialize,
            Self::Auto => rmcp::ClientLifecycleMode::Auto {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
                legacy_version: Some(ProtocolVersion::V_2025_11_25),
            },
            Self::Discover => rmcp::ClientLifecycleMode::Discover {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
            },
        }
    }
}

/// Configuration for a single managed MCP server.
///
/// Deserialized from Kiro's `mcp.json` format with camelCase field names.
///
/// # Example
///
/// ```rust
/// use ddk_tool::mcp::manager::McpServerConfig;
///
/// let json = r#"{
///     "command": "/opt/company/bin/workspace-mcp",
///     "args": ["--stdio", "--root", "/srv/workspace"],
///     "env": {},
///     "disabled": false,
///     "autoApprove": ["read_file"]
/// }"#;
///
/// let config: McpServerConfig = serde_json::from_str(json).unwrap();
/// assert_eq!(config.command, "/opt/company/bin/workspace-mcp");
/// assert!(!config.disabled);
///
/// // A server that runs elsewhere, over Streamable HTTP
/// let json = r#"{
///     "type": "http",
///     "url": "https://mcp.example.com/v1",
///     "headers": { "Authorization": "Bearer ${EXAMPLE_TOKEN}" }
/// }"#;
/// let config: McpServerConfig = serde_json::from_str(json).unwrap();
/// assert_eq!(config.url.as_deref(), Some("https://mcp.example.com/v1"));
/// ```
///
/// # Variables
///
/// `${NAME}` in the command, arguments, environment, URL and headers is replaced by that
/// environment variable when the server is started, and `${NAME:-default}` by `default` when
/// the variable is not set. A server whose variable is missing does not start.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct McpServerConfig {
    /// Executable command to spawn the MCP server process. Empty for a server at a `url`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub command: String,

    /// Command-line arguments passed to the server process.
    #[serde(default)]
    pub args: Vec<String>,

    /// Environment variables set for the server process.
    #[serde(default)]
    pub env: HashMap<String, String>,

    /// Where the server runs, when the manager is to connect to it over Streamable HTTP
    /// rather than start `command`. Needs the `http-transport` feature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,

    /// HTTP headers for every request to `url`.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub headers: HashMap<String, String>,

    /// When `true`, the manager skips starting this server and sets its status to `Disabled`.
    #[serde(default)]
    pub disabled: bool,

    /// Tool names carried through compatible `mcp.json` files.
    ///
    /// The manager does not bypass ADK-Rust tool authorization from this field.
    /// Applications must enforce approval through their normal tool policy.
    #[serde(default)]
    pub auto_approve: Vec<String>,

    /// Optional restart policy controlling auto-restart behavior with exponential backoff.
    #[serde(default)]
    pub restart_policy: Option<RestartPolicy>,

    /// Connection lifecycle. Controlled first-party servers should use `discover`.
    #[serde(default)]
    pub lifecycle: McpLifecycleMode,

    /// Negotiated Tasks and MRTR execution policy.
    #[serde(default)]
    pub task_config: McpTaskConfig,
}

impl McpServerConfig {
    /// This configuration with its variables replaced by what `variable` returns for them, or
    /// the name of one that is missing.
    pub(crate) fn expanded(
        &self,
        variable: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, String> {
        let text = |text: &String| expand(text, &variable);
        let map = |map: &HashMap<String, String>| {
            map.iter()
                .map(|(name, value)| Ok((name.clone(), text(value)?)))
                .collect::<Result<_, String>>()
        };
        Ok(Self {
            command: text(&self.command)?,
            args: self.args.iter().map(text).collect::<Result<_, _>>()?,
            env: map(&self.env)?,
            url: self.url.as_ref().map(text).transpose()?,
            headers: map(&self.headers)?,
            ..self.clone()
        })
    }
}

fn expand(text: &str, variable: &impl Fn(&str) -> Option<String>) -> Result<String, String> {
    let mut expanded = String::new();
    let mut rest = text;
    while let Some((before, reference)) = rest.split_once("${") {
        let Some((reference, after)) = reference.split_once('}') else { break };
        let (name, default) = match reference.split_once(":-") {
            Some((name, default)) => (name, Some(default.to_string())),
            None => (reference, None),
        };
        expanded.push_str(before);
        expanded.push_str(&variable(name).or(default).ok_or_else(|| name.to_string())?);
        rest = after;
    }
    expanded.push_str(rest);
    Ok(expanded)
}

/// Controls auto-restart behavior with exponential backoff.
///
/// When a managed server crashes, the manager uses this policy to determine
/// how long to wait before restarting and when to give up.
///
/// # Backoff Formula
///
/// ```text
/// delay(attempt) = min(initial_delay_ms × backoff_multiplier ^ attempt, max_delay_ms)
/// ```
///
/// # Example
///
/// ```rust
/// use ddk_tool::mcp::manager::RestartPolicy;
///
/// let json = r#"{
///     "initialDelayMs": 500,
///     "maxDelayMs": 15000,
///     "backoffMultiplier": 2.0,
///     "maxRestartAttempts": 5
/// }"#;
///
/// let policy: RestartPolicy = serde_json::from_str(json).unwrap();
/// assert_eq!(policy.initial_delay_ms, 500);
/// assert_eq!(policy.max_restart_attempts, 5);
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RestartPolicy {
    /// Initial delay in milliseconds before the first restart attempt. Default: 1000.
    #[serde(default = "default_initial_delay")]
    pub initial_delay_ms: u64,

    /// Maximum delay in milliseconds between restart attempts. Default: 30000.
    #[serde(default = "default_max_delay")]
    pub max_delay_ms: u64,

    /// Multiplier applied to the delay after each failed attempt. Default: 2.0.
    #[serde(default = "default_backoff_multiplier")]
    pub backoff_multiplier: f64,

    /// Maximum number of consecutive restart attempts before giving up. Default: 10.
    #[serde(default = "default_max_restart_attempts")]
    pub max_restart_attempts: u32,
}

fn default_initial_delay() -> u64 {
    1000
}

fn default_max_delay() -> u64 {
    30000
}

fn default_backoff_multiplier() -> f64 {
    2.0
}

fn default_max_restart_attempts() -> u32 {
    10
}

impl Default for RestartPolicy {
    fn default() -> Self {
        Self {
            initial_delay_ms: default_initial_delay(),
            max_delay_ms: default_max_delay(),
            backoff_multiplier: default_backoff_multiplier(),
            max_restart_attempts: default_max_restart_attempts(),
        }
    }
}

/// Internal representation of Kiro's `mcp.json` file format.
///
/// The top-level JSON object contains a `mcpServers` key mapping server IDs
/// to their configurations.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)] // Used by McpServerManager in manager.rs (Task 3+)
pub(crate) struct McpJsonFile {
    /// Map of server ID to server configuration.
    pub mcp_servers: HashMap<String, McpServerConfig>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_restart_policy() {
        let policy = RestartPolicy::default();
        assert_eq!(policy.initial_delay_ms, 1000);
        assert_eq!(policy.max_delay_ms, 30000);
        assert!((policy.backoff_multiplier - 2.0).abs() < f64::EPSILON);
        assert_eq!(policy.max_restart_attempts, 10);
    }

    #[test]
    fn test_mcp_server_config_defaults() {
        let json = r#"{"command": "echo"}"#;
        let config: McpServerConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.command, "echo");
        assert!(config.args.is_empty());
        assert!(config.env.is_empty());
        assert!(!config.disabled);
        assert!(config.auto_approve.is_empty());
        assert!(config.restart_policy.is_none());
        assert_eq!(config.lifecycle, McpLifecycleMode::Initialize);
        assert!(!config.task_config.enable_tasks);
    }

    #[test]
    fn test_mcp_json_file_parsing() {
        let json = r#"{
            "mcpServers": {
                "filesystem": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
                    "env": {},
                    "disabled": false,
                    "autoApprove": ["read_file", "list_directory"]
                }
            }
        }"#;
        let file: McpJsonFile = serde_json::from_str(json).unwrap();
        assert_eq!(file.mcp_servers.len(), 1);
        let fs_config = &file.mcp_servers["filesystem"];
        assert_eq!(fs_config.command, "npx");
        assert_eq!(fs_config.auto_approve, vec!["read_file", "list_directory"]);
    }

    #[test]
    fn test_restart_policy_serde_defaults() {
        let json = r#"{}"#;
        let policy: RestartPolicy = serde_json::from_str(json).unwrap();
        assert_eq!(policy.initial_delay_ms, 1000);
        assert_eq!(policy.max_delay_ms, 30000);
        assert!((policy.backoff_multiplier - 2.0).abs() < f64::EPSILON);
        assert_eq!(policy.max_restart_attempts, 10);
    }

    #[test]
    fn variables_are_replaced_and_a_missing_one_is_named() {
        let variable = |name: &str| (name == "SET").then(|| "value".to_string());
        for (text, expanded) in [
            ("plain", "plain"),
            ("a ${SET} b${SET}", "a value bvalue"),
            ("${UNSET:-a default}/${SET:-x}", "a default/value"),
            ("${UNSET:-}", ""),
            ("$SET ${ open", "$SET ${ open"),
        ] {
            let config = McpServerConfig {
                command: text.to_string(),
                args: vec![text.to_string()],
                env: HashMap::from([("KEY".to_string(), text.to_string())]),
                url: Some(text.to_string()),
                headers: HashMap::from([("X-Key".to_string(), text.to_string())]),
                ..Default::default()
            };
            let config = config.expanded(variable).unwrap();
            assert_eq!(config.command, expanded);
            assert_eq!(config.args, [expanded]);
            assert_eq!(config.env["KEY"], expanded);
            assert_eq!(config.url.as_deref(), Some(expanded));
            assert_eq!(config.headers["X-Key"], expanded);
        }
        let config = McpServerConfig { command: "${UNSET}".to_string(), ..Default::default() };
        assert_eq!(config.expanded(variable), Err("UNSET".to_string()));
    }

    #[test]
    fn test_config_round_trip() {
        let config = McpServerConfig {
            command: "npx".to_string(),
            args: vec!["-y".to_string(), "server".to_string()],
            env: HashMap::from([("KEY".to_string(), "value".to_string())]),
            url: Some("https://example.com/mcp".to_string()),
            headers: HashMap::from([("X-Key".to_string(), "value".to_string())]),
            disabled: true,
            auto_approve: vec!["tool1".to_string()],
            restart_policy: Some(RestartPolicy {
                initial_delay_ms: 500,
                max_delay_ms: 10000,
                backoff_multiplier: 1.5,
                max_restart_attempts: 3,
            }),
            lifecycle: McpLifecycleMode::Discover,
            task_config: McpTaskConfig::enabled(),
        };
        let json = serde_json::to_string(&config).unwrap();
        let deserialized: McpServerConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(config, deserialized);
    }
}

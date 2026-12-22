// Modified for DDK from ADK-Rust 77ec8a22 (crate name).
//! # ddk-tool
//!
//! Tool system for DDK agents: typed Rust tools, toolset composition, and Model Context
//! Protocol clients.
//!
//! ## Overview
//!
//! This crate provides the tool infrastructure for DDK agents:
//!
//! - [`FunctionTool`] - Create tools from async Rust functions
//! - [`StatefulTool`] - Share `Arc<S>` state with a tool handler
//! - [`AgentTool`] - Use agents as callable tools for composition
//! - `McpToolset` - MCP tools, resources, prompts, completion, elicitation,
//!   subscriptions, and negotiated tasks with the `mcp` feature
//! - `McpServerManager` - The MCP servers of an `mcpServers` file: process lifecycle,
//!   HTTP connections, persistence, health monitoring, and bounded restart with the `mcp`
//!   feature
//! - [`BasicToolset`], [`FilteredToolset`], [`MergedToolset`], [`PrefixedToolset`] -
//!   Group, filter, combine, and namespace toolsets
//! - [`ToolArgumentValidator`] - Check hand-written tools' arguments against a JSON Schema
//! - [`ExitLoopTool`] - Control flow for loop agents
//!
//! ## Quick Start
//!
//! ```rust
//! use ddk_core::{Result, ToolContext};
//! use ddk_tool::FunctionTool;
//! use schemars::JsonSchema;
//! use serde::Serialize;
//! use serde_json::{Value, json};
//! use std::sync::Arc;
//!
//! #[derive(Serialize, JsonSchema)]
//! struct WeatherParams {
//!     /// The city to get weather for
//!     city: String,
//! }
//!
//! async fn get_weather(_ctx: Arc<dyn ToolContext>, args: Value) -> Result<Value> {
//!     let city = args["city"].as_str().unwrap_or("Unknown");
//!     Ok(json!({
//!         "city": city,
//!         "temperature": 22,
//!         "condition": "sunny"
//!     }))
//! }
//!
//! let tool = FunctionTool::new("get_weather", "Get current weather for a city", get_weather)
//!     .with_parameters_schema::<WeatherParams>();
//! ```
//!
//! ## MCP Integration
//!
//! Connect to MCP servers for external tools (requires the `mcp` feature):
//!
//! ```rust,no_run
//! # #[cfg(feature = "mcp")]
//! # async fn connect() -> Result<(), Box<dyn std::error::Error>> {
//! use ddk_tool::{
//!     McpToolset,
//!     mcp::rmcp::{ServiceExt, transport::TokioChildProcess},
//! };
//! use tokio::process::Command;
//!
//! let mut command = Command::new("/opt/company/bin/workspace-mcp");
//! command.arg("--stdio").arg("--root").arg("/srv/workspace");
//! let client = ().serve(TokioChildProcess::new(command)?).await?;
//!
//! let toolset = McpToolset::new(client);
//! # Ok(())
//! # }
//! ```
//!
//! ## Features
//!
//! No feature is on by default; function tools, agent tools and toolsets need none.
//!
//! | Feature | Enables |
//! |---------|---------|
//! | `mcp` | `McpToolset`, and `McpServerManager` for servers started as processes |
//! | `http-transport` | MCP servers over Streamable HTTP; includes `mcp` |
//! | `mcp-apps` | The apps MCP servers give their tools; includes `mcp` |

#![deny(missing_docs)]

mod agent_tool;
/// Argument validation against a tool's parameters schema.
mod arguments;
mod exit_loop;
mod function_tool;
#[cfg(feature = "mcp")]
/// Model Context Protocol (MCP) clients, server SDK re-export, catalog APIs,
/// elicitation, tasks, HTTP transport, and dynamic local-server management.
pub mod mcp;
mod simple_context;
mod stateful_tool;
/// Toolset combinators: basic, filtered, merged, and prefixed toolsets.
pub mod toolset;

pub use ddk_core::{
    AdkError, ErrorCategory, ErrorComponent, Result, TOOL_INVALID_ARGUMENTS_CODE, Tool,
    ToolContext, ToolEffect, Toolset,
};

pub use agent_tool::{
    AgentTool, AgentToolConfig, AgentToolFailureMode, AgentToolSessionSnapshot,
    AgentToolStateMergePolicy,
};
pub use arguments::{
    TOOL_INVALID_PARAMETERS_SCHEMA_CODE, ToolArgumentValidator, close_object_schemas,
    coerce_integral_floats, model_facing_schema,
};
pub use async_trait::async_trait;
pub use exit_loop::ExitLoopTool;
pub use function_tool::FunctionTool;
#[cfg(feature = "mcp")]
pub use mcp::{
    AutoDeclineElicitationHandler, ElicitationHandler, McpAuth, McpDiscoveryLimits,
    McpHttpClientBuilder, McpSchemaLimits, McpServerManager, McpTaskConfig, McpToolset,
    OAuth2Config, Resource, ResourceContents, ResourceNotificationHandler, ResourceTemplate,
};
pub use simple_context::SimpleToolContext;
pub use stateful_tool::StatefulTool;
pub use toolset::{
    BasicToolset, FilteredToolset, MergedToolset, PrefixedToolset, string_predicate,
};

/// The README, whose examples are compiled with the documentation tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme {}

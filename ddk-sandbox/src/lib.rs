//! Runs an agent's shell commands inside an operating-system sandbox.
//!
//! [`Sandbox`] starts one policy, a [`SandboxRuntimeConfig`], and runs commands under it:
//! Seatbelt on macOS, `bubblewrap` with seccomp on Linux. It fails closed: when the host cannot
//! enforce the policy, [`Sandbox::start`] is an error, and no command ever runs outside.
//!
//! | Item | Use |
//! |---|---|
//! | [`Sandbox::workspace_policy`] | write in one directory, read outside credentials, no network |
//! | [`Sandbox::run`] | run one [`ShellCommand`] and capture its output |
//! | [`ShellTool`] | the same as a [`ddk_core::Tool`] for agents and graph nodes |
//!
//! ```no_run
//! # async fn run() -> Result<(), ddk_sandbox::SandboxError> {
//! use ddk_sandbox::{Sandbox, ShellCommand};
//!
//! let mut policy = Sandbox::workspace_policy("/work/project");
//! policy.network.allowed_domains.push("crates.io".into());
//! let sandbox = Sandbox::start(policy).await?;
//! let output = sandbox.run(ShellCommand::new("cargo test", "/work/project")).await?;
//! assert_eq!(output.exit_code, Some(0));
//! # Ok(())
//! # }
//! ```

mod output;
mod runner;
#[cfg(feature = "tool")]
mod tool;

pub use runner::{CommandOutput, Sandbox, SandboxError, ShellCommand};
/// The sandbox engine: policy types, platform profiles and the filtering proxies.
pub use sandbox_runtime as engine;
pub use sandbox_runtime::{FilesystemConfig, NetworkConfig, SandboxRuntimeConfig};
#[cfg(feature = "tool")]
pub use tool::ShellTool;

/// The README, whose examples are compiled with the documentation tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme {}

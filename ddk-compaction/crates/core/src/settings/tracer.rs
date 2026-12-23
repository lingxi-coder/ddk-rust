// Reduced from LingXi `harness-runtime/crates/core/src/settings/tracer.rs`: only `Source`.
//! Where a setting comes from.

use serde::{Deserialize, Serialize};

/// Where a field's effective value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// `LINGXI_*` / `CLAUDE_CODE_*` / `CLAUDE_*` env var.
    Env,
    /// `~/.lingxi/settings.json`.
    User,
    /// `<project_dir>/.lingxi/settings.json`.
    Project,
    /// `<project_dir>/.lingxi/settings.local.json`.
    Local,
    /// Parsed CLI `--settings` / `flagSettings`.
    Cli,
    /// Enterprise managed `policySettings`.
    Managed,
    /// Built-in defaults baseline.
    Defaults,
}

// Reduced from LingXi `harness-runtime/crates/branding/src/lib.rs`: only what the tools here use, and the names are DDK's.
//! Single source of truth for the product namespace: on-disk directory names,
//! well-known filenames, the config-dir env override name, the env-var prefix,
//! and the brand name. Every crate that needs one of these values imports it
//! from here so the namespace is defined in exactly one place.
//!
//! These hold LingXi's namespace values. (They were introduced holding the
//! Claude values so routing the scattered literals through this crate was a
//! pure refactor; this commit flips them to LingXi, which is why the parity
//! fixtures/tests were updated together.)
//!
//! The Anthropic *protocol* layer (model IDs, `anthropic` host/provider,
//! `tengu_*`, beta headers, `claude-cli` User-Agent, OAuth, `ANTHROPIC_*` env)
//! is deliberately NOT defined here — those must stay Claude/Anthropic for the
//! backend to work and live in their own modules.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Branded counterpart of native per-model capability overrides.
pub const MODEL_CAPABILITIES_ENV: &str = "LINGXI_MODEL_CAPABILITIES";
/// Disable the Git instructions supplied to shell tools.
pub const DISABLE_GIT_INSTRUCTIONS_ENV: &str = "LINGXI_DISABLE_GIT_INSTRUCTIONS";

/// User config directory name under `$HOME` (e.g. `~/.lingxi`). Also the
/// per-project config dir name (`<repo>/.lingxi/`).
pub const DOT_DIR: &str = ".ddk";

/// Global config file, a sibling of [`DOT_DIR`] in `$HOME` (e.g. `~/.lingxi.json`).
pub const GLOBAL_CONFIG_FILE: &str = ".ddk.json";

/// Environment variable that overrides the config-home directory.
pub const CONFIG_DIR_ENV: &str = "DDK_CONFIG_DIR";

/// Project memory filename (case-sensitive).
pub const MEMORY_FILE: &str = "DDK.md";

/// Local-override memory filename.
pub const MEMORY_LOCAL_FILE: &str = "DDK.local.md";

/// Human-facing product name (banners, system-prompt identity, help text).
pub const PRODUCT_NAME: &str = "DDK";

/// Prefix for the product's own (non-protocol) environment variables, e.g.
/// `LINGXI_ENABLE_TASKS`. Protocol env vars (`ANTHROPIC_*`, the kept
/// `CLAUDE_CODE_*` SDK contract vars) are excluded from this prefix by design.
pub const ENV_PREFIX: &str = "LINGXI_";

/// Resolve the injected non-empty config-home, otherwise the brand default.
/// Empty overrides mean unset on every host.
#[must_use]
pub fn config_home(home: &Path, config_dir_env: Option<OsString>) -> PathBuf {
    match config_dir_env.filter(|dir| !dir.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => home.join(DOT_DIR),
    }
}

/// Render bundled documentation using the owning product namespace.
#[must_use]
pub fn render_namespace_template(template: &str) -> String {
    template
        .replace("{{config_dir}}", DOT_DIR)
        .replace("{{global_config_file}}", GLOBAL_CONFIG_FILE)
        .replace("{{config_dir_env}}", CONFIG_DIR_ENV)
        .replace("{{memory_file}}", MEMORY_FILE)
        .replace("{{memory_local_file}}", MEMORY_LOCAL_FILE)
}

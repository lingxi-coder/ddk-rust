// Reduced from LingXi `harness-runtime/crates/telemetry/src/tengu/settings.rs`: only what the tools here use.
//! `tengu_settings_*` event schemas — 3 events (M3-01 emits).
//!
//! Spec §7 line 752-792. M3-01 (`crates/core/src/settings/mod.rs`) emits exactly
//! these three event names: `tengu_settings_loaded` on every successful load,
//! `tengu_settings_invalid_env` once per unrecognized env var, and
//! `tengu_settings_parse_error` before returning a settings-file parse failure.

/// `tengu_settings_loaded` — settings merged from all layers and ready to use.
pub const LOADED: &str = "tengu_settings_loaded";
/// `tengu_settings_invalid_env` — one env var failed parse (logged, not fatal).
pub const INVALID_ENV: &str = "tengu_settings_invalid_env";
/// `tengu_settings_parse_error` — a settings-file layer failed to parse.
pub const PARSE_ERROR: &str = "tengu_settings_parse_error";

pub(crate) const NAMES: &[&str] = &[LOADED, INVALID_ENV, PARSE_ERROR];

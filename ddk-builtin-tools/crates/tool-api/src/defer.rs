// Reduced from LingXi `harness-runtime/crates/tool-api/src/defer.rs`: only what the tools here use.
//! Deferred-tool loading state — the shared spine of the Tool Search pipeline.
//!
//! claude-code 2.1.216 runs a "tool search" mode in which undiscovered tools
//! whose `shouldDefer === true` are omitted from the request tool list and the
//! model pulls matching definitions into context via the `ToolSearch` tool.
//! Once discovered, a definition returns to the wire with
//! `defer_loading: true` so the provider can retain dynamic-tool semantics.
//! Two facts drive this port:
//!
//! - the DEFERRAL PREDICATE (binary): `if (e.name === "EnterWorktree" &&
//!   process.env.CLAUDE_CODE_SESSION_KIND === "bg") return false; return
//!   e.shouldDefer === true` — every tool that reports `should_defer()` is
//!   deferred, EXCEPT `EnterWorktree` inside a `bg` session.
//! - the LIFECYCLE: once the model discovers a deferred tool (via
//!   `ToolSearch`), its full schema stays present on subsequent turns and the
//!   discovered name survives resume/compaction.
//!
//! [`DeferralState`] is the single object shared between the wire serializer
//! ([`crate::wire::apply_defer_loading`]) and the `ToolSearch` consumer so both
//! ends stay consistent: the wire omits exactly the undiscovered set
//! `ToolSearch` searches, and marking a tool loaded makes it visible on the
//! next turn's wire. It is OWNED by the
//! [`ToolRegistry`](crate::registry::ToolRegistry),
//! which already flows to the orchestrator's wire assembly and to the tool.
//!
//! [`mode_from_env`] reads `LINGXI_ENABLE_TOOL_SEARCH` /
//! `ENABLE_TOOL_SEARCH` (claude-code's env name) and the
//! `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS` kill switch. Like claude-code, an
//! unset enable variable selects `tst`; request assembly subsequently disables
//! it for unsupported models/providers or when `ToolSearch` was denied.
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;

/// Byte-locked name of the worktree-entry tool (claude-code `k9e`), the sole
/// `shouldDefer` tool that is NOT deferred inside a `bg` session.
pub const ENTER_WORKTREE_TOOL_NAME: &str = "EnterWorktree";

/// Tool-search mode (claude-code `e$r()` result: `standard` / `tst` /
/// `tst-auto`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolSearchMode {
    /// Tool search off — nothing is deferred (claude-code `"standard"`).
    Standard,
    /// Tool search on (claude-code `"tst"` / `"tst-auto"`).
    Enabled,
    /// Enable only when deferred schemas are estimated to save at least this
    /// percentage of the active model context window.
    Auto {
        /// Minimum estimated context-window percentage saved by deferral.
        percentage: u8,
    },
}

impl ToolSearchMode {
    /// Whether deferral is active in this mode.
    #[must_use]
    pub fn is_enabled(self) -> bool {
        !matches!(self, ToolSearchMode::Standard)
    }
}

/// Parse the tool-search mode from an enable value and the experimental-betas
/// kill switch. Mirrors the shape of claude-code `e$r()`.
///
/// Byte-faithful port of claude-code `qzr()` (with `Yos`/`B5g`):
/// - kill switch (`Q_e()`) set → `Standard`.
/// - `auto:N` (case-sensitive) → `Yos` parses N and clamps to `0..=100`:
///   `N==0` → `Enabled`, `N==100` (incl. any `N>100`) → `Standard`, otherwise
///   `Auto { percentage: N }`.
/// - `auto` (case-sensitive) → `Auto { percentage: 10 }`.
/// - a defined-falsy value (`0`/`false`/`no`/`off`) → `Standard`.
/// - EVERYTHING else — unset, empty, truthy, `tst`, `tst-auto`, or any
///   unrecognized string — → `Enabled` (the oracle's `Jt`-then-`return "tst"`
///   arms both resolve to enabled; only a defined-falsy value diverges).
///
/// Notably `tst-auto` as an INPUT is enabled (not auto — `B5g("tst-auto")` is
/// false and it is truthy), `auto:99999` is `Standard` (clamped to 100, not a
/// wrapped-integer `Auto`), and an unrecognized value is enabled (not standard).
#[must_use]
pub fn mode_from_values(enable: Option<&str>, disable_experimental_betas: bool) -> ToolSearchMode {
    // Q_e() kill switch.
    if disable_experimental_betas {
        return ToolSearchMode::Standard;
    }
    // Yos(e): `auto:N` clamped to 0..=100; anything else → None. Case-SENSITIVE.
    let auto_pct = enable.and_then(parse_auto_percentage);
    match auto_pct {
        Some(0) => return ToolSearchMode::Enabled, // t === 0 → "tst"
        Some(100) => return ToolSearchMode::Standard, // t === 100 → "standard"
        _ => {}
    }
    // B5g(e): e && (e === "auto" || e.startsWith("auto:")) → "tst-auto".
    if let Some(e) = enable {
        if e == "auto" || e.starts_with("auto:") {
            return ToolSearchMode::Auto {
                percentage: auto_pct.unwrap_or(10),
            };
        }
    }
    // `if(Jt(e))return"tst"` and the final `return"tst"` are the same outcome;
    // only a defined-falsy value (`nu`) diverges to "standard".
    if lingxi_core::host::env::is_env_defined_falsy(enable) {
        return ToolSearchMode::Standard;
    }
    ToolSearchMode::Enabled
}

/// `Yos(e)`: parse a case-sensitive `auto:N` value, clamped to `0..=100`.
/// Returns `None` for any value that does not start with `auto:` or whose `N`
/// fails to parse (`parseInt` NaN), so the caller's `B5g` still classifies a
/// malformed `auto:xxx` as auto with the default percentage.
fn parse_auto_percentage(e: &str) -> Option<u8> {
    let rest = e.strip_prefix("auto:")?;
    // `Yos(e)`: `Ld(e.slice(5))` = the full `WLm(t) ?? parseInt(t,10)` coercion
    // (scientific-notation + digit-separator forms, NOT just a leading
    // `parseInt`), via the already-ported `lingxi_core::host::env::parse_int_env`.
    let r = lingxi_core::host::env::parse_int_env(rest);
    if r.is_nan() {
        // Yos: `if(isNaN(r)) return null`.
        return None;
    }
    // `Math.max(0, Math.min(100, r))`.
    Some(r.clamp(0.0, 100.0) as u8)
}

/// Read [`mode_from_values`] from the live environment. Prefers the rebranded
/// `LINGXI_ENABLE_TOOL_SEARCH`, falling back to claude-code's bare
/// `ENABLE_TOOL_SEARCH`; kill switch is `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS`
/// (kept, matching `llm-runtime`'s beta gate).
#[must_use]
pub fn mode_from_env() -> ToolSearchMode {
    let enable = std::env::var("LINGXI_ENABLE_TOOL_SEARCH")
        .ok()
        .or_else(|| std::env::var("ENABLE_TOOL_SEARCH").ok());
    let disable_betas = lingxi_core::host::env::is_env_truthy(
        std::env::var("CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS")
            .ok()
            .as_deref(),
    );
    mode_from_values(enable.as_deref(), disable_betas)
}

/// Shared deferral state for a session: the tool-search mode, the `bg`-session
/// flag (for the `EnterWorktree` exception), and the set of tool names the model
/// has discovered via `ToolSearch` this session.
pub struct DeferralState {
    mode: ToolSearchMode,
    session_kind_bg: bool,
    loaded: RwLock<HashSet<String>>,
    /// `tool.describe` may override a tool's default `shouldDefer` answer for
    /// the active Mod catalog. Request assembly replaces this map atomically.
    mod_overrides: RwLock<HashMap<String, bool>>,
    auto_active: AtomicBool,
    request_supported: AtomicBool,
    /// Latest recorded `deferred_tools_record` entry names. `None` preserves
    /// Native's undefined-pool branch; `Some([])` is a known empty pool.
    declared_tool_names: RwLock<Option<HashSet<String>>>,
}

impl DeferralState {
    /// Construct with an explicit mode and `bg`-session flag.
    #[must_use]
    pub fn new(mode: ToolSearchMode, session_kind_bg: bool) -> Self {
        Self {
            mode,
            session_kind_bg,
            loaded: RwLock::new(HashSet::new()),
            mod_overrides: RwLock::new(HashMap::new()),
            auto_active: AtomicBool::new(false),
            request_supported: AtomicBool::new(true),
            declared_tool_names: RwLock::new(None),
        }
    }

    /// A disabled state (nothing deferred) — the default for tests and any
    /// non-tool-search session.
    #[must_use]
    pub fn disabled() -> Self {
        Self::new(ToolSearchMode::Standard, false)
    }

    /// Construct from the live environment: [`mode_from_env`] plus the
    /// `LINGXI_SESSION_KIND == "bg"` flag (claude-code `CLAUDE_CODE_SESSION_KIND`).
    #[must_use]
    pub fn from_env() -> Self {
        let bg = std::env::var("LINGXI_SESSION_KIND").ok().as_deref() == Some("bg");
        Self::new(mode_from_env(), bg)
    }

    /// The tool-search mode.
    #[must_use]
    pub fn mode(&self) -> ToolSearchMode {
        self.mode
    }

    /// Whether deferral is active for the current request.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        if !self.request_supported.load(Ordering::Acquire) {
            return false;
        }
        self.keeps_deferred_tools()
    }

    /// Native `GCe()` policy gate before the current request's ToolSearch
    /// admission. This lets the deferred pool remain available to the
    /// source-backed pfr fallback when ToolSearch itself was filtered out.
    #[must_use]
    pub fn keeps_deferred_tools(&self) -> bool {
        match self.mode {
            ToolSearchMode::Enabled => true,
            ToolSearchMode::Auto { .. } => self.auto_active.load(Ordering::Acquire),
            ToolSearchMode::Standard => false,
        }
    }

    /// Whether the current request's provider/model gate admitted ToolSearch.
    #[must_use]
    pub fn request_supported(&self) -> bool {
        self.request_supported.load(Ordering::Acquire)
    }

    /// Whether a tool has been discovered this session.
    #[must_use]
    pub fn is_loaded(&self, name: &str) -> bool {
        self.loaded
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(name)
    }

    /// The claude-code deferral predicate by name + `should_defer` flag:
    /// `enabled && candidate && !loaded`, with the `EnterWorktree`/`bg`
    /// exception applied first. This identifies schemas not yet discovered.
    #[must_use]
    pub fn should_defer(&self, name: &str, wants_defer: bool) -> bool {
        if !self.is_enabled() {
            return false;
        }
        self.wants_defer(name, wants_defer) && !self.is_loaded(name)
    }

    /// Candidate predicate independent of the current auto-threshold decision.
    #[must_use]
    pub fn wants_defer(&self, name: &str, wants_defer: bool) -> bool {
        if name == ENTER_WORKTREE_TOOL_NAME && self.session_kind_bg {
            return false;
        }
        self.mod_overrides
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(name)
            .copied()
            .unwrap_or(wants_defer)
    }

    /// Prior full request tool-pool snapshot retained for Native's optional
    /// recorded-deferred-tools branch. Missing remains distinct from a known
    /// empty set.
    #[must_use]
    pub fn declared_tool_names(&self) -> Option<Vec<String>> {
        self.declared_tool_names
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|names| {
                let mut names = names.iter().cloned().collect::<Vec<_>>();
                names.sort();
                names
            })
    }
}

impl Default for DeferralState {
    fn default() -> Self {
        Self::disabled()
    }
}

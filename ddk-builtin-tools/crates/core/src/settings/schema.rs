// Reduced from LingXi `harness-runtime/crates/core/src/settings/schema.rs`: only what the tools here use.
// lingxi-code/crates/core/src/settings/schema.rs
//! `SettingsJson` — strongly-typed mirror of claude-code's `settings.json`.
//!
//! Field naming policy: keep camelCase on the wire (claude-code emits it),
//! `snake_case` in Rust via `#[serde(rename_all = "camelCase")]`. New fields
//! land as `Option<T>` so deserializing an older file never fails on a
//! missing key — this matches v3 Event/Effect stability policy.
//!
//! Unknown keys are tolerated-and-ignored across the board: claude-code's
//! zod `SettingsSchema` is explicitly `.passthrough()` (`types.ts:1072`,
//! consumed via `safeParse` at `settings.ts:219`), so unknown keys never fail
//! a TS load either. Typed fields exist so the engine can ACCESS known
//! values — they are not a load-time acceptance gate.
//!
//! KNOWN DIVERGENCE (safe while nothing round-trips this struct to disk):
//! TS `.passthrough()` RETAINS unknown keys in the parsed/merged in-memory
//! settings; this typed struct DROPS them, so a merged `SettingsJson`
//! re-serialized to disk would lose them. No Rust path does that today —
//! `/effort`, `ConfigTool`, and the migrations crate all write settings via
//! raw `serde_json::Map` read-modify-write, which preserves unknown keys.
//!
//! `$schema` is NOT emitted (claude-code @ commit 6a25909 doesn't emit one)
//! but is kept as a typed field so a file that carries one round-trips it.
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// IDs can safely travel through CLI selectors without quoting ambiguity.
pub fn valid_fusion_strategy_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Panel completion policy. Missing settings retain the wait-all behavior.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FusionCompletionPolicy {
    #[default]
    WaitAll,
    /// After the first quorum, allow a fixed ten-second grace period.
    QuorumAfterGrace,
}

/// One explicitly configured Fusion model, named by the provider profile that
/// owns it plus that profile's wire model id — the same `(profile, model)` pair
/// `/model` switches to and `fusion::CatalogModel` is keyed by.
///
/// Fusion has two model ROLES (panel, analyst) and both of
/// them must be named here before a run may start. There is deliberately no
/// automatic ranking any more: a checked-in hint table used to pick panels and
/// the analyst on the operator's behalf, which meant the set of models a run
/// actually spent money on was invisible in the settings and changed whenever
/// the table or the live catalog did. `llm_runtime::fusion_hints` survives only
/// as the SUGGESTION source the `/fusion setup` wizard sorts its candidate list
/// by; nothing reads it at run time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FusionModelSelectionJson {
    /// Provider profile name (`anthropic`, `openai`, `openrouter`, ...).
    pub profile: String,
    /// Wire model id as that profile spells it.
    pub model: String,
}

impl FusionModelSelectionJson {
    /// Reject a half-written entry. `field` names the setting for the message.
    fn validate(&self, field: &str) -> Result<(), crate::settings::SettingsError> {
        use crate::settings::SettingsError::SchemaViolation;
        if self.profile.trim().is_empty() {
            return Err(SchemaViolation(format!(
                "{field}.profile must not be empty"
            )));
        }
        if self.model.trim().is_empty() {
            return Err(SchemaViolation(format!("{field}.model must not be empty")));
        }
        Ok(())
    }
}

/// Execution parameters in `fusion.strategies[].config`, also used for CLI
/// and managed runtime overrides. Missing strategy parameters use engine
/// defaults, never another strategy. Global controls below are populated only
/// during resolution and are rejected inside a persisted strategy config.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FusionSettingsJson {
    /// Master switch for the Agent listing. Default false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// `quality` or `fast`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset: Option<String>,
    /// Quality preset panel count (min 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality_panel_count: Option<u8>,
    /// Fast preset panel count (min 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fast_panel_count: Option<u8>,
    /// Hard cap 2..=8.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_panel: Option<u8>,
    /// Minimum successful panels before analysis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_successful_panels: Option<u8>,
    /// Continue when some panels fail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial_ok: Option<bool>,
    /// Opt-in early quorum completion; omitted means wait_all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_policy: Option<FusionCompletionPolicy>,
    /// Per-panel turn cap (1..=12).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel_max_turns: Option<u32>,
    /// Per-turn output token cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel_max_output_tokens_per_turn: Option<u32>,
    /// Per-turn reserved input tokens (not 1 byte = 1 token).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel_reserved_input_tokens_per_turn: Option<u32>,
    /// Optional hard reservation ceiling in nano-USD. This caps reserved spend
    /// up front; realized cost may end lower.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_reserved_nano_usd: Option<u64>,
    /// Analyst output cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyst_max_output_tokens: Option<u32>,
    /// Let the analyst check the panels' claims with read-only tools (Read,
    /// Grep, Glob) instead of comparing the reports blind. Analysis mode and
    /// the `quality` preset only. Costs several analyst turns, and the analyst
    /// then runs as a subagent rather than a single structured call. Default
    /// false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyst_tools: Option<bool>,
    /// Turn cap for the tool-using analyst (1..=12). Default 6.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyst_max_turns: Option<u32>,
    /// Panel idle timeout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel_idle_timeout_ms: Option<u64>,
    /// Panel total timeout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel_total_timeout_ms: Option<u64>,
    /// Analyst timeout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyst_timeout_ms: Option<u64>,
    /// End-to-end timeout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_timeout_ms: Option<u64>,
    /// Analyst protocol retries (0 or 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis_protocol_retries: Option<u8>,
    /// `/fusion` default cross-provider. `true` allows prompt egress beyond the
    /// parent provider/profile unless the caller explicitly requests same-provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slash_cross_provider_default: Option<bool>,
    /// Agent may request cross-provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_cross_provider_for_agent: Option<bool>,
    /// Fusion mode: the main model starts a Fusion run by default for
    /// substantial coding, review and planning work instead of only when it
    /// judges the extra cost worthwhile. Needs `enabled`. Default false. A host
    /// mode switch ("handle the next task in parallel") writes this key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proactive: Option<bool>,
    /// Hard allowlist of profile names. Empty = no extra restriction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_profiles: Option<Vec<String>>,
    /// The panel roster, in the operator's own priority order. A preset takes
    /// the FIRST `qualityPanelCount` / `fastPanelCount` entries, so the order
    /// is meaningful. Required: a run with no roster fails preflight with
    /// `FusionError::NotConfigured` rather than picking models by itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel_models: Option<Vec<FusionModelSelectionJson>>,
    /// The analyst (judge) that scores the panel reports. Required. It must be
    /// able to emit constrained JSON on its own profile's wire codec; that is a
    /// capability check made against the live catalog at preflight, not here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyst_model: Option<FusionModelSelectionJson>,
    /// Implement mode (`/fusion --implement`, Agent `fusion_mode: "implement"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implement: Option<FusionImplementSettingsJson>,
}

/// Typed `settings.fusion.implement` object: each panel changes the code in
/// its own git worktree and the host verifies it. Every field is `Option`;
/// the orchestrator applies the defaults.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct FusionImplementSettingsJson {
    /// Per-panel turn cap (1..=200). Default 40.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_turns: Option<u32>,
    /// Per-panel total timeout. Default 1_800_000.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel_timeout_ms: Option<u64>,
    /// End-to-end timeout of an implement run. Default 3_600_000.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_timeout_ms: Option<u64>,
    /// Commands the host runs, in order, in every panel's worktree once the
    /// panel is done (e.g. `cargo check --locked`). `/fusion --implement
    /// --verify <cmd>` replaces them for one run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_commands: Option<Vec<String>>,
    /// Per-command verification timeout. Default 600_000.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_timeout_ms: Option<u64>,
    /// Worktrees verified at once (1..=8). Default 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_concurrency: Option<u8>,
    /// Hours a panel worktree with changes is kept. Default 24.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retain_hours: Option<u32>,
    /// Implement mode refuses to start with less free disk than this where
    /// the worktrees go. Default 5 GiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_free_disk_bytes: Option<u64>,
    /// Implement runs the model starts whose quote is at most this many USD
    /// run without asking. Read from user and local settings only: a
    /// checked-in project file cannot turn on unattended spending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_approve_max_usd: Option<f64>,
}

/// Most verification commands one run executes per worktree.
pub const FUSION_MAX_VERIFY_COMMANDS: usize = 16;

impl FusionImplementSettingsJson {
    fn validate(&self) -> Result<(), crate::settings::SettingsError> {
        use crate::settings::SettingsError::SchemaViolation;
        if let Some(turns) = self.max_turns {
            if !(1..=200).contains(&turns) {
                return Err(SchemaViolation(
                    "fusion.implement.maxTurns must be in 1..=200".into(),
                ));
            }
        }
        for (name, value) in [
            ("fusion.implement.panelTimeoutMs", self.panel_timeout_ms),
            ("fusion.implement.totalTimeoutMs", self.total_timeout_ms),
            ("fusion.implement.verifyTimeoutMs", self.verify_timeout_ms),
        ] {
            if value == Some(0) {
                return Err(SchemaViolation(format!("{name} must be positive")));
            }
        }
        if let Some(n) = self.verify_concurrency {
            if !(1..=8).contains(&n) {
                return Err(SchemaViolation(
                    "fusion.implement.verifyConcurrency must be in 1..=8".into(),
                ));
            }
        }
        if let Some(commands) = &self.verify_commands {
            if commands.len() > FUSION_MAX_VERIFY_COMMANDS {
                return Err(SchemaViolation(format!(
                    "fusion.implement.verifyCommands may list at most {FUSION_MAX_VERIFY_COMMANDS} commands"
                )));
            }
            if commands.iter().any(|command| command.trim().is_empty()) {
                return Err(SchemaViolation(
                    "fusion.implement.verifyCommands entries must not be empty".into(),
                ));
            }
        }
        if let Some(usd) = self.auto_approve_max_usd {
            if !usd.is_finite() || usd < 0.0 {
                return Err(SchemaViolation(
                    "fusion.implement.autoApproveMaxUsd must be a non-negative number".into(),
                ));
            }
        }
        Ok(())
    }
}

impl FusionSettingsJson {
    /// Reject values that would make Fusion unusable or unbounded.
    ///
    /// Absent fields are not errors — the orchestrator fills runtime defaults.
    /// Invalid *present* values fail the settings load.
    pub fn validate(&self) -> Result<(), crate::settings::SettingsError> {
        self.validate_with_stage_defaults(true)
    }

    fn validate_with_stage_defaults(
        &self,
        use_stage_defaults: bool,
    ) -> Result<(), crate::settings::SettingsError> {
        use crate::settings::SettingsError::SchemaViolation;
        if self.partial_ok == Some(false)
            && self.completion_policy == Some(FusionCompletionPolicy::QuorumAfterGrace)
        {
            return Err(SchemaViolation(
                "fusion.completionPolicy quorum_after_grace requires fusion.partialOk=true".into(),
            ));
        }
        if let Some(preset) = self.preset.as_deref() {
            if preset != "quality" && preset != "fast" {
                return Err(SchemaViolation(format!(
                    "fusion.preset `{preset}` must be quality or fast"
                )));
            }
        }
        let max_panel = self.max_panel.unwrap_or(8);
        if !(2..=8).contains(&max_panel) {
            return Err(SchemaViolation("fusion.maxPanel must be in 2..=8".into()));
        }
        for (name, value) in [
            ("fusion.qualityPanelCount", self.quality_panel_count),
            ("fusion.fastPanelCount", self.fast_panel_count),
            ("fusion.minSuccessfulPanels", self.min_successful_panels),
        ] {
            if let Some(n) = value {
                if n < 2 {
                    return Err(SchemaViolation(format!("{name} must be at least 2")));
                }
                if n > max_panel {
                    return Err(SchemaViolation(format!(
                        "{name} must not exceed fusion.maxPanel"
                    )));
                }
            }
        }
        if let Some(turns) = self.panel_max_turns {
            // The `fusion-panel` agent definition
            // (`agent::builtins::fusion_panel_definition`) hard-codes
            // `max_turns: 12` and a request override only ever LOWERS it
            // (`.min()`), so the runner can never actually run a panel past
            // 12 turns. Accepting a configured value above that would only
            // inflate `budget::quote`'s per-turn reservation (up to 2.7x)
            // for turns that could never be spent — a spurious
            // `BudgetExceeded` (F002).
            if !(1..=12).contains(&turns) {
                return Err(SchemaViolation(
                    "fusion.panelMaxTurns must be in 1..=12".into(),
                ));
            }
        }
        for (name, value) in [
            (
                "fusion.panelMaxOutputTokensPerTurn",
                self.panel_max_output_tokens_per_turn,
            ),
            (
                "fusion.panelReservedInputTokensPerTurn",
                self.panel_reserved_input_tokens_per_turn,
            ),
            (
                "fusion.analystMaxOutputTokens",
                self.analyst_max_output_tokens,
            ),
        ] {
            if let Some(n) = value {
                if n == 0 {
                    return Err(SchemaViolation(format!("{name} must be positive")));
                }
            }
        }
        if let Some(turns) = self.analyst_max_turns {
            // The `fusion-analyst` agent definition
            // (`agent::builtins::fusion_analyst_definition`) caps at 12.
            if !(1..=12).contains(&turns) {
                return Err(SchemaViolation(
                    "fusion.analystMaxTurns must be in 1..=12".into(),
                ));
            }
        }
        if let Some(retries) = self.analysis_protocol_retries {
            if retries > 1 {
                return Err(SchemaViolation(
                    "fusion.analysisProtocolRetries must be 0 or 1".into(),
                ));
            }
        }
        // Default kept in lockstep with `fusion::FusionRuntimeConfig::defaults`
        // (F004) — both must agree so an absent `fusion.totalTimeoutMs` passes
        // this validator and then the runtime config builds successfully.
        let total = self.total_timeout_ms.unwrap_or(1_200_000);
        if total == 0 {
            return Err(SchemaViolation(
                "fusion.totalTimeoutMs must be positive".into(),
            ));
        }
        for (name, value) in [
            ("fusion.panelIdleTimeoutMs", self.panel_idle_timeout_ms),
            ("fusion.panelTotalTimeoutMs", self.panel_total_timeout_ms),
            ("fusion.analystTimeoutMs", self.analyst_timeout_ms),
        ] {
            // Finding [15]: same per-file hazard the stage-SUM check below
            // is deliberately gated against — a tier that sets a stage
            // field but not `totalTimeoutMs` has no opinion on the total;
            // it may be raised in a DIFFERENT tier. Defaulting `total` to
            // the runtime's restrictive 1_200_000 here (unconditionally,
            // before this gate) rejected a file whose merged view is fine
            // (e.g. this tier setting `panelTotalTimeoutMs: 1500000` while
            // a user tier sets `totalTimeoutMs: 2400000`), and
            // `read_layer_or_skip` silently dropped that tier's unrelated
            // `permissions`/`hooks`/`model` along with it.
            // `FusionRuntimeConfig::from_settings` re-checks the identical
            // per-stage-vs-total invariant on the MERGED view for
            // `panelTotalTimeoutMs` and `analystTimeoutMs` — each is a
            // term of its stage-sum
            // check (fusion/src/config.rs). `panelIdleTimeoutMs` is NOT a
            // term of that sum, so nothing re-checks it once this gate
            // closes; see the same-file `panelIdleTimeoutMs` vs
            // `panelTotalTimeoutMs` check below, which restores the
            // invariant that actually governs it (Finding [24]).
            if let Some(stage) = value {
                if self.total_timeout_ms.is_some() && stage > total {
                    return Err(SchemaViolation(format!(
                        "{name} must not exceed fusion.totalTimeoutMs"
                    )));
                }
            }
            if let Some(stage) = value {
                if stage == 0 {
                    return Err(SchemaViolation(format!("{name} must be positive")));
                }
            }
        }
        // Finding [24]: `panelIdleTimeoutMs` is the one stage field above
        // that is NOT a term of `FusionRuntimeConfig::from_settings`'s
        // stage-sum re-check (fusion/src/config.rs), and the
        // `totalTimeoutMs`-gated loop above says nothing about it either —
        // the invariant that actually governs it is not "<= totalTimeoutMs"
        // anyway: the panel-level stall detector (`stall_timeout_ms`,
        // fusion/src/panel.rs) is only ever reachable while the panel
        // itself is still running, i.e. while
        // `panelIdleTimeoutMs <= panelTotalTimeoutMs`. Check that
        // invariant directly, same-file only (no cross-tier hazard: both
        // sides must be present IN THIS FILE, so a tier that sets only one
        // of them is left to the other tier/default exactly as before —
        // `FusionRuntimeConfig::from_settings` re-checks the identical
        // invariant on the merged view, comparing the merged/defaulted
        // `panel_total_timeout_ms` against the pre-default
        // `panel_idle_timeout_ms` — but ONLY when some tier actually set
        // `panelIdleTimeoutMs` at all, so a merged DEFAULT idle value
        // (180_000) can never trip that check just because a different
        // tier lowered `panelTotalTimeoutMs` below it; a settings file that
        // never mentions `panelIdleTimeoutMs` must not be rejected over a
        // field it never touched. Same gating pattern as the stage-sum and
        // min-successful-panels merged-view checks beside it. Independent
        // of validation, `panel::panel_stall_timeout_ms` also clamps the
        // watchdog deadline at the spawn use site as defense in depth for a
        // config built in-process without going through `from_settings` at
        // all).
        if let (Some(idle), Some(panel_total)) =
            (self.panel_idle_timeout_ms, self.panel_total_timeout_ms)
        {
            if idle > panel_total {
                return Err(SchemaViolation(
                    "fusion.panelIdleTimeoutMs must not exceed fusion.panelTotalTimeoutMs".into(),
                ));
            }
        }
        // F004: a run whose panels all completed must not be able to report
        // "timed out before any panel completed" just because the analyst
        // retry loop, summed with the panel stage, can
        // exceed the end-to-end deadline. Defaults here mirror
        // `fusion::FusionRuntimeConfig::defaults`.
        //
        // Same per-file hazard as the `minSuccessfulPanels` check above, in
        // BOTH directions: only run this comparison when `totalTimeoutMs` is
        // present IN THIS FILE *and* at least one of the stage fields
        // is too. A tier that sets stage fields but not `totalTimeoutMs` has
        // no opinion on the total — it may be raised in a different tier —
        // so defaulting `total` to the runtime's 1_200_000 here would reject
        // a file whose merged view is fine (e.g. a project tier setting only
        // `panelTotalTimeoutMs: 900000` while a user tier sets
        // `totalTimeoutMs: 1800000`), and `read_layer_or_skip` would then
        // silently drop that tier's unrelated `permissions`/`hooks`/`model`
        // along with it. `FusionRuntimeConfig::from_settings` re-checks the
        // identical invariant on the MERGED view and fails only the fusion
        // run, which is the right blast radius for a genuine violation.
        if self.total_timeout_ms.is_some()
            && (self.panel_total_timeout_ms.is_some() || self.analyst_timeout_ms.is_some())
            && (use_stage_defaults
                || (self.panel_total_timeout_ms.is_some()
                    && self.analyst_timeout_ms.is_some()
                    && self.analysis_protocol_retries.is_some()))
        {
            let panel_total = self.panel_total_timeout_ms.unwrap_or(600_000);
            let analyst = self.analyst_timeout_ms.unwrap_or(120_000);
            let retries = u64::from(self.analysis_protocol_retries.unwrap_or(1));
            let stage_sum = panel_total.saturating_add(analyst.saturating_mul(1 + retries));
            if stage_sum > total {
                return Err(SchemaViolation(format!(
                    "fusion.panelTotalTimeoutMs + fusion.analystTimeoutMs*(1+fusion.analysisProtocolRetries) ({stage_sum}) must not exceed fusion.totalTimeoutMs ({total})"
                )));
            }
        }
        // F011 item 6: `minSuccessfulPanels` above BOTH preset panel counts
        // can never be met by an automatic run — the runtime would silently
        // clamp it at spawn time instead of ever meeting the documented bar.
        //
        // This is a per-FILE validator (`read_settings_file` calls it on
        // each settings tier individually, before merging), so unlike the
        // other checks in this function it must NOT fill in defaults for an
        // absent counterpart field: a project-tier file that sets only
        // `minSuccessfulPanels` has no opinion on `qualityPanelCount` /
        // `fastPanelCount` — those may come from a different tier — and
        // defaulting them here would reject a file whose MERGED view is
        // perfectly valid, silently dropping that file's permissions/hooks/
        // model settings along with it (see `read_layer_or_skip`). Only
        // compare when at least one of the two counts is present IN THIS
        // SAME FILE; take `min` over whichever of them actually appear.
        if let Some(min_successful) = self.min_successful_panels {
            let smallest_present_preset = match (self.quality_panel_count, self.fast_panel_count) {
                (Some(quality), Some(fast)) => Some(quality.min(fast)),
                (Some(quality), None) => Some(quality),
                (None, Some(fast)) => Some(fast),
                (None, None) => None,
            };
            if let Some(smallest_preset) = smallest_present_preset {
                if min_successful > smallest_preset {
                    return Err(SchemaViolation(format!(
                        "fusion.minSuccessfulPanels ({min_successful}) must not exceed min(fusion.qualityPanelCount, fusion.fastPanelCount) ({smallest_preset})"
                    )));
                }
            }
        }
        self.validate_model_roles(max_panel)?;
        if let Some(implement) = &self.implement {
            implement.validate()?;
        }
        Ok(())
    }

    /// Shape checks for the three model-role settings.
    ///
    /// Deliberately NOT a liveness check: whether a named `(profile, model)`
    /// exists, is reachable with the operator's credentials, has usable
    /// capacity, or can emit constrained JSON are all facts about the live
    /// catalog, and a settings file that names a model the current machine
    /// cannot reach must still load (the same file syncs across machines).
    /// Those checks run at Fusion preflight, where they can name the exact
    /// route and cost nothing when Fusion is never used.
    fn validate_model_roles(&self, max_panel: u8) -> Result<(), crate::settings::SettingsError> {
        use crate::settings::SettingsError::SchemaViolation;
        if let Some(analyst) = self.analyst_model.as_ref() {
            analyst.validate("fusion.analystModel")?;
        }
        let Some(panels) = self.panel_models.as_ref() else {
            return Ok(());
        };
        for (index, entry) in panels.iter().enumerate() {
            entry.validate(&format!("fusion.panelModels[{index}]"))?;
        }
        if panels.len() < 2 {
            return Err(SchemaViolation(format!(
                "fusion.panelModels must name at least 2 models (found {})",
                panels.len()
            )));
        }
        // `max_panel` is this file's own value or the 8 hard cap; either way a
        // roster longer than it could never be spawned in full, and silently
        // truncating it would hide models the operator believes are running.
        if panels.len() > usize::from(max_panel) {
            return Err(SchemaViolation(format!(
                "fusion.panelModels has {} entries, exceeding fusion.maxPanel ({max_panel})",
                panels.len()
            )));
        }
        // Same-file only, for the per-file hazard the preset check above
        // documents: a tier that sets only `minSuccessfulPanels` has no
        // opinion on the roster, which may live in another tier.
        // `FusionRuntimeConfig::from_settings` re-checks this on the merged
        // view, where both sides are concrete.
        if let Some(min_successful) = self.min_successful_panels {
            if panels.len() < usize::from(min_successful) {
                return Err(SchemaViolation(format!(
                    "fusion.panelModels has {} entries, fewer than fusion.minSuccessfulPanels ({min_successful})",
                    panels.len()
                )));
            }
        }
        // Exact-pair duplicates only. Two GATEWAY spellings of one underlying
        // model (`openai/gpt-5.6-sol` behind openrouter and `gpt-5.6-sol`
        // behind openai) are also a real defect — a two-model "ensemble" that
        // is one model twice — but detecting that needs the canonical-key
        // normaliser that lives with the resolver, so it is caught at
        // preflight instead, where the error can name both routes.
        for (index, entry) in panels.iter().enumerate() {
            if panels[..index]
                .iter()
                .any(|earlier| earlier.profile == entry.profile && earlier.model == entry.model)
            {
                return Err(SchemaViolation(format!(
                    "fusion.panelModels lists `{}/{}` twice",
                    entry.profile, entry.model
                )));
            }
        }
        Ok(())
    }
}

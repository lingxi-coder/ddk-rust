// Reduced from LingXi `harness-runtime/crates/core/src/host/model_capabilities.rs`: only what the tools here use.
//! Current Claude Code 2.1.319 baked model capabilities. Native model/env/served
//! lookups are separate consumers: an absent baked capability is not an explicit
//! negative observation. The current table preserves every capability string.

/// Current native baked capability array for a canonical model id.
/// Unknown identities have no baked observations.
#[must_use]
pub fn capabilities_for(model_id: &str) -> &'static [&'static str] {
    match model_id {
        "claude-3-5-haiku" => &["total_tokens_reminder", "tool_loaded_text"],
        "claude-haiku-4-5" => &[
            "context_management",
            "total_tokens_reminder",
            "tool_loaded_text",
        ],
        "claude-haiku-5-5" => &[
            "effort",
            "max_effort",
            "xhigh_effort",
            "adaptive_thinking",
            "mid_conv_tool_change",
            "context_management",
            "rejects_disabled_thinking",
            "per_turn_effort",
            "lean_prompt",
            "org_locked_thinking",
            "haiku_5_5_early_stopping_guidance",
            "total_tokens_reminder",
            "tool_loaded_text",
        ],
        "claude-3-5-sonnet" => &["total_tokens_reminder", "tool_loaded_text"],
        "claude-3-7-sonnet" => &["total_tokens_reminder", "tool_loaded_text"],
        "claude-sonnet-4-0" => &[
            "context_management",
            "total_tokens_reminder",
            "tool_loaded_text",
        ],
        "claude-sonnet-4-5" => &[
            "context_management",
            "total_tokens_reminder",
            "tool_loaded_text",
        ],
        "claude-sonnet-4-6" => &[
            "effort",
            "max_effort",
            "adaptive_thinking",
            "context_management",
            "total_tokens_reminder",
            "tool_loaded_text",
        ],
        "claude-sonnet-5" => &[
            "effort",
            "max_effort",
            "xhigh_effort",
            "adaptive_thinking",
            "context_management",
            "total_tokens_reminder",
            "tool_loaded_text",
        ],
        "claude-sonnet-5-6" | "claude-sonnet-5-5" => &[
            "effort",
            "max_effort",
            "xhigh_effort",
            "adaptive_thinking",
            "mid_conv_tool_change",
            "context_management",
            "rejects_disabled_thinking",
            "per_turn_effort",
            "per_turn_timing",
            "lean_prompt",
            "refusal_fallback",
            "silent_turn_reminder",
            "org_locked_thinking",
            "tool_loaded_text",
        ],
        "claude-opus-4-0" => &[
            "context_management",
            "total_tokens_reminder",
            "tool_loaded_text",
        ],
        "claude-opus-4-1" => &[
            "context_management",
            "total_tokens_reminder",
            "tool_loaded_text",
        ],
        "claude-opus-4-5" => &[
            "context_management",
            "total_tokens_reminder",
            "tool_loaded_text",
        ],
        "claude-opus-4-6" => &[
            "effort",
            "max_effort",
            "adaptive_thinking",
            "context_management",
            "total_tokens_reminder",
            "tool_loaded_text",
        ],
        "claude-opus-4-7" => &[
            "effort",
            "max_effort",
            "xhigh_effort",
            "adaptive_thinking",
            "context_management",
            "total_tokens_reminder",
            "tool_loaded_text",
        ],
        "claude-opus-4-8" => &[
            "effort",
            "max_effort",
            "xhigh_effort",
            "adaptive_thinking",
            "mid_conv_tool_change",
            "context_management",
            "fast_mode",
            "lean_prompt",
            "total_tokens_reminder",
            "tool_loaded_text",
        ],
        "claude-opus-5" => &[
            "effort",
            "max_effort",
            "xhigh_effort",
            "adaptive_thinking",
            "mid_conv_tool_change",
            "context_management",
            "thinking_disabled_effort_cap",
            "fast_mode",
            "lean_prompt",
            "refusal_fallback",
            "opus_5_prompt_bundle",
            "total_tokens_reminder",
            "tool_loaded_text",
        ],
        "claude-opus-5-6" | "claude-opus-5-5" => &[
            "effort",
            "max_effort",
            "xhigh_effort",
            "adaptive_thinking",
            "rejects_disabled_thinking",
            "mid_conv_tool_change",
            "per_turn_effort",
            "per_turn_timing",
            "context_management",
            "fast_mode",
            "lean_prompt",
            "refusal_fallback",
            "opus_5_5_prompt_bundle",
            "tool_loaded_text",
        ],
        "claude-fable-5" => &[
            "effort",
            "max_effort",
            "xhigh_effort",
            "adaptive_thinking",
            "rejects_disabled_thinking",
            "mid_conv_tool_change",
            "context_management",
            "lean_prompt",
            "fable_5_mitigations",
            "refusal_fallback",
            "total_tokens_reminder",
            "tool_loaded_text",
        ],
        "claude-fable-5-1" => &[
            "effort",
            "max_effort",
            "xhigh_effort",
            "adaptive_thinking",
            "rejects_disabled_thinking",
            "mid_conv_tool_change",
            "per_turn_effort",
            "per_turn_timing",
            "context_management",
            "lean_prompt",
            "fable_5_mitigations",
            "refusal_fallback",
            "fable_5_1_prompt_bundle",
            "total_tokens_reminder",
            "tool_loaded_text",
        ],
        "claude-mythos-5" => &["total_tokens_reminder", "tool_loaded_text"],
        "claude-mythos-5-1" => &[
            "effort",
            "max_effort",
            "xhigh_effort",
            "adaptive_thinking",
            "rejects_disabled_thinking",
            "mid_conv_tool_change",
            "per_turn_timing",
            "context_management",
            "lean_prompt",
            "fable_5_mitigations",
            "fable_5_1_prompt_bundle",
            "total_tokens_reminder",
            "tool_loaded_text",
        ],
        _ => &[],
    }
}

const KNOWN_MODEL_IDS: &[&str] = &[
    "claude-3-5-sonnet",
    "claude-3-7-sonnet",
    "claude-sonnet-4-0",
    "claude-sonnet-4-5",
    "claude-sonnet-4-6",
    "claude-sonnet-5-6",
    "claude-sonnet-5-5",
    "claude-mythos-5-1",
    "claude-3-5-haiku",
    "claude-haiku-4-5",
    "claude-haiku-5-5",
    "claude-fable-5-1",
    "claude-sonnet-5",
    "claude-opus-4-0",
    "claude-opus-4-1",
    "claude-opus-4-5",
    "claude-opus-4-6",
    "claude-opus-4-7",
    "claude-opus-4-8",
    "claude-opus-5-6",
    "claude-opus-5-5",
    "claude-mythos-5",
    "claude-fable-5",
    "claude-opus-5",
    "claude-3-opus",
    "claude-3-sonnet",
    "claude-3-haiku",
];

/// Exact model ids in the pinned 2.1.319 baked catalog. Transport aliases
/// are normalized independently from the entries' capability observations.
const NATIVE_BAKED_MODEL_CATALOG_IDS: &[&str] = &[
    "claude-3-5-haiku",
    "claude-haiku-4-5",
    "claude-haiku-5-5",
    "claude-3-5-sonnet",
    "claude-3-7-sonnet",
    "claude-sonnet-4-0",
    "claude-sonnet-4-5",
    "claude-sonnet-4-6",
    "claude-sonnet-5",
    "claude-sonnet-5-6",
    "claude-sonnet-5-5",
    "claude-opus-4-0",
    "claude-opus-4-1",
    "claude-opus-4-5",
    "claude-opus-4-6",
    "claude-opus-4-7",
    "claude-opus-4-8",
    "claude-opus-5",
    "claude-opus-5-6",
    "claude-opus-5-5",
    "claude-fable-5",
    "claude-fable-5-1",
    "claude-mythos-5",
    "claude-mythos-5-1",
];

fn catalog_canonical_id(model_id: &str) -> Option<&'static str> {
    match model_id {
        "claude-3-5-haiku-20241022"
        | "claude-3-5-haiku-20241022-v1:0"
        | "claude-3-5-haiku@20241022" => Some("claude-3-5-haiku"),
        "claude-haiku-4-5-20251001"
        | "claude-haiku-4-5-20251001-v1:0"
        | "claude-haiku-4-5@20251001" => Some("claude-haiku-4-5"),
        "claude-3-5-sonnet-20241022"
        | "claude-3-5-sonnet-20241022-v2:0"
        | "claude-3-5-sonnet-v2@20241022" => Some("claude-3-5-sonnet"),
        "claude-3-7-sonnet-20250219"
        | "claude-3-7-sonnet-20250219-v1:0"
        | "claude-3-7-sonnet@20250219" => Some("claude-3-7-sonnet"),
        "claude-sonnet-4"
        | "claude-sonnet-4-20250514"
        | "claude-sonnet-4-20250514-v1:0"
        | "claude-sonnet-4@20250514" => Some("claude-sonnet-4-0"),
        "claude-sonnet-4-5-20250929"
        | "claude-sonnet-4-5-20250929-v1:0"
        | "claude-sonnet-4-5@20250929" => Some("claude-sonnet-4-5"),
        "claude-opus-4"
        | "claude-opus-4-20250514"
        | "claude-opus-4-20250514-v1:0"
        | "claude-opus-4@20250514" => Some("claude-opus-4-0"),
        "claude-opus-4-1-20250805"
        | "claude-opus-4-1-20250805-v1:0"
        | "claude-opus-4-1@20250805" => Some("claude-opus-4-1"),
        "claude-opus-4-5-20251101"
        | "claude-opus-4-5-20251101-v1:0"
        | "claude-opus-4-5@20251101" => Some("claude-opus-4-5"),
        "claude-opus-4-6-v1" => Some("claude-opus-4-6"),
        _ => None,
    }
}

fn known_wrapper_suffix(suffix: &str) -> bool {
    if suffix.is_empty() || suffix == "-eap" {
        return true;
    }
    if let Some(date) = suffix.strip_prefix('@') {
        return date.len() == 8 && date.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(version) = suffix.strip_prefix("-v") {
        let mut parts = version.split(':');
        return parts
            .next()
            .is_some_and(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            && parts
                .next()
                .is_some_and(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            && parts.next().is_none();
    }
    if let Some(date) = suffix.strip_prefix('-') {
        if date.len() == 8 && date.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
        if let Some((date, version)) = date.split_once("-v") {
            let mut version_parts = version.split(':');
            return date.len() == 8
                && date.bytes().all(|b| b.is_ascii_digit())
                && version_parts.next().is_some_and(|part| {
                    !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())
                })
                && version_parts.next().is_some_and(|part| {
                    !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())
                })
                && version_parts.next().is_none();
        }
    }
    false
}

fn claude_transport_candidate(model_id: &str) -> Option<&str> {
    if model_id.starts_with("claude-") {
        return Some(model_id);
    }
    if let Some(candidate) = model_id.strip_prefix("anthropic.") {
        return candidate.starts_with("claude-").then_some(candidate);
    }
    let (region, candidate) = model_id.split_once(".anthropic.")?;
    matches!(region, "us" | "eu" | "apac" | "global")
        .then_some(candidate)
        .filter(|candidate| candidate.starts_with("claude-"))
}

/// Strip the decorations a model id can carry before a registry lookup:
/// a provider/profile prefix (`openrouter/anthropic/…`), a `[1m]` context
/// suffix, an `-eap` early-access suffix, and the standard dated/cloud
/// transport wrappers around a canonical Claude id.
#[must_use]
pub fn normalize_model_id(model_id: &str) -> String {
    let bare = model_id.rsplit('/').next().unwrap_or(model_id);
    let bare = bare.split('[').next().unwrap_or(bare);
    let lower = bare.trim().to_ascii_lowercase();
    let Some(candidate) = claude_transport_candidate(&lower) else {
        return lower;
    };
    let without_eap = candidate.strip_suffix("-eap").unwrap_or(candidate);
    if let Some(canonical) = catalog_canonical_id(without_eap) {
        return canonical.to_owned();
    }
    KNOWN_MODEL_IDS
        .iter()
        .find(|known| {
            without_eap
                .strip_prefix(**known)
                .is_some_and(known_wrapper_suffix)
        })
        .map_or_else(|| without_eap.to_string(), |known| (*known).to_string())
}

/// Whether the normalized identity has an entry in Native's baked model
/// catalog. This distinguishes an absent capability on a known model from an
/// unknown model whose Native fallback is capability-enabled.
#[must_use]
pub fn is_known_model_id(model_id: &str) -> bool {
    let canonical = normalize_model_id(model_id);
    NATIVE_BAKED_MODEL_CATALOG_IDS.contains(&canonical.as_str())
}

/// Native `Rw`: an explicit environment or served denial differs from absence.
#[must_use]
pub fn prompt_capability(
    model_id: &str,
    capability: &str,
    environment: Option<&str>,
    served: Option<bool>,
) -> Option<bool> {
    let canonical = normalize_model_id(model_id);
    capability_override(&canonical, capability, environment)
        .or(served)
        .or_else(|| {
            capabilities_for(&canonical)
                .contains(&capability)
                .then_some(true)
        })
}

/// Native `jx` defaults, with route-owned served and client-data observations.
#[must_use]
pub fn prompt_feature_enabled(
    model_id: &str,
    capability: &str,
    environment: Option<&str>,
    served: Option<bool>,
    client_data: Option<bool>,
) -> bool {
    if let Some(observed) = prompt_capability(model_id, capability, environment, served) {
        return observed;
    }
    let family_default =
        (matches!(
            capability,
            "turn_updates"
                | "bash_output_audience_note"
                | "silent_turn_reminder"
                | "thinking_display_updates"
        ) && prompt_capability(model_id, "fable_5_1_prompt_bundle", environment, None)
            == Some(true))
            || (matches!(capability, "bison_cairn" | "larch_cistern")
                && prompt_capability(model_id, "opus_5_prompt_bundle", environment, None)
                    == Some(true))
            || (matches!(
                capability,
                "silent_turn_reminder" | "quizzical_shore" | "original_games_guidance"
            ) && prompt_capability(model_id, "opus_5_5_prompt_bundle", environment, None)
                == Some(true));
    client_data.unwrap_or(family_default)
}

/// Native `_t`/`ce`, after the owning route has resolved the canonical model.
#[must_use]
pub fn claude_lean_prompt_allowed(
    model_id: &str,
    environment: Option<&str>,
    served: Option<bool>,
    simple_override: Option<&str>,
    configured_simple: bool,
) -> bool {
    if model_id.is_empty() {
        return false;
    }
    if super::env::is_env_truthy(simple_override) {
        return true;
    }
    if super::env::is_env_defined_falsy(simple_override) {
        return false;
    }
    if let Some(observed) = prompt_capability(model_id, "lean_prompt", environment, served) {
        return observed || configured_simple;
    }
    let canonical = normalize_model_id(model_id);
    let standard = canonical.contains("claude-3-")
        || canonical.contains("haiku")
        || canonical.contains("sonnet")
        || matches!(
            canonical.as_str(),
            "claude-opus-4-0"
                | "claude-opus-4-1"
                | "claude-opus-4-5"
                | "claude-opus-4-6"
                | "claude-opus-4-7"
        );
    !standard || configured_simple
}

/// Session environment defaults. Route-level served observations use the pure gate.
#[must_use]
pub fn prompt_capabilities_environment() -> Option<String> {
    super::env::var_with_legacy(
        branding::MODEL_CAPABILITIES_ENV,
        "CLAUDE_CODE_MODEL_CAPABILITIES",
    )
}

/// Session environment defaults. Route-level served observations use the pure gate.
#[must_use]
pub fn claude_lean_prompt_for(model_id: &str) -> bool {
    let environment = prompt_capabilities_environment();
    let simple = std::env::var("LINGXI_SIMPLE_SYSTEM_PROMPT")
        .or_else(|_| std::env::var("CLAUDE_CODE_SIMPLE_SYSTEM_PROMPT"))
        .ok();
    claude_lean_prompt_allowed(
        model_id,
        environment.as_deref(),
        None,
        simple.as_deref(),
        false,
    )
}

/// Observations supplied to Native's `ie` temporal-hare selection.
#[derive(Debug, Clone, Copy, Default)]
pub struct LeanRewriteInputs<'a> {
    pub environment: Option<&'a str>,
    pub served: Option<bool>,
    pub client_data: Option<bool>,
    pub compiled_only: bool,
    pub lean_prompt: bool,
    pub cohort: bool,
    pub feature_enabled: bool,
}

#[must_use]
pub fn lean_rewrite_allowed(model_id: &str, input: LeanRewriteInputs<'_>) -> bool {
    let observed = prompt_capability(model_id, "temporal_hare", input.environment, input.served);
    if observed == Some(false) {
        return false;
    }
    if input.compiled_only {
        return observed == Some(true) && input.lean_prompt;
    }
    if observed != Some(true) && input.client_data != Some(true) {
        return input.cohort && input.lean_prompt && input.feature_enabled;
    }
    input.lean_prompt
        && prompt_feature_enabled(
            model_id,
            "temporal_hare",
            input.environment,
            input.served,
            input.client_data,
        )
}

/// Rewritten text is independently gated from the lean prompt itself.
#[must_use]
pub fn lean_rewrite_for(model_id: &str) -> bool {
    let environment = prompt_capabilities_environment();
    lean_rewrite_allowed(
        model_id,
        LeanRewriteInputs {
            environment: environment.as_deref(),
            lean_prompt: claude_lean_prompt_for(model_id),
            ..Default::default()
        },
    )
}

/// Native N8r: later matching capability entries replace earlier observations.
/// The model identity is supplied by the caller; selectors remain case-sensitive.
#[must_use]
pub fn capability_override(
    model: &str,
    capability: &str,
    environment: Option<&str>,
) -> Option<bool> {
    let identity = model.replace("[1m]", "").replace("[1M]", "");
    let mut observed = None;
    for entry in environment.into_iter().flat_map(|value| value.split(';')) {
        let values = if let Some((selector, values)) = entry.split_once('=') {
            let selector = super::effort::trim_js_whitespace(selector);
            if selector.is_empty()
                || !selector.strip_suffix('*').map_or_else(
                    || identity == selector,
                    |prefix| identity.starts_with(prefix),
                )
            {
                continue;
            }
            values
        } else {
            entry
        };
        for value in values.split(',') {
            let value = super::effort::trim_js_whitespace(value);
            let enabled = !value.starts_with('-');
            if value.strip_prefix('-').unwrap_or(value) == capability {
                observed = Some(enabled);
            }
        }
    }
    observed
}

/// Model-selected system-prompt family.
///
/// Claude transports share Claude's model-specific prompt behavior. Every
/// non-Claude provider/model stays on LingXi's complete harness; a future
/// third-party model can never inherit a short Claude prompt merely because it
/// is absent from the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptProfile {
    /// Claude's capability-gated short prompt.
    ClaudeLean,
    /// Claude's standard prompt.
    ClaudeStandard,
    /// LingXi's complete multi-provider prompt.
    FullHarness,
}

/// Resolve the prompt family for a model id, including provider/cloud wrappers.
#[must_use]
pub fn prompt_profile_for(model_id: &str) -> PromptProfile {
    let canonical = normalize_model_id(model_id);
    if !canonical.starts_with("claude-") {
        return PromptProfile::FullHarness;
    }
    if claude_lean_prompt_for(&canonical) {
        PromptProfile::ClaudeLean
    } else {
        PromptProfile::ClaudeStandard
    }
}

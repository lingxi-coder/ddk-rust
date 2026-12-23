// Reduced from LingXi `harness-runtime/crates/llm-runtime/src/model/thinking.rs`: only what the tools here use.
//! Thinking-mode model predicates and per-request thinking configuration.
//!
//! Ports claude-code's thinking gating from `services/api/claude.ts:1596-1630`
//! (`modelSupportsThinking`, `modelSupportsAdaptiveThinking`,
//! `getMaxThinkingTokensForModel`) onto the orchestrator's request-build path.
//!
//! ## Canonical-name handling
//!
//! These predicates compare the model's **canonical** name (date suffix stripped)
//! for either a `claude-3-` prefix (thinking support) or exact membership in the
//! adaptive-thinking set. The canonical names this module must distinguish —
//! `claude-opus-4-8`, `claude-opus-4-7`, `claude-fable-5-1`, `claude-mythos-5-1`,
//! `claude-sonnet-4-6` — are finer-grained than `compaction`'s
//! `firstPartyNameToCanonical` (which collapses `claude-opus-4-8` → `claude-opus-4`).
//! We therefore carry a dedicated [`canonical`] helper here that preserves the
//! full family-version so the exact-equality adaptive set is byte-faithful to the
//! v2.1.183 binary.

/// Session/request thinking configuration, mirroring claude-code's resolved
/// `thinking` intent before it is rendered into the Anthropic `thinking` field.
///
/// `Default` is [`ThinkingConfig::Adaptive`] — claude-code's default for
/// adaptive-capable models (`alwaysThinkingEnabled` true by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
pub enum ThinkingConfig {
    /// Provider-owned automatic mode. No thinking/reasoning override is sent.
    Automatic,
    /// Thinking is off — no `thinking` field, and `temperature:1` is sent.
    Disabled,
    /// Adaptive thinking — the model decides depth (default).
    #[default]
    Adaptive,
    /// Fixed thinking budget cap.
    Enabled {
        /// Requested maximum thinking-budget tokens.
        budget_tokens: u32,
    },
}

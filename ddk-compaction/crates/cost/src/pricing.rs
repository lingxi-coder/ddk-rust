// Reduced from LingXi `harness-runtime/crates/cost/src/pricing.rs`: only the classes of tokens.
//! Classes of tokens.

use serde::{Deserialize, Serialize};

/// Classification of a billable token category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TokenClass {
    /// Input (prompt) tokens.
    Input,
    /// Output (completion) tokens.
    Output,
    /// Tokens written into the prompt cache (standard 5-minute TTL).
    CacheWrite,
    /// Tokens read from the prompt cache (typically discounted).
    CacheRead,
    /// Reasoning / thinking output tokens (some providers bill separately).
    ReasoningOutput,
    /// Tokens written into the ephemeral 1-hour prompt cache.
    ///
    /// Mirrors `promptCacheWrite1hTokens` / `cache_creation.ephemeral_1h_input_tokens`
    /// in the API response (binary `B2u`, offset 195362200). Billed at a higher rate
    /// than the standard 5-minute cache write tier (e.g. sonnet: $6/Mtok vs $3.75/Mtok).
    ///
    /// The API field `cache_creation.ephemeral_1h_input_tokens` is retained by
    /// the llm-runtime Anthropic codec and mapped to this token class by the
    /// orchestrator cost bridge when present.
    CacheWrite1h,
}

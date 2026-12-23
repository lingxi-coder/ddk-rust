// Reduced from LingXi `harness-runtime/crates/agent/src/observer_text.rs`: only what the tools here use.
//! The model-facing text surfaces of the observer-agent pairing, ported from
//! claude-code 2.1.270 byte for byte.
//!
//! These are the pieces where drift is invisible: nothing fails if a word
//! changes, the observer just gets briefed differently forever. Every string
//! here is locked against `test-harness/src/parity/fixtures/
//! cc_2_1_270_observer_agent.json`, which was captured from the plaintext-JS
//! regions of the 2.1.270 bundle.
//!
//! Oracle symbols: `oBn` (framing prompt), `ebn` (digest postamble), `UIo`
//! (activity rendering), `cW` (tag escaping), `OL` (truncation), `cJ`
//! (envelope-name slug).
//!
//! ⚠️ Minified names are chunk-local. Re-capturing any of this means scoping
//! the grep to the chunk that DEFINES the symbol — an unscoped `var Je=` finds
//! a different chunk's string, which is how this capture went wrong once.

/// Oracle `cJ`: an envelope name is used inside a tag, so it is reduced to
/// `[A-Za-z0-9_-]` and falls back to `agent` when nothing survives.
#[must_use]
pub fn envelope_name(raw: &str) -> String {
    let slug: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if slug.is_empty() {
        "agent".to_string()
    } else {
        slug
    }
}

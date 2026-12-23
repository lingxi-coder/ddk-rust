// Reduced from LingXi `harness-runtime/crates/agent/src/catalog.rs`: only what the tools here use.
//! Agent catalog loader (M6-07).
//!
//! Reads markdown files from one or more `agents/` directories, parses the
//! YAML frontmatter, and projects each file into an
//! [`crate::definition::AgentDefinition`].
//!
//! Frontmatter shape (claude-code compatible — subset relevant to v0.7.0):
//! ```yaml
//! ---
//! name: reviewer
//! description: Reviews code for security and correctness.
//! tools: [Read, Grep, Bash]
//! model: sonnet
//! ---
//! Body of the system prompt goes here.
//! ```
//!
//! Files without a `---`-delimited YAML frontmatter block, or with
//! malformed YAML, are skipped at the loader level (logged via
//! `tracing::warn!`). The exposed [`parse_agent_markdown`] returns a
//! typed error so unit tests can assert on the failure mode.

/// Recipient comparison used by implicit teammate name reservation.
pub fn normalize_teammate_recipient(name: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    fn js_whitespace(c: char) -> bool {
        matches!(c, '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{00a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}')
    }
    let normalized: String = name.nfkc().filter(|c| {
        js_whitespace(*c) || (!c.is_control() && !matches!(*c, '\u{00ad}' | '\u{0600}'..='\u{0605}' | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0001}' | '\u{e0020}'..='\u{e007f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}' | '\u{feff}'))
    }).collect();
    normalized
        .split(js_whitespace)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_lowercase()
}

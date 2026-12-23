// Reduced from LingXi `harness-runtime/crates/core/src/host/effort.rs`: only what the tools here use.
//! Pure Claude Code 2.1.287 iF/$9/jb/T effort resolution. The host supplies
//! selected-model capabilities and settings/catalog state; no ambient I/O.

/// ECMAScript whitespace used by String.trim and regular-expression whitespace.
pub fn javascript_whitespace(c: char) -> bool {
    matches!(c, '\u{0009}'..='\u{000D}' | '\u{0020}' | '\u{00A0}' | '\u{1680}' | '\u{2000}'..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' | '\u{3000}' | '\u{FEFF}')
}

/// Native String.trim whitespace, also used by Rt's settings model keys.
#[must_use]
pub fn trim_js_whitespace(value: &str) -> &str {
    value.trim_matches(javascript_whitespace)
}

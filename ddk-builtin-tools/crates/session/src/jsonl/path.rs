// Reduced from LingXi `harness-runtime/crates/session/src/jsonl/path.rs`: only what the tools here use.
//! Project-dir name resolver — 1:1 port of
//! `claude-code/src/utils/sessionStoragePortable.ts:293-331`.

use crate::jsonl::djb2::djb2_hash;
use std::path::{Path, PathBuf};

/// `MAX_SANITIZED_LENGTH` from `sessionStoragePortable.ts:293`.
pub const MAX_SANITIZED_LENGTH: usize = 200;

/// The form in which people and git write a path.
///
/// Windows has a second one, `\\?\C:\…` for `C:\…`, and `std::fs::canonicalize`
/// answers in it. Both mean one folder, so they must not lead to two project
/// folders, and git finds no repository under the long form.
pub(crate) fn short_form(path: &str) -> &str {
    match path.strip_prefix(r"\\?\") {
        Some(short) if cfg!(windows) && short.as_bytes().get(1) == Some(&b':') => short,
        _ => path,
    }
}

pub(crate) fn sanitized_cwd(cwd: &str) -> String {
    short_form(cwd)
        .encode_utf16()
        .map(|unit| {
            char::from_u32(u32::from(unit))
                .filter(char::is_ascii_alphanumeric)
                .unwrap_or('-')
        })
        .collect()
}

/// `cwd.replace(/[^a-zA-Z0-9]/g, '-')` then suffix with djb2-base36 if > 200 chars.
#[must_use]
pub fn project_dir_name(cwd: &str) -> String {
    let cwd = short_form(cwd);
    let sanitized = sanitized_cwd(cwd);
    if sanitized.len() <= MAX_SANITIZED_LENGTH {
        return sanitized;
    }
    let head: String = sanitized.chars().take(MAX_SANITIZED_LENGTH).collect();
    let suffix = base36_abs(djb2_hash(cwd));
    format!("{head}-{suffix}")
}

/// `<lingxi_home>/projects/<project_dir_name(cwd)>/<session_uuid>/tool-results`.
///
/// 1:1 with claude-code (2.1.220 @230268971):
///
/// ```js
/// var was="tool-results";
/// function qzg(){return vas.join(F7(gn()),kt())}   // <projects>/<sessionId>
/// function xke(){return vas.join(qzg(),was)}
/// ```
///
/// Verified against real transcripts on disk, which carry exactly
/// `~/.claude/projects/<sanitized-cwd>/<session-uuid>/tool-results/`.
///
/// A SIBLING of [`session_path`], not a child: the session `.jsonl` and its
/// tool-results dir sit next to each other under the same project dir, so both
/// derive that component from [`project_dir_name`] or they drift apart for a
/// long `cwd` (where the djb2 suffix kicks in).
///
/// Deliberately NOT under `cwd`: persisted tool output is session scratch, and
/// writing it into the workspace drops artifacts inside the user's repository.
#[must_use]
pub fn tool_results_dir(lingxi_home: &Path, cwd: &str, session_uuid: &str) -> PathBuf {
    let mut p = lingxi_home.to_path_buf();
    p.push("projects");
    p.push(project_dir_name(cwd));
    p.push(session_uuid);
    p.push("tool-results");
    p
}

/// `Math.abs(djb2Hash(s)).toString(36)` — special-case `i32::MIN` whose `.abs()`
/// overflows: claude-code's `Math.abs` returns `Math.abs(-(2^31))` = `2^31`
/// (a float), then `.toString(36)` formats it as `"1z141z3"`. Matching that
/// exactly here would require `i64` arithmetic; we use `i32::unsigned_abs()`
/// (which yields `2_147_483_648u32` for `i32::MIN`) and base36-format the
/// `u32` — verified equivalent for all 2^32 inputs.
fn base36_abs(h: i32) -> String {
    let mut n: u32 = h.unsigned_abs();
    if n == 0 {
        return "0".to_string();
    }
    let alphabet = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut bytes = Vec::with_capacity(7);
    while n > 0 {
        bytes.push(alphabet[(n % 36) as usize]);
        n /= 36;
    }
    bytes.reverse();
    String::from_utf8(bytes).expect("base36 alphabet is ASCII")
}

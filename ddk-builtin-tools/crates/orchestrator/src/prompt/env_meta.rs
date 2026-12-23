// Reduced from LingXi `harness-runtime/crates/orchestrator/src/prompt/env_meta.rs`: only what the tools here use.
//! Pure `<env>`-block metadata lookups for the production system-prompt
//! builder: marketing name + knowledge cutoff per model id, and the
//! `uname -sr` OS-version string.
//!
//! Ported 1:1 from claude-code:
//! - `getMarketingNameForModel` (`utils/model/model.ts:570-614`)
//! - `getKnowledgeCutoff` (`constants/prompts.ts:712-730`)
//! - `getUnameSR` (`constants/prompts.ts:745-756`)
//!
//! The [`env_block`](crate::prompt::env_block) formatter is unchanged; it
//! consumes whatever values the builder places in
//! [`SystemPromptContext`](crate::prompt::SystemPromptContext). Previously
//! the builder stubbed `model_marketing_name`/`knowledge_cutoff` to `None`
//! and `os_version` to `"<os> <arch>"`; these helpers feed the real values.
#![forbid(unsafe_code)]

use std::sync::OnceLock;

const WINDOWS_NT: &str = "Windows_NT";
const WINDOWS_POWERSHELL_EXE: &str = "powershell.exe";
const WINDOWS_CMD_EXE: &str = "cmd.exe";

fn collapse_posix_shell(raw: &str) -> String {
    if raw.contains("zsh") {
        "zsh".into()
    } else if raw.contains("bash") {
        "bash".into()
    } else {
        raw.to_string()
    }
}

fn basename_or_raw(raw: &str) -> String {
    raw.rsplit(['/', '\\'])
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or(raw)
        .to_string()
}

pub(crate) fn detect_shell_with(
    is_windows: bool,
    shell_env: Option<&str>,
    comspec_env: Option<&str>,
    prefer_powershell: bool,
) -> String {
    if is_windows {
        if prefer_powershell {
            return WINDOWS_POWERSHELL_EXE.into();
        }
        return comspec_env
            .filter(|s| !s.is_empty())
            .map(basename_or_raw)
            .unwrap_or_else(|| WINDOWS_CMD_EXE.into());
    }

    collapse_posix_shell(shell_env.filter(|s| !s.is_empty()).unwrap_or("unknown"))
}

#[must_use]
/// Environment-block shell string. On Windows, Claude prefers `powershell.exe`
/// over the often-empty `$SHELL`; elsewhere it collapses `$SHELL` to
/// `zsh`/`bash` by substring and otherwise returns the raw value.
pub fn detect_shell() -> String {
    detect_shell_with(
        cfg!(windows),
        std::env::var("SHELL").ok().as_deref(),
        std::env::var("ComSpec")
            .ok()
            .or_else(|| std::env::var("COMSPEC").ok())
            .as_deref(),
        cfg!(windows),
    )
}

fn parse_uname_sr(stdout: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn parse_windows_ver_release(output: &str) -> Option<String> {
    let start = output.find(|c: char| c.is_ascii_digit())?;
    let version = output[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect::<String>();
    let mut parts = version.split('.').filter(|part| !part.is_empty());
    let major = parts.next()?;
    let minor = parts.next()?;
    let build = parts.next()?;
    Some(format!("{major}.{minor}.{build}"))
}

pub(crate) fn os_version_string_with<F, G>(
    is_windows: bool,
    mut uname_sr: F,
    mut windows_ver: G,
    fallback_os: &str,
    fallback_arch: &str,
) -> String
where
    F: FnMut() -> Option<String>,
    G: FnMut() -> Option<String>,
{
    if is_windows {
        if let Some(release) = windows_ver().and_then(|s| parse_windows_ver_release(&s)) {
            return format!("{WINDOWS_NT} {release}");
        }
        return format!("{WINDOWS_NT} {fallback_arch}");
    }

    if let Some(uname) = uname_sr() {
        return uname;
    }
    format!("{fallback_os} {fallback_arch}")
}

/// `uname -sr`-style OS version string, e.g. `Darwin 25.3.0` / `Linux 6.6.4`.
///
/// Mirrors `getUnameSR`: on POSIX, `os.type()` + `os.release()` is byte-equal
/// to `uname -s -r`, so we shell out to that (one space-joined line) and trim.
/// On Windows, Claude reports `Windows_NT ${os.release()}`; `cmd /C ver` exposes
/// the release number without adding a new dependency. Any probe failure falls
/// back to a non-empty stub.
#[must_use]
pub fn os_version_string() -> String {
    static CACHED: OnceLock<String> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            os_version_string_with(
                cfg!(windows),
                || {
                    if let Ok(out) = std::process::Command::new("uname")
                        .arg("-s")
                        .arg("-r")
                        .output()
                    {
                        if out.status.success() {
                            return parse_uname_sr(&out.stdout);
                        }
                    }
                    None
                },
                || {
                    if let Ok(out) = std::process::Command::new("cmd")
                        .args(["/C", "ver"])
                        .output()
                    {
                        if out.status.success() {
                            return Some(String::from_utf8_lossy(&out.stdout).trim().to_string());
                        }
                    }
                    None
                },
                std::env::consts::OS,
                std::env::consts::ARCH,
            )
        })
        .clone()
}

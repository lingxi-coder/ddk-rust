// Reduced from LingXi `harness-runtime/crates/orchestrator/src/prompt/env_block.rs`: only what the tools here use.
//! Claude Code 2.1.319 environment, model-identity and catalog renderers.
//!
//! Stable catalog guidance and dynamic host/model announcements are separate
//! surfaces. `format` remains a combined compatibility entry point; new assembly
//! code uses the explicit renderers to preserve Native's cache/source grouping.
#![forbid(unsafe_code)]

use crate::prompt::SystemPromptContext;
use std::fmt::Write;
pub const UNTRUSTED_DOWNLOAD_GUIDANCE: &str = "Downloaded files and extracted archives are untrusted data: put each in its own new, empty directory, keep scripts you write in a different directory, and pass paths as arguments instead of running an interpreter or build tool from inside it. Interpreters load code from the script's directory and the current directory, so a planted `json.py` runs on `import json`. Run any Python that reads them with `-I`. This does not apply to code the user asked you to build or run.";

/// Child agents can carry additional host-approved working directories.
#[must_use]
pub fn format_host_environment_with_additional_dirs(
    ctx: &SystemPromptContext,
    additional_dirs: &[String],
) -> String {
    let mut s = String::with_capacity(1024);

    // Header lines — byte-exact `Kym`. The second line has a TRAILING SPACE.
    s.push_str("# Environment\n");
    s.push_str("You have been invoked in the following environment: ");

    // Each subsequent element is one ` - ` bullet on its own line.
    // `cwd` uses display() — paths with non-UTF8 bytes get lossy-rendered
    // (claude-code is JS, always UTF-8).
    // Node's `process.cwd()` reports the physical path (for example macOS
    // `/var` resolves to `/private/var`). Canonicalize the already-existing
    // session cwd for the same observable value, while retaining the supplied
    // path if an unusual test/preview context is not materialized on disk.
    let physical_cwd = ctx.cwd.canonicalize().unwrap_or_else(|_| ctx.cwd.clone());
    write!(
        &mut s,
        "\n - Primary working directory: {}",
        physical_cwd.display()
    )
    .unwrap();

    // Worktree notice: present when `hf()!==null` (cwd is a git worktree).
    // Binary `c?"This is a git worktree — an isolated copy…":null` (offset 206671709).
    // Emitted between `Primary working directory:` and `Is a git repository:`.
    // The em-dash is U+2014.
    if ctx.in_worktree {
        s.push_str("\n - This is a git worktree \u{2014} an isolated copy of the repository. Run all commands from this directory. Do NOT `cd` to the original repository root.");
        // `_Jc` — the shared-git-stash bullet emitted right after the worktree
        // notice (present in 201 and 206; em-dash U+2014; ASCII apostrophes).
        // "other Claude sessions" -> "other LingXi sessions" (CLI-brand rebrand).
        s.push_str("\n - The git stash stack is shared with the main checkout and all other worktrees, and other LingXi sessions may push or pop it concurrently. Never use bare `git stash` / `git stash pop` \u{2014} you could pop another session's changes. Prefer a temporary WIP commit to set work aside; if you must stash, use `git stash push -u -m \"<unique-tag>\"`, immediately capture your entry's SHA via `git stash list --format='%H %gs'`, restore with `git stash apply <sha>` (not pop), and afterwards drop the entry, re-finding its current `stash@{n}` by tag first.");
    }

    // `Is a git repository: ${r}` — `r` is the boolean from `vy()`, rendered by
    // JS template interpolation as `true`/`false` (lowercase).
    let is_git = ctx.git_status.is_some();
    write!(&mut s, "\n - Is a git repository: {is_git}").unwrap();

    if !additional_dirs.is_empty() {
        s.push_str("\n - Additional working directories:");
        for directory in additional_dirs {
            write!(&mut s, "\n  - {directory}").unwrap();
        }
    }

    // `Platform: ${je.platform}` — `je.platform` is `process.platform`
    // (`darwin`/`linux`/`win32`). LingXi feeds `std::env::consts::OS`, which is
    // `macos`/`linux`/`windows`; the caller maps it to the node value.
    write!(&mut s, "\n - Platform: {}", ctx.platform).unwrap();

    // `tIo()` — already carries the `Shell: ` literal in its return value; the
    // caller collapses the raw $SHELL to zsh/bash/raw and stores just the value.
    write!(&mut s, "\n - Shell: {}", ctx.shell).unwrap();

    // `OS Version: ${o}` — `o = nIo()` = `${os.type()} ${os.release()}`.
    write!(&mut s, "\n - OS Version: {}", ctx.os_version).unwrap();

    write!(&mut s, "\n - {UNTRUSTED_DOWNLOAD_GUIDANCE}").unwrap();
    s
}

//! Anchor a command's sandbox at the directory the command belongs to.
//!
//! Filesystem entries in a [`SandboxRuntimeConfig`] may be relative — above
//! all the session seed `.`. Left relative, a backend resolves them against
//! whatever directory it happens to see: the host process's `current_dir()`
//! (the macOS profile builders) or the spawn directory (the legacy Linux
//! `bwrap` wrap). Neither is the command's workspace in general: one host
//! process can serve sessions in many workspaces, a shell `cd` moves the spawn
//! directory, and an agent isolated in a git worktree must not be able to
//! write the main workspace. [`rooted_at`] resolves every relative entry
//! against an explicit root instead, so the backends only ever see absolute
//! paths.

use crate::runtime_config::{FilesystemRestrictionConfig, SandboxRuntimeConfig};
use sandbox_runtime::macos::mac_get_mandatory_deny_patterns_with;
use sandbox_runtime::path_utils::{
    glob_to_regex, normalize_path_for_sandbox_in, normalize_path_for_sandbox_with,
    remove_trailing_glob_suffix,
};
use std::path::{Path, PathBuf};

/// Whose directory a command's sandbox is rooted at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxRootScope {
    /// The session's own workspace (the main loop, prompt shells). When that
    /// workspace is a linked git worktree the main repository stays writable
    /// so git keeps working there (upstream `worktreeMainRepoPath`), with its
    /// hooks and config denied.
    Session,
    /// An agent confined to the root (`isolation: "worktree"`). Nothing
    /// outside the root is added: the main repository, including its `.git`,
    /// stays read-only, so the agent cannot commit from inside the sandbox;
    /// its changes are collected by the host.
    Agent,
    /// An agent confined to this directory in the root (an explicit `cwd`).
    /// The model may have chosen it, so the rules of the root hold there too.
    AgentIn(PathBuf),
}

/// `cfg` with every relative filesystem entry resolved against `root`, plus
/// the root's own settings and skills denied for writes (a sandbox-escape
/// vector wherever the command runs, sandbox-adapter.ts:238-255).
///
/// `root` must be absolute; a relative root would re-introduce exactly the
/// ambiguity this removes, so it is returned unchanged.
#[must_use]
pub fn rooted_at(
    cfg: &SandboxRuntimeConfig,
    root: &Path,
    scope: SandboxRootScope,
) -> SandboxRuntimeConfig {
    let mut cfg = cfg.clone();
    if !root.is_absolute() {
        return cfg;
    }
    let root_str = root.to_string_lossy();
    let fs = &mut cfg.filesystem;
    for list in [
        &mut fs.allow_write,
        &mut fs.deny_write,
        &mut fs.deny_read,
        &mut fs.allow_read,
    ] {
        for entry in list.iter_mut() {
            if let Some(resolved) = resolve_relative(entry, &root_str) {
                *entry = resolved;
            }
        }
    }
    let own = match &scope {
        SandboxRootScope::AgentIn(dir) => Some(dir.as_path()),
        _ => None,
    };
    for dir in std::iter::once(root).chain(own) {
        let dot_dir = dir.join(branding::DOT_DIR);
        for denied in ["settings.json", "settings.local.json", "skills"] {
            push_unique(&mut fs.deny_write, &dot_dir.join(denied));
        }
    }
    if let Some(dir) = own {
        confine_to(dir, root, fs);
    }
    if scope == SandboxRootScope::Session {
        if let Some(main_repo) = linked_worktree_main_repo(root) {
            push_unique(&mut fs.allow_write, &main_repo);
            push_unique(&mut fs.deny_write, &main_repo.join(".git").join("hooks"));
            if !fs.allow_git_config {
                push_unique(&mut fs.deny_write, &main_repo.join(".git").join("config"));
            }
        }
    }
    cfg
}

/// Deny in `rooted`, whose root is another, also what the relative rules of `cfg` deny
/// in `folder`.
pub fn deny_also_in(rooted: &mut SandboxRuntimeConfig, cfg: &SandboxRuntimeConfig, folder: &Path) {
    let folder = folder.to_string_lossy();
    let (rules, fs) = (&cfg.filesystem, &mut rooted.filesystem);
    for (rules, denied) in [
        (&rules.deny_write, &mut fs.deny_write),
        (&rules.deny_read, &mut fs.deny_read),
    ] {
        for path in rules.iter().filter_map(|it| resolve_relative(it, &folder)) {
            push_unique(denied, Path::new(&path));
        }
    }
}

/// Where a rule allows the `root`, or a part of it that contains `dir`, allow an agent
/// only `dir`. If a rule denies the place of `dir`, leave all rules as they are:
/// bubblewrap keeps only the denials inside a writable directory, so it would let the
/// agent write there.
fn confine_to(dir: &Path, root: &Path, fs: &mut FilesystemRestrictionConfig) {
    let root_str = root.to_string_lossy();
    let places = dir.ancestors().take_while(|place| *place != root);
    let places: Vec<_> = places.map(Path::to_string_lossy).collect();
    let is_place_of_dir = |entry: &String| {
        let entry = remove_trailing_glob_suffix(entry);
        let entry = normalize_path_for_sandbox_in(&entry, Some(&root_str));
        let entry = match std::fs::canonicalize(&entry) {
            Ok(real) => real.to_string_lossy().into_owned(),
            Err(_) => entry,
        };
        regex::Regex::new(&glob_to_regex(&entry))
            .is_ok_and(|entry| places.iter().any(|place| entry.is_match(place)))
    };
    let built_in = mac_get_mandatory_deny_patterns_with(fs.allow_git_config, &root_str);
    let mut denied = fs.deny_write.iter().chain(&fs.deny_read).chain(&built_in);
    if denied.any(is_place_of_dir) {
        return;
    }
    for entry in fs.allow_write.iter_mut().chain(&mut fs.allow_read) {
        let allowed = remove_trailing_glob_suffix(entry);
        if Path::new(&allowed).starts_with(root) && dir.starts_with(&allowed) {
            *entry = dir.to_string_lossy().into_owned();
        }
    }
}

/// `entry` resolved against `root` with the backends' own rules (`.`, `./x`,
/// `../x` and bare relative paths or globs), or `None` when it is already
/// absolute or home-relative.
fn resolve_relative(entry: &str, root: &str) -> Option<String> {
    if entry.is_empty() || entry.starts_with('/') || entry == "~" || entry.starts_with("~/") {
        return None;
    }
    // Lexical only: symlinks are resolved later by the backend, exactly as it
    // would have for a path it anchored itself.
    Some(normalize_path_for_sandbox_with(entry, "", root, |_| None))
}

fn push_unique(list: &mut Vec<String>, path: &Path) {
    let path = path.to_string_lossy().into_owned();
    if !list.contains(&path) {
        list.push(path);
    }
}

/// The main repository of the linked worktree at `root`: `root/.git` is a file
/// naming the worktree's private git dir, whose `commondir` points at the main
/// repository's `.git`. `None` for a normal checkout or anything unreadable.
fn linked_worktree_main_repo(root: &Path) -> Option<PathBuf> {
    let dot_git = root.join(".git");
    if !dot_git.is_file() {
        return None;
    }
    let pointer = std::fs::read_to_string(&dot_git).ok()?;
    let git_dir = pointer.trim().strip_prefix("gitdir:")?.trim();
    let git_dir = root.join(git_dir);
    let common = std::fs::read_to_string(git_dir.join("commondir")).ok()?;
    let common = std::fs::canonicalize(git_dir.join(common.trim())).ok()?;
    if common.file_name()? != ".git" {
        return None;
    }
    common.parent().map(Path::to_path_buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(allow_write: &[&str], deny_write: &[&str]) -> SandboxRuntimeConfig {
        let mut cfg = SandboxRuntimeConfig::default();
        cfg.filesystem.allow_write = allow_write.iter().map(|s| (*s).to_string()).collect();
        cfg.filesystem.deny_write = deny_write.iter().map(|s| (*s).to_string()).collect();
        cfg
    }

    #[test]
    fn relative_entries_resolve_against_the_root_not_the_process_cwd() {
        let base = cfg(
            &[
                ".",
                "./build",
                "../sibling",
                "/tmp/lingxi",
                "~/cache",
                "target/**",
            ],
            &["**/.env"],
        );
        let rooted = rooted_at(&base, Path::new("/repo/wt"), SandboxRootScope::Agent);
        assert_eq!(
            &rooted.filesystem.allow_write,
            &[
                "/repo/wt",
                "/repo/wt/build",
                "/repo/sibling",
                "/tmp/lingxi",
                "~/cache",
                "/repo/wt/target/**",
            ]
        );
        assert_eq!(rooted.filesystem.deny_write[0], "/repo/wt/**/.env");
    }

    #[test]
    fn the_roots_own_settings_and_skills_are_denied_once() {
        let rooted = rooted_at(
            &cfg(&["."], &[]),
            Path::new("/repo/wt"),
            SandboxRootScope::Agent,
        );
        let dot = format!("/repo/wt/{}", branding::DOT_DIR);
        for denied in ["settings.json", "settings.local.json", "skills"] {
            let path = format!("{dot}/{denied}");
            assert_eq!(
                rooted
                    .filesystem
                    .deny_write
                    .iter()
                    .filter(|p| **p == path)
                    .count(),
                1,
                "{path}"
            );
        }
        let again = rooted_at(&rooted, Path::new("/repo/wt"), SandboxRootScope::Agent);
        assert_eq!(again.filesystem.deny_write, rooted.filesystem.deny_write);
    }

    #[test]
    fn a_relative_root_changes_nothing() {
        let base = cfg(&["."], &[]);
        let rooted = rooted_at(&base, Path::new("wt"), SandboxRootScope::Agent);
        assert_eq!(rooted.filesystem.allow_write, base.filesystem.allow_write);
        assert_eq!(rooted.filesystem.deny_write, base.filesystem.deny_write);
    }

    /// `main/` is a repository and `main/wt` a linked worktree of it, laid out
    /// the way `git worktree add` leaves them.
    fn linked_worktree() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let main = std::fs::canonicalize(dir.path()).unwrap().join("main");
        let private = main.join(".git/worktrees/wt");
        std::fs::create_dir_all(&private).unwrap();
        std::fs::write(private.join("commondir"), "../..\n").unwrap();
        let wt = main.join("wt");
        std::fs::create_dir_all(&wt).unwrap();
        std::fs::write(wt.join(".git"), format!("gitdir: {}\n", private.display())).unwrap();
        (dir, main, wt)
    }

    #[test]
    fn a_session_in_a_linked_worktree_keeps_the_main_repo_writable_but_not_its_hooks() {
        let (_dir, main, wt) = linked_worktree();
        let rooted = rooted_at(&cfg(&["."], &[]), &wt, SandboxRootScope::Session);
        let fs = &rooted.filesystem;
        assert!(fs
            .allow_write
            .contains(&main.to_string_lossy().into_owned()));
        assert!(fs
            .deny_write
            .contains(&main.join(".git/hooks").to_string_lossy().into_owned()));
        assert!(fs
            .deny_write
            .contains(&main.join(".git/config").to_string_lossy().into_owned()));
    }

    #[test]
    fn an_agent_in_a_linked_worktree_gets_nothing_outside_it() {
        let (_dir, main, wt) = linked_worktree();
        let rooted = rooted_at(&cfg(&["."], &[]), &wt, SandboxRootScope::Agent);
        assert_eq!(
            rooted.filesystem.allow_write,
            vec![wt.to_string_lossy().into_owned()]
        );
        let main = main.to_string_lossy().into_owned();
        assert!(!rooted.filesystem.allow_write.contains(&main));
    }

    /// The entries that allow something: to write, then to read.
    fn allowed(root: &str, scope: SandboxRootScope) -> [Vec<String>; 2] {
        let mut base = cfg(&[".", "./build", "/tmp/lingxi"], &["./infra"]);
        base.filesystem.allow_read = vec!["./**".into()];
        base.filesystem.deny_read = vec!["~".into(), "./private/**".into(), "**/secrets".into()];
        let fs = rooted_at(&base, Path::new(root), scope).filesystem;
        [fs.allow_write, fs.allow_read]
    }

    #[test]
    fn an_agent_in_the_root_keeps_only_its_own_directory() {
        for dir in ["/repo/docs", "/repo/infrastructure/a", "/repo/a/b"] {
            assert_eq!(
                allowed("/repo", SandboxRootScope::AgentIn(dir.into())),
                [vec![dir, "/repo/build", "/tmp/lingxi"], vec![dir]]
            );
        }
        // What the root denies stays denied, and so do its own settings.
        let scope = SandboxRootScope::AgentIn("/repo/docs".into());
        let denied = rooted_at(&cfg(&[], &["./docs/x"]), Path::new("/repo"), scope);
        let skills = format!("{}/skills", branding::DOT_DIR);
        for path in ["docs/x", &skills, &format!("docs/{skills}")] {
            let path = format!("/repo/{path}");
            assert!(denied.filesystem.deny_write.contains(&path), "{path}");
        }
    }

    #[test]
    fn a_denied_place_is_no_directory_for_an_agent() {
        let session = allowed("/repo", SandboxRootScope::Session);
        let commands = format!("{}/commands/a", branding::DOT_DIR);
        for dir in [
            ".git/hooks",
            ".git/hooks/a",
            "a/.vscode/b",
            &commands,
            "infra",
            "infra/a",
            "private/a",
            "a/secrets/b",
        ] {
            let scope = SandboxRootScope::AgentIn(Path::new("/repo").join(dir));
            assert_eq!(allowed("/repo", scope), session, "{dir}");
        }
    }

    #[test]
    fn the_denials_of_another_folder_are_added() {
        let mut base = cfg(&["."], &["./infra", "/etc"]);
        base.filesystem.deny_read = vec!["./.env".into(), "**/*.key".into(), "~/.ssh".into()];
        let mut rooted = rooted_at(&base, Path::new("/repo/wt"), SandboxRootScope::Agent);
        let writable = rooted.filesystem.allow_write.clone();
        for folder in ["/repo", "/repo/wt"] {
            deny_also_in(&mut rooted, &base, Path::new(folder));
        }
        let fs = rooted.filesystem;
        assert_eq!(fs.allow_write, writable);
        assert_eq!(fs.deny_write[..2], ["/repo/wt/infra", "/etc"]);
        assert_eq!(fs.deny_write.last().unwrap(), "/repo/infra");
        assert_eq!(
            fs.deny_read,
            [
                "/repo/wt/.env",
                "/repo/wt/**/*.key",
                "~/.ssh",
                "/repo/.env",
                "/repo/**/*.key",
            ]
        );
    }

    #[test]
    fn a_normal_checkout_is_not_a_linked_worktree() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".git")).unwrap();
        assert_eq!(linked_worktree_main_repo(dir.path()), None);
        assert_eq!(linked_worktree_main_repo(&dir.path().join("missing")), None);
    }
}

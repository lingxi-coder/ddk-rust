//! File-path glob matching for permission rules (enforcement phase 3a).
//!
//! Ports the path-matching core of claude-code
//! `utils/permissions/filesystem.ts` so that CONTENT rules targeting file
//! tools — `Edit(src/**)`, `Read(./secrets/**)`, `Write(/tmp/out/**)` — match
//! against the tool input's path instead of the whole tool (the phase-2
//! stand-in matched such rules tool-wide). The two functions reproduced here
//! are `patternWithRoot` (resolve a rule pattern to a `(relativePattern, root)`
//! pair keyed off the rule's [`PermissionRuleSource`]) and the per-rule slice
//! of `matchingRuleForInput` (gitignore-test one pattern against one path).
//!
//! ## Tool grouping (claude-code `getPatternsByRoot` / `getRuleByContentsForToolName`)
//! claude-code routes file checks by TOOL TYPE, not the running tool's literal
//! name: every editing tool consults `Edit`-named rules (`FILE_EDIT_TOOL_NAME`)
//! and every reading tool consults `Read`-named rules (`FILE_READ_TOOL_NAME`).
//! [`file_tool_kind`] reproduces that split; the integration in
//! [`crate::policy::PermissionPolicy::authorize`] additionally honors
//! "edit-allow implies read-allow" (`checkReadPermissionForTool` step 5).
//!
//! ## Root resolution needs no per-rule plumbing
//! claude-code's `rootPathForSource` + `getSettingsRootPathForSource` switch
//! ONLY on the `source` enum (not the concrete settings-file path), so a single
//! [`FsRoots`] (`cwd` / `home` / `lingxi_home`) threaded in at policy
//! construction reproduces them exactly: `UserSettings`→`lingxi_home`,
//! `Project`/`Local`/`Policy`/`Flag`→`cwd`, `CliArg`/`Command`/`Session`→`cwd`.
//!
//! ## Documented divergences from `filesystem.ts` (forced / bounded, not gaps)
//! - **Per-rule single-pattern test** rather than claude-code's per-root
//!   batched `ignore().add(patterns)` + map-back. `authorize` evaluates rules
//!   one at a time, so each rule is tested in isolation. This is observably
//!   identical for "does THIS rule match THIS path?" except for cross-rule
//!   gitignore NEGATION (`!pattern`) interplay within one root — permission
//!   rule strings never carry `!`, so the case does not arise.
//! - [`expand_path`] itself is lexical, matching the orchestrator's `expandPath`
//!   mirror. Working-directory containment separately adds the natively
//!   symlink-resolved forms, like `getPathsForPermissionCheck`.
//! - The wider `checkRead/checkWritePermissionForTool` flow (internal-path
//!   allowances, `.git`/`.claude` safety asks, suggestions) is NOT reproduced
//!   here — `authorize` keeps its deny→allow→mode shape; see its docs for what
//!   that elides.
//! - **No Unicode NFC** on `~`-expansion (`homedir().normalize('NFC')`): a no-op
//!   for ASCII paths and `OsStr` has no portable NFC primitive.
//!
//! ## Working-directory containment (`AcceptEdits` auto-allow, Batch 1)
//! [`path_in_working_path`] / [`path_in_allowed_working_path`] port claude-code's
//! `pathInWorkingPath` / `pathInAllowedWorkingPath` (`filesystem.ts:683-744`),
//! which gate the `mode === 'acceptEdits' && isInWorkingDir` write auto-allow
//! (`:1360-1375`). They expand both the target and each working dir, apply the
//! macOS `/private/var`→`/var` & `/private/tmp`→`/tmp` symlink rewrites, lowercase
//! case-fold (so `.cLaUdE/…` cannot bypass a case-insensitive filesystem), and
//! accept iff the working-dir-relative path neither escapes upward (`..`-segment)
//! nor is absolute.
//!
//! Both the lexical path and all discoverable symlink-resolved forms are checked
//! against the corresponding forms of every working directory. Resolution is
//! best-effort: unreadable, malformed, cyclic, and over-depth links retain the
//! lexical form, matching claude-code's exception-swallowing resolver.

use crate::rule::PermissionRuleSource;
use lingxi_core::types::utf16_json::Utf16JsonProjection;
use std::collections::{HashSet, VecDeque};
use std::path::{Component, Path, PathBuf};

const PERMISSION_PATH_RESOLUTION_MAX_HOPS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
enum PermissionPathForms {
    Paths(Vec<PathBuf>),
    FailClosed,
}

/// The filesystem roots a [`PermissionRuleSource`] resolves against, supplied
/// once at policy construction. Mirrors the process-global `getOriginalCwd()` /
/// `homedir()` / `getClaudeConfigHomeDir()` that claude-code's
/// `rootPathForSource` consults.
#[derive(Debug, Clone)]
pub struct FsRoots {
    /// Original working directory — root for `CliArg`/`Command`/`Session` rules
    /// and for project/local/policy settings (`getOriginalCwd()`).
    pub cwd: PathBuf,
    /// Home directory, for `~/`-prefixed patterns. `None` disables `~/`
    /// expansion (the pattern then fails to resolve a root → never matches).
    pub home: Option<PathBuf>,
    /// Claude config home (`~/.claude`), the root for `UserSettings` rules
    /// (`getSettingsRootPathForSource('userSettings')` = `resolve(configHome)`).
    pub lingxi_home: PathBuf,
}

/// Which file-permission group a running tool belongs to (claude-code routes
/// file checks by tool TYPE — `FILE_EDIT_TOOL_NAME='Edit'` /
/// `FILE_READ_TOOL_NAME='Read'`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileToolKind {
    /// Editing tools (`checkWritePermissionForTool`, type `'edit'`): consult
    /// `Edit`-named content rules.
    Editor,
    /// Reading tools (`checkReadPermissionForTool`, type `'read'`): consult
    /// `Read`-named content rules, plus `Edit`-ALLOW rules (edit⇒read).
    Reader,
    /// Not a file tool — content matching does not apply (phase-2 tool-wide
    /// behavior is preserved by the caller; Bash/WebFetch content matching is
    /// the separate 3a-bash deferral).
    NonFile,
}

/// Classify a running tool. Editor set = `Edit`/`Write`/`MultiEdit`/
/// `NotebookEdit` (the tools wired to `checkWritePermissionForTool`); reader
/// set = `Read`/`Glob`/`Grep`/`LSP` (wired to `checkReadPermissionForTool`).
/// `MultiEdit` is listed for forward-compatibility (no such tool exists in the
/// port yet; harmless).
#[must_use]
pub fn file_tool_kind(tool_name: &str) -> FileToolKind {
    match tool_name {
        "Edit" | "Write" | "MultiEdit" | "NotebookEdit" => FileToolKind::Editor,
        "Read" | "Glob" | "Grep" | "LSP" => FileToolKind::Reader,
        _ => FileToolKind::NonFile,
    }
}

/// The input field a file tool declares its path in.
///
/// SINGLE SOURCE OF TRUTH. [`crate::model_path::rewrite_tool_input`] rewrites
/// the same field for the guest→host translation, so a second hand-copied
/// table would let the permission check read one field while the rewrite
/// writes another — the gate would then silently evaluate an untranslated
/// path with no error anywhere.
///
/// `LSP` is the one file tool whose public schema uses camel-case `filePath`,
/// matching Claude Code's `LSPTool.getPath`.
#[must_use]
pub(crate) fn input_path_field_for_tool(tool_name: &str) -> &'static str {
    match tool_name {
        "NotebookEdit" => "notebook_path",
        "Glob" | "Grep" => "path",
        "LSP" => "filePath",
        // Read / Edit / Write / MultiEdit
        _ => "file_path",
    }
}

/// Extract the path a file tool operates on from its input (claude-code
/// `tool.getPath(input)`). The field comes from
/// [`input_path_field_for_tool`]; `Glob`/`Grep` default their search root to
/// `cwd` when `path` is absent, as `GlobTool.getPath`/`GrepTool.getPath` do.
/// Returns `None` when a required path is absent/non-string or when an exact
/// source string contains UTF-16 units that cannot be represented as an OS
/// path. Glob/Grep use `cwd` only for an absent or non-string `path`.
#[must_use]
pub fn input_path_for_tool<'a>(
    tool_name: &str,
    input: &'a Utf16JsonProjection,
    roots: &FsRoots,
) -> Option<std::borrow::Cow<'a, str>> {
    let field = input_path_field_for_tool(tool_name);
    let value = input.at_pointer("")?.get_property(field);
    match value {
        Some(value) if value.code_units().is_some() => {
            crate::source_input::exact_string(value).map(std::borrow::Cow::Borrowed)
        }
        Some(_) => {
            // Preserve the prior non-string behavior. Local tool validation
            // rejects malformed field types before execution.
            matches!(tool_name, "Glob" | "Grep")
                .then(|| std::borrow::Cow::Owned(roots.cwd.to_string_lossy().into_owned()))
        }
        None => {
            // Glob/Grep default their search root to cwd when `path` is omitted.
            matches!(tool_name, "Glob" | "Grep")
                .then(|| std::borrow::Cow::Owned(roots.cwd.to_string_lossy().into_owned()))
        }
    }
}

/// Extract the exact path-field units used by permission matchers. This stays
/// at the JavaScript-string boundary; callers must not display-decode these
/// units before matching a rule.
pub(crate) fn input_path_for_tool_units(
    tool_name: &str,
    input: &Utf16JsonProjection,
    roots: &FsRoots,
) -> Option<Vec<u16>> {
    let field = input_path_field_for_tool(tool_name);
    let value = input.at_pointer("")?.get_property(field);
    match value {
        Some(value) if value.code_units().is_some() => Some(value.code_units()?.to_vec()),
        Some(_) | None if matches!(tool_name, "Glob" | "Grep") => {
            Some(roots.cwd.to_string_lossy().encode_utf16().collect())
        }
        Some(_) | None => None,
    }
}

/// Settings root for a rule source — 1:1 with claude-code `rootPathForSource`
/// (`filesystem.ts`) composed with `getSettingsRootPathForSource`
/// (`settings/settings.ts`): user settings resolve against the Claude config
/// home; every project-scoped / runtime source resolves against the original
/// cwd. `FlagSettings` approximates to `cwd` (the flag-settings file path is
/// not plumbed into the port — documented).
/// NOT a gap: the canonical-git-root refinement is deliberately absent here.
/// Verified in 2.1.235 — the pattern root comes from `Kwu`:
/// `Kwu(e,t){ return e==="localSettings" ? resolve(t.cwd) : CEn(e,t) }`
/// which SHORT-CIRCUITS `localSettings` to a plain `resolve(cwd)` before `CEn`
/// is reached. `CEn`'s `localSettings` branch (`Jct(cwd, canonicalGitRoot)`) is
/// only consulted by `EKe`, which locates the settings FILE on disk — a
/// different question from "what root does this rule's pattern resolve
/// against". `CEn` sends `projectSettings`/`policySettings` to `resolve(cwd)`
/// too, so every non-user source landing on `roots.cwd` is byte-correct.
fn root_path_for_source(source: PermissionRuleSource, roots: &FsRoots) -> PathBuf {
    match source {
        PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::User) => roots.lingxi_home.clone(),
        PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
        | PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Local)
        | PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Managed)
        | PermissionRuleSource::FlagSettings
        | PermissionRuleSource::CliArg
        | PermissionRuleSource::Command
        | PermissionRuleSource::Session
        // Runtime sources (2.1.215 tail) → original cwd like every non-user source.
        | PermissionRuleSource::ToolsNarrowing
        | PermissionRuleSource::McpServerPolicy => roots.cwd.clone(),
    }
}

/// Resolve a rule pattern to `(relativePattern, root)` — 1:1 with claude-code
/// `patternWithRoot`. `root == None` means "anywhere" (matched relative to cwd
/// by the caller, mirroring `root ?? getCwd()`).
///
/// - `//abs…` → root `/`, pattern keeps a single leading slash (`pattern[1..]`).
/// - `~/x` → root = home, pattern = `/x` (`pattern[1..]`); `None` home → no root.
/// - `/x` (single slash) → root = [`root_path_for_source`], pattern unchanged.
/// - otherwise → root `None`; a leading `./` is stripped (`./.env` → `.env`).
pub(crate) fn pattern_with_root(
    pattern: &str,
    source: PermissionRuleSource,
    roots: &FsRoots,
) -> (String, Option<PathBuf>) {
    if let Some(after_first) = pattern.strip_prefix("//") {
        #[cfg(windows)]
        if let Some((drive, relative)) = after_first.split_once('/') {
            if drive.len() == 2 && drive.as_bytes()[0].is_ascii_alphabetic() && drive.ends_with(':')
            {
                let root = PathBuf::from(format!("{}/", drive.to_ascii_uppercase()));
                return (format!("/{relative}"), Some(root));
            }
        }
        // `//etc/**` → relativePattern `/etc/**`, root `/` (pattern.slice(1)).
        (format!("/{after_first}"), Some(PathBuf::from("/")))
    } else if let Some(rest) = pattern.strip_prefix("~/") {
        // `~/x` → relativePattern `/x` (pattern.slice(1)), root = home.
        match &roots.home {
            Some(h) => (format!("/{rest}"), Some(h.clone())),
            // No home configured: cannot resolve `~` → leave unrooted so it
            // resolves against cwd and effectively never matches a `~` file.
            None => (pattern.to_string(), None),
        }
    } else if pattern.starts_with('/') {
        // Single leading slash → settings-dir-relative.
        (
            pattern.to_string(),
            Some(root_path_for_source(source, roots)),
        )
    } else {
        // No root: strip a leading `./` so `./.env` matches `.env`.
        let normalized = pattern.strip_prefix("./").unwrap_or(pattern);
        (normalized.to_string(), None)
    }
}

/// Where a rule's pattern looks for files, in lower case and without its wildcards.
/// `None` for a pattern such as `.env`, which finds them in every folder.
pub(crate) fn pattern_place(
    pattern: &str,
    source: PermissionRuleSource,
    roots: &FsRoots,
) -> Option<PathBuf> {
    let (pattern, root) = pattern_with_root(pattern, source, roots);
    let pattern = pattern.strip_suffix("/**").unwrap_or(&pattern);
    if !pattern.trim_end_matches('/').contains('/') {
        return None;
    }
    let root = root.unwrap_or_else(|| roots.cwd.clone());
    let place = root.to_string_lossy().to_lowercase();
    let names = pattern.split('/').filter(|name| !name.is_empty());
    let fixed = names.take_while(|name| !name.contains(['*', '?', '[']));
    Some(fixed.fold(place.into(), |place: PathBuf, name| {
        place.join(name.to_lowercase())
    }))
}

/// Resolve a permission pattern that may contain an isolated UTF-16 code unit.
/// Well-formed strings use [`pattern_with_root`] unchanged. For an unpaired
/// unit, apply the same slash-prefix operations directly to code units so the
/// pattern never passes through an OS path or a lossy string conversion.
pub(crate) fn pattern_with_root_units(
    pattern_units: &[u16],
    source: PermissionRuleSource,
    roots: &FsRoots,
) -> (Vec<u16>, Option<PathBuf>) {
    if let Ok(pattern) = String::from_utf16(pattern_units) {
        let (pattern, root) = pattern_with_root(&pattern, source, roots);
        return (pattern.encode_utf16().collect(), root);
    }

    const SLASH: u16 = b'/' as u16;
    const TILDE: u16 = b'~' as u16;
    const DOT: u16 = b'.' as u16;
    if pattern_units.starts_with(&[SLASH, SLASH]) {
        let mut relative_pattern = Vec::with_capacity(pattern_units.len() - 1);
        relative_pattern.push(SLASH);
        relative_pattern.extend_from_slice(&pattern_units[2..]);
        (relative_pattern, Some(PathBuf::from("/")))
    } else if pattern_units.starts_with(&[TILDE, SLASH]) {
        match &roots.home {
            Some(home) => {
                let mut relative_pattern = Vec::with_capacity(pattern_units.len() - 1);
                relative_pattern.push(SLASH);
                relative_pattern.extend_from_slice(&pattern_units[2..]);
                (relative_pattern, Some(home.clone()))
            }
            None => (pattern_units.to_vec(), None),
        }
    } else if pattern_units.first() == Some(&SLASH) {
        (
            pattern_units.to_vec(),
            Some(root_path_for_source(source, roots)),
        )
    } else if pattern_units.starts_with(&[DOT, SLASH]) {
        (pattern_units[2..].to_vec(), None)
    } else {
        (pattern_units.to_vec(), None)
    }
}

/// Lexically expand a tool path to an absolute, normalized path — same
/// `expandPath` mirror as the orchestrator's `absolutize` (trim; bare `~` /
/// `~/…` against home; absolute kept; relative joined to cwd; then `.`/`..`
/// collapsed without touching disk).
///
/// `pub(crate)` so the auto-edit safety guard ([`crate::auto_edit_safety`]) can
/// reuse the SAME lexical expansion claude-code's `expandPath` performs before
/// the danger-segment scan — keeping the two paths byte-identical.
pub(crate) fn expand_path(raw: &str, roots: &FsRoots) -> PathBuf {
    let trimmed = raw.trim_matches(crate::source_input::is_js_trim_char);
    let expanded: PathBuf = if trimmed == "~" {
        roots.home.clone().unwrap_or_else(|| PathBuf::from(trimmed))
    } else if let Some(rest) = trimmed.strip_prefix("~/") {
        roots
            .home
            .as_ref()
            .map_or_else(|| PathBuf::from(trimmed), |h| h.join(rest))
    } else {
        let p = Path::new(trimmed);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            roots.cwd.join(p)
        }
    };
    normalize_lexically(&expanded)
}

/// The path forms permission checks must consider: the lexical form plus, when
/// the filesystem exposes one, the symlink-resolved target path. Mirrors
/// claude-code `getPathsForPermissionCheck` at the containment layer.
fn permission_paths_to_check(path: &Path, roots: &FsRoots) -> PermissionPathForms {
    let absolute = expand_path(&path.to_string_lossy(), roots);
    if path_resolution_must_fail_closed(&absolute) {
        return PermissionPathForms::FailClosed;
    }

    let mut out = vec![absolute.clone()];
    for resolved in resolve_additional_permission_paths(&absolute) {
        if resolved != absolute && !out.contains(&resolved) {
            out.push(resolved);
        }
    }
    PermissionPathForms::Paths(out)
}

/// Native's synchronous permission-path walk (`Ro` → `Ia` → `Te`) stops
/// after this many symlink hops. This is separate from the old containment
/// resolver's 64-step best-effort loops and from the async changed-file `bge`
/// set-size limit below.
const NATIVE_PERMISSION_SYMLINK_HOP_LIMIT: usize = 64;

/// Path spellings returned by Native's synchronous `Ro(e)` permission path
/// resolution. An unresolved result retains the spellings seen before the
/// resolver stopped; the direct Read-deny walk checks those partial spellings
/// before Native later converts unresolved paths into an ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PermissionRulePathForms {
    pub(crate) spellings: Vec<PathBuf>,
    pub(crate) landing: Option<PathBuf>,
    pub(crate) unresolved: bool,
}

/// Match explicit Read denies against Native's synchronous permission
/// spellings (`Ro` → `Ia` → `Te`): requested spelling first, leaf-symlink
/// targets as encountered, then the resolved landing. `Te` is hop-limited,
/// not emitted-form-limited. On a loop or hop limit, Native returns its partial
/// spelling set with `unresolved`; its `Ro` fallback may append a canonical
/// target only when that fallback can resolve one.
pub(crate) fn permission_rule_path_forms(path: &Path, roots: &FsRoots) -> PermissionRulePathForms {
    let absolute = expand_path(&path.to_string_lossy(), roots);
    resolve_native_permission_path_forms(&absolute)
}

/// Native `ALe` working-directory spellings for an already-expanded host path.
///
/// The caller keeps the original source spelling separately. This function
/// resolves only at the filesystem boundary and returns the permission
/// resolver's ordered spellings, including a proven symlink/canonical landing
/// when one is available. Inaccessible or malformed paths retain the resolver's
/// partial result rather than turning a filesystem error into an exception.
pub fn native_permission_directory_path_spellings(path: &Path) -> Vec<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    };
    resolve_native_permission_path_forms(&absolute).spellings
}

/// Native `ALe` spellings after its `Mn(path, "permission")` lexical
/// expansion step. The caller preserves the original projection separately;
/// this performs only the filesystem-boundary path resolution and returns the
/// ordered lexical/resolved spellings, including partial results on failure.
pub fn native_permission_directory_path_spellings_with_roots(
    path: &Path,
    roots: &FsRoots,
) -> Vec<PathBuf> {
    let absolute = expand_path(&path.to_string_lossy(), roots);
    resolve_native_permission_path_forms(&absolute).spellings
}

fn resolve_native_permission_path_forms(path: &Path) -> PermissionRulePathForms {
    let requested = normalize_lexically(path);
    let mut spellings = vec![requested.clone()];
    let mut seen_spellings = HashSet::from([requested.clone()]);
    let (mut current, mut pending) = absolute_root_and_components(&requested);
    let mut seen_links: HashSet<(PathBuf, Vec<std::ffi::OsString>)> = HashSet::new();
    let mut symlink_hops = 0_usize;
    let mut unresolved = false;
    let mut exhausted_hop_budget = false;

    while let Some(component) = pending.pop_front() {
        if symlink_hops >= NATIVE_PERMISSION_SYMLINK_HOP_LIMIT {
            unresolved = true;
            exhausted_hop_budget = true;
            break;
        }
        let candidate = current.join(&component);
        match std::fs::symlink_metadata(&candidate) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                let tail = pending.iter().cloned().collect::<Vec<_>>();
                if !seen_links.insert((candidate.clone(), tail.clone())) {
                    unresolved = true;
                    break;
                }
                symlink_hops += 1;
                let target = match std::fs::read_link(&candidate) {
                    Ok(target) => target,
                    Err(_) => {
                        unresolved = true;
                        break;
                    }
                };
                let is_leaf_link = tail.is_empty();
                let mut next = if target.is_absolute() {
                    target
                } else {
                    current.join(target)
                };
                for part in &tail {
                    next.push(part);
                }
                let next = normalize_lexically(&next);
                if is_leaf_link && seen_spellings.insert(next.clone()) {
                    spellings.push(next.clone());
                }
                (current, pending) = absolute_root_and_components(&next);
            }
            Ok(_) => current.push(component),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                let mut landing = candidate;
                for part in pending.drain(..) {
                    landing.push(part);
                }
                let landing = normalize_lexically(&landing);
                push_unique_path(&mut spellings, &mut seen_spellings, landing.clone());
                return PermissionRulePathForms {
                    spellings,
                    landing: Some(landing),
                    unresolved: false,
                };
            }
            Err(_) => {
                unresolved = true;
                break;
            }
        }
    }

    if unresolved {
        // Native `Qlr` only attempts its canonical fallback when the sync walk
        // returned an unresolved result other than `Te`'s hop-limit sentinel.
        // The common loop case reaches that fallback; over-budget paths do not.
        if !exhausted_hop_budget {
            if let Ok(canonical) = std::fs::canonicalize(&requested) {
                push_unique_path(&mut spellings, &mut seen_spellings, canonical);
            }
        }
        return PermissionRulePathForms {
            spellings,
            landing: None,
            unresolved: true,
        };
    }

    let landing = current;
    push_unique_path(&mut spellings, &mut seen_spellings, landing.clone());
    if let Ok(canonical) = std::fs::canonicalize(&requested) {
        if canonical != landing {
            push_or_move_path_to_end(&mut spellings, &mut seen_spellings, canonical);
        }
    }
    PermissionRulePathForms {
        spellings,
        landing: Some(landing),
        unresolved: false,
    }
}

fn absolute_root_and_components(path: &Path) -> (PathBuf, VecDeque<std::ffi::OsString>) {
    let mut root = PathBuf::new();
    let mut pending = VecDeque::new();
    for component in path.components() {
        match component {
            std::path::Component::Prefix(prefix) => root.push(prefix.as_os_str()),
            std::path::Component::RootDir => root.push(component.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !root.pop() {
                    pending.push_back(component.as_os_str().to_os_string());
                }
            }
            std::path::Component::Normal(part) => pending.push_back(part.to_os_string()),
        }
    }
    (root, pending)
}

fn push_unique_path(paths: &mut Vec<PathBuf>, seen: &mut HashSet<PathBuf>, path: PathBuf) {
    if seen.insert(path.clone()) {
        paths.push(path);
    }
}

fn push_or_move_path_to_end(paths: &mut Vec<PathBuf>, seen: &mut HashSet<PathBuf>, path: PathBuf) {
    if let Some(index) = paths.iter().position(|entry| entry == &path) {
        paths.remove(index);
    } else {
        seen.insert(path.clone());
    }
    paths.push(path);
}

/// Native `Vh` containment: every `To(path)` spelling must be inside some
/// `To(working_dir)` spelling. The reminder calls this on already expanded
/// route paths while evaluating restricted and outside-read holds.
pub(crate) fn native_path_spellings_in_allowed_working_dirs(
    spellings: &[PathBuf],
    working_dirs: &[PathBuf],
    roots: &FsRoots,
) -> bool {
    let working_spellings = working_dirs
        .iter()
        .flat_map(|working| permission_rule_path_forms(working, roots).spellings)
        .collect::<Vec<_>>();
    !working_spellings.is_empty()
        && spellings.iter().all(|path| {
            working_spellings
                .iter()
                .any(|working| path_in_working_path(path, working, roots))
        })
}

fn path_resolution_must_fail_closed(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    meta.file_type().is_symlink()
        && std::fs::canonicalize(path).is_err()
        && resolve_dangling_symlink(path).is_none()
}

fn resolve_additional_permission_paths(absolute_path: &Path) -> Vec<PathBuf> {
    let mut resolved = Vec::new();
    let mut seen = HashSet::new();
    seen.insert(absolute_path.to_path_buf());
    if let Some(collapsed) = resolve_deepest_existing_ancestor(absolute_path) {
        if seen.insert(collapsed.clone()) {
            resolved.push(collapsed);
        }
    }

    let mut current = absolute_path.to_path_buf();
    let mut lineage = HashSet::new();
    for _ in 0..PERMISSION_PATH_RESOLUTION_MAX_HOPS {
        if !lineage.insert(current.clone()) {
            break;
        }

        match std::fs::read_link(&current) {
            Ok(target) => {
                let next = if target.is_absolute() {
                    target
                } else {
                    let Some(parent) = current.parent() else {
                        break;
                    };
                    parent.join(target)
                };
                let next = normalize_lexically(&next);
                if seen.insert(next.clone()) {
                    resolved.push(next.clone());
                }
                current = next;
            }
            Err(_) => break,
        }
    }

    if let Ok(real_path) = std::fs::canonicalize(absolute_path) {
        if seen.insert(real_path.clone()) {
            resolved.push(real_path);
        }
    }

    resolved
}

/// Resolve the deepest existing ancestor of `absolute_path` through the real
/// filesystem, then re-attach any non-existent tail segments. This catches both
/// direct symlinks and parent-directory symlinks for paths that do not yet
/// exist.
fn resolve_deepest_existing_ancestor(absolute_path: &Path) -> Option<PathBuf> {
    for ancestor in absolute_path.ancestors() {
        let Ok(meta) = std::fs::symlink_metadata(ancestor) else {
            continue;
        };
        let resolved_ancestor = match std::fs::canonicalize(ancestor) {
            Ok(resolved) => resolved,
            // SECURITY: canonicalize FOLLOWS the link, so it fails (ENOENT) on a
            // DANGLING symlink — one whose target does not exist yet, i.e. a link
            // you can CREATE a file through. Falling through to the parent here
            // (the old behaviour) re-attached the link NAME lexically and never
            // saw the OUTSIDE target, so a write through `ws/link → /etc/cron.d/x`
            // stayed lexically inside the workspace and evaded the containment
            // ask. The oracle (`XW`) resolves such links via `readlinkSync`, so
            // its check set contains the outside target. Mirror that: chase the
            // link chain to the dangling target and use it.
            Err(_) if meta.file_type().is_symlink() => match resolve_dangling_symlink(ancestor) {
                Some(target) => target,
                // Not resolvable (cycle / too many hops) — keep the lexical
                // form, matching the oracle's best-effort resolver.
                None => continue,
            },
            // A non-symlink canonicalize failure (e.g. EACCES) keeps the prior
            // skip-to-parent behaviour.
            Err(_) => continue,
        };
        let tail = absolute_path.strip_prefix(ancestor).ok()?;
        return Some(resolved_ancestor.join(tail));
    }
    None
}

/// Resolve a DANGLING symlink (one `canonicalize` can't follow because its
/// target does not exist) to the outside path it ultimately points at, chasing
/// the link chain lexically — the port of the oracle's manual 64-hop
/// `readlinkSync` walk (`XW`), which stops at the first non-existent component
/// (`lstatSync` throwing) and returns that target.
fn resolve_dangling_symlink(link: &Path) -> Option<PathBuf> {
    let mut current = link.to_path_buf();
    for _ in 0..64 {
        let target = std::fs::read_link(&current).ok()?;
        let resolved = if target.is_absolute() {
            target
        } else {
            // Relative to the link's PARENT directory, matching
            // `path.resolve(path.dirname(link), target)`.
            current.parent()?.join(target)
        };
        let resolved = normalize_lexically(&resolved);
        match std::fs::symlink_metadata(&resolved) {
            // The chain continues through another symlink — keep chasing.
            Ok(meta) if meta.file_type().is_symlink() => current = resolved,
            // The chain ends at an existing non-symlink OR (the exploit case) a
            // non-existent path: this is the real target the OS would create
            // through, so it is what containment must judge.
            _ => return Some(resolved),
        }
    }
    None
}

/// Collapse `.`/`..` segments without touching the filesystem (Node
/// `path.normalize`/`resolve`). A `..` pops the previous NORMAL component;
/// a leading `..` with nothing to pop is kept.
fn normalize_lexically(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(windows)]
fn local_drive_path(path: &Path) -> PathBuf {
    use std::path::Prefix;
    let mut parts = path.components();
    if let Some(Component::Prefix(prefix)) = parts.next() {
        if let Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) = prefix.kind() {
            if parts.next() == Some(Component::RootDir) {
                let mut normalized =
                    PathBuf::from(format!("{}:/", char::from(letter.to_ascii_uppercase())));
                for part in parts {
                    normalized.push(part.as_os_str());
                }
                return normalized;
            }
        }
    }
    path.to_owned()
}

/// POSIX-style lexical relative path from `base` to `target` (both absolute,
/// already normalized) — mirrors `posix.relative`. Returns the `/`-joined
/// relative string; `""` when equal; a `..`-leading string when `target` is
/// outside `base`.
fn posix_relative(base: &Path, target: &Path) -> String {
    // Canonical Windows paths may use the verbatim drive prefix. Match
    // drive identity without treating a UNC share as a local volume.
    #[cfg(windows)]
    let (base_buf, target_buf) = (local_drive_path(base), local_drive_path(target));
    #[cfg(windows)]
    let (base, target) = (base_buf.as_path(), target_buf.as_path());
    let b: Vec<Component> = base.components().collect();
    let t: Vec<Component> = target.components().collect();
    let mut i = 0;
    while i < b.len() && i < t.len() && b[i] == t[i] {
        i += 1;
    }
    let mut parts: Vec<String> = Vec::new();
    for _ in i..b.len() {
        parts.push("..".to_string());
    }
    for c in &t[i..] {
        parts.push(c.as_os_str().to_string_lossy().into_owned());
    }
    parts.join("/")
}

/// Outcome of testing ONE gitignore-style permission rule pattern against a
/// path — the per-pattern half of claude-code's per-source `ignore` matcher.
///
/// claude-code compiles every rule of one settings source into a SINGLE
/// `ignore` matcher (`Zr`, `permissions.ts`), so a `!`-prefixed pattern is a
/// gitignore NEGATION: it does not produce a match of its own, it cancels an
/// earlier match from that same source. Reporting the polarity separately lets
/// the caller replay that state machine over the source's rules — see
/// [`crate::policy`]'s `decide_in_source`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RulePatternMatch {
    /// The pattern does not cover this path.
    NoMatch,
    /// The pattern covers this path and is an ordinary (positive) rule.
    Match,
    /// The pattern covers this path and is `!`-negated — it CANCELS an earlier
    /// match from the same settings source rather than producing one.
    Negated,
}

/// Test whether `input_path` (a tool's raw path arg) matches a single rule
/// `pattern` tagged with `source` — the per-rule slice of claude-code
/// `matchingRuleForInput`. Ignores gitignore negation: a `!`-prefixed pattern
/// reports `false`, which is what a caller that cannot see the rest of its
/// settings source must assume. Source-aware callers use
/// [`test_rule_pattern`].
///
/// ⚠️ Nothing inside this crate calls this any more — every rule walk became
/// source-aware with HP-7. It is kept as the safe public answer for a caller
/// that genuinely has one pattern and no source context, and calling it can
/// only ever be MORE restrictive than the real policy, never less. Do not read
/// its presence as evidence that the per-rule form is still the live path.
#[must_use]
pub fn path_matches_rule_pattern(
    input_path: &str,
    pattern: &str,
    source: PermissionRuleSource,
    behavior: crate::rule::PermissionBehavior,
    roots: &FsRoots,
) -> bool {
    matches!(
        test_rule_pattern(input_path, pattern, source, behavior, roots),
        RulePatternMatch::Match
    )
}

/// Test `pattern` against `input_path`, reporting gitignore negation polarity —
/// the per-rule slice of claude-code `matchingRuleForInput`.
///
/// 1. Expand the input path to an absolute, normalized path.
/// 2. Resolve the pattern's `(relativePattern, root)` via [`pattern_with_root`]
///    (`None` root ⇒ cwd, mirroring `root ?? getCwd()`).
/// 3. Compute the path relative to that root; bail if it escapes the root
///    (`..`-prefixed) or is empty (claude-code skips both).
/// 4. Strip a trailing `/**` (the `ignore` lib treats `path` as matching the
///    path AND everything inside it) and gitignore-test the relative path.
/// 5. Split off a leading `!` (claude-code hands the `!`-prefixed pattern to
///    `ignore` verbatim and lets the library apply gitignore negation) and
///    report it as [`RulePatternMatch::Negated`].
///
/// A BARE `!` — nothing but whitespace after it — is dropped outright, matching
/// `Ki`'s `/^!\s*$/` guard ("a negation of every path"). ⚠️ `Ki` applies that
/// guard only to non-allow rules; for an ALLOW rule upstream keeps the bare `!`
/// and hands it to `ignore`, where it is a negation over the allow matcher.
/// Dropping it on both sides can only make this port refuse where upstream
/// might allow, which is the safe direction, and the alternative depends on
/// npm-`ignore`'s behaviour for an empty pattern body — not something to guess.
///
/// ⚠️ The negation is resolved on the pattern AFTER [`pattern_with_root`], not
/// before: `!` is not one of the root sigils (`/`, `~/`, `./`), so a
/// `!`-prefixed pattern is always rooted at the cwd upstream too. Stripping the
/// `!` first would silently re-root `!/abs/path` at `/abs`.
#[must_use]
pub fn test_rule_pattern(
    input_path: &str,
    pattern: &str,
    source: PermissionRuleSource,
    behavior: crate::rule::PermissionBehavior,
    roots: &FsRoots,
) -> RulePatternMatch {
    test_rule_pattern_units(
        &input_path.encode_utf16().collect::<Vec<_>>(),
        &pattern.encode_utf16().collect::<Vec<_>>(),
        source,
        behavior,
        roots,
    )
}

fn test_rule_pattern_impl(
    input_path: &str,
    pattern: &str,
    source: PermissionRuleSource,
    behavior: crate::rule::PermissionBehavior,
    roots: &FsRoots,
    source_units: bool,
    plan: Option<&PatternCompilationPlan>,
) -> RulePatternMatch {
    let file_abs = expand_path(input_path, roots);
    let (rel_pattern, root_opt) = pattern_with_root(pattern, source, roots);
    let Some(rel_pattern) = prepare_permission_pattern_impl(&rel_pattern, behavior, source_units)
    else {
        return RulePatternMatch::NoMatch;
    };
    // Native `Tn/hh` compiles non-allow rooted patterns against both their
    // stored name and their physical landing. Resolving only the input misses
    // a deny reached through another name for the same symlink target.
    if behavior != crate::rule::PermissionBehavior::Allow {
        if let Some(root) = &root_opt {
            if let Some(twin) = physical_permission_pattern(root, &rel_pattern) {
                let matched = test_rule_pattern_impl(
                    input_path,
                    &format!("/{twin}"),
                    source,
                    behavior,
                    roots,
                    source_units,
                    plan,
                );
                if matched != RulePatternMatch::NoMatch {
                    return matched;
                }
            }
        }
    }
    let effective_root = root_opt.unwrap_or_else(|| roots.cwd.clone());

    let rel_str = posix_relative(&effective_root, &file_abs);
    if rel_str.is_empty() || rel_str == ".." || rel_str.starts_with("../") {
        // Path is outside the pattern's root (or equals it) → no match.
        // claude-code skips only `""` and a `"../"`-prefix; the extra bare
        // `".."` guard is a deliberate defensive superset — it keeps a synthetic
        // `"/.."` (which carries a `ParentDir` component) from reaching the
        // builder, and the outcome is unchanged (TS's `ig.test("..")` also
        // yields no match for any real glob).
        return RulePatternMatch::NoMatch;
    }

    let Some((stripped, negated)) = stripped_permission_pattern(&rel_pattern, behavior) else {
        return RulePatternMatch::NoMatch;
    };
    let stripped = stripped.as_ref();

    let matched = if source_units {
        let target = Path::new("/").join(&rel_str);
        let matcher = plan.map_or_else(
            || cached_source_glob(stripped),
            |plan| plan.source_glob(stripped),
        );
        let Some(matcher) = matcher else {
            return RulePatternMatch::NoMatch;
        };
        if matcher.regex.is_none() {
            // Resource exhaustion cannot grant an allow or erase a restriction,
            // including a negated restriction whose exception is unverified.
            return if behavior == crate::rule::PermissionBehavior::Allow {
                RulePatternMatch::NoMatch
            } else {
                RulePatternMatch::Match
            };
        }
        matcher.matched_path_or_any_parents(&target) == Some(false)
    } else {
        let target = Path::new("/").join(native_ignore_case_fold(&rel_str));
        let Some(gitignore) = cached_gitignore(stripped) else {
            return RulePatternMatch::NoMatch;
        };
        gitignore
            .matched_path_or_any_parents(&target, false)
            .is_ignore()
    };
    if !matched {
        return RulePatternMatch::NoMatch;
    }
    if negated {
        RulePatternMatch::Negated
    } else {
        RulePatternMatch::Match
    }
}

/// Normalize the matcher key without binding it to any candidate path.
fn stripped_permission_pattern(
    rel_pattern: &str,
    behavior: crate::rule::PermissionBehavior,
) -> Option<(std::borrow::Cow<'_, str>, bool)> {
    // Port of the oracle's `FTm` (matchingRuleForInput's pattern rewrite):
    //   if (e.endsWith("/**")) { let r = e.slice(0,-3);
    //     return /[^/]/.test(r) ? (r.includes("/")||!t||/^[!#]/.test(r) ? r : "/"+r) : "/**" }
    //   return e
    // where `t` is `behavior === "allow"`. `ignore` treats `dir` as matching
    // `dir` and everything under it, so the `/**` suffix is redundant — but
    // WHICH form replaces it depends on the rule's behavior.
    // A bare root-anchored `/**` (also `//**` / `~/**`) would strip to "",
    // which is not a pattern at all. claude-code never reaches that state: its
    // `FTm` only rewrites a `/**`-suffixed pattern when the remainder contains
    // a non-slash character (`/[^/]/.test(r)`), so `"/**"` is handed to
    // `ignore().add()` UNCHANGED and matches every path under the root. Keep
    // the whole pattern in that case rather than stripping it away — the empty
    // string only ever existed on our side, and treating it as "matches
    // nothing" silently revoked a grant the oracle honors.
    let stripped: std::borrow::Cow<'_, str> = match rel_pattern.strip_suffix("/**") {
        None => std::borrow::Cow::Borrowed(rel_pattern),
        Some(remainder) => {
            if remainder.chars().all(|c| c == '/') {
                // `/[^/]/.test(r)` is false (r is empty or all slashes). The
                // oracle's false arm returns the LITERAL `"/**"`, not `e` —
                // `return /[^/]/.test(r) ? (…) : "/**"`. For the only reachable
                // input the two agree (`pattern_with_root` has already rewritten
                // `//**` to `/**`), but emit the literal so a future reader
                // porting an adjacent branch is not misled.
                std::borrow::Cow::Borrowed("/**")
            } else if remainder.contains('/')
                || behavior != crate::rule::PermissionBehavior::Allow
                || remainder.starts_with(['!', '#'])
            {
                // Multi-segment, non-allow, or gitignore-sigil: left UNANCHORED,
                // so gitignore matches the pattern at any depth. Keeping deny
                // and ask broad is the safe direction.
                std::borrow::Cow::Borrowed(remainder)
            } else {
                // Single-segment ALLOW: re-anchored to the root so
                // `Edit(src/**)` cannot authorize `<root>/vendor/src/...`.
                std::borrow::Cow::Owned(format!("/{remainder}"))
            }
        }
    };
    // Match the relative path as if rooted at `/`: build a one-pattern matcher
    // anchored at `/` and test `/<relative>`. Computing the relative path
    // ourselves (above) — rather than handing the absolute path to the builder
    // — avoids the `ignore` crate's prefix-strip mis-matching paths that sit
    // OUTSIDE the root (it would otherwise glob-test the unstripped absolute).
    // Split the gitignore negation off LAST, once `pattern_with_root` and the
    // `/**` rewrite have both run on the `!`-prefixed spelling (claude-code's
    // `Xn` keeps a `/^[!#]/` remainder unanchored for exactly this reason).
    let negated = stripped.starts_with('!');
    let stripped = if negated {
        let rest = &stripped[1..];
        if rest
            .trim_matches(crate::source_input::is_js_trim_char)
            .is_empty()
        {
            return None;
        }
        match stripped {
            std::borrow::Cow::Borrowed(value) => std::borrow::Cow::Borrowed(&value[1..]),
            std::borrow::Cow::Owned(value) => std::borrow::Cow::Owned(value[1..].to_owned()),
        }
    } else {
        stripped
    };
    Some((stripped, negated))
}

/// Native 2.1.318 `Dn/es`: normalize repeated slashes and a leading BOM;
/// unusable allow patterns are dropped, while deny/ask patterns spell literal
/// paths. This prevents a comment or trailing backslash silently disabling a
/// non-allow rule.
pub(crate) fn prepare_permission_pattern(
    pattern: &str,
    behavior: crate::rule::PermissionBehavior,
) -> Option<String> {
    prepare_permission_pattern_impl(pattern, behavior, false)
}

fn prepare_permission_pattern_impl(
    pattern: &str,
    behavior: crate::rule::PermissionBehavior,
    source_units: bool,
) -> Option<String> {
    let mut normalized = String::with_capacity(pattern.len());
    for ch in pattern.chars() {
        if ch != '/' || !normalized.ends_with('/') {
            normalized.push(ch);
        }
    }
    let blank = normalized.trim_matches(crate::source_input::is_js_trim_char);
    if !(blank.is_empty() || blank == "/**") {
        let bom = if normalized.starts_with('\u{feff}') {
            Some('\u{feff}')
        } else if normalized.starts_with('\u{ffe7f}') {
            Some('\u{ffe7f}')
        } else {
            None
        };
        if let Some(bom) = bom {
            let rest = normalized.strip_prefix(bom).expect("matched BOM");
            normalized = if rest.starts_with(['!', '#']) {
                format!("\\{rest}")
            } else {
                rest.to_owned()
            };
            if let Some(rest) = normalized.strip_prefix(bom) {
                normalized = format!("[{bom}]{rest}");
            }
        }
    }
    let allow = behavior == crate::rule::PermissionBehavior::Allow;
    let validation = normalized.strip_suffix("/**").map_or_else(
        || normalized.clone(),
        |remainder| {
            if remainder.chars().all(|ch| ch == '/') {
                "/**".into()
            } else if remainder.contains('/') || !allow || remainder.starts_with(['!', '#']) {
                remainder.to_owned()
            } else {
                format!("/{remainder}")
            }
        },
    );
    if !allow
        && validation.strip_prefix('!').is_some_and(|rest| {
            rest.trim_matches(crate::source_input::is_js_trim_char)
                .is_empty()
        })
    {
        return None;
    }
    // `ui`'s skip predicate uses the original glob before the ignore library
    // drops it. A trailing even run of backslashes remains a literal slash.
    let trailing_slashes = validation
        .chars()
        .rev()
        .take_while(|ch| *ch == '\\')
        .count();
    let invalid_range = has_invalid_native_class_range(&validation, source_units);
    let skipped = invalid_range
        || validation
            .trim_matches(crate::source_input::is_js_trim_char)
            .is_empty()
        || validation.starts_with('#')
        || trailing_slashes % 2 == 1;
    if !skipped {
        return Some(normalized);
    }
    let negated = normalized.starts_with('!');
    if negated != allow {
        return None;
    }
    let body = normalized.strip_prefix('!').unwrap_or(&normalized);
    let (body, suffix) = body
        .strip_suffix("/**")
        .map_or((body, ""), |body| (body, "/**"));
    let body = unescape_permission_glob(body);
    Some(format!(
        "{}{}{suffix}",
        if negated { "!" } else { "" },
        escape_permission_glob(&body, false)
    ))
}

fn unescape_permission_glob(pattern: &str) -> String {
    let mut chars = pattern.chars().peekable();
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        if ch == '\\'
            && chars.peek().is_some_and(|next| {
                "\\[]!#()|+^$*?".contains(*next) || crate::source_input::is_js_trim_char(*next)
            })
        {
            out.push(chars.next().expect("peeked character"));
        } else {
            out.push(ch);
        }
    }
    out
}

fn escape_permission_glob(pattern: &str, escape_stars: bool) -> String {
    let trimmed = pattern.trim_end_matches(crate::source_input::is_js_trim_char);
    let mut out = String::new();
    for (index, ch) in pattern.char_indices() {
        if "\\[]()|+^$".contains(ch)
            || escape_stars && ch == '*'
            || index == 0 && matches!(ch, '!' | '#')
            || index >= trimmed.len()
        {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Native `hh` for a POSIX rooted pattern. Only the fixed leading path is
/// resolved; wildcard components stay in the pattern.
pub(crate) fn physical_permission_pattern(root: &Path, pattern: &str) -> Option<String> {
    let rest = pattern.strip_prefix('/')?;
    let segments = rest.split('/').collect::<Vec<_>>();
    let count = segments
        .iter()
        .take_while(|segment| {
            if segment.is_empty() {
                return false;
            }
            let mut escaped = false;
            for ch in segment.chars() {
                if !escaped && matches!(ch, '*' | '?' | '[') {
                    return false;
                }
                escaped = !escaped && ch == '\\';
            }
            true
        })
        .count();
    if count == 0 {
        return None;
    }
    let prefix = segments[..count]
        .iter()
        .fold(root.to_path_buf(), |prefix, segment| {
            prefix.join(unescape_permission_glob(segment))
        });
    let resolved = resolve_deepest_existing_ancestor(&prefix)?;
    #[cfg(windows)]
    let resolved = local_drive_path(&resolved);
    if resolved == prefix
        || resolved.parent() == Some(resolved.as_path())
        || resolved == Path::new("/")
    {
        return None;
    }
    #[cfg(windows)]
    let mut twin = {
        let text = resolved.to_str()?.replace('\\', "/");
        if text.as_bytes().get(1) != Some(&b':') {
            return None;
        }
        format!("/{}", escape_permission_glob(&text, true))
    };
    #[cfg(not(windows))]
    let mut twin = escape_permission_glob(resolved.to_str()?, true);
    if count < segments.len() {
        twin.push('/');
        twin.push_str(&segments[count..].join("/"));
    }
    Some(twin)
}

/// `test_rule_pattern` over exact source UTF-16 path/pattern strings. The
/// temporary scalar mapping is collision-free across both inputs and the host
/// roots, and is used only by the in-memory path/glob matcher. No replacement
/// or lossy display string enters the rule decision.
#[must_use]
pub(crate) fn test_rule_pattern_units(
    input_path: &[u16],
    pattern: &[u16],
    source: PermissionRuleSource,
    behavior: crate::rule::PermissionBehavior,
    roots: &FsRoots,
) -> RulePatternMatch {
    test_rule_pattern_units_with_plan(input_path, pattern, source, behavior, roots, None)
}

pub(crate) fn test_rule_pattern_units_with_plan(
    input_path: &[u16],
    pattern: &[u16],
    source: PermissionRuleSource,
    behavior: crate::rule::PermissionBehavior,
    roots: &FsRoots,
    plan: Option<&PatternCompilationPlan>,
) -> RulePatternMatch {
    let cwd = roots
        .cwd
        .to_string_lossy()
        .encode_utf16()
        .collect::<Vec<_>>();
    let home = roots
        .home
        .as_deref()
        .map(|path| path.to_string_lossy().encode_utf16().collect::<Vec<_>>())
        .unwrap_or_default();
    let lingxi_home = roots
        .lingxi_home
        .to_string_lossy()
        .encode_utf16()
        .collect::<Vec<_>>();
    let input_path = crate::source_input::trim_js_units(input_path);
    // GitignoreBuilder trims right-side whitespace except escaped trailing
    // ASCII spaces; reproduce that Source-unit boundary before mapping so
    // FEFF/NEL do not need non-monotone marker exceptions in path globs.
    let pattern = crate::source_input::trim_gitignore_end_units(pattern);
    let groups = [
        input_path,
        pattern,
        cwd.as_slice(),
        home.as_slice(),
        lingxi_home.as_slice(),
    ];
    let Some(mapped) = crate::source_input::exact_operation_strings(&groups) else {
        return RulePatternMatch::NoMatch;
    };
    let mapped_roots = FsRoots {
        cwd: PathBuf::from(&mapped[2]),
        home: roots.home.as_ref().map(|_| PathBuf::from(&mapped[3])),
        lingxi_home: PathBuf::from(&mapped[4]),
    };
    test_rule_pattern_impl(
        &mapped[0],
        &mapped[1],
        source,
        behavior,
        &mapped_roots,
        true,
        plan,
    )
}

/// Immutable matcher artifacts owned by one read-search policy snapshot.
/// The key set comes only from that snapshot's active rules, so walking more
/// files cannot grow it. No candidate path or authorization result is retained.
type PreparedSourceGlob =
    std::sync::Arc<std::sync::OnceLock<Option<std::sync::Arc<SourceGlobMatcher>>>>;

#[derive(Default)]
pub(crate) struct PatternCompilationPlan {
    source_globs: std::collections::HashMap<String, PreparedSourceGlob>,
}

/// Retain only the current active artifact plan between a gate's searches.
/// Older snapshots own their cells independently; removed keys leave this slot.
#[derive(Default)]
pub(crate) struct PatternCompilationPlanCache(
    std::sync::Mutex<Option<std::sync::Arc<PatternCompilationPlan>>>,
);

impl PatternCompilationPlanCache {
    pub(crate) fn reuse(
        &self,
        mut plan: PatternCompilationPlan,
    ) -> std::sync::Arc<PatternCompilationPlan> {
        let mut previous = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(previous) = previous.as_ref() {
            for (pattern, slot) in &mut plan.source_globs {
                if let Some(retained) = previous.source_globs.get(pattern) {
                    *slot = std::sync::Arc::clone(retained);
                }
            }
        }
        let plan = std::sync::Arc::new(plan);
        *previous = Some(std::sync::Arc::clone(&plan));
        plan
    }
}

impl PatternCompilationPlan {
    pub(crate) fn prepare_rule(
        &mut self,
        pattern: &[u16],
        source: PermissionRuleSource,
        behavior: crate::rule::PermissionBehavior,
        roots: &FsRoots,
    ) {
        let pattern = crate::source_input::trim_gitignore_end_units(pattern);
        let cwd = roots
            .cwd
            .to_string_lossy()
            .encode_utf16()
            .collect::<Vec<_>>();
        let home = roots
            .home
            .as_deref()
            .map(|path| path.to_string_lossy().encode_utf16().collect::<Vec<_>>())
            .unwrap_or_default();
        let lingxi_home = roots
            .lingxi_home
            .to_string_lossy()
            .encode_utf16()
            .collect::<Vec<_>>();
        let Some(mapped) =
            crate::source_input::exact_operation_strings(&[pattern, &cwd, &home, &lingxi_home])
        else {
            return;
        };
        let mapped_roots = FsRoots {
            cwd: PathBuf::from(&mapped[1]),
            home: roots.home.as_ref().map(|_| PathBuf::from(&mapped[2])),
            lingxi_home: PathBuf::from(&mapped[3]),
        };
        let (relative, root) = pattern_with_root(&mapped[0], source, &mapped_roots);
        let Some(relative) = prepare_permission_pattern_impl(&relative, behavior, true) else {
            return;
        };
        if behavior != crate::rule::PermissionBehavior::Allow {
            if let Some(twin) = root
                .as_ref()
                .and_then(|root| physical_permission_pattern(root, &relative))
            {
                // Physical twins are already operation strings here. Re-enter
                // preparation directly rather than mapping them twice.
                self.prepare_mapped_pattern(&format!("/{twin}"), source, behavior, &mapped_roots);
            }
        }
        self.retain_pattern(&relative, behavior);
    }

    fn prepare_mapped_pattern(
        &mut self,
        pattern: &str,
        source: PermissionRuleSource,
        behavior: crate::rule::PermissionBehavior,
        roots: &FsRoots,
    ) {
        let (relative, _) = pattern_with_root(pattern, source, roots);
        if let Some(relative) = prepare_permission_pattern_impl(&relative, behavior, true) {
            self.retain_pattern(&relative, behavior);
        }
    }

    fn retain_pattern(&mut self, relative: &str, behavior: crate::rule::PermissionBehavior) {
        let Some((pattern, _)) = stripped_permission_pattern(relative, behavior) else {
            return;
        };
        self.source_globs
            .entry(pattern.into_owned())
            .or_insert_with(|| std::sync::Arc::new(std::sync::OnceLock::new()));
    }

    fn source_glob(&self, pattern: &str) -> Option<std::sync::Arc<SourceGlobMatcher>> {
        match self.source_globs.get(pattern) {
            Some(slot) => slot.get_or_init(|| cached_source_glob(pattern)).clone(),
            // New symlink landings are resolved by the live policy and are not
            // accumulated in the snapshot's fixed compilation-artifact set.
            None => cached_source_glob(pattern),
        }
    }
}

struct SourceGlobMatcher {
    /// None is an explicit resource-budget failure, never a syntax failure.
    regex: Option<regex::Regex>,
    is_whitelist: bool,
    is_only_dir: bool,
}

impl SourceGlobMatcher {
    /// Mirror `Gitignore::matched_path_or_any_parents` for one source glob.
    fn matched_path_or_any_parents(&self, target: &Path) -> Option<bool> {
        let Some(regex) = &self.regex else {
            return Some(false);
        };
        let relative = target.strip_prefix("/").ok()?;
        let folded = native_ignore_case_fold(relative.to_str()?);
        for (index, path) in Path::new(&folded).ancestors().enumerate() {
            let is_dir = index > 0;
            if (!self.is_only_dir || is_dir)
                && path
                    .to_str()
                    .is_some_and(|candidate| regex.is_match(candidate))
            {
                return Some(self.is_whitelist);
            }
        }
        None
    }
}

const MAX_SOURCE_GLOB_UNITS: usize = 32_768;
const MAX_SOURCE_GLOB_REGEX_BYTES: usize = 2 * 1024 * 1024;
const MAX_SOURCE_GLOB_COMPILED_BYTES: usize = 8 * 1024 * 1024;

fn exhausted_source_glob() -> SourceGlobMatcher {
    tracing::warn!(
        "permission glob exceeded its compilation budget; retaining restrictions and withholding grants"
    );
    SourceGlobMatcher {
        regex: None,
        is_whitelist: false,
        is_only_dir: false,
    }
}

#[derive(Debug)]
enum SourceGlobBuildError {
    Invalid,
    BudgetExceeded,
}

const COMPILED_PATTERN_CACHE_CAPACITY: usize = 256;

/// FIFO replacement bounds retained artifacts while continuing to admit rules
/// introduced after startup. Each slot coordinates one cold compilation. A
/// saturated cache evicts completed artifacts first; callers wait only when
/// every slot is actively being compiled, keeping in-flight state bounded too.
struct CompiledPatternCache<T> {
    entries: indexmap::IndexMap<String, std::sync::Arc<std::sync::OnceLock<T>>>,
    capacity: usize,
    available: std::sync::Arc<std::sync::Condvar>,
}

impl<T> CompiledPatternCache<T> {
    fn new(capacity: usize) -> Self {
        Self {
            entries: indexmap::IndexMap::new(),
            capacity,
            available: std::sync::Arc::new(std::sync::Condvar::new()),
        }
    }

    #[cfg(test)]
    fn get(&self, pattern: &str) -> Option<&T> {
        self.entries.get(pattern)?.get()
    }
}

struct CompilationCompletion<'a, T> {
    cache: &'a std::sync::Mutex<CompiledPatternCache<T>>,
    pattern: &'a str,
    slot: std::sync::Arc<std::sync::OnceLock<T>>,
}

impl<T> Drop for CompilationCompletion<'_, T> {
    fn drop(&mut self) {
        let mut guard = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.slot.get().is_none()
            && guard
                .entries
                .get(self.pattern)
                .is_some_and(|slot| std::sync::Arc::ptr_eq(slot, &self.slot))
        {
            // A panicking compiler must release its slot and wake blocked
            // admissions rather than permanently consuming cache capacity.
            guard.entries.shift_remove(self.pattern);
        }
        guard.available.notify_all();
    }
}

fn cached_compilation<T: Clone>(
    cache: &std::sync::Mutex<CompiledPatternCache<T>>,
    pattern: &str,
    build: impl FnOnce() -> T,
) -> T {
    let slot = loop {
        let mut guard = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = guard.entries.get(pattern) {
            break std::sync::Arc::clone(slot);
        }
        if guard.capacity == 0 {
            drop(guard);
            return build();
        }
        if guard.entries.len() == guard.capacity {
            if let Some(index) = guard.entries.values().position(|slot| slot.get().is_some()) {
                guard.entries.shift_remove_index(index);
            } else {
                let available = std::sync::Arc::clone(&guard.available);
                drop(
                    available
                        .wait(guard)
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                );
                continue;
            }
        }
        let slot = std::sync::Arc::new(std::sync::OnceLock::new());
        guard
            .entries
            .insert(pattern.to_owned(), std::sync::Arc::clone(&slot));
        break slot;
    };
    if let Some(hit) = slot.get() {
        return hit.clone();
    }
    let _completion = CompilationCompletion {
        cache,
        pattern,
        slot: std::sync::Arc::clone(&slot),
    };
    // OnceLock serializes only callers for this key. Other patterns compile
    // outside the shared cache lock, including negative and budget results.
    slot.get_or_init(build).clone()
}

fn cached_source_glob(pattern: &str) -> Option<std::sync::Arc<SourceGlobMatcher>> {
    use std::sync::{Arc, Mutex, OnceLock};
    type Cache = Mutex<CompiledPatternCache<Option<Arc<SourceGlobMatcher>>>>;
    static CACHE: OnceLock<Cache> = OnceLock::new();
    let cache = CACHE
        .get_or_init(|| Mutex::new(CompiledPatternCache::new(COMPILED_PATTERN_CACHE_CAPACITY)));
    cached_compilation(cache, pattern, || build_source_glob(pattern).map(Arc::new))
}

/// One `ignore().add(pattern).ignores(component)` check for Native `mh`'s
/// cwd-to-glob walk. Preserve source units before matching case-insensitively.
pub(crate) fn native_ignore_matches_component(pattern: &str, component: &str) -> bool {
    let pattern = pattern.encode_utf16().collect::<Vec<_>>();
    let component = component.encode_utf16().collect::<Vec<_>>();
    let Some(mapped) = crate::source_input::exact_operation_strings(&[&pattern, &component]) else {
        return false;
    };
    cached_source_glob(&mapped[0])
        .and_then(|matcher| matcher.matched_path_or_any_parents(&Path::new("/").join(&mapped[1])))
        == Some(false)
}

fn build_source_glob(pattern: &str) -> Option<SourceGlobMatcher> {
    if pattern
        .encode_utf16()
        .take(MAX_SOURCE_GLOB_UNITS + 1)
        .count()
        > MAX_SOURCE_GLOB_UNITS
    {
        return Some(exhausted_source_glob());
    }
    let prepared = source_gitignore_pattern(pattern)?;
    let (actual, classes) = match native_ignore_case_fold_glob(&prepared.actual) {
        Ok(value) => value,
        Err(SourceGlobBuildError::BudgetExceeded) => return Some(exhausted_source_glob()),
        Err(SourceGlobBuildError::Invalid) => return None,
    };
    let glob = match globset::GlobBuilder::new(&actual)
        .literal_separator(true)
        .case_insensitive(false)
        .backslash_escape(true)
        .empty_alternates(false)
        .build()
    {
        Ok(glob) => glob,
        Err(error) => {
            tracing::warn!(
                pattern = %pattern,
                error = %error,
                "permission rule has an unparseable glob; the rule will not match"
            );
            return None;
        }
    };
    let Some(unicode_regex) = unicode_regex_from_glob_regex(glob.regex()) else {
        tracing::warn!(
            pattern = %pattern,
            "permission rule glob could not be represented as Unicode; the rule will not match"
        );
        return None;
    };
    let Some(unicode_regex) = expand_source_glob_classes(&unicode_regex, classes) else {
        return Some(exhausted_source_glob());
    };
    let regex = match regex::RegexBuilder::new(&unicode_regex)
        .dot_matches_new_line(true)
        .size_limit(MAX_SOURCE_GLOB_COMPILED_BYTES)
        .build()
    {
        Ok(regex) => regex,
        Err(regex::Error::CompiledTooBig(_)) => return Some(exhausted_source_glob()),
        Err(error) => {
            tracing::warn!(
                pattern = %pattern,
                error = %error,
                "permission rule has an unparseable glob; the rule will not match"
            );
            return None;
        }
    };
    Some(SourceGlobMatcher {
        regex: Some(regex),
        is_whitelist: prepared.is_whitelist,
        is_only_dir: prepared.is_only_dir,
    })
}

struct SourceGitignorePattern {
    actual: String,
    is_whitelist: bool,
    is_only_dir: bool,
}

/// Reproduce the normalization in `ignore::gitignore::GitignoreBuilder::add_line`.
/// The builder does not expose its parsed glob list, so the source-unit matcher
/// applies the same comment, root, basename, directory, and `/**` rewrites
/// before asking globset to parse the glob.
fn source_gitignore_pattern(mut line: &str) -> Option<SourceGitignorePattern> {
    if line.starts_with('#') {
        return None;
    }
    if !line.ends_with(r"\ ") {
        line = line.trim_end();
    }
    if line.is_empty() {
        return None;
    }

    let mut is_whitelist = false;
    let mut is_only_dir = false;
    let mut is_absolute = false;
    if line.starts_with(r"\!") || line.starts_with(r"\#") {
        line = &line[1..];
        is_absolute = line.starts_with('/');
    } else {
        if line.starts_with('!') {
            is_whitelist = true;
            line = &line[1..];
        }
        if line.starts_with('/') {
            line = &line[1..];
            is_absolute = true;
        }
    }
    if line.as_bytes().last() == Some(&b'/') {
        is_only_dir = true;
        line = &line[..line.len() - 1];
        if line.as_bytes().last() == Some(&b'\\') {
            line = &line[..line.len() - 1];
        }
    }

    let mut actual = line.to_string();
    if !is_absolute && !line.contains('/') && !actual.starts_with("**/") && actual != "**" {
        actual = format!("**/{actual}");
    }
    if actual.ends_with("/**") {
        actual = format!("{}/*", &actual[..actual.len() - 3]);
    }
    Some(SourceGitignorePattern {
        actual,
        is_whitelist,
        is_only_dir,
    })
}

/// Convert globset's byte-mode regex back to scalar matching over the private
/// operation alphabet. Globset emits literal bytes as `\xNN` escapes. Decode
/// complete adjacent runs, then re-escape each scalar so literal regex syntax
/// cannot be introduced by the decoded text. Other regex escapes are copied
/// as indivisible pairs. A malformed run fails closed.
fn unicode_regex_from_glob_regex(regex: &str) -> Option<String> {
    let body = regex.strip_prefix("(?-u)")?;
    let bytes = body.as_bytes();
    let mut output = String::with_capacity(body.len());
    let mut index = 0;
    while index < bytes.len() {
        if let Some((first, width)) = glob_regex_hex_byte(bytes, index) {
            let mut run = vec![first];
            index += width;
            while let Some((byte, width)) = glob_regex_hex_byte(bytes, index) {
                run.push(byte);
                index += width;
            }
            for character in std::str::from_utf8(&run).ok()?.chars() {
                use std::fmt::Write as _;
                write!(&mut output, r"\x{{{:X}}}", u32::from(character)).ok()?;
            }
            continue;
        }
        if bytes[index] == b'\\' {
            output.push('\\');
            index += 1;
            if index < bytes.len() {
                output.push(bytes[index] as char);
                index += 1;
            }
            continue;
        }
        let character = body[index..].chars().next()?;
        output.push(character);
        index += character.len_utf8();
    }
    Some(output)
}

fn glob_regex_hex_byte(bytes: &[u8], index: usize) -> Option<(u8, usize)> {
    if index + 3 >= bytes.len() || bytes[index] != b'\\' || bytes[index + 1] != b'x' {
        return None;
    }
    let high = glob_regex_hex_digit(bytes[index + 2])?;
    let low = glob_regex_hex_digit(bytes[index + 3])?;
    Some(((high << 4) | low, 4))
}

fn glob_regex_hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn cached_gitignore(pattern: &str) -> Option<std::sync::Arc<ignore::gitignore::Gitignore>> {
    use std::sync::{Arc, Mutex, OnceLock};
    type Cache = Mutex<CompiledPatternCache<Option<Arc<ignore::gitignore::Gitignore>>>>;
    static CACHE: OnceLock<Cache> = OnceLock::new();
    let cache = CACHE
        .get_or_init(|| Mutex::new(CompiledPatternCache::new(COMPILED_PATTERN_CACHE_CAPACITY)));
    cached_compilation(cache, pattern, || {
        let mut builder = ignore::gitignore::GitignoreBuilder::new("/");
        let folded_pattern = native_ignore_case_fold(pattern);
        if let Err(e) = builder.add_line(None, &folded_pattern) {
            // An unbuildable glob (e.g. an unbalanced char class) matches
            // nothing. Surface the native-compatibility failure on compilation.
            tracing::warn!(
                pattern = %pattern,
                error = %e,
                "permission rule has an unparseable glob; the rule will not match"
            );
            return None;
        }
        builder.build().ok().map(Arc::new)
    })
}

/// ECMAScript non-Unicode `/i` canonicalization used by bundled node-ignore.
/// It folds BMP characters one unit at a time and never folds a non-ASCII
/// character to ASCII; Rust's Unicode `/i` would additionally match ſ and K.
fn native_ignore_case_fold(value: &str) -> String {
    value.chars().map(native_ignore_case_fold_char).collect()
}

fn native_ignore_case_fold_char(ch: char) -> char {
    let mapped = (0xf0000..=0xfff7f).contains(&(ch as u32));
    let code = if mapped {
        ch as u32 - 0xf0000 + 0x80
    } else {
        ch as u32
    };
    if code > 0xffff {
        return ch;
    }
    let Some(original) = char::from_u32(code) else {
        return ch;
    };
    let mut upper = original.to_uppercase();
    let first = upper.next().expect("uppercase is nonempty");
    let folded = if upper.next().is_some() || !original.is_ascii() && first.is_ascii() {
        original
    } else {
        first
    };
    if mapped && !folded.is_ascii() {
        char::from_u32(0xf0000 + folded as u32 - 0x80).expect("mapped BMP unit")
    } else {
        folded
    }
}

#[derive(Clone, Copy)]
enum SourceGlobClassAtom {
    Scalar(u32, bool),
    Set(char),
    Hyphen,
}

impl SourceGlobClassAtom {
    fn literal(ch: char) -> Self {
        let mapped = (0xf0000..=0xfff7f).contains(&(ch as u32));
        Self::Scalar(
            if mapped {
                ch as u32 - 0xf0000 + 0x80
            } else {
                ch as u32
            },
            mapped,
        )
    }

    fn range_endpoint(self) -> Option<(u32, bool)> {
        match self {
            Self::Scalar(unit, mapped) => Some((unit, mapped)),
            Self::Hyphen => Some((b'-' as u32, false)),
            Self::Set(_) => None,
        }
    }

    fn append_ranges(self, raw: &mut Vec<(u32, u32)>, mapped: &mut Vec<(u32, u32)>) {
        if let Self::Set(escape) = self {
            append_class_set_ranges(mapped, escape);
        } else if let Some((unit, is_mapped)) = self.range_endpoint() {
            let ranges = if is_mapped { mapped } else { raw };
            ranges.push((unit, unit));
        }
    }
}

/// Legacy ECMAScript class escapes operate on UTF-16 units. Keep sets out of
/// scalar ranges and union their intervals before folding, including repeated
/// complements, rather than expanding the BMP once per escape.
fn append_class_set_ranges(ranges: &mut Vec<(u32, u32)>, escape: char) {
    let positive: &[(u32, u32)] = match escape {
        'd' | 'D' => &[(0x30, 0x39)],
        'w' | 'W' => &[(0x30, 0x39), (0x41, 0x5a), (0x5f, 0x5f), (0x61, 0x7a)],
        's' | 'S' => &[
            (0x09, 0x0d),
            (0x20, 0x20),
            (0xa0, 0xa0),
            (0x1680, 0x1680),
            (0x2000, 0x200a),
            (0x2028, 0x2029),
            (0x202f, 0x202f),
            (0x205f, 0x205f),
            (0x3000, 0x3000),
            (0xfeff, 0xfeff),
        ],
        _ => unreachable!("only ECMAScript class-set escapes create set atoms"),
    };
    if escape.is_ascii_lowercase() {
        ranges.extend_from_slice(positive);
    } else {
        let mut next = 0;
        for &(start, end) in positive {
            if next < start {
                ranges.push((next, start - 1));
            }
            next = end + 1;
        }
        ranges.push((next, 0xffff));
    }
}

/// Case-fold each member of a class rather than its endpoints: `[Z-a]`
/// remains a valid range under `/i`. Node-ignore treats leading `!` and `^`
/// as class literals; globset would otherwise interpret them as negation.
fn native_ignore_case_fold_glob(
    pattern: &str,
) -> Result<(String, Vec<(char, String)>), SourceGlobBuildError> {
    native_ignore_case_fold_glob_impl(pattern, true)
}

fn native_ignore_case_fold_glob_impl(
    pattern: &str,
    rewrite_class_wildcards: bool,
) -> Result<(String, Vec<(char, String)>), SourceGlobBuildError> {
    let normalized = if rewrite_class_wildcards {
        strip_native_reversed_ascii_ranges_impl(pattern, true)
    } else {
        // A regex fragment has already passed Qd's class rewrite. In
        // particular, classes containing inserted slashes skipped Jd.
        pattern.to_owned()
    };
    let chars = normalized.chars().collect::<Vec<_>>();
    let mut occupied_markers = None;
    let mut out = String::new();
    let mut classes = Vec::new();
    let mut class_markers = std::collections::HashMap::<Vec<char>, char>::new();
    let mut class_bytes = 0usize;
    let mut marker_code = 0xe000;
    let mut at = 0;
    while at < chars.len() {
        let ch = chars[at];
        if ch == '\\' {
            out.push(ch);
            at += 1;
            if let Some(ch) = chars.get(at) {
                out.push(native_ignore_case_fold_char(*ch));
                at += 1;
            }
            continue;
        }
        if ch != '[' {
            // Node-ignore treats braces literally; globset supports brace
            // alternatives, which would otherwise broaden an allow rule.
            if matches!(ch, '{' | '}') {
                out.push('\\');
            }
            out.push(native_ignore_case_fold_char(ch));
            at += 1;
            continue;
        }
        let end = (at + 1..chars.len())
            .find(|index| chars[*index] == ']')
            .ok_or(SourceGlobBuildError::Invalid)?;
        if let Some(marker) = class_markers.get(&chars[at + 1..end]) {
            out.push(*marker);
            at = end + 1;
            continue;
        }
        let rewritten_class = if rewrite_class_wildcards
            && chars[at + 1..end].iter().any(|ch| matches!(ch, '?' | '*'))
        {
            Some(native_class_glob_regex(&chars[at..=end])?)
        } else {
            None
        };
        let mut members = Vec::<(u32, u32)>::new();
        let mut mapped_ranges = Vec::new();
        let mut raw_ranges = Vec::new();
        // Native node-ignore turns a class with an odd trailing backslash
        // into `[]` (a never-matching class), rather than a set of literals.
        let empty_class = chars[at + 1..end]
            .iter()
            .rev()
            .take_while(|ch| **ch == '\\')
            .count()
            % 2
            == 1;
        // Parse atoms before ranges: a control escape such as \ca is one
        // endpoint in [\ca-z], rather than a standalone member followed by
        // a literal hyphen. Escaped hyphens never act as range separators;
        // class-set escapes never act as scalar endpoints.
        use SourceGlobClassAtom::{Hyphen, Scalar, Set};
        let mut atoms = Vec::new();
        let mut index = if empty_class || rewritten_class.is_some() {
            end
        } else {
            at + 1
        };
        while index < end {
            if chars[index] == '\\' && index + 1 < end {
                if chars[index + 1] == 'c' {
                    if let Some(operand) = chars.get(index + 2).copied().filter(|operand| {
                        index + 2 < end && (operand.is_ascii_alphanumeric() || *operand == '_')
                    }) {
                        atoms.push(Scalar((operand as u32) & 31, false));
                        index += 3;
                    } else {
                        // Legacy non-Unicode RegExp keeps both characters
                        // when a control escape lacks an ASCII word operand.
                        atoms.push(SourceGlobClassAtom::literal('\\'));
                        atoms.push(SourceGlobClassAtom::literal('c'));
                        index += 2;
                    }
                } else {
                    let escaped = chars[index + 1];
                    if matches!(
                        escaped,
                        'b' | 'f' | 'n' | 'r' | 't' | 'v' | 'x' | 'u' | '0'..='7'
                    ) {
                        let (unit, consumed) = native_regex_scalar_escape(&chars[index + 1..end])?;
                        atoms.push(Scalar(unit, (0x80..=0xffff).contains(&unit)));
                        index += 1 + consumed;
                        continue;
                    }
                    atoms.push(if matches!(escaped, 'd' | 'D' | 's' | 'S' | 'w' | 'W') {
                        Set(escaped)
                    } else {
                        SourceGlobClassAtom::literal(escaped)
                    });
                    index += 2;
                }
            } else {
                atoms.push(if chars[index] == '-' {
                    Hyphen
                } else {
                    SourceGlobClassAtom::literal(chars[index])
                });
                index += 1;
            }
        }
        let mut index = 0;
        while index < atoms.len() {
            if index + 2 < atoms.len() && matches!(atoms[index + 1], Hyphen) {
                if let (Some((start, mapped_start)), Some((finish, mapped_finish))) = (
                    atoms[index].range_endpoint(),
                    atoms[index + 2].range_endpoint(),
                ) {
                    if start > finish {
                        return Err(SourceGlobBuildError::Invalid);
                    }
                    let ranges = if mapped_start || mapped_finish {
                        &mut mapped_ranges
                    } else {
                        &mut raw_ranges
                    };
                    if start <= finish.min(0xffff) {
                        ranges.push((start, finish.min(0xffff)));
                    }
                } else {
                    // Annex B treats a range with a set endpoint as the
                    // endpoint sets and a literal hyphen, consuming all three.
                    for atom in &atoms[index..index + 3] {
                        atom.append_ranges(&mut raw_ranges, &mut mapped_ranges);
                    }
                }
                index += 3;
            } else {
                atoms[index].append_ranges(&mut raw_ranges, &mut mapped_ranges);
                index += 1;
            }
        }
        // Fold the union, not every spelling of overlapping ranges. This also
        // bounds work for thousands of wide ranges inside a single class.
        for (mapped, ranges) in [(false, raw_ranges), (true, mapped_ranges)] {
            for (start, end) in merge_source_glob_ranges(ranges) {
                append_folded_bmp_ranges(&mut members, start, end, mapped);
            }
        }
        if members.is_empty() && !empty_class && rewritten_class.is_none() {
            return Err(SourceGlobBuildError::Invalid);
        }
        let occupied_markers = occupied_markers.get_or_insert_with(|| {
            pattern
                .chars()
                .filter(|ch| *ch >= '\u{e000}')
                .collect::<HashSet<_>>()
        });
        while char::from_u32(marker_code).is_none_or(|marker| occupied_markers.contains(&marker)) {
            marker_code += 1;
        }
        let marker = char::from_u32(marker_code).ok_or(SourceGlobBuildError::Invalid)?;
        marker_code += 1;
        out.push(marker);
        let class = if let Some(rewritten) = rewritten_class {
            rewritten
        } else if empty_class {
            "[a&&b]".to_owned()
        } else {
            compact_source_glob_class(members)
        };
        class_bytes = class_bytes.saturating_add(class.len());
        if class_bytes > MAX_SOURCE_GLOB_REGEX_BYTES {
            return Err(SourceGlobBuildError::BudgetExceeded);
        }
        class_markers.insert(chars[at + 1..end].to_vec(), marker);
        classes.push((marker, class));
        at = end + 1;
    }
    Ok((out, classes))
}

/// Node-ignore rewrites wildcards before recognizing classes. In `[\d?]`,
/// the inserted `[^/]` closes the outer RegExp class and leaves a literal `]`.
/// Preserve that regex fragment as a single glob marker; masking the original
/// class first would incorrectly grant the one-character path instead.
fn native_class_glob_regex(source: &[char]) -> Result<String, SourceGlobBuildError> {
    use std::sync::LazyLock;
    static STARS: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(^|[^\\]+)((?:\\\*)+)").expect("native class star rewrite")
    });
    static DIRECTORY_STARS: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"\\/(?:\\\*){2}").expect("native directory star rewrite")
    });
    static ESCAPED_SPECIAL: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"\\{3}([$.*+(){^|])").expect("native escaped-special rewrite")
    });
    static CLASSES: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(\\)?\[([^\x5d/]*?)(\\*)($|\])").expect("native class rewrite")
    });
    // Qd normalizes backslash-whitespace runs before escaping metacharacters.
    let mut normalized = Vec::new();
    let mut at = 0;
    while at < source.len() {
        if source[at] == '\\' {
            let end = (at..source.len())
                .find(|&i| source[i] != '\\')
                .unwrap_or(source.len());
            if source.get(end).is_some_and(|&ch| {
                char::from_u32(source_glob_unit(ch))
                    .is_some_and(crate::source_input::is_js_trim_char)
            }) {
                normalized.extend(std::iter::repeat_n('\\', (end - at) / 2 * 2));
                normalized.push(' ');
                at = end + 1;
                continue;
            }
            normalized.extend_from_slice(&source[at..end]);
            at = end;
            continue;
        }
        normalized.push(source[at]);
        at += 1;
    }
    let mut escaped = String::new();
    for ch in normalized {
        if matches!(
            ch,
            '\\' | '$' | '.' | '|' | '*' | '+' | '(' | ')' | '{' | '^'
        ) {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    let escaped = escaped.replace('?', "[^/]").replace('/', r"\/");
    let directories = DIRECTORY_STARS.replace_all(&escaped, |caps: &regex::Captures<'_>| {
        let rest = &escaped[caps.get(0).expect("whole match").end()..];
        if rest.starts_with(r"\/") {
            r"(?:\/[^\/]+)*".to_owned()
        } else if rest.is_empty() {
            r"\/.+".to_owned()
        } else {
            caps[0].to_owned()
        }
    });
    let stars = STARS.replace_all(&directories, |caps: &regex::Captures<'_>| {
        let next = directories[caps.get(0).expect("whole match").end()..]
            .chars()
            .next();
        if next.is_some_and(|ch| !matches!(source_glob_unit(ch), 10 | 13 | 0x2028 | 0x2029)) {
            // The repeated capture in Qd contains only its LAST star.
            format!(r"{}[^\/]*", &caps[1])
        } else if caps[2].len() > 2 {
            // JS's (?=.+) can backtrack one star, but cannot consume a line
            // terminator. Leave that last escaped star outside the rewrite.
            format!(r"{}[^\/]*\*", &caps[1])
        } else {
            caps[0].to_owned()
        }
    });
    let unescaped = ESCAPED_SPECIAL
        .replace_all(&stars, |caps: &regex::Captures<'_>| {
            format!(r"\{}", &caps[1])
        })
        .replace(r"\\", r"\");
    let rewritten = CLASSES.replace_all(&unescaped, |caps: &regex::Captures<'_>| {
        let slashes = &caps[3];
        if caps.get(1).is_some() {
            format!(
                r"\[{}{}{}",
                &caps[2],
                &slashes[..slashes.len() - slashes.len() % 2],
                &caps[4]
            )
        } else if &caps[4] == "]" && slashes.len().is_multiple_of(2) {
            strip_native_reversed_ascii_ranges(&format!("[{}{slashes}]", &caps[2]))
        } else {
            "[]".to_owned()
        }
    });
    let chars = rewritten.chars().collect::<Vec<_>>();
    let mut out = String::new();
    let mut at = 0;
    while at < chars.len() {
        match chars[at] {
            '[' => {
                let start = at + 1;
                let mut end = start;
                while end < chars.len() && chars[end] != ']' {
                    end += if chars[end] == '\\' && end + 1 < chars.len() {
                        2
                    } else {
                        1
                    };
                }
                if end == chars.len() {
                    return Err(SourceGlobBuildError::Invalid);
                }
                let negative = chars.get(start) == Some(&'^');
                let body = chars[start + usize::from(negative)..end]
                    .iter()
                    .collect::<String>();
                out.push_str(&fold_native_regex_class(&body, negative)?);
                at = end + 1;
            }
            '\\' => {
                let (regex, consumed) = fold_native_regex_escape(&chars[at + 1..])?;
                out.push_str(&regex);
                at += 1 + consumed;
            }
            '*' => {
                out.push('*');
                at += 1;
            }
            '(' if chars.get(at + 1..at + 3) == Some(&['?', ':']) => {
                out.push_str("(?:");
                at += 3;
            }
            ')' | '+' => {
                out.push(chars[at]);
                at += 1;
            }
            '.' => {
                out.push_str(r"[^\x{a}\x{d}\x{f1fa8}\x{f1fa9}]");
                at += 1;
            }
            ch => {
                out.push_str(&regex::escape(
                    &native_ignore_case_fold_char(ch).to_string(),
                ));
                at += 1;
            }
        }
        if out.len() > MAX_SOURCE_GLOB_REGEX_BYTES {
            return Err(SourceGlobBuildError::BudgetExceeded);
        }
    }
    Ok(format!("(?:{out})"))
}

fn source_glob_unit(ch: char) -> u32 {
    if (0xf0000..=0xfff7f).contains(&(ch as u32)) {
        ch as u32 - 0xf0000 + 0x80
    } else {
        ch as u32
    }
}

fn fold_native_regex_class(body: &str, negative: bool) -> Result<String, SourceGlobBuildError> {
    if body.is_empty() {
        return Ok(if negative { "(?s:.)" } else { "[a&&b]" }.to_owned());
    }
    let (actual, mut classes) = native_ignore_case_fold_glob_impl(&format!("[{body}]"), false)?;
    if actual.chars().count() != 1 || classes.len() != 1 {
        return Err(SourceGlobBuildError::Invalid);
    }
    let mut regex = classes.pop().expect("one class").1;
    if negative {
        if regex == "[a&&b]" {
            return Ok("(?s:.)".to_owned());
        }
        regex.insert(1, '^');
    }
    Ok(regex)
}

/// Decode escapes that the wildcard rewrite moved outside the original class.
/// The result still uses our one-scalar-per-UTF-16-unit operation alphabet.
fn fold_native_regex_escape(chars: &[char]) -> Result<(String, usize), SourceGlobBuildError> {
    let Some(&ch) = chars.first() else {
        return Err(SourceGlobBuildError::Invalid);
    };
    if matches!(ch, 'd' | 'D' | 's' | 'S' | 'w' | 'W') {
        return Ok((fold_native_regex_class(&format!(r"\{ch}"), false)?, 1));
    }
    if matches!(ch, 'b' | 'B') {
        return Ok((format!(r"(?-u:\{ch})"), 1));
    }
    if ch == 'c' && !chars.get(1).is_some_and(char::is_ascii_alphabetic) {
        return Ok((regex::escape(r"\c"), 1));
    }
    let (unit, consumed) = native_regex_scalar_escape(chars)?;
    let mapped = if (0x80..=0xffff).contains(&unit) {
        0xf0000 + unit - 0x80
    } else {
        unit
    };
    let ch = char::from_u32(mapped).ok_or(SourceGlobBuildError::Invalid)?;
    Ok((
        regex::escape(&native_ignore_case_fold_char(ch).to_string()),
        consumed,
    ))
}

fn native_regex_scalar_escape(chars: &[char]) -> Result<(u32, usize), SourceGlobBuildError> {
    let Some(&ch) = chars.first() else {
        return Err(SourceGlobBuildError::Invalid);
    };
    let mut consumed = 1;
    let unit = match ch {
        'b' => 8,
        'f' => 12,
        'n' => 10,
        'r' => 13,
        't' => 9,
        'v' => 11,
        'c' => {
            if let Some(operand) = chars.get(1).filter(|ch| ch.is_ascii_alphabetic()) {
                consumed = 2;
                *operand as u32 & 31
            } else {
                return Err(SourceGlobBuildError::Invalid);
            }
        }
        'x' | 'u' => {
            let count = if ch == 'x' { 2 } else { 4 };
            if let Some(hex) = chars
                .get(1..=count)
                .filter(|hex| hex.iter().all(char::is_ascii_hexdigit))
            {
                consumed += count;
                u32::from_str_radix(&hex.iter().collect::<String>(), 16).expect("hex digits")
            } else {
                ch as u32
            }
        }
        '0'..='7' => {
            let count = if ch <= '3' { 3 } else { 2 };
            let octal = chars
                .iter()
                .take(count)
                .take_while(|ch| matches!(ch, '0'..='7'))
                .collect::<String>();
            consumed = octal.len();
            u32::from_str_radix(&octal, 8).expect("octal digits")
        }
        _ => ch as u32,
    };
    Ok((unit, consumed))
}

/// Consecutive source units with consecutive canonical values need only one
/// interval. Build the BMP table once, rather than enumerating it per range.
fn folded_bmp_ranges() -> &'static [(u32, u32, u32)] {
    static RANGES: std::sync::OnceLock<Vec<(u32, u32, u32)>> = std::sync::OnceLock::new();
    RANGES.get_or_init(|| {
        let fold =
            |unit| char::from_u32(unit).map_or(unit, |ch| native_ignore_case_fold_char(ch) as u32);
        let mut result = Vec::new();
        let mut start = 0;
        let mut first = fold(0);
        let mut previous = first;
        for unit in 1..=0xffff {
            let folded = fold(unit);
            if folded != previous + 1 {
                result.push((start, unit - 1, first));
                start = unit;
                first = folded;
            }
            previous = folded;
        }
        result.push((start, 0xffff, first));
        result
    })
}

fn append_folded_bmp_ranges(out: &mut Vec<(u32, u32)>, start: u32, end: u32, mapped: bool) {
    if start > end {
        return;
    }
    let ranges = folded_bmp_ranges();
    let first = ranges.partition_point(|(_, to, _)| *to < start);
    for &(from, to, folded) in &ranges[first..] {
        if from > end {
            break;
        }
        let a = folded + start.max(from) - from;
        let b = folded + end.min(to) - from;
        if mapped {
            if a < 0x80 {
                out.push((a, b.min(0x7f)));
            }
            if b >= 0x80 {
                out.push((0xf0000 + a.max(0x80) - 0x80, 0xf0000 + b - 0x80));
            }
        } else if a <= 0xdfff && b >= 0xd800 {
            if a < 0xd800 {
                out.push((a, b.min(0xd7ff)));
            }
            out.push((0xfffd, 0xfffd));
            if b > 0xdfff {
                out.push((a.max(0xe000), b));
            }
        } else {
            out.push((a, b));
        }
    }
}

fn merge_source_glob_ranges(mut members: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    members.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::new();
    for (start, end) in members {
        if let Some(last) = merged
            .last_mut()
            .filter(|last| start <= last.1.saturating_add(1))
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    merged
}

fn compact_source_glob_class(members: Vec<(u32, u32)>) -> String {
    let mut class = String::from("[");
    for (start, end) in merge_source_glob_ranges(members) {
        class.push_str(&format!(r"\x{{{start:x}}}"));
        if end != start {
            class.push_str(&format!(r"-\x{{{end:x}}}"));
        }
    }
    class.push(']');
    class
}

/// Replace markers in one pass. Respect escaped backslashes, and bound the
/// expanded output before allocating an arbitrarily large regex string.
fn expand_source_glob_classes(regex: &str, classes: Vec<(char, String)>) -> Option<String> {
    let classes = classes
        .into_iter()
        .collect::<std::collections::HashMap<_, _>>();
    let mut out = String::new();
    let mut chars = regex.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let mut escape = String::from("\\");
            if let Some(next) = chars.next() {
                escape.push(next);
                if next == 'x' && chars.peek() == Some(&'{') {
                    escape.push(chars.next()?);
                    for next in chars.by_ref() {
                        escape.push(next);
                        if next == '}' {
                            break;
                        }
                    }
                    if let Some(marker) = escape
                        .strip_prefix(r"\x{")
                        .and_then(|s| s.strip_suffix('}'))
                        .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                        .and_then(char::from_u32)
                    {
                        if let Some(class) = classes.get(&marker) {
                            if out.len().saturating_add(class.len()) > MAX_SOURCE_GLOB_REGEX_BYTES {
                                return None;
                            }
                            out.push_str(class);
                            continue;
                        }
                    }
                }
            }
            out.push_str(&escape);
        } else if let Some(class) = classes.get(&ch) {
            if out.len().saturating_add(class.len()) > MAX_SOURCE_GLOB_REGEX_BYTES {
                return None;
            }
            out.push_str(class);
        } else {
            out.push(ch);
        }
        if out.len() > MAX_SOURCE_GLOB_REGEX_BYTES {
            return None;
        }
    }
    Some(out)
}

/// Node-ignore's `Jd` removes reversed `[0-z]-[0-z]` ranges before compiling
/// a class. Other invalid ranges (e.g. `a--`) still invalidate the expression.
fn strip_native_reversed_ascii_ranges(pattern: &str) -> String {
    strip_native_reversed_ascii_ranges_impl(pattern, false)
}

fn has_invalid_native_class_range(pattern: &str, source_units: bool) -> bool {
    let units = pattern.encode_utf16().collect::<Vec<_>>();
    let mapped;
    let pattern = if source_units {
        pattern
    } else {
        let Some(strings) = crate::source_input::exact_operation_strings(&[&units]) else {
            return false;
        };
        mapped = strings;
        &mapped[0]
    };
    let normalized = strip_native_reversed_ascii_ranges(pattern);
    let chars: Vec<_> = normalized.chars().collect();
    let mut at = 0;
    while at < chars.len() {
        if chars[at] == '\\' {
            at += 2;
            continue;
        }
        if chars[at] == '[' {
            if let Some(end) = (at + 1..chars.len())
                .find(|&index| matches!(chars[index], ']' | '/'))
                .filter(|&index| chars[index] == ']')
            {
                let class: String = chars[at..=end].iter().collect();
                if chars[at + 1..end].contains(&'-')
                    && matches!(
                        native_ignore_case_fold_glob_impl(&class, false),
                        Err(SourceGlobBuildError::Invalid)
                    )
                {
                    return true;
                }
                at = end + 1;
                continue;
            }
        }
        at += 1;
    }
    false
}

fn strip_native_reversed_ascii_ranges_impl(
    pattern: &str,
    preserve_class_wildcards: bool,
) -> String {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut out = String::new();
    let mut at = 0;
    while at < chars.len() {
        if chars[at] == '\\' && at + 1 < chars.len() {
            out.extend(&chars[at..at + 2]);
            at += 2;
            continue;
        }
        let end = if chars[at] == '[' {
            (at + 1..chars.len())
                .find(|index| matches!(chars[*index], ']' | '/'))
                .filter(|index| chars[*index] == ']')
        } else {
            None
        };
        let Some(end) = end else {
            out.push(chars[at]);
            at += 1;
            continue;
        };
        if preserve_class_wildcards && chars[at + 1..end].iter().any(|ch| matches!(ch, '?' | '*')) {
            out.extend(&chars[at..=end]);
            at = end + 1;
            continue;
        }
        out.push('[');
        at += 1;
        while at < end {
            if at + 2 < end
                && chars[at + 1] == '-'
                && ('0'..='z').contains(&chars[at])
                && ('0'..='z').contains(&chars[at + 2])
            {
                if chars[at] <= chars[at + 2] {
                    out.extend(&chars[at..at + 3]);
                }
                at += 3;
            } else {
                out.push(chars[at]);
                at += 1;
            }
        }
        out.push(']');
        at = end + 1;
    }
    out
}

/// Normalize a path string for case-insensitive comparison — port of
/// `normalizeCaseForComparison` (`filesystem.ts:90-92`). Always lowercases
/// regardless of platform so a mixed-case `.cLauDe/CoMmAnDs` cannot bypass the
/// security checks on a case-insensitive filesystem (macOS / Windows).
///
/// (A sibling [`crate::auto_edit_safety::normalize_case_for_comparison`] exists
/// for the auto-edit safety guard; both are intentionally the same `to_lowercase`
/// — kept per-module to mirror the two TS call sites without a cross-module dep.)
#[must_use]
pub fn normalize_case_for_comparison(s: &str) -> String {
    s.to_lowercase()
}

/// Apply the macOS symlink rewrites claude-code performs before comparing paths
/// for working-dir containment (`filesystem.ts:716-721`):
/// `/private/var/` → `/var/` and `/private/tmp` (followed by `/` or end) →
/// `/tmp`. Operates on the already-absolute, lexically-expanded path string.
///
/// Only the leading `/private/var/` and `/private/tmp` forms are rewritten (the
/// TS regexes are anchored with `^`); an interior `/private/var` is untouched.
fn rewrite_private_symlinks(abs: &str) -> String {
    if let Some(rest) = abs.strip_prefix("/private/var/") {
        return format!("/var/{rest}");
    }
    // `/private/tmp$` or `/private/tmp/…` (the `(\/|$)` capture is preserved).
    if abs == "/private/tmp" {
        return "/tmp".to_string();
    }
    if let Some(rest) = abs.strip_prefix("/private/tmp/") {
        return format!("/tmp/{rest}");
    }
    abs.to_string()
}

/// Is `path` inside (or equal to) the single working directory `working`? — port
/// of `pathInWorkingPath` (`RM`, `filesystem.ts:709-744`), invoked with
/// `caseFold:false` (2.1.211 `EV` → the path-validation containment and the
/// acceptEdits `alreadyInWorkingDirectory` auto-allow).
///
/// 1. Lexically expand both `path` and `working` to absolute, normalized paths.
/// 2. Apply the macOS `/private/var`→`/var` & `/private/tmp`→`/tmp` rewrites
///    (case-SENSITIVE — `RM` drops the regexes' `i` flag when `caseFold` is
///    false, and [`rewrite_private_symlinks`] matches the prefix case-sensitively).
/// 3. Compute the working-dir-relative path; accept iff it is the same path
///    (`""`), does NOT contain a `..` traversal segment, and is NOT absolute.
///
/// Case-SENSITIVE comparison: 2.1.211's containment (`EV`) passes
/// `caseFold:false`, so `RM` compares `pPt(l, a)` WITHOUT lower-casing (only the
/// RM-default `caseFold:true` path folds via `Jg`). A case-variant path
/// (`/Proj/SRC`) is therefore treated as OUTSIDE a lowercase working dir
/// (`/proj/src`) → asks, rather than being auto-allowed. Every current caller of
/// this function is an `EV`-semantics containment check.
///
/// Lexical only — see the module-header divergence note (no on-disk `realpath`).
#[must_use]
pub fn path_in_working_path(path: &Path, working: &Path, roots: &FsRoots) -> bool {
    let absolute_path = expand_path(&path.to_string_lossy(), roots);
    let absolute_working_path = expand_path(&working.to_string_lossy(), roots);

    // macOS symlink rewrites (`/private/var`→`/var`, `/private/tmp`→`/tmp`),
    // case-sensitive (RM's non-`i` regexes under `caseFold:false`).
    let normalized_path = rewrite_private_symlinks(&absolute_path.to_string_lossy());
    let normalized_working = rewrite_private_symlinks(&absolute_working_path.to_string_lossy());

    // POSIX relative path from working dir to target — case-SENSITIVE
    // (`caseFold:false`, so no `normalize_case_for_comparison` fold).
    let relative = posix_relative(Path::new(&normalized_working), Path::new(&normalized_path));

    // Same path.
    if relative.is_empty() {
        return true;
    }

    // `containsPathTraversal` (`path.ts:133-135`): `(?:^|[\\/])\.\.(?:[\\/]|$)` —
    // a `..` segment bounded by separators / string ends. `posix_relative` only
    // ever emits `..` at the START (or as the whole string), so this rejects an
    // escaping target. We mirror the TS predicate's full segment semantics.
    if contains_path_traversal(&relative) {
        return false;
    }

    // Inside iff the relative path is not itself absolute (`posix.isAbsolute`).
    !Path::new(&relative).is_absolute()
}

/// Port of `containsPathTraversal` (`path.ts:133-135`):
/// JS `/(?:^|[\\/])\.\.(?:[\\/]|$)/` — true when a `..` appears as a whole path
/// segment (bounded by `/`, `\`, or a string boundary on each side). A `..`
/// embedded in a longer name (`..beta`, `x..y`) is NOT a traversal.
fn contains_path_traversal(path: &str) -> bool {
    let bytes = path.as_bytes();
    let len = bytes.len();
    let is_sep = |b: u8| b == b'/' || b == b'\\';
    let mut i = 0;
    while i + 1 < len {
        if bytes[i] == b'.' && bytes[i + 1] == b'.' {
            let left_ok = i == 0 || is_sep(bytes[i - 1]);
            let right_idx = i + 2;
            let right_ok = right_idx == len || is_sep(bytes[right_idx]);
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Is `path` inside ANY of the allowed working directories? — port of
/// `pathInAllowedWorkingPath` (`filesystem.ts:683-707`). Every lexical/resolved
/// input form must be contained by at least one lexical/resolved working-dir
/// form. Returns `false` for an empty `working_dirs` list (no allowance).
#[must_use]
pub fn path_in_allowed_working_path(
    path: &Path,
    working_dirs: &[PathBuf],
    roots: &FsRoots,
) -> bool {
    let PermissionPathForms::Paths(path_forms) = permission_paths_to_check(path, roots) else {
        return false;
    };
    let working_forms: Vec<PathBuf> = working_dirs
        .iter()
        .filter_map(
            |working_dir| match permission_paths_to_check(working_dir, roots) {
                PermissionPathForms::Paths(forms) => Some(forms),
                PermissionPathForms::FailClosed => None,
            },
        )
        .flatten()
        .collect();
    if working_forms.is_empty() {
        return false;
    }
    path_forms.iter().all(|path_form| {
        working_forms
            .iter()
            .any(|working_form| path_in_working_path(path_form, working_form, roots))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_pattern_cache_admits_and_hits_after_saturation() {
        let cache =
            std::sync::Mutex::new(CompiledPatternCache::new(COMPILED_PATTERN_CACHE_CAPACITY));
        for index in 0..COMPILED_PATTERN_CACHE_CAPACITY {
            assert_eq!(
                cached_compilation(&cache, &format!("initial-{index}"), || index),
                index
            );
        }
        assert_eq!(cached_compilation(&cache, "current", || 999), 999);
        assert_eq!(
            cached_compilation(&cache, "current", || panic!(
                "current pattern was not retained"
            )),
            999
        );
        let guard = cache.lock().unwrap();
        assert_eq!(guard.entries.len(), COMPILED_PATTERN_CACHE_CAPACITY);
        assert!(guard.get("initial-0").is_none());
        assert_eq!(guard.get("initial-1"), Some(&1));
    }

    #[test]
    fn compiled_pattern_cache_retains_negative_and_exhausted_results() {
        let cache = std::sync::Mutex::new(CompiledPatternCache::new(2));
        let absent = cached_compilation(&cache, "invalid", || {
            None::<std::sync::Arc<SourceGlobMatcher>>
        });
        assert!(absent.is_none());
        assert!(cached_compilation(&cache, "invalid", || panic!("negative cache miss")).is_none());
        let exhausted = cached_compilation(&cache, "exhausted", || {
            Some(std::sync::Arc::new(exhausted_source_glob()))
        })
        .unwrap();
        let repeated =
            cached_compilation(&cache, "exhausted", || panic!("exhausted cache miss")).unwrap();
        assert!(std::sync::Arc::ptr_eq(&exhausted, &repeated));
        assert!(repeated.regex.is_none());

        cached_compilation(&cache, "valid", || {
            build_source_glob("valid").map(std::sync::Arc::new)
        });
        let guard = cache.lock().unwrap();
        assert_eq!(guard.entries.len(), 2);
        assert!(
            guard.get("invalid").is_none(),
            "FIFO evicts the oldest result"
        );
        assert!(guard.get("exhausted").is_some());
        assert!(guard.get("valid").is_some());
    }

    #[test]
    fn compiled_pattern_cache_coordinates_concurrent_cold_callers() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Barrier,
        };
        let cache = std::sync::Mutex::new(CompiledPatternCache::new(2));
        let builds = AtomicUsize::new(0);
        let callers = Barrier::new(12);
        std::thread::scope(|scope| {
            let handles = (0..12)
                .map(|_| {
                    scope.spawn(|| {
                        callers.wait();
                        cached_compilation(&cache, "same-cold-pattern", || {
                            builds.fetch_add(1, Ordering::SeqCst);
                            // Give competing callers the opportunity to request this
                            // still-uninitialized slot; correctness has no deadline.
                            std::thread::sleep(std::time::Duration::from_millis(10));
                            Arc::new(42)
                        })
                    })
                })
                .collect::<Vec<_>>();
            let values = handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect::<Vec<_>>();
            assert!(values.iter().all(|value| Arc::ptr_eq(value, &values[0])));
        });
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        assert_eq!(cache.lock().unwrap().entries.len(), 1);
    }

    #[test]
    fn compiled_pattern_cache_allows_independent_builds_and_bounds_in_flight_slots() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            mpsc, Condvar, Mutex,
        };
        let cache = Mutex::new(CompiledPatternCache::new(1));
        let release = (Mutex::new(false), Condvar::new());
        let second_build = AtomicBool::new(false);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (waiting_tx, waiting_rx) = mpsc::channel();
        std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                cached_compilation(&cache, "first", || {
                    entered_tx.send(()).unwrap();
                    let mut released = release.0.lock().unwrap();
                    while !*released {
                        released = release.1.wait(released).unwrap();
                    }
                    1
                })
            });
            entered_rx.recv().unwrap();
            let second = scope.spawn(|| {
                waiting_tx.send(()).unwrap();
                cached_compilation(&cache, "second", || {
                    second_build.store(true, Ordering::SeqCst);
                    2
                })
            });
            waiting_rx.recv().unwrap();
            assert_eq!(cache.lock().unwrap().entries.len(), 1);
            assert!(!second_build.load(Ordering::SeqCst));
            *release.0.lock().unwrap() = true;
            release.1.notify_all();
            assert_eq!(first.join().unwrap(), 1);
            assert_eq!(second.join().unwrap(), 2);
        });
        assert!(second_build.load(Ordering::SeqCst));
        assert_eq!(cache.lock().unwrap().entries.len(), 1);
    }

    #[test]
    fn compiled_pattern_cache_releases_panicking_compilation_slot() {
        let cache = std::sync::Mutex::new(CompiledPatternCache::new(1));
        assert!(std::panic::catch_unwind(|| {
            cached_compilation(&cache, "panic", || -> usize { panic!("compiler failed") })
        })
        .is_err());
        assert!(cache.lock().unwrap().entries.is_empty());
        assert_eq!(cached_compilation(&cache, "recovered", || 7), 7);
        // A disabled cache compiles directly without admitting an in-flight slot.
        let disabled = std::sync::Mutex::new(CompiledPatternCache::new(0));
        assert_eq!(cached_compilation(&disabled, "uncached", || 9), 9);
        assert!(disabled.lock().unwrap().entries.is_empty());
    }

    #[test]
    fn compilation_plan_retains_active_rules_after_global_cache_churn() {
        use crate::rule::PermissionBehavior;
        let roots = FsRoots {
            cwd: "/__permission_plan__".into(),
            home: None,
            lingxi_home: "/__permission_plan_home__".into(),
        };
        let mut plan = PatternCompilationPlan::default();
        let count = COMPILED_PATTERN_CACHE_CAPACITY + 17;
        let patterns = (0..count)
            .map(|index| format!("plan-path-{index}/**"))
            .collect::<Vec<_>>();
        for pattern in &patterns {
            plan.prepare_rule(
                &pattern.encode_utf16().collect::<Vec<_>>(),
                PermissionRuleSource::Session,
                PermissionBehavior::Deny,
                &roots,
            );
        }
        let compiled = patterns
            .iter()
            .map(|pattern| {
                plan.source_glob(pattern.strip_suffix("/**").unwrap())
                    .unwrap()
            })
            .collect::<Vec<_>>();
        // Force the process-global cache to replace every prepared artifact.
        for index in 0..COMPILED_PATTERN_CACHE_CAPACITY * 2 {
            cached_source_glob(&format!("independent-churn-{index}"));
        }
        for ((pattern, retained), index) in patterns.iter().zip(compiled).zip(0..) {
            let cached = plan
                .source_glob(pattern.strip_suffix("/**").unwrap())
                .unwrap();
            assert!(std::sync::Arc::ptr_eq(&retained, &cached));
            let target = format!("/__permission_plan__/plan-path-{index}/file")
                .encode_utf16()
                .collect::<Vec<_>>();
            let pattern = pattern.encode_utf16().collect::<Vec<_>>();
            assert_eq!(
                test_rule_pattern_units_with_plan(
                    &target,
                    &pattern,
                    PermissionRuleSource::Session,
                    PermissionBehavior::Deny,
                    &roots,
                    Some(&plan)
                ),
                RulePatternMatch::Match
            );
        }
        assert_eq!(
            plan.source_globs.len(),
            count,
            "candidate checks cannot add compilation keys"
        );
    }

    #[test]
    fn compilation_plan_cache_reuses_active_cells_and_releases_removed_keys() {
        use crate::rule::PermissionBehavior;
        use std::sync::Arc;
        let roots = FsRoots {
            cwd: "/__permission_plan__".into(),
            home: None,
            lingxi_home: "/__permission_plan_home__".into(),
        };
        let make_plan = |patterns: &[&str]| {
            let mut plan = PatternCompilationPlan::default();
            for pattern in patterns {
                plan.prepare_rule(
                    &pattern.encode_utf16().collect::<Vec<_>>(),
                    PermissionRuleSource::Session,
                    PermissionBehavior::Deny,
                    &roots,
                );
            }
            plan
        };
        let cache = PatternCompilationPlanCache::default();
        let first = cache.reuse(make_plan(&["retained/**", "removed/**"]));
        let compiled = first.source_glob("retained").unwrap();
        let removed = Arc::downgrade(first.source_globs.get("removed").unwrap());
        let second = cache.reuse(make_plan(&["retained/**", "added/**"]));
        assert!(Arc::ptr_eq(
            first.source_globs.get("retained").unwrap(),
            second.source_globs.get("retained").unwrap()
        ));
        assert_eq!(second.source_globs.len(), 2);
        assert!(!second.source_globs.contains_key("removed"));
        // A concurrent older search can continue using its captured cells.
        assert!(removed.upgrade().is_some());
        drop(first);
        assert!(
            removed.upgrade().is_none(),
            "the gate must not accumulate stale rule artifacts"
        );
        for index in 0..COMPILED_PATTERN_CACHE_CAPACITY * 2 {
            cached_source_glob(&format!("plan-slot-churn-{index}"));
        }
        assert!(Arc::ptr_eq(
            &compiled,
            &second.source_glob("retained").unwrap()
        ));
    }

    #[test]
    fn compilation_plan_preserves_utf16_negation_and_exhaustion_semantics() {
        use crate::rule::PermissionBehavior::{Allow, Ask, Deny};
        let roots = FsRoots {
            cwd: "/__permission_plan__".into(),
            home: Some("/__permission_home__".into()),
            lingxi_home: "/__permission_plan_home__".into(),
        };
        let mut patterns = vec![
            "src/**".encode_utf16().collect::<Vec<_>>(),
            "!src/**".encode_utf16().collect(),
            "/src/[ab]".encode_utf16().collect(),
            "[".encode_utf16().collect(),
            "~/résumé/**".encode_utf16().collect(),
            "src/\u{1f600}?".encode_utf16().collect(),
            "!".encode_utf16().collect(),
        ];
        patterns.push(vec![
            b's' as u16,
            b'r' as u16,
            b'c' as u16,
            b'/' as u16,
            0xd800,
            b'?' as u16,
        ]);
        patterns.push(vec![b'*' as u16; MAX_SOURCE_GLOB_UNITS + 1]);
        let targets = [
            "src/a",
            "src/other",
            "elsewhere",
            "~/résumé/one",
            "src/\u{1f600}x",
        ];
        for behavior in [Allow, Ask, Deny] {
            for pattern in &patterns {
                let mut plan = PatternCompilationPlan::default();
                plan.prepare_rule(pattern, PermissionRuleSource::Session, behavior, &roots);
                for target in targets {
                    let target = target.encode_utf16().collect::<Vec<_>>();
                    assert_eq!(
                        test_rule_pattern_units_with_plan(
                            &target,
                            pattern,
                            PermissionRuleSource::Session,
                            behavior,
                            &roots,
                            Some(&plan)
                        ),
                        test_rule_pattern_units(
                            &target,
                            pattern,
                            PermissionRuleSource::Session,
                            behavior,
                            &roots
                        ),
                        "pattern {pattern:?}, behavior {behavior:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn source_case_fold_is_idempotent_for_every_utf16_unit() {
        let units = (0..=u16::MAX).collect::<Vec<_>>();
        let mapped = crate::source_input::exact_operation_strings(&[&units]).unwrap();
        let folded = native_ignore_case_fold(&mapped[0]);
        assert_eq!(native_ignore_case_fold(&folded), folded);
    }

    #[test]
    fn source_ancestor_matching_matches_per_ancestor_fold_reference() {
        fn previous_match(matcher: &SourceGlobMatcher, target: &Path) -> Option<bool> {
            let regex = matcher.regex.as_ref()?;
            let folded_target = native_ignore_case_fold(target.to_str()?);
            let relative = Path::new(&folded_target).strip_prefix("/").ok()?;
            for (index, path) in relative.ancestors().enumerate() {
                if (!matcher.is_only_dir || index > 0)
                    && path.to_str().is_some_and(|candidate| {
                        regex.is_match(&native_ignore_case_fold(candidate))
                    })
                {
                    return Some(matcher.is_whitelist);
                }
            }
            None
        }

        let paths = [
            "/Parent/File.TXT".encode_utf16().collect::<Vec<_>>(),
            "/Parent/Child/grandchild".encode_utf16().collect(),
            "/\u{00b5}/\u{03a3}/name".encode_utf16().collect(),
            vec![b'/' as u16, 0xd800, b'/' as u16, b'X' as u16],
            "/\u{e000}/\u{10000}/file".encode_utf16().collect(),
        ];
        for pattern in ["parent", "parent/", "*.txt", "p*/**", "[a-z]/**", "?"] {
            let pattern = pattern.encode_utf16().collect::<Vec<_>>();
            for path in &paths {
                let mapped =
                    crate::source_input::exact_operation_strings(&[&pattern, path]).unwrap();
                let matcher = build_source_glob(&mapped[0]).unwrap();
                let target = Path::new(&mapped[1]);
                assert_eq!(
                    matcher.matched_path_or_any_parents(target),
                    previous_match(&matcher, target),
                    "pattern={pattern:?}, path={path:?}"
                );
            }
        }
    }

    #[test]
    fn source_class_markers_match_original_pattern_occupancy_order() {
        for pattern in [
            "[a][b][a]",
            "\u{e000}[a]\u{e001}[b]\u{e003}[a][c]",
            "\\\u{e000}[A-Z][b]",
            "[\u{e000}][a][\u{e000}]",
        ] {
            let (_, classes) = native_ignore_case_fold_glob(pattern).unwrap();
            let mut marker_code = 0xe000;
            for (actual, _) in classes {
                while char::from_u32(marker_code).is_none_or(|marker| pattern.contains(marker)) {
                    marker_code += 1;
                }
                assert_eq!(Some(actual), char::from_u32(marker_code), "{pattern:?}");
                marker_code += 1;
            }
        }
    }

    #[test]
    fn wide_unicode_classes_stay_compact_and_match_through_the_public_path() {
        let pattern = "[\u{0080}-\u{ffff}]".repeat(64);
        let (actual, classes) = native_ignore_case_fold_glob(&pattern).unwrap();
        assert_eq!(classes.len(), 1, "repeated classes share one expansion");
        assert!(
            classes[0].1.len() < 32_768,
            "folded intervals must stay compact"
        );
        assert_eq!(actual.chars().count(), 64);
        let overlapping = format!(
            "[{}]",
            (0x80..0x880)
                .map(|start| format!("{}-\u{ffff}", char::from_u32(start).unwrap()))
                .collect::<String>()
        );
        let (_, overlapping_classes) = native_ignore_case_fold_glob(&overlapping).unwrap();
        assert_eq!(
            overlapping_classes[0].1, classes[0].1,
            "overlapping wide ranges must have the same bounded representation as their union"
        );
        let units = pattern.encode_utf16().collect::<Vec<_>>();
        let mapped = crate::source_input::exact_operation_strings(&[&units]).unwrap();
        assert!(
            build_source_glob(&mapped[0]).unwrap().regex.is_some(),
            "a short legal pattern must not exhaust the budget"
        );
        assert_eq!(
            test_rule_pattern(
                &format!("/proj/{}", "Ā".repeat(64)),
                &pattern,
                PermissionRuleSource::Session,
                crate::rule::PermissionBehavior::Deny,
                &roots()
            ),
            RulePatternMatch::Match
        );
        assert_eq!(
            test_rule_pattern(
                &format!("/proj/{}a", "Ā".repeat(63)),
                &pattern,
                PermissionRuleSource::Session,
                crate::rule::PermissionBehavior::Deny,
                &roots()
            ),
            RulePatternMatch::NoMatch
        );
    }

    #[test]
    fn repeated_class_set_complements_fold_the_union_once() {
        for wildcard in ["", "?", "*"] {
            let repeated = format!("[{}{wildcard}]", r"\D".repeat(4096));
            let single = format!(r"[\D{wildcard}]");
            let (_, repeated_classes) = native_ignore_case_fold_glob(&repeated).unwrap();
            let (_, single_classes) = native_ignore_case_fold_glob(&single).unwrap();
            assert_eq!(repeated_classes.len(), 1);
            assert_eq!(repeated_classes[0].1, single_classes[0].1);
            assert!(repeated_classes[0].1.len() < 32_768);
        }
    }

    #[test]
    fn exhausted_glob_budget_withholds_grants_and_retains_restrictions() {
        let pattern = "?".repeat(MAX_SOURCE_GLOB_UNITS + 1);
        for (behavior, expected) in [
            (
                crate::rule::PermissionBehavior::Allow,
                RulePatternMatch::NoMatch,
            ),
            (
                crate::rule::PermissionBehavior::Ask,
                RulePatternMatch::Match,
            ),
            (
                crate::rule::PermissionBehavior::Deny,
                RulePatternMatch::Match,
            ),
        ] {
            assert_eq!(
                test_rule_pattern(
                    "/proj/file",
                    &pattern,
                    PermissionRuleSource::Session,
                    behavior,
                    &roots()
                ),
                expected
            );
        }
        let oversized = vec![('\u{e000}', "x".repeat(MAX_SOURCE_GLOB_REGEX_BYTES / 2 + 1))];
        assert!(expand_source_glob_classes("\u{e000}\u{e000}", oversized).is_none());
        let literal = r"\\x{E000}";
        assert_eq!(
            expand_source_glob_classes(literal, vec![('\u{e000}', "[A-Z]".into())]).unwrap(),
            literal
        );
    }
    use std::time::{SystemTime, UNIX_EPOCH};

    macro_rules! source_json {
        ($($tokens:tt)+) => {
            Utf16JsonProjection::from_serde_value(&serde_json::json!($($tokens)+)).unwrap()
        };
    }

    #[cfg(unix)]
    fn unique_temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "lingxi_permission_{label}_{}_{}",
            std::process::id(),
            nonce
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn roots() -> FsRoots {
        FsRoots {
            cwd: PathBuf::from("/proj"),
            home: Some(PathBuf::from("/home/u")),
            lingxi_home: PathBuf::from("/home/u/.lingxi"),
        }
    }

    fn matches(input: &str, pattern: &str, source: PermissionRuleSource) -> bool {
        matches_with(
            input,
            pattern,
            source,
            crate::rule::PermissionBehavior::Allow,
        )
    }

    fn matches_with(
        input: &str,
        pattern: &str,
        source: PermissionRuleSource,
        behavior: crate::rule::PermissionBehavior,
    ) -> bool {
        path_matches_rule_pattern(input, pattern, source, behavior, &roots())
    }

    fn path_units(prefix: &str, middle: &[u16], suffix: &str) -> Vec<u16> {
        let mut units = prefix.encode_utf16().collect::<Vec<_>>();
        units.extend_from_slice(middle);
        units.extend(suffix.encode_utf16());
        units
    }

    fn pattern_units(prefix: &str, middle: &[u16], suffix: &str) -> Vec<u16> {
        path_units(prefix, middle, suffix)
    }

    #[test]
    fn pattern_with_root_units_preserves_unpaired_surrogate_patterns() {
        let source = PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::User);
        let lone_surrogate = [0xd800u16];
        let relative = pattern_units("./private/", &lone_surrogate, ".txt");
        let (relative_pattern, relative_root) =
            pattern_with_root_units(&relative, source, &roots());
        assert_eq!(relative_root, None);
        assert_eq!(
            relative_pattern,
            pattern_units("private/", &lone_surrogate, ".txt")
        );

        let rooted = pattern_units("/private/", &lone_surrogate, ".txt");
        let (rooted_pattern, rooted_root) = pattern_with_root_units(&rooted, source, &roots());
        assert_eq!(rooted_root, Some(PathBuf::from("/home/u/.lingxi")));
        assert_eq!(rooted_pattern, rooted);
    }

    #[test]
    fn source_glob_ranges_preserve_unit_order_across_ascii_and_private_use_gap() {
        let source = PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project);
        let behavior = crate::rule::PermissionBehavior::Deny;
        let mut pattern = "src/[A-".encode_utf16().collect::<Vec<_>>();
        pattern.push(0x0080);
        pattern.extend("].txt".encode_utf16());
        let ascii_in_range = "/proj/src/A.txt".encode_utf16().collect::<Vec<_>>();
        let first_non_ascii = path_units("/proj/src/", &[0x0080], ".txt");
        let just_above_range = path_units("/proj/src/", &[0x0081], ".txt");

        assert_eq!(
            test_rule_pattern_units(&ascii_in_range, &pattern, source, behavior, &roots()),
            RulePatternMatch::Match
        );
        assert_eq!(
            test_rule_pattern_units(&first_non_ascii, &pattern, source, behavior, &roots()),
            RulePatternMatch::Match
        );
        assert_eq!(
            test_rule_pattern_units(&just_above_range, &pattern, source, behavior, &roots()),
            RulePatternMatch::NoMatch
        );

        let literal = "src/A.txt".encode_utf16().collect::<Vec<_>>();
        let lower_case = "/proj/src/a.txt".encode_utf16().collect::<Vec<_>>();
        assert_eq!(
            test_rule_pattern_units(&lower_case, &literal, source, behavior, &roots()),
            RulePatternMatch::Match,
            "Native node-ignore uses case-insensitive glob matching"
        );
    }

    #[test]
    fn source_path_globs_preserve_gitignore_normalization_and_ancestor_matching() {
        let source = PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project);
        let cases = [
            (
                "/proj/src/A.txt",
                "src/[A-Z].txt",
                crate::rule::PermissionBehavior::Deny,
            ),
            (
                "/proj/src/a.txt",
                "src/[A-Z].txt",
                crate::rule::PermissionBehavior::Deny,
            ),
            (
                "/proj/other/a.txt",
                "*.txt",
                crate::rule::PermissionBehavior::Deny,
            ),
            (
                "/proj/src/a.txt",
                "/src/*.txt",
                crate::rule::PermissionBehavior::Deny,
            ),
            (
                "/proj/other/src/a.txt",
                "/src/*.txt",
                crate::rule::PermissionBehavior::Deny,
            ),
            (
                "/proj/src/one/two.txt",
                "src/**",
                crate::rule::PermissionBehavior::Deny,
            ),
            (
                "/proj/src/file.txt",
                "src/**",
                crate::rule::PermissionBehavior::Allow,
            ),
            (
                "/proj/vendor/src/file.txt",
                "src/**",
                crate::rule::PermissionBehavior::Allow,
            ),
            (
                "/proj/vendor/src/file.txt",
                "src/**",
                crate::rule::PermissionBehavior::Deny,
            ),
            (
                "/proj/src/file.txt",
                "src/",
                crate::rule::PermissionBehavior::Deny,
            ),
            (
                "/proj/src/a.txt",
                "!src/*.txt",
                crate::rule::PermissionBehavior::Deny,
            ),
            (
                "/proj/src/a.txt",
                "!!src/*.txt",
                crate::rule::PermissionBehavior::Deny,
            ),
            (
                "/proj/src/a.txt",
                "src/a.txt   ",
                crate::rule::PermissionBehavior::Deny,
            ),
            (
                "/proj/src/[x].txt",
                r"src/\[x\].txt",
                crate::rule::PermissionBehavior::Deny,
            ),
            (
                "/proj/src/a.txt",
                "{src,lib}/a.txt",
                crate::rule::PermissionBehavior::Deny,
            ),
            (
                "/proj/src/#literal",
                r"src/\#literal",
                crate::rule::PermissionBehavior::Deny,
            ),
            (
                "/proj/src/comment",
                "#comment",
                crate::rule::PermissionBehavior::Deny,
            ),
            (
                "/proj/src/z.txt",
                "src/[z-a].txt",
                crate::rule::PermissionBehavior::Deny,
            ),
            (
                "/proj/src/a.txt",
                "/**",
                crate::rule::PermissionBehavior::Deny,
            ),
        ];
        for (input, pattern, behavior) in cases {
            assert_eq!(
                test_rule_pattern_units(
                    &input.encode_utf16().collect::<Vec<_>>(),
                    &pattern.encode_utf16().collect::<Vec<_>>(),
                    source,
                    behavior,
                    &roots(),
                ),
                test_rule_pattern(input, pattern, source, behavior, &roots()),
                "input={input:?}, pattern={pattern:?}"
            );
        }
    }

    #[test]
    fn source_path_glob_bang_class_is_literal_and_preserves_mapped_order() {
        let source = PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project);
        let behavior = crate::rule::PermissionBehavior::Deny;
        let mut pattern = "src/[!A-".encode_utf16().collect::<Vec<_>>();
        pattern.push(0x0080);
        pattern.extend("].txt".encode_utf16());
        let inside = path_units("/proj/src/", &[0x0080], ".txt");
        let outside = path_units("/proj/src/", &[0x0081], ".txt");
        assert_eq!(
            test_rule_pattern_units(&inside, &pattern, source, behavior, &roots()),
            RulePatternMatch::Match
        );
        assert_eq!(
            test_rule_pattern_units(&outside, &pattern, source, behavior, &roots()),
            RulePatternMatch::NoMatch
        );
    }

    #[test]
    fn source_path_glob_preserves_escaped_trailing_space() {
        let pattern = r"src/escaped\ ";
        let target = Path::new("/").join("src/escaped ");
        let source_match = cached_source_glob(pattern)
            .and_then(|matcher| matcher.matched_path_or_any_parents(&target));
        let gitignore_match = cached_gitignore(pattern).map(|matcher| {
            matcher
                .matched_path_or_any_parents(
                    Path::new(&native_ignore_case_fold(&target.to_string_lossy())),
                    false,
                )
                .is_ignore()
        });
        assert_eq!(source_match, Some(false));
        assert_eq!(gitignore_match, Some(true));
    }

    #[test]
    fn source_path_escaped_glob_literals_keep_unpaired_units_exact() {
        let source = PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project);
        let behavior = crate::rule::PermissionBehavior::Deny;
        let lone_surrogate = [0xd800u16];
        let path = path_units("/proj/src/[", &lone_surrogate, "].txt");
        let pattern = pattern_units(r"src/\[", &lone_surrogate, r"\].txt");
        let replacement = path_units("/proj/src/[", &[0xfffdu16], "].txt");
        assert_eq!(
            test_rule_pattern_units(&path, &pattern, source, behavior, &roots()),
            RulePatternMatch::Match
        );
        assert_eq!(
            test_rule_pattern_units(&replacement, &pattern, source, behavior, &roots()),
            RulePatternMatch::NoMatch
        );
    }

    #[test]
    fn source_path_literal_backslash_before_hex_text_is_not_redecoded() {
        let source = PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project);
        let behavior = crate::rule::PermissionBehavior::Deny;
        for (hex_text, marker_unit) in [("xF3", 0x0080), ("x80", 0x0081)] {
            let pattern_prefix = format!(r"src/\\{hex_text}");
            let path_prefix = format!(r"/proj/src/\{hex_text}");
            let pattern = pattern_units(&pattern_prefix, &[marker_unit], ".txt");
            let path = path_units(&path_prefix, &[marker_unit], ".txt");
            assert_eq!(
                test_rule_pattern_units(&path, &pattern, source, behavior, &roots()),
                RulePatternMatch::Match,
                "literal backslash followed by {hex_text} must stay literal"
            );
        }
    }

    #[test]
    fn source_path_newline_globs_match_gitignore_ascii_semantics() {
        let source = PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project);
        let behavior = crate::rule::PermissionBehavior::Deny;
        for (input, pattern) in [
            ("/proj/src/\n", "src/?"),
            ("/proj/src/\n", "src/[!a-z]"),
            ("/proj/src/a\nb", "src/*"),
            ("/proj/src/a\nb/file", "src/**/file"),
        ] {
            assert_eq!(
                test_rule_pattern_units(
                    &input.encode_utf16().collect::<Vec<_>>(),
                    &pattern.encode_utf16().collect::<Vec<_>>(),
                    source,
                    behavior,
                    &roots(),
                ),
                test_rule_pattern(input, pattern, source, behavior, &roots()),
                "input={input:?}, pattern={pattern:?}"
            );
        }
    }

    #[test]
    fn source_path_question_wildcard_counts_each_paired_surrogate_unit() {
        let source = PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project);
        let behavior = crate::rule::PermissionBehavior::Deny;
        let emoji = "😀".encode_utf16().collect::<Vec<_>>();
        let path = path_units("/proj/src/", &emoji, ".txt");
        let two_units = "src/??.txt".encode_utf16().collect::<Vec<_>>();
        let one_unit = "src/?.txt".encode_utf16().collect::<Vec<_>>();
        assert_eq!(
            test_rule_pattern_units(&path, &two_units, source, behavior, &roots()),
            RulePatternMatch::Match
        );
        assert_eq!(
            test_rule_pattern_units(&path, &one_unit, source, behavior, &roots()),
            RulePatternMatch::NoMatch
        );
    }

    #[test]
    fn source_path_matching_keeps_bmp_and_supplementary_private_use_units_exact() {
        let source = PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project);
        let behavior = crate::rule::PermissionBehavior::Deny;
        let bmp_pua = [0xe000u16];
        let bmp_path = path_units("/proj/src/", &bmp_pua, ".txt");
        let bmp_pattern = pattern_units("src/", &bmp_pua, ".txt");
        assert_eq!(
            test_rule_pattern_units(&bmp_path, &bmp_pattern, source, behavior, &roots()),
            RulePatternMatch::Match
        );

        let supplementary_pua = [0xdb80u16, 0xdc00u16]; // U+F0000
        let supplementary_path = path_units("/proj/src/", &supplementary_pua, ".txt");
        let supplementary_pattern = pattern_units("src/", &supplementary_pua, ".txt");
        let different = path_units("/proj/src/", &[0xdb80u16, 0xdc01u16], ".txt");
        assert_eq!(
            test_rule_pattern_units(
                &supplementary_path,
                &supplementary_pattern,
                source,
                behavior,
                &roots()
            ),
            RulePatternMatch::Match
        );
        assert_eq!(
            test_rule_pattern_units(
                &different,
                &supplementary_pattern,
                source,
                behavior,
                &roots()
            ),
            RulePatternMatch::NoMatch
        );
    }

    #[test]
    fn source_path_trim_removes_feff_but_preserves_nel() {
        let source = PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project);
        let behavior = crate::rule::PermissionBehavior::Deny;
        let pattern = "src/file.txt".encode_utf16().collect::<Vec<_>>();
        let with_feff = path_units("/proj/src/file.txt", &[0xfeff], "");
        let with_nel = path_units("/proj/src/file.txt", &[0x0085], "");
        assert_eq!(
            test_rule_pattern_units(&with_feff, &pattern, source, behavior, &roots()),
            RulePatternMatch::Match
        );
        assert_eq!(
            test_rule_pattern_units(&with_nel, &pattern, source, behavior, &roots()),
            RulePatternMatch::NoMatch
        );

        let pattern_feff = path_units("src/file.txt", &[0xfeff], "");
        let pattern_nel = path_units("src/file.txt", &[0x0085], "");
        let ordinary_path = "/proj/src/file.txt".encode_utf16().collect::<Vec<_>>();
        assert_eq!(
            test_rule_pattern_units(&ordinary_path, &pattern_feff, source, behavior, &roots()),
            RulePatternMatch::Match
        );
        assert_eq!(
            test_rule_pattern_units(&ordinary_path, &pattern_nel, source, behavior, &roots()),
            RulePatternMatch::NoMatch
        );
    }

    #[test]
    fn relative_glob_matches_under_cwd() {
        // `Edit(src/**)` in project settings → root = cwd.
        assert!(matches(
            "/proj/src/main.rs",
            "src/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
        ));
        assert!(matches(
            "src/lib.rs", // relative input → resolved against cwd
            "src/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
        ));
        // Outside src → no match.
        assert!(!matches(
            "/proj/tests/x.rs",
            "src/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
        ));
    }

    #[test]
    fn dot_slash_prefix_is_stripped() {
        // `./secrets/**` behaves like `secrets/**`.
        assert!(matches(
            "/proj/secrets/key.pem",
            "./secrets/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
        ));
    }

    #[test]
    fn bare_dotfile_pattern_matches_basename() {
        assert!(matches(
            "/proj/.env",
            ".env",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
        ));
        // gitignore basename rule matches at any depth.
        assert!(matches(
            "/proj/nested/.env",
            ".env",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
        ));
    }

    #[test]
    fn leading_slash_anchors_to_settings_root() {
        // `/src/**` is anchored at the settings root (cwd for project).
        assert!(matches(
            "/proj/src/a.rs",
            "/src/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
        ));
        // anchored: a nested `src` does NOT match.
        assert!(!matches(
            "/proj/a/src/b.rs",
            "/src/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
        ));
    }

    #[test]
    fn no_leading_slash_is_unanchored_for_deny() {
        // `src/**` with no leading slash strips to the bare segment `src`,
        // which gitignore matches at ANY depth.
        //
        // This holds for DENY/ASK only. The oracle's `FTm` re-anchors the same
        // pattern to `/src` when the rule is an ALLOW (`!t` short-circuits the
        // rewrite for every other behavior), so the allow direction stays bound
        // to the root — see
        // `single_segment_glob_is_anchored_for_allow_but_not_for_deny`. This
        // test previously asserted the ALLOW case here, which is what let an
        // allow rule reach a nested directory of the same name.
        assert!(matches_with(
            "/proj/a/src/b.rs",
            "src/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project),
            crate::rule::PermissionBehavior::Deny
        ));
    }

    #[test]
    fn user_settings_root_is_lingxi_home() {
        // `/sub/**` in USER settings resolves against ~/.claude, not cwd.
        assert!(matches(
            "/home/u/.lingxi/sub/x",
            "/sub/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::User)
        ));
        // A cwd path is OUTSIDE the user-settings root → no match.
        assert!(!matches(
            "/proj/sub/x",
            "/sub/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::User)
        ));
    }

    #[test]
    fn tilde_resolves_against_home() {
        assert!(matches(
            "/home/u/.ssh/id_rsa",
            "~/.ssh/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::User)
        ));
        // `~`-expanded input path also resolves to home.
        assert!(matches(
            "~/.ssh/id_rsa",
            "~/.ssh/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::User)
        ));
    }

    #[test]
    fn double_slash_resolves_against_filesystem_root() {
        assert!(matches(
            "/etc/passwd",
            "//etc/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
        ));
        assert!(!matches(
            "/proj/etc/passwd",
            "//etc/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
        ));
    }

    #[test]
    fn path_outside_root_does_not_match() {
        // file above the root → posix_relative starts with `..` → skip.
        assert!(!matches(
            "/other/x.rs",
            "src/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
        ));
    }

    #[test]
    fn glob_extension_pattern() {
        assert!(matches(
            "/proj/a/b.test.ts",
            "**/*.test.ts",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
        ));
        assert!(!matches(
            "/proj/a/b.ts",
            "**/*.test.ts",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
        ));
    }

    /// Oracle `FTm` re-ANCHORS a single-segment `<dir>/**` for ALLOW rules
    /// only:
    ///   return /[^/]/.test(r) ? (r.includes("/")||!t||/^[!#]/.test(r) ? r : "/"+r) : "/**"
    /// with `t = (behavior === "allow")`. So `Edit(src/**)` as an ALLOW becomes
    /// `/src` — bound to the root — while the same pattern as a DENY stays the
    /// unanchored `src`, which gitignore matches at ANY depth.
    ///
    /// Dropping that asymmetry made every allow rule as broad as a deny rule:
    /// `Edit(src/**)` would authorize `<root>/vendor/src/...`, which the user
    /// never granted. The deny direction must stay broad.
    #[test]
    fn single_segment_glob_is_anchored_for_allow_but_not_for_deny() {
        use crate::rule::PermissionBehavior::{Allow, Deny};

        // ALLOW: anchored at the root.
        assert!(matches_with(
            "/proj/src/a.rs",
            "src/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project),
            Allow
        ));
        assert!(
            !matches_with(
                "/proj/vendor/src/a.rs",
                "src/**",
                PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project),
                Allow
            ),
            "an allow rule must not reach a nested directory of the same name"
        );

        // DENY: unanchored, so it still catches the nested copy.
        assert!(matches_with(
            "/proj/src/a.rs",
            "src/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project),
            Deny
        ));
        assert!(
            matches_with(
                "/proj/vendor/src/a.rs",
                "src/**",
                PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project),
                Deny
            ),
            "a deny rule must stay broad"
        );

        // MULTI-segment patterns skip the explicit `/` prefix (`r.includes("/")`
        // short-circuits), but gitignore anchors any pattern containing a
        // separator anyway — so `a/b/**` is root-bound in both directions.
        assert!(matches_with(
            "/proj/a/b/x.rs",
            "a/b/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project),
            Allow
        ));
        assert!(!matches_with(
            "/proj/nested/a/b/x.rs",
            "a/b/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project),
            Allow
        ));
    }

    #[test]
    fn bare_root_double_star_matches_everything_under_its_root() {
        // Oracle 2.1.235, read directly:
        //   FTm(e,t){ if(e.endsWith("/**")){ let r=e.slice(0,-3);
        //             return /[^/]/.test(r) ? … : "/**" } return e }
        // For e="/**" the remainder r is "", `/[^/]/.test("")` is FALSE, so the
        // pattern is returned UNCHANGED and `ignore().add("/**")` matches every
        // path under the root. (`NTm` also passes "/**" through untouched —
        // its guard regex is /^\s*(?:\/\*\*)?$/.)
        //
        // This previously asserted the opposite, on the claim that claude-code
        // feeds "" to `ignore().add([""])` and drops it as a blank line. That
        // claim was wrong: the "" only ever existed on OUR side, because we
        // stripped the `/**` suffix before handing the pattern over. The test
        // therefore certified the divergence it should have caught.
        assert!(matches(
            "/proj/anything/deep.rs",
            "/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
        ));
        assert!(matches(
            "/etc/x",
            "//**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
        ));
        // A NON-empty unanchored `**` still matches everything (no strip).
        assert!(matches(
            "/proj/anything/deep.rs",
            "**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
        ));
        // The root anchor still BOUNDS the match: `/**` rooted at the project
        // must not reach a sibling directory outside it.
        assert!(!matches(
            "/elsewhere/secret.rs",
            "/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
        ));
    }

    #[test]
    fn tool_classification() {
        assert_eq!(file_tool_kind("Edit"), FileToolKind::Editor);
        assert_eq!(file_tool_kind("Write"), FileToolKind::Editor);
        assert_eq!(file_tool_kind("NotebookEdit"), FileToolKind::Editor);
        assert_eq!(file_tool_kind("Read"), FileToolKind::Reader);
        assert_eq!(file_tool_kind("Glob"), FileToolKind::Reader);
        assert_eq!(file_tool_kind("Grep"), FileToolKind::Reader);
        assert_eq!(file_tool_kind("LSP"), FileToolKind::Reader);
        assert_eq!(file_tool_kind("Bash"), FileToolKind::NonFile);
    }

    #[test]
    fn input_path_extraction_per_tool() {
        let r = roots();
        let notebook = source_json!({ "notebook_path": "/proj/a.ipynb" });
        assert_eq!(
            input_path_for_tool("NotebookEdit", &notebook, &r).as_deref(),
            Some("/proj/a.ipynb")
        );
        let edit = source_json!({ "file_path": "/proj/x.rs" });
        assert_eq!(
            input_path_for_tool("Edit", &edit, &r).as_deref(),
            Some("/proj/x.rs")
        );
        let grep = source_json!({ "path": "/proj/sub" });
        assert_eq!(
            input_path_for_tool("Grep", &grep, &r).as_deref(),
            Some("/proj/sub")
        );
        let lsp = source_json!({ "filePath": "/proj/src/lib.rs" });
        assert_eq!(
            input_path_for_tool("LSP", &lsp, &r).as_deref(),
            Some("/proj/src/lib.rs")
        );
        // Glob/Grep default to cwd when `path` is absent.
        let grep_no_path = source_json!({ "pattern": "x" });
        assert_eq!(
            input_path_for_tool("Grep", &grep_no_path, &r).as_deref(),
            Some("/proj")
        );
        // Missing required path → None.
        let empty = source_json!({});
        assert!(input_path_for_tool("Edit", &empty, &r).is_none());
    }

    #[test]
    fn input_path_rejects_unpaired_source_units_without_replacement() {
        let r = roots();
        let input = Utf16JsonProjection::parse(r#"{"file_path":"/proj/\ud800.rs"}"#).unwrap();
        assert!(input.string_units("/file_path").unwrap().contains(&0xd800));
        assert!(input_path_for_tool("Edit", &input, &r).is_none());

        let grep = Utf16JsonProjection::parse(r#"{"path":"\ud800"}"#).unwrap();
        assert!(grep.string_units("/path").unwrap().contains(&0xd800));
        assert!(input_path_for_tool("Grep", &grep, &r).is_none());
    }

    // ── Batch 1: working-dir containment ──────────────────────────────────

    fn in_working(path: &str, working: &str) -> bool {
        path_in_working_path(Path::new(path), Path::new(working), &roots())
    }

    #[test]
    fn normalize_case_lowercases_in_filesystem() {
        assert_eq!(normalize_case_for_comparison(".LINGXI"), ".lingxi");
        assert_eq!(normalize_case_for_comparison("Foo/Bar.RS"), "foo/bar.rs");
    }

    #[test]
    fn path_inside_working_dir_is_contained() {
        assert!(in_working("/proj/src/main.rs", "/proj"));
        // Nested deeper.
        assert!(in_working("/proj/a/b/c.rs", "/proj"));
        // The working dir itself (same path) is contained.
        assert!(in_working("/proj", "/proj"));
        // A relative input path resolves against cwd (= /proj) → inside.
        assert!(in_working("src/main.rs", "/proj"));
    }

    #[test]
    fn path_outside_working_dir_is_not_contained() {
        assert!(!in_working("/other/x.rs", "/proj"));
        // A sibling that shares a prefix but is not under the dir.
        assert!(!in_working("/projector/x.rs", "/proj"));
    }

    #[test]
    fn dotdot_escape_is_rejected() {
        // `..`-escaping the working dir must be rejected even though the lexical
        // expansion of the working dir vs target could otherwise look adjacent.
        assert!(!in_working("/proj/../etc/passwd", "/proj"));
        // A `..` that stays inside is fine (`/proj/a/../b` == `/proj/b`).
        assert!(in_working("/proj/a/../b.rs", "/proj"));
    }

    #[test]
    fn private_var_rewrite_makes_paths_match() {
        // `/private/var/...` target vs `/var/...` working dir → both rewrite to
        // `/var/...` and compare equal-prefix → contained.
        assert!(in_working(
            "/private/var/folders/x/file.rs",
            "/var/folders/x"
        ));
        // And the reverse: `/var/...` target vs `/private/var/...` working dir.
        assert!(in_working(
            "/var/folders/x/file.rs",
            "/private/var/folders/x"
        ));
    }

    #[test]
    fn private_tmp_rewrite_makes_paths_match() {
        assert!(in_working("/private/tmp/work/out.rs", "/tmp/work"));
        assert!(in_working("/tmp/work/out.rs", "/private/tmp/work"));
        // Bare `/private/tmp` rewrites to `/tmp` (the `$`-anchored branch).
        assert!(in_working("/private/tmp", "/tmp"));
    }

    #[test]
    fn comparison_is_case_sensitive() {
        // PERM-PATH-06: 2.1.211's containment (`EV`) uses `caseFold:false`, so a
        // case-variant path is treated as OUTSIDE a differently-cased working
        // dir (no auto-allow — it asks).
        assert!(!in_working("/Proj/SRC/Main.RS", "/proj/src"));
        assert!(!in_working("/proj/.LiNgXi/x", "/proj/.lingxi"));
        // Exact-case containment still holds.
        assert!(in_working("/proj/src/Main.RS", "/proj/src"));
        assert!(in_working("/proj/.lingxi/x", "/proj/.lingxi"));
    }

    #[test]
    fn contains_path_traversal_segment_semantics() {
        // Whole-segment `..` (bounded by separators / boundaries) → true.
        assert!(contains_path_traversal(".."));
        assert!(contains_path_traversal("../x"));
        assert!(contains_path_traversal("a/../b"));
        assert!(contains_path_traversal("a/.."));
        assert!(contains_path_traversal("a\\..\\b"));
        // `..` embedded in a longer name is NOT a traversal.
        assert!(!contains_path_traversal("..beta"));
        assert!(!contains_path_traversal("x..y"));
        assert!(!contains_path_traversal("v2..beta/x"));
        assert!(!contains_path_traversal("a/b/c"));
        assert!(!contains_path_traversal(""));
    }

    #[test]
    fn allowed_working_path_iterates_dirs() {
        let r = roots();
        let dirs = vec![PathBuf::from("/proj"), PathBuf::from("/extra/work")];
        // Inside the first dir.
        assert!(path_in_allowed_working_path(
            Path::new("/proj/src/x.rs"),
            &dirs,
            &r
        ));
        // Inside the second (additional) dir.
        assert!(path_in_allowed_working_path(
            Path::new("/extra/work/y.rs"),
            &dirs,
            &r
        ));
        // Inside neither.
        assert!(!path_in_allowed_working_path(
            Path::new("/nope/z.rs"),
            &dirs,
            &r
        ));
        // Empty working-dir list → never contained.
        assert!(!path_in_allowed_working_path(
            Path::new("/proj/src/x.rs"),
            &[],
            &r
        ));
    }

    #[cfg(unix)]
    #[test]
    fn allowed_working_path_checks_resolved_symlink_target() {
        let tmp = unique_temp_dir("resolved_symlink_target");
        let workspace = tmp.join("workspace");
        let outside = tmp.join("outside");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, workspace.join("link")).unwrap();

        let roots = FsRoots {
            cwd: workspace.clone(),
            home: None,
            lingxi_home: tmp.join(".lingxi"),
        };

        assert!(
            !path_in_allowed_working_path(&workspace.join("link/secret.txt"), &[workspace], &roots),
            "resolved target outside the working dir must be rejected"
        );
    }

    #[cfg(unix)]
    #[test]
    fn allowed_working_path_checks_nonexistent_tail_under_symlink_parent() {
        let tmp = unique_temp_dir("nonexistent_symlink_tail");
        let workspace = tmp.join("workspace");
        let outside = tmp.join("outside");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, workspace.join("link")).unwrap();

        let roots = FsRoots {
            cwd: workspace.clone(),
            home: None,
            lingxi_home: tmp.join(".lingxi"),
        };

        assert!(
            !path_in_allowed_working_path(
                &workspace.join("link/newdir/newfile.txt"),
                &[workspace],
                &roots
            ),
            "a non-existent tail beneath a symlinked parent must still resolve outside"
        );
    }

    /// SECURITY (ultra-review HIGH): a DANGLING symlink — one whose target does
    /// NOT exist yet — is exactly the exploitable case: a link you can CREATE a
    /// file through. `canonicalize` fails on it (ENOENT), so the resolver must
    /// `readlink` to the outside target rather than skip to the parent and
    /// re-attach the link name (which kept it lexically inside the workspace and
    /// evaded the containment ask).
    #[cfg(unix)]
    #[test]
    fn allowed_working_path_rejects_write_through_dangling_symlink() {
        let tmp = unique_temp_dir("dangling_symlink");
        let workspace = tmp.join("workspace");
        std::fs::create_dir_all(workspace.join("build")).unwrap();
        // Target does NOT exist — a dangling link pointing outside the workspace.
        let outside_target = tmp.join("outside").join("cron.d").join("job");
        std::os::unix::fs::symlink(&outside_target, workspace.join("build/out")).unwrap();

        let roots = FsRoots {
            cwd: workspace.clone(),
            home: None,
            lingxi_home: tmp.join(".lingxi"),
        };

        // The resolver must surface the outside target…
        let resolved = resolve_dangling_symlink(&workspace.join("build/out"))
            .expect("dangling link resolves to its target");
        assert!(
            !resolved.starts_with(&workspace),
            "resolved dangling target must be OUTSIDE the workspace, got {resolved:?}"
        );
        // …so a write through it is NOT contained (the exploit is blocked).
        assert!(
            !path_in_allowed_working_path(
                &workspace.join("build/out"),
                std::slice::from_ref(&workspace),
                &roots
            ),
            "writing through a dangling symlink to an outside target must not be contained"
        );

        // A dangling link whose target is INSIDE the workspace stays contained
        // (no over-ask on a legitimate not-yet-created in-workspace file).
        let inside_target = workspace.join("data").join("real.txt");
        std::os::unix::fs::symlink(&inside_target, workspace.join("build/in")).unwrap();
        assert!(
            path_in_allowed_working_path(&workspace.join("build/in"), &[workspace], &roots),
            "a dangling link to an in-workspace target stays contained"
        );
    }

    #[cfg(unix)]
    #[test]
    fn allowed_working_path_skips_fail_closed_working_dir_if_another_contains_target() {
        let tmp = unique_temp_dir("skip_fail_closed_workdir");
        let workspace = tmp.join("workspace");
        let cycle = tmp.join("cycle");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::os::unix::fs::symlink(&cycle, &cycle).unwrap();

        let roots = FsRoots {
            cwd: workspace.clone(),
            home: None,
            lingxi_home: tmp.join(".lingxi"),
        };
        let target = workspace.join("src/lib.rs");

        assert_eq!(
            permission_paths_to_check(&cycle, &roots),
            PermissionPathForms::FailClosed
        );
        assert!(
            path_in_allowed_working_path(&target, &[cycle, workspace], &roots),
            "an unresolvable working-dir entry must not poison a valid containing dir"
        );
    }

    #[cfg(unix)]
    #[test]
    fn allowed_working_path_rejects_when_all_working_dirs_fail_closed() {
        let tmp = unique_temp_dir("all_fail_closed_workdirs");
        let workspace = tmp.join("workspace");
        let cycle = tmp.join("cycle");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::os::unix::fs::symlink(&cycle, &cycle).unwrap();

        let roots = FsRoots {
            cwd: workspace.clone(),
            home: None,
            lingxi_home: tmp.join(".lingxi"),
        };

        assert!(
            !path_in_allowed_working_path(&workspace.join("src/lib.rs"), &[cycle], &roots),
            "containment must still deny when every working-dir entry is unresolvable"
        );
    }

    #[cfg(unix)]
    #[test]
    fn allowed_working_path_fail_closes_unresolvable_target_path() {
        let tmp = unique_temp_dir("fail_closed_target_path");
        let workspace = tmp.join("workspace");
        let cycle = tmp.join("cycle");
        std::fs::create_dir_all(&workspace).unwrap();
        std::os::unix::fs::symlink(&cycle, &cycle).unwrap();

        let roots = FsRoots {
            cwd: workspace.clone(),
            home: None,
            lingxi_home: tmp.join(".lingxi"),
        };

        assert!(
            !path_in_allowed_working_path(&cycle, &[workspace], &roots),
            "an unresolvable target path must keep fail-closed behavior"
        );
    }

    // ---- HP-7: gitignore `!` negation in permission rule patterns ----------

    fn kind_of(input: &str, pattern: &str, source: PermissionRuleSource) -> RulePatternMatch {
        test_rule_pattern(
            input,
            pattern,
            source,
            crate::rule::PermissionBehavior::Deny,
            &roots(),
        )
    }

    #[test]
    fn a_negated_pattern_reports_its_polarity_instead_of_a_match() {
        // claude-code hands `!src/public/**` to the `ignore` library verbatim,
        // where it is a gitignore NEGATION over that source's matcher. The
        // pattern still has to COVER the path — it just cancels instead of
        // matching.
        assert_eq!(
            kind_of(
                "/proj/src/public/index.html",
                "!src/public/**",
                PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
            ),
            RulePatternMatch::Negated
        );
        // A path the negation does not cover is simply unmatched.
        assert_eq!(
            kind_of(
                "/proj/src/secret.rs",
                "!src/public/**",
                PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
            ),
            RulePatternMatch::NoMatch
        );
        // The source-blind wrapper keeps the conservative answer: a caller that
        // cannot see the rest of the settings source must not read a negation
        // as a match.
        assert!(!path_matches_rule_pattern(
            "/proj/src/public/index.html",
            "!src/public/**",
            PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project),
            crate::rule::PermissionBehavior::Deny,
            &roots(),
        ));
    }

    #[test]
    fn a_negation_is_rooted_at_the_cwd_because_the_bang_hides_the_root_sigil() {
        // `!` is not one of `$We`'s root sigils (`/`, `~/`, `./`), so upstream
        // resolves a `!`-prefixed pattern against the CWD — even when the text
        // after the `!` looks absolute. Stripping the `!` before the root
        // resolution would silently re-root this at `/etc` and let a project
        // file un-deny `/etc/passwd`.
        assert_eq!(
            kind_of(
                "/etc/passwd",
                "!/etc/**",
                PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
            ),
            RulePatternMatch::NoMatch
        );
        // Same spelling under the cwd DOES resolve — proving the assertion
        // above is about the ROOT, not about the pattern failing to compile.
        assert_eq!(
            kind_of(
                "/proj/etc/passwd",
                "!/etc/**",
                PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
            ),
            RulePatternMatch::Negated
        );
    }

    #[test]
    fn a_bare_bang_covers_nothing() {
        // `Ki`'s `/^!\s*$/` guard: "a negation of every path" is dropped.
        // ⚠️ This pins BEHAVIOUR, not the guard — with the explicit early
        // return removed the `ignore` crate also treats the empty remainder as
        // a blank line and matches nothing, so seeding the guard away does not
        // redden this. The guard is kept because it states the oracle's rule
        // rather than leaning on a third-party blank-line convention.
        for pattern in ["!", "!  "] {
            assert_eq!(
                kind_of(
                    "/proj/src/main.rs",
                    pattern,
                    PermissionRuleSource::Settings(lingxi_core::types::SettingsScope::Project)
                ),
                RulePatternMatch::NoMatch,
                "bare {pattern:?} must not cover anything"
            );
        }
    }
}

#[cfg(all(test, windows))]
mod windows_bot_paths {
    use super::*;
    #[test]
    fn bot_rules_stay_on_the_selected_drive() {
        let roots = FsRoots {
            cwd: "C:/session".into(),
            home: None,
            lingxi_home: "C:/bot".into(),
        };
        let denied = |path: &str| {
            path_matches_rule_pattern(
                path,
                "//D:/Bots/private/**",
                PermissionRuleSource::Session,
                crate::rule::PermissionBehavior::Deny,
                &roots,
            )
        };
        assert!(denied(r"D:\Bots\private\file"));
        assert!(denied(r"\\?\D:\Bots\private\file"));
        assert!(!denied(r"C:\Bots\private\file"));
        assert!(!denied(r"D:\Bots\private-other\file"));
    }
    #[test]
    fn local_volume_roots_are_not_interchangeable() {
        assert_eq!(
            posix_relative(Path::new("D:/"), Path::new(r"\\?\d:\Bots\private")),
            "Bots/private"
        );
        assert!(posix_relative(Path::new("D:/"), Path::new(r"C:\Bots\private")).starts_with("../"));
        assert!(
            posix_relative(Path::new("D:/"), Path::new(r"\\host\share\Bots")).starts_with("../")
        );
    }
}

//! Shared notify + debouncer file-watch helper.
//!
//! Mirrors claude-code's chokidar 4 `awaitWriteFinish` semantics:
//! - `stabilityThreshold = 500ms` (events queued; emitted once writes settle)
//! - `pollInterval = 200ms` (debouncer wake-up rate)
//! - `.git` segment always excluded
//! - Editor swap files (`*.swp`, `~$*`, `4913`) always excluded
//!
//! See: claude-code `src/utils/settings/changeDetector.ts:103-141`,
//! `src/utils/skills/skillChangeDetector.ts:110-131`,
//! `src/utils/hooks/fileChangedWatcher.ts:69-77`.

use futures::Stream;
use lingxi_core::host::{FileEvent, FileEventKind, FileWatchScope, FsError};
use notify::RecursiveMode;
use notify_debouncer_mini::{new_debouncer, DebouncedEvent, DebouncedEventKind, Debouncer};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

/// Default stability threshold (chokidar 4 parity).
pub const DEFAULT_STABILITY_THRESHOLD_MS: u64 = 500;

/// Default poll interval (chokidar 4 parity).
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 200;

/// Watch `dir` recursively with chokidar-like debounce. Returns a stream of
/// [`FileEvent`]s with `.git/` and editor-swap paths filtered out.
///
/// The watcher is kept alive by the spawned task. When the consumer drops the
/// stream the outbound mpsc channel closes; the blocking task detects the
/// closed channel on its next wake — it polls `tx.is_closed()` on a bounded
/// `recv_timeout` cadence rather than parking forever on `recv()` — then drops
/// the `Debouncer` (RAII) and releases the OS handle. This guarantees teardown
/// even on a *quiet* directory that never emits another settled event (a plain
/// `recv()` would leave the thread + `notify` FDs parked indefinitely there).
///
pub async fn watch_dir_with_debounce(
    dir: &str,
    stability_threshold_ms: u64,
    poll_interval_ms: u64,
) -> Result<Pin<Box<dyn Stream<Item = FileEvent> + Send>>, FsError> {
    watch_with_debounce(
        dir,
        WatchSelection::Recursive,
        stability_threshold_ms,
        poll_interval_ms,
    )
    .await
}

/// Watch exact files through shallow parent registrations, recursing only into
/// explicitly selected subtrees. In particular, watching a settings file must
/// not enumerate or register the transcripts/plugins beside it.
pub async fn watch_dir_scoped_with_debounce(
    dir: &str,
    scope: FileWatchScope,
    stability_threshold_ms: u64,
    poll_interval_ms: u64,
) -> Result<Pin<Box<dyn Stream<Item = FileEvent> + Send>>, FsError> {
    let root = Path::new(dir);
    if scope.files.iter().chain(&scope.recursive_dirs).any(|path| {
        !path.starts_with(root)
            || path
                .components()
                .any(|component| component == std::path::Component::ParentDir)
    }) {
        return Err(FsError::Io(
            "scoped watch paths must be below the watch root".to_owned(),
        ));
    }
    watch_with_debounce(
        dir,
        WatchSelection::Scoped(scope),
        stability_threshold_ms,
        poll_interval_ms,
    )
    .await
}

async fn watch_with_debounce(
    dir: &str,
    selection: WatchSelection,
    stability_threshold_ms: u64,
    poll_interval_ms: u64,
) -> Result<Pin<Box<dyn Stream<Item = FileEvent> + Send>>, FsError> {
    let dir_path = std::path::PathBuf::from(dir);
    if !dir_path.exists() {
        return Err(FsError::Io(format!("watch target does not exist: {dir}")));
    }

    // mpsc bridge from the (blocking) notify callback into async land.
    let (tx, rx) = mpsc::channel::<FileEvent>(128);
    // Do not report a usable stream until the native watcher is armed. The
    // previous implementation returned immediately after `spawn_blocking`,
    // so a caller could mutate the directory before FSEvents/inotify had
    // registered and permanently lose the first event.
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();

    // Spawn a blocking task to host the debouncer; notify's callback runs on
    // its own thread, so we can't keep the Debouncer on the async runtime
    // directly. The task exits when `tx` is dropped (consumer closed).
    let watch_root = dir_path.clone();
    tokio::task::spawn_blocking(move || {
        let mut ready_tx = Some(ready_tx);
        // Test-only liveness probe: increments on entry, decrements on the
        // closure's return (any exit path). Lets lifecycle tests assert the
        // blocking thread is actually released after a consumer drop, without
        // depending on FSEvents delivery timing.
        #[cfg(test)]
        let _probe = test_probe::Guard::new();

        let stability = Duration::from_millis(stability_threshold_ms);
        let poll = Duration::from_millis(poll_interval_ms);

        // notify-debouncer-mini 0.6 uses a single `timeout` (stability
        // window). We pick the larger of stability + poll to approximate
        // chokidar's behavior where pollInterval governs *re-checks* until
        // stability is reached.
        let tick = stability.max(poll);

        // Seed the seen-set from a pre-watch recursive scan (respecting the
        // same `should_skip` filter) so a file that appears AFTER the watch
        // starts classifies as Created — mirroring chokidar's `ignoreInitial`
        // initial scan, which records existing paths so later `add` events are
        // distinguishable from `change`. Seed BEFORE arming the watch so the
        // racy window biases toward Created (a path created after the scan but
        // before the watch arms is simply not observed; one created after the
        // watch arms is absent from `seen` → Created).
        let mut seen: HashSet<PathBuf> = HashSet::new();
        let cancelled = || tx.is_closed();
        let (event_tx, event_rx) =
            std::sync::mpsc::channel::<notify_debouncer_mini::DebounceEventResult>();
        let mut debouncer: Option<Debouncer<notify::RecommendedWatcher>> = None;
        let mut registrations = Vec::new();
        let initialized = seed_then_arm(&selection, &watch_root, &mut seen, &cancelled, || {
            let mut native = new_debouncer(tick, event_tx)
                .map_err(|error| format!("notify debouncer init failed: {error}"))?;
            if !sync_registrations(
                native.watcher(),
                &selection,
                &watch_root,
                &mut registrations,
                &[],
                &cancelled,
            )? {
                return Ok(false);
            }
            debouncer = Some(native);
            Ok(true)
        });
        match initialized {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                tracing::error!("{error}");
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Err(error));
                }
                return;
            }
        }
        let Some(mut debouncer) = debouncer else {
            return;
        };
        if tx.is_closed() {
            return;
        }
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Ok(()));
        }

        // Pump events until the async receiver closes. A quiet directory never
        // wakes `recv()`, so we use `recv_timeout(tick)` and re-check
        // `tx.is_closed()` on every wake: a consumer drop is detected within
        // one `tick` even with zero settled events (Timeout => re-check-or-loop,
        // Disconnected => the debouncer is gone, exit).
        loop {
            if tx.is_closed() {
                break;
            }
            let res = match event_rx.recv_timeout(tick) {
                Ok(res) => res,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            };
            let events = match res {
                Ok(ev) => ev,
                Err(err) => {
                    tracing::warn!("notify error: {err:?}");
                    continue;
                }
            };
            let structural_paths = selection.structural_paths(&events, &seen);
            let mut reconciled = HashSet::new();
            if !structural_paths.is_empty() {
                // Shallow parents observe an initially absent drop-in directory.
                // Arm it recursively before inspecting its contents: a populated
                // directory moved into place must produce file events as well.
                match sync_registrations(
                    debouncer.watcher(),
                    &selection,
                    &watch_root,
                    &mut registrations,
                    &structural_paths,
                    &cancelled,
                ) {
                    Ok(true) => {}
                    Ok(false) => return,
                    Err(error) => tracing::warn!("{error}"),
                }
                let Some(changes) =
                    selection.reconcile(&watch_root, &mut seen, &structural_paths, &cancelled)
                else {
                    return;
                };
                for event in changes {
                    reconciled.insert(event.path.clone());
                    if tx.blocking_send(event).is_err() {
                        return;
                    }
                }
            }
            for ev in events {
                if should_skip(&ev.path)
                    || !selection.includes(&ev.path)
                    || reconciled.contains(&ev.path)
                    || structural_paths.contains(&ev.path)
                {
                    continue;
                }
                // Mirror chokidar 4 `awaitWriteFinish`: only emit a final
                // settled event. `AnyContinuous` indicates writes are still
                // arriving inside the stability window — suppress it so
                // rapid bursts collapse into one terminal event.
                if matches!(ev.kind, DebouncedEventKind::AnyContinuous) {
                    continue;
                }
                let kind = classify(&ev, &mut seen);
                if tx
                    .blocking_send(FileEvent {
                        path: ev.path.clone(),
                        kind,
                    })
                    .is_err()
                {
                    // Consumer dropped — exit cleanly.
                    return;
                }
            }
        }
        drop(debouncer); // explicit RAII release
    });

    match ready_rx.await {
        Ok(Ok(())) => {}
        Ok(Err(message)) => return Err(FsError::Io(message)),
        Err(_) => {
            return Err(FsError::Io(
                "native file watcher exited before initialization completed".to_string(),
            ));
        }
    }

    Ok(Box::pin(ReceiverStream::new(rx)))
}

enum WatchSelection {
    Recursive,
    Scoped(FileWatchScope),
}

impl WatchSelection {
    fn includes(&self, path: &Path) -> bool {
        match self {
            Self::Recursive => true,
            Self::Scoped(scope) => {
                scope.files.iter().any(|file| file == path)
                    || scope.recursive_dirs.iter().any(|dir| path.starts_with(dir))
            }
        }
    }

    fn seed(
        &self,
        root: &Path,
        seen: &mut HashSet<PathBuf>,
        cancelled: &impl Fn() -> bool,
    ) -> bool {
        match self {
            Self::Recursive => seed_seen_set(root, seen, cancelled),
            Self::Scoped(scope) => {
                // Probe exact files directly. Even a shallow read_dir of a home
                // root can contain a large unrelated collection of entries.
                for file in &scope.files {
                    if cancelled() {
                        return false;
                    }
                    if !should_skip(file) && file.exists() && !file.is_dir() {
                        seen.insert(file.clone());
                    }
                }
                for dir in &scope.recursive_dirs {
                    if !seed_seen_set(dir, seen, cancelled) {
                        return false;
                    }
                }
                !cancelled()
            }
        }
    }

    fn targets(&self, root: &Path) -> Vec<(PathBuf, bool)> {
        let Self::Scoped(scope) = self else {
            return vec![(root.to_path_buf(), true)];
        };
        let mut targets = vec![(root.to_path_buf(), false)];
        for (path, recursive) in scope
            .files
            .iter()
            .filter_map(|file| file.parent().map(|parent| (parent, false)))
            .chain(scope.recursive_dirs.iter().map(|dir| (dir.as_path(), true)))
        {
            let mut existing = path;
            while !existing.is_dir() {
                let Some(parent) = existing.parent().filter(|parent| parent.starts_with(root))
                else {
                    break;
                };
                existing = parent;
            }
            let recursive = recursive && existing == path;
            if let Some((_, current)) = targets.iter_mut().find(|(dir, _)| dir == existing) {
                *current |= recursive;
            } else {
                targets.push((existing.to_path_buf(), recursive));
            }
        }
        // A recursive selected subtree already covers its own descendants.
        targets
            .iter()
            .filter(|(path, _)| {
                !targets.iter().any(|(other, recursive)| {
                    *recursive && other != path && path.starts_with(other)
                })
            })
            .cloned()
            .collect()
    }

    fn structural_paths(&self, events: &[DebouncedEvent], seen: &HashSet<PathBuf>) -> Vec<PathBuf> {
        let Self::Scoped(scope) = self else {
            return Vec::new();
        };
        events
            .iter()
            .filter(|event| {
                if should_skip(&event.path)
                    || matches!(event.kind, DebouncedEventKind::AnyContinuous)
                {
                    return false;
                }
                scope.files.iter().any(|file| {
                    file.parent()
                        .is_some_and(|parent| parent.starts_with(&event.path))
                }) || scope.recursive_dirs.iter().any(|dir| {
                    dir.starts_with(&event.path)
                        || (event.path.starts_with(dir)
                            && (event.path.is_dir()
                                || seen.iter().any(|file| {
                                    file != &event.path && file.starts_with(&event.path)
                                })))
                })
            })
            .map(|event| event.path.clone())
            .collect()
    }

    fn reconcile(
        &self,
        root: &Path,
        seen: &mut HashSet<PathBuf>,
        structural_paths: &[PathBuf],
        cancelled: &impl Fn() -> bool,
    ) -> Option<Vec<FileEvent>> {
        let Self::Scoped(_) = self else {
            return Some(Vec::new());
        };
        let mut current = HashSet::new();
        if !self.seed(root, &mut current, cancelled) {
            return None;
        }
        let mut changes: Vec<_> = seen
            .difference(&current)
            .map(|path| FileEvent {
                path: path.clone(),
                kind: FileEventKind::Deleted,
            })
            .collect();
        for path in &current {
            let kind = if !seen.contains(path) {
                FileEventKind::Created
            } else if structural_paths
                .iter()
                .any(|changed_dir| path.starts_with(changed_dir))
            {
                // A selected file can retain its name when its parent or any
                // ancestor is replaced. `current` contains only selected files,
                // so refresh those below the changed directory without walking
                // the ancestor's unrelated descendants.
                FileEventKind::Modified
            } else {
                continue;
            };
            changes.push(FileEvent {
                path: path.clone(),
                kind,
            });
        }
        *seen = current;
        Some(changes)
    }
}

/// Cancellation must stop the walk itself, and must be checked again after a
/// complete scan before any native watcher can be allocated/registered.
fn seed_then_arm(
    selection: &WatchSelection,
    root: &Path,
    seen: &mut HashSet<PathBuf>,
    cancelled: &impl Fn() -> bool,
    arm: impl FnOnce() -> Result<bool, String>,
) -> Result<bool, String> {
    if !selection.seed(root, seen, cancelled) || cancelled() {
        return Ok(false);
    }
    arm()
}

fn sync_registrations(
    watcher: &mut dyn notify::Watcher,
    selection: &WatchSelection,
    root: &Path,
    registrations: &mut Vec<(PathBuf, bool)>,
    structural_paths: &[PathBuf],
    cancelled: &impl Fn() -> bool,
) -> Result<bool, String> {
    if cancelled() {
        return Ok(false);
    }
    let targets = selection.targets(root);
    let mut retained = Vec::new();
    for registration in registrations.drain(..) {
        if cancelled() {
            return Ok(false);
        }
        let (path, _) = &registration;
        let replaced = path != root
            && structural_paths
                .iter()
                .any(|changed| path.starts_with(changed));
        if replaced || !targets.contains(&registration) {
            // Removal can already have invalidated an inotify registration.
            let _ = watcher.unwatch(path);
        } else {
            retained.push(registration);
        }
    }
    *registrations = retained;
    for (path, recursive) in targets {
        if registrations.iter().any(|(active, _)| active == &path) {
            continue;
        }
        if cancelled() {
            return Ok(false);
        }
        let mode = if recursive {
            RecursiveMode::Recursive
        } else {
            RecursiveMode::NonRecursive
        };
        watcher
            .watch(&path, mode)
            .map_err(|error| format!("notify watch({path:?}) failed: {error}"))?;
        registrations.push((path, recursive));
    }
    Ok(true)
}

/// Path filter mirroring chokidar's `ignored` predicate in claude-code.
///
/// - Excludes any path whose components contain a `.git` segment.
/// - Excludes editor swap/lock files: `*.swp` (vim), `~$*` (Word/Excel),
///   `4913` (vim's open-test file).
fn should_skip(path: &Path) -> bool {
    // .git segment anywhere in the path
    if path.components().any(|c| c.as_os_str() == ".git") {
        return true;
    }
    if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
        // vim swap file (case-insensitive: `.swp`, `.SWP`)
        if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("swp"))
        {
            return true;
        }
        if name.starts_with("~$") {
            return true;
        }
        if name == "4913" {
            return true;
        }
    }
    false
}

/// Recursively record every non-skipped file under `root` into `seen`,
/// pruning `should_skip` directories (notably `.git`). Best-effort: an
/// unreadable directory is silently skipped. Mirrors chokidar's initial scan
/// under `ignoreInitial` (the scan populates the known-paths set without
/// emitting `add` events for pre-existing files). Returns false as soon as the
/// consumer closes; a surviving watcher always completes the full scan.
fn seed_seen_set(root: &Path, seen: &mut HashSet<PathBuf>, cancelled: &impl Fn() -> bool) -> bool {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if cancelled() {
            return false;
        }
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for entry in rd {
            if cancelled() {
                return false;
            }
            let Ok(entry) = entry else {
                continue;
            };
            let path = entry.path();
            if should_skip(&path) {
                continue;
            }
            match entry.file_type() {
                Ok(ft) if ft.is_dir() => stack.push(path),
                Ok(_) => {
                    seen.insert(path);
                }
                Err(_) => {}
            }
        }
    }
    !cancelled()
}

/// Classify a settled debounced event into a [`FileEventKind`], updating the
/// per-watcher `seen`-set.
///
/// notify-debouncer-mini 0.6 collapses Created/Modified/Removed into a single
/// [`DebouncedEventKind::Any`], so the kind cannot be read off the event. We
/// distinguish using the `seen`-set (seeded by [`seed_seen_set`]) plus a live
/// existence probe — reproducing chokidar's add/change/unlink distinction:
/// - exists & NOT previously seen  → [`FileEventKind::Created`] (`add`); record it.
/// - exists & previously seen      → [`FileEventKind::Modified`] (`change`).
/// - does not exist                → [`FileEventKind::Deleted`] (`unlink`); forget it.
///
/// `DebouncedEventKind` is `#[non_exhaustive]`; a non-`Any` variant (other than
/// `AnyContinuous`, already filtered upstream) falls through to `Modified`
/// (most conservative).
fn classify(ev: &DebouncedEvent, seen: &mut HashSet<PathBuf>) -> FileEventKind {
    if matches!(ev.kind, DebouncedEventKind::Any) {
        if ev.path.exists() {
            // `HashSet::insert` returns `true` when the path was NOT already
            // present — i.e. a brand-new file → Created; otherwise Modified.
            if seen.insert(ev.path.clone()) {
                FileEventKind::Created
            } else {
                FileEventKind::Modified
            }
        } else {
            seen.remove(&ev.path);
            FileEventKind::Deleted
        }
    } else {
        FileEventKind::Modified
    }
}

/// Test-only liveness probe for the blocking watch thread. Not compiled into
/// production builds. Increments a global counter on entry to the blocking
/// closure and decrements on exit, so lifecycle tests can observe that the
/// thread is actually released after a consumer drop.
#[cfg(test)]
pub(crate) mod test_probe {
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(crate) static LIVE: AtomicUsize = AtomicUsize::new(0);

    pub(crate) struct Guard;

    impl Guard {
        pub(crate) fn new() -> Self {
            LIVE.fetch_add(1, Ordering::SeqCst);
            Guard
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            LIVE.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::path::PathBuf;
    use std::sync::atomic::Ordering;

    fn any_event(path: &str) -> DebouncedEvent {
        DebouncedEvent::new(PathBuf::from(path), DebouncedEventKind::Any)
    }

    #[test]
    fn should_skip_dot_git_root() {
        assert!(should_skip(&PathBuf::from("/repo/.git/HEAD")));
        assert!(should_skip(&PathBuf::from(".git/config")));
        assert!(!should_skip(&PathBuf::from("/repo/src/lib.rs")));
    }

    #[test]
    fn should_skip_editor_swap_files() {
        assert!(should_skip(&PathBuf::from("/repo/foo.txt.swp")));
        assert!(should_skip(&PathBuf::from("/repo/~$report.docx")));
        assert!(should_skip(&PathBuf::from("/repo/4913")));
        assert!(!should_skip(&PathBuf::from("/repo/swp_file.txt")));
    }

    #[test]
    fn seed_seen_set_records_files_and_prunes_dot_git() {
        // A real dir tree: one tracked file, a nested tracked file, and a
        // `.git/` segment + a swap file that must be pruned by `should_skip`.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join(".env"), "A=1").unwrap();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/cfg.toml"), "x=1").unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(".git/HEAD"), "ref: x").unwrap();
        std::fs::write(root.join("draft.txt.swp"), "vim").unwrap();

        let mut seen: HashSet<PathBuf> = HashSet::new();
        assert!(seed_seen_set(root, &mut seen, &|| false));

        assert!(seen.contains(&root.join(".env")), "top-level file recorded");
        assert!(
            seen.contains(&root.join("sub/cfg.toml")),
            "nested file recorded"
        );
        assert!(
            !seen.contains(&root.join(".git/HEAD")),
            ".git segment pruned"
        );
        assert!(
            !seen.contains(&root.join("draft.txt.swp")),
            "swap file skipped"
        );
    }

    #[test]
    fn scoped_seed_and_registrations_ignore_large_unrelated_descendants() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let settings = root.join("settings.json");
        std::fs::write(&settings, "{}").unwrap();
        for index in 0..256 {
            let child = root.join("transcripts").join(index.to_string());
            std::fs::create_dir_all(&child).unwrap();
            std::fs::write(child.join("session.jsonl"), "session").unwrap();
            std::fs::write(child.join("plugin.json"), "plugin").unwrap();
        }
        let selection = WatchSelection::Scoped(FileWatchScope {
            files: vec![settings.clone(), root.join("settings.local.json")],
            recursive_dirs: Vec::new(),
        });
        let checks = Cell::new(0);
        let mut seen = HashSet::new();
        assert!(selection.seed(root, &mut seen, &|| {
            checks.set(checks.get() + 1);
            false
        }));
        assert_eq!(seen, HashSet::from([settings]));
        assert_eq!(checks.get(), 3, "only the two exact files are probed");
        assert_eq!(selection.targets(root), vec![(root.to_path_buf(), false)]);
        assert!(!selection.includes(&root.join("transcripts/0/plugin.json")));

        // The unfiltered contract must still seed every surviving file. This
        // also catches an accidental traversal budget applied to generic watches.
        let mut generic_seen = HashSet::new();
        assert!(WatchSelection::Recursive.seed(root, &mut generic_seen, &|| false));
        assert_eq!(generic_seen.len(), 513);
    }

    #[test]
    fn cancelled_seed_stops_walking_and_never_arms_a_native_watch() {
        let dir = tempfile::tempdir().unwrap();
        for index in 0..128 {
            std::fs::write(dir.path().join(index.to_string()), "data").unwrap();
        }
        let (tx, rx) = mpsc::channel::<FileEvent>(1);
        let receiver = RefCell::new(Some(rx));
        let checks = Cell::new(0);
        let armed = Cell::new(false);
        let mut seen = HashSet::new();
        let initialized = seed_then_arm(
            &WatchSelection::Recursive,
            dir.path(),
            &mut seen,
            &|| {
                checks.set(checks.get() + 1);
                if checks.get() == 16 {
                    drop(receiver.borrow_mut().take());
                }
                tx.is_closed()
            },
            || {
                armed.set(true);
                Ok(true)
            },
        )
        .unwrap();
        assert!(!initialized);
        assert!(
            !armed.get(),
            "a canceled seed must never register a watcher"
        );
        assert_eq!(checks.get(), 16, "the walk exits on the cancellation check");
        assert!(
            seen.len() < 128,
            "canceled work must not finish the full scan"
        );
    }

    #[test]
    fn cancellation_after_complete_seed_is_checked_before_arming() {
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings.json");
        std::fs::write(&settings, "{}").unwrap();
        let selection = WatchSelection::Scoped(FileWatchScope {
            files: vec![settings.clone()],
            recursive_dirs: Vec::new(),
        });
        let (tx, rx) = mpsc::channel::<FileEvent>(1);
        let receiver = RefCell::new(Some(rx));
        let checks = Cell::new(0);
        let armed = Cell::new(false);
        let mut seen = HashSet::new();
        assert!(!seed_then_arm(
            &selection,
            dir.path(),
            &mut seen,
            &|| {
                checks.set(checks.get() + 1);
                if checks.get() == 3 {
                    drop(receiver.borrow_mut().take());
                }
                tx.is_closed()
            },
            || {
                armed.set(true);
                Ok(true)
            },
        )
        .unwrap());
        assert!(
            seen.contains(&settings),
            "seeding completed before cancellation"
        );
        assert!(
            !armed.get(),
            "registration needs its own cancellation check"
        );
    }

    #[derive(Default)]
    struct RecordingWatcher {
        watches: Vec<(PathBuf, bool)>,
        unwatches: Vec<PathBuf>,
    }

    impl notify::Watcher for RecordingWatcher {
        fn new<F: notify::EventHandler>(_: F, _: notify::Config) -> notify::Result<Self> {
            Ok(Self::default())
        }

        fn watch(&mut self, path: &Path, mode: RecursiveMode) -> notify::Result<()> {
            self.watches
                .push((path.to_path_buf(), matches!(mode, RecursiveMode::Recursive)));
            Ok(())
        }

        fn unwatch(&mut self, path: &Path) -> notify::Result<()> {
            self.unwatches.push(path.to_path_buf());
            Ok(())
        }

        fn kind() -> notify::WatcherKind {
            notify::WatcherKind::NullWatcher
        }
    }

    #[test]
    fn missing_policy_subtree_is_armed_when_created_and_reconciled_recursively() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let dropins = root.join("managed-settings.d");
        let selection = WatchSelection::Scoped(FileWatchScope {
            files: vec![root.join("managed-settings.json")],
            recursive_dirs: vec![dropins.clone()],
        });
        let mut watcher = RecordingWatcher::default();
        let mut registrations = Vec::new();
        let mut seen = HashSet::new();
        assert!(selection.seed(root, &mut seen, &|| false));
        assert!(sync_registrations(
            &mut watcher,
            &selection,
            root,
            &mut registrations,
            &[],
            &|| false,
        )
        .unwrap());
        assert_eq!(watcher.watches, vec![(root.to_path_buf(), false)]);

        // A populated directory can arrive before the shallow parent's settled
        // creation event. Its nested files still need both Created events and
        // a recursive registration for future changes.
        std::fs::create_dir_all(dropins.join("nested")).unwrap();
        let policy = dropins.join("nested/safety.json");
        std::fs::write(&policy, "{}").unwrap();
        let structural = selection.structural_paths(
            &[DebouncedEvent::new(
                dropins.clone(),
                DebouncedEventKind::Any,
            )],
            &seen,
        );
        assert_eq!(structural, vec![dropins.clone()]);
        assert!(sync_registrations(
            &mut watcher,
            &selection,
            root,
            &mut registrations,
            &structural,
            &|| false,
        )
        .unwrap());
        assert!(watcher.watches.contains(&(dropins.clone(), true)));
        let changes = selection
            .reconcile(root, &mut seen, &structural, &|| false)
            .unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].path, policy);
        assert_eq!(changes[0].kind, FileEventKind::Created);

        // Replacing the tree with the same filenames must refresh the contents.
        std::fs::write(&policy, "{\"disableAutoMode\":\"disable\"}").unwrap();
        let changes = selection
            .reconcile(root, &mut seen, &structural, &|| false)
            .unwrap();
        assert_eq!(changes[0].kind, FileEventKind::Modified);
        std::fs::remove_dir_all(&dropins).unwrap();
        assert!(sync_registrations(
            &mut watcher,
            &selection,
            root,
            &mut registrations,
            &structural,
            &|| false,
        )
        .unwrap());
        assert!(watcher.unwatches.contains(&dropins));
        let changes = selection
            .reconcile(root, &mut seen, &structural, &|| false)
            .unwrap();
        assert_eq!(changes[0].path, policy);
        assert_eq!(changes[0].kind, FileEventKind::Deleted);
        assert!(seen.is_empty());
    }

    #[test]
    fn ancestor_swap_refreshes_same_name_exact_and_recursive_files_only() {
        for recursive in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("watch");
            let parent = root.join("parent");
            let dropins = parent.join("dropins");
            let watched = if recursive {
                dropins.join("nested/policy.json")
            } else {
                parent.join("settings.json")
            };
            std::fs::create_dir_all(watched.parent().unwrap()).unwrap();
            std::fs::write(&watched, "old").unwrap();
            let unaffected = root.join("other-settings.json");
            std::fs::write(&unaffected, "unchanged").unwrap();
            let selection = WatchSelection::Scoped(FileWatchScope {
                files: if recursive {
                    vec![unaffected.clone()]
                } else {
                    vec![watched.clone(), unaffected.clone()]
                },
                recursive_dirs: if recursive {
                    vec![dropins.clone()]
                } else {
                    Vec::new()
                },
            });
            let mut watcher = RecordingWatcher::default();
            let mut registrations = Vec::new();
            let mut seen = HashSet::new();
            assert!(selection.seed(&root, &mut seen, &|| false));
            assert!(sync_registrations(
                &mut watcher,
                &selection,
                &root,
                &mut registrations,
                &[],
                &|| false,
            )
            .unwrap());

            // Keep every selected filename while replacing the ancestor above
            // either an exact file's parent or a recursive policy root. Only
            // the ancestor event is delivered; no child event can rescue it.
            let replacement = temp.path().join("replacement");
            let relative = watched.strip_prefix(&parent).unwrap();
            let replacement_file = replacement.join(relative);
            std::fs::create_dir_all(replacement_file.parent().unwrap()).unwrap();
            std::fs::write(replacement_file, "new").unwrap();
            for index in 0..64 {
                let transcript = replacement.join("transcripts").join(index.to_string());
                std::fs::create_dir_all(&transcript).unwrap();
                std::fs::write(transcript.join("session.jsonl"), "unselected").unwrap();
            }
            std::fs::rename(&parent, temp.path().join("old-parent")).unwrap();
            std::fs::rename(replacement, &parent).unwrap();
            let structural = selection.structural_paths(
                &[DebouncedEvent::new(parent.clone(), DebouncedEventKind::Any)],
                &seen,
            );
            assert_eq!(structural, vec![parent.clone()]);
            assert!(sync_registrations(
                &mut watcher,
                &selection,
                &root,
                &mut registrations,
                &structural,
                &|| false,
            )
            .unwrap());
            let rearmed = if recursive { &dropins } else { &parent };
            assert!(watcher.unwatches.contains(rearmed));
            assert!(registrations.iter().any(|(path, _)| path == rearmed));

            let scan_checks = Cell::new(0);
            let changes = selection
                .reconcile(&root, &mut seen, &structural, &|| {
                    scan_checks.set(scan_checks.get() + 1);
                    false
                })
                .unwrap();
            assert_eq!(changes.len(), 1, "only the replaced selected file changes");
            assert_eq!(changes[0].path, watched);
            assert_eq!(changes[0].kind, FileEventKind::Modified);
            assert_eq!(seen, HashSet::from([watched, unaffected]));
            assert!(
                scan_checks.get() < 16,
                "reconciliation must not walk the ancestor's unrelated transcripts"
            );
        }
    }

    #[test]
    fn cancelled_registration_does_not_arm_any_target() {
        let dir = tempfile::tempdir().unwrap();
        let mut watcher = RecordingWatcher::default();
        let mut registrations = Vec::new();
        assert!(!sync_registrations(
            &mut watcher,
            &WatchSelection::Recursive,
            dir.path(),
            &mut registrations,
            &[],
            &|| true,
        )
        .unwrap());
        assert!(watcher.watches.is_empty());
    }

    #[test]
    fn classify_first_sighting_is_created_then_modified() {
        // A physically-present file that is NOT in the seen-set classifies as
        // Created on first sight (and is recorded), then Modified thereafter —
        // the parity fix for a file that appears after the watch starts.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("new.txt");
        std::fs::write(&p, "hi").unwrap();
        let ps = p.to_string_lossy().into_owned();

        let mut seen: HashSet<PathBuf> = HashSet::new();
        assert_eq!(
            classify(&any_event(&ps), &mut seen),
            FileEventKind::Created,
            "unseen existing file → Created (add)"
        );
        assert!(seen.contains(&p), "Created insertion recorded");
        assert_eq!(
            classify(&any_event(&ps), &mut seen),
            FileEventKind::Modified,
            "second event on the now-seen file → Modified (change)"
        );
    }

    #[test]
    fn classify_seen_file_is_modified_and_missing_is_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("known.txt");
        std::fs::write(&p, "hi").unwrap();
        let ps = p.to_string_lossy().into_owned();

        // Pre-seed as an existing file (chokidar's initial scan) → Modified.
        let mut seen: HashSet<PathBuf> = HashSet::new();
        seen.insert(p.clone());
        assert_eq!(
            classify(&any_event(&ps), &mut seen),
            FileEventKind::Modified,
            "pre-seeded existing file → Modified (change), never Created"
        );

        // Now delete it: the classify existence probe → Deleted, and the path
        // is forgotten so a later re-create classifies as Created again.
        std::fs::remove_file(&p).unwrap();
        assert_eq!(
            classify(&any_event(&ps), &mut seen),
            FileEventKind::Deleted,
            "missing path → Deleted (unlink)"
        );
        assert!(!seen.contains(&p), "Deleted removal forgets the path");

        std::fs::write(&p, "again").unwrap();
        assert_eq!(
            classify(&any_event(&ps), &mut seen),
            FileEventKind::Created,
            "re-created after unlink → Created again"
        );
    }

    #[tokio::test]
    async fn nonexistent_watch_root_fails_before_returning_a_stream() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist");
        let result = watch_dir_with_debounce(missing.to_str().unwrap(), 80, 40).await;
        assert!(matches!(result, Err(FsError::Io(_))));
    }

    #[tokio::test]
    async fn blocking_task_exits_after_consumer_drop_on_quiet_dir() {
        // The leak regression: on a directory that never emits a settled event,
        // dropping the stream must still release the blocking watch thread. We
        // observe the thread via the test-only liveness probe rather than any
        // FSEvents delivery, so this is deterministic (no fseventsd timing).
        let dir = tempfile::tempdir().unwrap();
        let baseline = test_probe::LIVE.load(Ordering::SeqCst);

        // Small tick (stability=80ms, poll=40ms) so the cancel is detected fast.
        let stream = watch_dir_with_debounce(dir.path().to_str().unwrap(), 80, 40)
            .await
            .unwrap();

        // A returned stream must already have an armed, live watcher. The
        // initialization handshake occurs after the blocking task starts.
        assert!(
            test_probe::LIVE.load(Ordering::SeqCst) > baseline,
            "watch must not return before the blocking watcher starts"
        );

        // Drop the stream with ZERO events delivered — the quiet-dir case.
        drop(stream);

        // The thread must exit within a bounded number of ticks (tick=80ms);
        // poll the probe back to baseline. Generous ceiling to avoid CI flake.
        let mut released = false;
        for _ in 0..400 {
            if test_probe::LIVE.load(Ordering::SeqCst) <= baseline {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            released,
            "blocking watch thread must be released after the consumer drops \
             the stream, even on a quiet directory (no FD/thread leak)"
        );
    }
}

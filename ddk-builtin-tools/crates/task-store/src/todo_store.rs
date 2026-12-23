//! Product-A V2 todo-task store — file-backed 1:1 port of claude-code
//! `src/utils/tasks.ts`.
//!
//! Each task list lives under `<lingxi_config_home>/tasks/<sanitize(list_id)>/`
//! with one `<id>.json` per task (`id` is a decimal string `"1".."N"`) plus a
//! `.highwatermark` file recording the highest id ever assigned (so deleting /
//! resetting never reuses an id). Tasks carry `lingxi_core::TodoState`
//! (`pending`/`in_progress`/`completed`) — the V2 status enum — which is a
//! SEPARATE space from the Product-B `TASK_STATUSES` in `task.rs`.
//!
//! ## Cross-process serialisation
//!
//! claude-code serialises concurrent swarm agents with an on-disk
//! `proper-lockfile` (`utils/tasks.ts` `LOCK_OPTIONS` retry budget sized for ~10
//! racing processes). Two LingXi OS processes CAN touch one tasks dir (a
//! detached `--bg` worker plus an `--resume` attach, or an env-shared
//! `LINGXI_TASK_LIST_ID`), so a purely in-process lock would allow duplicate
//! ids (`create`) and lost updates (`update`). We therefore match claude-code:
//!
//! * an in-process per-directory `tokio::sync::Mutex` (a global registry keyed
//!   by dir) as a cheap fast-path so same-process contention never burns the
//!   file-lock retry budget, PLUS
//! * a `mkdir`-based cross-process [`crate::proper_lockfile`] lock around the
//!   read-modify-write, with the SAME on-disk artifacts claude-code produces:
//!   - `create` locks the list-level lock target `<dir>/.lock` (pre-created as
//!     an empty file, TS `writeFile(t,"",{flag:"wx"})`) → lock dir `.lock.lock`;
//!   - `update` locks the per-task file `<id>.json` → lock dir `<id>.json.lock`;
//!   - `delete` bumps the high-water mark and unlinks WITHOUT a lock (matching
//!     claude-code `deleteTask`), cascading through locked `update`s;
//!   - `get`/`list` take no lock (parse failures swallowed), like claude-code.
//!
//! We also resolve `getTaskListId()` to the session id directly (the teammate /
//! team-name branches collapse to the session in single-process).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lingxi_core::types::utf16_json::{JsonValueView, Utf16JsonProjection};
use once_cell::sync::Lazy;
use serde::{Deserialize, Deserializer, Serialize};
use tokio::sync::Mutex;

use lingxi_core::TodoState;

/// High-water-mark file name (claude-code `HIGH_WATER_MARK_FILE`).
const HIGH_WATER_MARK_FILE: &str = ".highwatermark";

/// Outcome of one atomic claim attempt — the oracle's discriminated result
/// (2.1.263 `RZn` / `$t`, `utils/tasks.ts`; the same pair was `QOd` / `uTy`
/// in 2.1.223 — minified names are chunk-local). The `reason` wire strings are
/// exposed via [`ClaimResult::reason`] for log parity (`rIp` logs
/// `o.reason`).
#[derive(Debug, Clone, PartialEq)]
pub enum ClaimResult {
    /// `{success:!0, task}` — the claimer now owns the (re-read) task.
    Success {
        /// The task as written (owner = claimer).
        task: TodoTask,
    },
    /// `reason:"task_not_found"` — missing id, unreadable file, or (matching
    /// the oracle's catch-all `catch` arm) any I/O failure mid-claim.
    TaskNotFound,
    /// `reason:"already_claimed"` — a DIFFERENT owner is set (the oracle's
    /// `l.owner&&l.owner!==r` is falsy for an empty-string owner, so an empty
    /// owner counts as unowned; re-claiming your own task succeeds).
    AlreadyClaimed {
        /// The task as read under the lock.
        task: TodoTask,
    },
    /// `reason:"already_resolved"` — `status === "completed"`.
    AlreadyResolved {
        /// The task as read under the lock.
        task: TodoTask,
    },
    /// `reason:"blocked"` — `blockedBy` ∩ {non-completed ids} is non-empty.
    Blocked {
        /// The task as read under the lock.
        task: TodoTask,
        /// The still-open blocker ids (`blockedByTasks`).
        blocked_by_tasks: Vec<String>,
    },
    /// `reason:"agent_busy"` — [`ClaimOptions::check_agent_busy`] only
    /// (`$t`): the claimer already owns other non-completed tasks.
    AgentBusy {
        /// The task as read under the lock.
        task: TodoTask,
        /// The claimer's other open task ids (`busyWithTasks`).
        busy_with_tasks: Vec<String>,
    },
}

impl ClaimResult {
    /// The oracle's `reason` wire string; `None` on success.
    #[must_use]
    pub fn reason(&self) -> Option<&'static str> {
        match self {
            Self::Success { .. } => None,
            Self::TaskNotFound => Some("task_not_found"),
            Self::AlreadyClaimed { .. } => Some("already_claimed"),
            Self::AlreadyResolved { .. } => Some("already_resolved"),
            Self::Blocked { .. } => Some("blocked"),
            Self::AgentBusy { .. } => Some("agent_busy"),
        }
    }
}

/// Options for [`TodoStore::claim_task`] (oracle `RZn`'s `o = {}`).
///
/// `check_agent_busy` mirrors `checkAgentBusy` — still LATENT in 2.1.263: the
/// flag is reachable (`if(o.checkAgentBusy)return $t(e,t,r,i)`) but a grep of
/// the extracted 2.1.263 sources finds exactly ONE occurrence of the
/// identifier — that read — so nothing passes `checkAgentBusy:!0`. Ported
/// faithfully as an option nothing passes yet.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClaimOptions {
    /// Route through the `$t` busy-check variant.
    pub check_agent_busy: bool,
}

/// Why a teammate's tasks are being unassigned (oracle `dCe`'s 4th arg).
///
/// Both live 2.1.263 call sites pass `"shutdown"`; the `"terminated"` branch
/// ("was terminated") has zero callers — ported latent, like
/// [`ClaimOptions::check_agent_busy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeammateEndReason {
    /// `"shutdown"` → "has shut down."
    Shutdown,
    /// `"terminated"` → "was terminated." (latent in 2.1.263).
    Terminated,
}

/// One unassigned task in [`UnassignOutcome`] (oracle `{id, subject}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnassignedTask {
    /// Decimal task id.
    pub id: String,
    /// Task subject at unassign time.
    pub subject: Utf16JsonProjection,
}

/// Result of [`TodoStore::unassign_tasks_for_teammate`] (oracle `dCe`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnassignOutcome {
    /// The tasks reset to ownerless-pending, in list (id-ascending) order.
    pub unassigned_tasks: Vec<UnassignedTask>,
    /// The byte-exact notification for the lead's inbox.
    pub notification_message: Utf16JsonProjection,
}

/// A retryable departure failure, retaining updates committed before the error.
#[derive(Debug)]
pub struct UnassignError {
    /// Filesystem or decoding failure that prevented finishing the attempt.
    pub source: std::io::Error,
    /// Updates committed before the failure; retain these across retries.
    pub unassigned_tasks: Vec<UnassignedTask>,
}

impl std::fmt::Display for UnassignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.source, f)
    }
}
impl std::error::Error for UnassignError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Format the oracle notification, including progress accumulated across retries.
pub fn format_unassignment_notification(
    name: &str,
    reason: TeammateEndReason,
    tasks: &[UnassignedTask],
) -> Utf16JsonProjection {
    let verb = match reason {
        TeammateEndReason::Terminated => "was terminated",
        TeammateEndReason::Shutdown => "has shut down",
    };
    let mut units = format!("{name} {verb}.").encode_utf16().collect::<Vec<_>>();
    if !tasks.is_empty() {
        units.extend(format!(" {} task(s) were unassigned: ", tasks.len()).encode_utf16());
        for (index, task) in tasks.iter().enumerate() {
            if index > 0 {
                units.extend(", ".encode_utf16());
            }
            units.extend(format!("#{} \"", task.id).encode_utf16());
            if let Some(subject) = task.subject.string_units("") {
                units.extend(subject);
            }
            units.extend("\"".encode_utf16());
        }
        units.extend(". Use TaskList to check availability and TaskUpdate with owner to reassign them to idle teammates.".encode_utf16());
    }
    Utf16JsonProjection::root_string(String::from_utf16_lossy(&units), units)
        .expect("unassignment notice is a valid source string")
}

fn deserialize_source_string<'de, D>(deserializer: D) -> Result<Utf16JsonProjection, D::Error>
where
    D: Deserializer<'de>,
{
    let value = lingxi_core::types::utf16_json::raw_json_serde::deserialize(deserializer)?;
    if value
        .at_pointer("")
        .and_then(JsonValueView::code_units)
        .is_some()
    {
        Ok(value)
    } else {
        Err(serde::de::Error::custom("expected a JSON string"))
    }
}

/// One V2 task as persisted on disk. 1:1 with claude-code `TaskSchema`
/// (`utils/tasks.ts`); wire keys are camelCase (`activeForm`, `blockedBy`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TodoTask {
    /// Decimal task id (`"1".."N"`), assigned by [`TodoStore::create`].
    pub id: String,
    /// Brief, imperative title for the task.
    #[serde(
        deserialize_with = "deserialize_source_string",
        serialize_with = "lingxi_core::types::utf16_json::raw_json_serde::serialize"
    )]
    pub subject: Utf16JsonProjection,
    /// What needs to be done.
    #[serde(
        deserialize_with = "deserialize_source_string",
        serialize_with = "lingxi_core::types::utf16_json::raw_json_serde::serialize"
    )]
    pub description: Utf16JsonProjection,
    /// Present-continuous spinner form (e.g. `"Running tests"`). Optional;
    /// omitted from disk when absent (matches TS `JSON.stringify` of
    /// `undefined`).
    #[serde(
        rename = "activeForm",
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "lingxi_core::types::utf16_json::raw_json_serde::serialize_option",
        deserialize_with = "lingxi_core::types::utf16_json::raw_json_serde::deserialize_option"
    )]
    pub active_form: Option<Utf16JsonProjection>,
    /// Owning agent id, when claimed. Optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Lifecycle state — the V2 enum (`pending`/`in_progress`/`completed`).
    pub status: TodoState,
    /// Task ids this task blocks.
    #[serde(default)]
    pub blocks: Vec<String>,
    /// Task ids that block this task.
    #[serde(rename = "blockedBy", default)]
    pub blocked_by: Vec<String>,
    /// Arbitrary attached metadata, retaining exact source bytes and absence.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "lingxi_core::types::utf16_json::raw_json_serde::serialize_option",
        deserialize_with = "lingxi_core::types::utf16_json::raw_json_serde::deserialize_option"
    )]
    pub metadata: Option<Utf16JsonProjection>,
}

impl TodoTask {
    /// Construct a fresh `pending` task with empty id (filled in by
    /// [`TodoStore::create`]) and no blocks / owner.
    #[must_use]
    pub fn new(
        subject: Utf16JsonProjection,
        description: Utf16JsonProjection,
        active_form: Option<Utf16JsonProjection>,
        metadata: Option<Utf16JsonProjection>,
    ) -> Self {
        Self {
            id: String::new(),
            subject,
            description,
            active_form,
            owner: None,
            status: TodoState::Pending,
            blocks: Vec::new(),
            blocked_by: Vec::new(),
            metadata,
        }
    }
}

// ── path helpers (port of getClaudeConfigHomeDir / getTasksDir / sanitize) ──

/// Port of claude-code `tr()` (`$LINGXI_CONFIG_DIR ?? join(home, ".lingxi")`):
/// `$LINGXI_CONFIG_DIR` when set is honored verbatim (`??`, incl. an empty value
/// → cwd-relative), else `$HOME/.claude` (falling back to `USERPROFILE` and
/// finally a bare `.claude` so the path is always well-formed).
fn lingxi_config_home_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os(branding::CONFIG_DIR_ENV) {
        return PathBuf::from(dir);
    }
    match std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        Some(home) => PathBuf::from(home).join(branding::DOT_DIR),
        None => PathBuf::from(branding::DOT_DIR),
    }
}

/// Port of `sanitizePathComponent()` (`utils/tasks.ts`): replace every char
/// outside `[a-zA-Z0-9_-]` with `-`.
#[must_use]
pub fn sanitize_path_component(input: &str) -> String {
    input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Global registry of per-directory locks. Two stores at the same dir share the
/// same async mutex, serialising mutations in-process (see the module-level
/// single-process divergence note).
static LOCKS: Lazy<std::sync::Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> =
    Lazy::new(|| std::sync::Mutex::new(HashMap::new()));

fn lock_for(dir: &Path) -> Arc<Mutex<()>> {
    let mut map = LOCKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    map.entry(dir.to_path_buf())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

fn task_temp_path(dir: &Path) -> PathBuf {
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    dir.join(format!(
        ".task-write-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ))
}

fn write_task_at(dir: &Path, task: &TodoTask) -> std::io::Result<()> {
    use std::io::Write;
    let bytes = serde_json::to_vec_pretty(task).map_err(std::io::Error::other)?;
    let destination = dir.join(format!("{}.json", sanitize_path_component(&task.id)));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // Do not widen permissions when replacing a private task file.
        match std::fs::metadata(&destination) {
            Ok(meta) => {
                if meta.permissions().readonly() {
                    return Err(std::io::ErrorKind::PermissionDenied.into());
                }
                options.mode(meta.permissions().mode() & 0o666);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    // A crashed process can leave its staging file behind and its PID can recur.
    let (temporary, mut file) = loop {
        let path = task_temp_path(dir);
        match options.open(&path) {
            Ok(file) => break (path, file),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    };
    let result = file
        .write_all(&bytes)
        .and_then(|()| std::fs::rename(&temporary, destination));
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

async fn write_task_async(dir: &Path, task: &TodoTask) -> std::io::Result<()> {
    let dir = dir.to_path_buf();
    let task = task.clone();
    match tokio::task::spawn_blocking(move || write_task_at(&dir, &task)).await {
        Ok(result) => result,
        Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        Err(error) => Err(std::io::Error::other(error.to_string())),
    }
}

/// File-backed task store for a single task list.
pub struct TodoStore {
    dir: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl TodoStore {
    /// Open the store for `list_id` under the resolved claude config home
    /// (`<configHome>/tasks/<sanitize(list_id)>/`).
    #[must_use]
    pub fn for_list(list_id: &str) -> Self {
        Self::for_list_at(lingxi_config_home_dir(), list_id)
    }

    /// Open the store for `list_id` under an explicitly resolved config home.
    ///
    /// Embedded hosts must use this constructor instead of relying on the
    /// process-wide `HOME` / `LINGXI_CONFIG_DIR` environment. On iOS in
    /// particular, `HOME` identifies `/var/mobile`, which is outside the app
    /// container and rejects task creation with `EPERM`; the native host
    /// already owns the correct app-private config-home path.
    #[must_use]
    pub fn for_list_at(config_home: impl AsRef<Path>, list_id: &str) -> Self {
        Self::in_dir(
            config_home
                .as_ref()
                .join("tasks")
                .join(sanitize_path_component(list_id)),
        )
    }

    /// Open a store rooted at an explicit tasks directory (used by tests).
    #[must_use]
    pub fn in_dir(dir: PathBuf) -> Self {
        let lock = lock_for(&dir);
        Self { dir, lock }
    }

    /// The directory backing this store.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn task_path(&self, id: &str) -> PathBuf {
        self.dir
            .join(format!("{}.json", sanitize_path_component(id)))
    }

    fn hwm_path(&self) -> PathBuf {
        self.dir.join(HIGH_WATER_MARK_FILE)
    }

    /// List-level lock target (`<dir>/.lock`). claude-code `createTask` locks
    /// this file for the whole list; the actual lock artifact is the directory
    /// `<dir>/.lock.lock` created by [`crate::proper_lockfile`].
    fn list_lock_target(&self) -> PathBuf {
        self.dir.join(".lock")
    }

    /// Ensure the list-level lock target file exists (claude-code
    /// `writeFile(t,"",{flag:"wx"})` — create empty, tolerate `EEXIST`), so the
    /// mkdir-based lock has a stable sibling to guard.
    async fn ensure_list_lock_target(&self) {
        let path = self.list_lock_target();
        // `create_new` == flag "wx"; an existing file (or a benign race) is fine.
        let _ = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await;
    }

    async fn ensure_dir(&self) -> std::io::Result<()> {
        tokio::fs::create_dir_all(&self.dir).await
    }

    async fn read_high_water_mark(&self) -> i64 {
        tokio::fs::read_to_string(self.hwm_path())
            .await
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(0)
    }

    async fn write_high_water_mark(&self, value: i64) -> std::io::Result<()> {
        tokio::fs::write(self.hwm_path(), value.to_string()).await
    }

    /// Highest id from existing `<id>.json` files (ignores the high-water mark).
    async fn highest_id_from_files(&self) -> i64 {
        let Ok(mut entries) = tokio::fs::read_dir(&self.dir).await else {
            return 0;
        };
        let mut highest = 0_i64;
        loop {
            match entries.next_entry().await {
                Ok(Some(entry)) => {
                    let name = entry.file_name();
                    let name = name.to_string_lossy();
                    if let Some(stem) = name.strip_suffix(".json") {
                        if let Ok(n) = stem.parse::<i64>() {
                            if n > highest {
                                highest = n;
                            }
                        }
                    }
                }
                Ok(None) => break,
                // `ReadDir::flatten` skips a bad entry and keeps going.
                Err(_) => continue,
            }
        }
        highest
    }

    /// Highest id ever assigned (max of existing files and the high-water mark).
    async fn highest_id(&self) -> i64 {
        self.highest_id_from_files()
            .await
            .max(self.read_high_water_mark().await)
    }

    async fn write_task(&self, task: &TodoTask) -> std::io::Result<()> {
        // Pollers read without the writer lock. Publish one complete JSON
        // snapshot so a concurrent claim cannot look like a missing task.
        write_task_async(&self.dir, task).await
    }

    /// Create a new task with a unique decimal id. Port of `createTask`:
    /// lock → `next_id = highest_id() + 1` → write → return id.
    ///
    /// # Errors
    /// Propagates filesystem errors from directory creation or the task write.
    pub async fn create(&self, mut task: TodoTask) -> std::io::Result<String> {
        // Directory creation and the cross-process lock wait do not need the
        // in-process mutex. The id read-modify-write still does: `delete`
        // bumps the high-water mark under that mutex without the list lock,
        // and a failed list-lock acquire is best-effort.
        self.ensure_dir().await?;
        self.ensure_list_lock_target().await;
        let _xlock = crate::proper_lockfile::lock(&self.list_lock_target())
            .await
            .ok();
        let _guard = self.lock.lock().await;
        let id = (self.highest_id().await + 1).to_string();
        task.id.clone_from(&id);
        self.write_task(&task).await?;
        Ok(id)
    }

    /// Read a task by id, or `None` if it is missing / fails to parse (port of
    /// `getTask`: a parse failure is swallowed and surfaces as `null`).
    pub async fn get(&self, id: &str) -> Option<TodoTask> {
        let content = tokio::fs::read_to_string(self.task_path(id)).await.ok()?;
        serde_json::from_str::<TodoTask>(&content).ok()
    }

    /// List every parseable task, sorted by numeric id ascending. Port of
    /// `listTasks` — oracle 2.1.263 `RC` sorts the same way
    /// (`.sort((u,_)=>Number(u.id)-Number(_.id))`,
    /// `src_160357157.js` @17604); an older
    /// comment here claimed claude returns raw readdir order, which was stale.
    pub async fn list(&self) -> Vec<TodoTask> {
        let Ok(mut entries) = tokio::fs::read_dir(&self.dir).await else {
            return Vec::new();
        };
        let mut ids: Vec<String> = Vec::new();
        loop {
            match entries.next_entry().await {
                Ok(Some(entry)) => {
                    let name = entry.file_name();
                    let name = name.to_string_lossy();
                    if let Some(stem) = name.strip_suffix(".json") {
                        ids.push(stem.to_string());
                    }
                }
                Ok(None) => break,
                Err(_) => continue,
            }
        }
        ids.sort_by_key(|id| id.parse::<i64>().unwrap_or(i64::MAX));
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            let content = match tokio::fs::read_to_string(self.task_path(&id)).await {
                Ok(content) => content,
                Err(_) => continue,
            };
            if let Ok(task) = serde_json::from_str::<TodoTask>(&content) {
                out.push(task);
            }
        }
        out
    }

    /// Apply `mutate` to the task under `id` (read → mutate → write), holding
    /// the list lock. Port of `updateTask`: returns the updated task, or `None`
    /// if the task does not exist / cannot be read. `id` is always preserved.
    pub async fn update(&self, id: &str, mutate: impl FnOnce(&mut TodoTask)) -> Option<TodoTask> {
        // Mutex before the per-task lock. `try_unassign` holds this mutex
        // across its file locks; the opposite order deadlocks.
        let _guard = self.lock.lock().await;
        // Cross-process serialisation: claude-code `updateTask` locks the
        // individual task file (`<id>.json` -> `<id>.json.lock`) around its
        // read-merge-write, so a concurrent process cannot lose this update.
        // Best-effort acquire (see `create`).
        let task_path = self.task_path(id);
        let _xlock = crate::proper_lockfile::lock(&task_path).await.ok();
        let content = tokio::fs::read_to_string(&task_path).await.ok()?;
        let mut task = serde_json::from_str::<TodoTask>(&content).ok()?;
        mutate(&mut task);
        task.id = id.to_string();
        self.write_task(&task).await.ok()?;
        Some(task)
    }

    /// Delete a task. Port of `deleteTask`: bump the high-water mark to prevent
    /// id reuse, unlink the file, then cascade-remove this id from every other
    /// task's `blocks` / `blockedBy`. Returns `false` when the file is absent or
    /// an error occurs.
    pub async fn delete(&self, id: &str) -> bool {
        {
            let _guard = self.lock.lock().await;
            if let Ok(n) = id.parse::<i64>() {
                if n > self.read_high_water_mark().await {
                    let _ = self.write_high_water_mark(n).await;
                }
            }
            match tokio::fs::remove_file(self.task_path(id)).await {
                Ok(()) => {}
                Err(_) => return false,
            }
        }
        // Cascade (re-acquires the lock per `update`, so it must run after the
        // guard above is dropped).
        for task in self.list().await {
            let has_block = task.blocks.iter().any(|b| b == id);
            let has_blocked_by = task.blocked_by.iter().any(|b| b == id);
            if has_block || has_blocked_by {
                self.update(&task.id, |t| {
                    t.blocks.retain(|b| b != id);
                    t.blocked_by.retain(|b| b != id);
                })
                .await;
            }
        }
        true
    }

    /// Establish a bidirectional block edge: `from` blocks `to` (so `from.blocks`
    /// gains `to` and `to.blockedBy` gains `from`). Port of `blockTask`. Returns
    /// `false` if either task is missing.
    pub async fn block_task(&self, from: &str, to: &str) -> bool {
        let (Some(from_task), Some(to_task)) = (self.get(from).await, self.get(to).await) else {
            return false;
        };
        if !from_task.blocks.iter().any(|b| b == to) {
            self.update(from, |t| {
                if !t.blocks.iter().any(|b| b == to) {
                    t.blocks.push(to.to_string());
                }
            })
            .await;
        }
        if !to_task.blocked_by.iter().any(|b| b == from) {
            self.update(to, |t| {
                if !t.blocked_by.iter().any(|b| b == from) {
                    t.blocked_by.push(from.to_string());
                }
            })
            .await;
        }
        true
    }

    /// Unlocked read-merge-write of `{owner}` onto the task under `id` (the
    /// oracle's `XOd(e,t,{owner:r})` local branch). Callers hold whichever
    /// lock the variant requires; this helper itself takes NONE — the mkdir
    /// lock in [`crate::proper_lockfile`] is not reentrant, so the `RZn` path
    /// (which already holds `<id>.json`'s lock) must not go through
    /// [`Self::update`].
    async fn xod_merge_owner(&self, id: &str, owner: &str) -> Option<TodoTask> {
        let content = tokio::fs::read_to_string(self.task_path(id)).await.ok()?;
        let mut task = serde_json::from_str::<TodoTask>(&content).ok()?;
        task.owner = Some(owner.to_string());
        task.id = id.to_string();
        self.write_task(&task).await.ok()?;
        Some(task)
    }

    /// The still-open blocker ids of `task` given the full list — the shared
    /// core of both claim variants (`blockedBy ∩ {non-completed ids}`).
    fn open_blockers(task: &TodoTask, all: &[TodoTask]) -> Vec<String> {
        let open: std::collections::HashSet<&str> = all
            .iter()
            .filter(|t| t.status != TodoState::Completed)
            .map(|t| t.id.as_str())
            .collect();
        task.blocked_by
            .iter()
            .filter(|b| open.contains(b.as_str()))
            .cloned()
            .collect()
    }

    /// Atomically claim the task under `task_id` for `owner`. 1:1 port of the
    /// oracle's `RZn` (and, with [`ClaimOptions::check_agent_busy`], its `$t`
    /// variant) from `utils/tasks.ts` (2.1.263 `src_160357157.js` @18248 /
    /// @19948):
    ///
    /// * `RZn`: unlocked existence pre-check (`EK`) → lock `<id>.json` →
    ///   re-read →
    ///   `already_claimed` (owner set ≠ claimer; empty owner is unowned, JS
    ///   falsy) / `already_resolved` (completed) / `blocked` (open blockers)
    ///   → single `{owner}` merge-write → success.
    /// * `$t`: the same checks under the LIST-level `.lock` instead, plus
    ///   `agent_busy` when the claimer owns other non-completed tasks; the
    ///   success write goes through a per-task file lock (oracle `WXe`).
    ///
    /// Any mid-claim I/O failure maps to [`ClaimResult::TaskNotFound`],
    /// mirroring the oracle's catch-all `catch` arm. (The oracle's `[Tasks]`
    /// console logs are not reproduced — this module, like the rest of the
    /// store, does not log; `rIp`'s `[inProcessRunner]` logs live with the
    /// runner.)
    pub async fn claim_task(&self, task_id: &str, owner: &str, opts: ClaimOptions) -> ClaimResult {
        // Oracle order: the unlocked existence pre-check runs BEFORE the
        // checkAgentBusy dispatch.
        if self.get(task_id).await.is_none() {
            return ClaimResult::TaskNotFound;
        }
        if opts.check_agent_busy {
            return self.claim_task_with_busy_check(task_id, owner).await;
        }

        // Mutex before the per-task lock (same order as `update` / unassign).
        let _guard = self.lock.lock().await;
        // Lock the individual task file (oracle `my(ASr(e,t), u4t)`).
        // Best-effort acquire, matching `create`/`update`.
        let task_path = self.task_path(task_id);
        let _xlock = crate::proper_lockfile::lock(&task_path).await.ok();

        // Re-read under the lock.
        let Some(task) = self.get(task_id).await else {
            return ClaimResult::TaskNotFound;
        };
        // JS `l.owner && l.owner !== r`: empty string is falsy ⇒ unowned.
        if let Some(existing) = task.owner.as_deref() {
            if !existing.is_empty() && existing != owner {
                return ClaimResult::AlreadyClaimed { task };
            }
        }
        if task.status == TodoState::Completed {
            return ClaimResult::AlreadyResolved { task };
        }
        if !task.blocked_by.is_empty() {
            let all = self.list().await;
            let blocked_by_tasks = Self::open_blockers(&task, &all);
            if !blocked_by_tasks.is_empty() {
                return ClaimResult::Blocked {
                    task,
                    blocked_by_tasks,
                };
            }
        }
        match self.xod_merge_owner(task_id, owner).await {
            Some(task) => ClaimResult::Success { task },
            None => ClaimResult::TaskNotFound,
        }
    }

    /// The `$t` arm of [`Self::claim_task`] — see there. LATENT: nothing in
    /// 2.1.263 passes `checkAgentBusy: true`.
    async fn claim_task_with_busy_check(&self, task_id: &str, owner: &str) -> ClaimResult {
        // Same list-lock-then-mutex order as `create`. Holding the mutex while
        // waiting for the list lock deadlocks with `create`.
        self.ensure_list_lock_target().await;
        let _xlock = crate::proper_lockfile::lock(&self.list_lock_target())
            .await
            .ok();
        let _guard = self.lock.lock().await;

        // `$t` works from the full list snapshot (`RC`), not a point read.
        let all = self.list().await;
        let Some(task) = all.iter().find(|t| t.id == task_id).cloned() else {
            return ClaimResult::TaskNotFound;
        };
        if let Some(existing) = task.owner.as_deref() {
            if !existing.is_empty() && existing != owner {
                return ClaimResult::AlreadyClaimed { task };
            }
        }
        if task.status == TodoState::Completed {
            return ClaimResult::AlreadyResolved { task };
        }
        let blocked_by_tasks = Self::open_blockers(&task, &all);
        if !blocked_by_tasks.is_empty() {
            return ClaimResult::Blocked {
                task,
                blocked_by_tasks,
            };
        }
        let busy_with_tasks: Vec<String> = all
            .iter()
            .filter(|t| {
                t.status != TodoState::Completed
                    && t.owner.as_deref() == Some(owner)
                    && t.id != task_id
            })
            .map(|t| t.id.clone())
            .collect();
        if !busy_with_tasks.is_empty() {
            return ClaimResult::AgentBusy {
                task,
                busy_with_tasks,
            };
        }
        // Oracle success path is `WXe` — a per-task-file-locked merge-write
        // (a DIFFERENT lock target than the held list-level `.lock`, so no
        // reentrancy hazard).
        let task_path = self.task_path(task_id);
        let _tlock = crate::proper_lockfile::lock(&task_path).await.ok();
        match self.xod_merge_owner(task_id, owner).await {
            Some(task) => ClaimResult::Success { task },
            None => ClaimResult::TaskNotFound,
        }
    }

    /// Strict departure cleanup. Every task is re-read under its file lock;
    /// a failed attempt reports only updates already committed to disk.
    ///
    /// # Errors
    /// Returns list, lock, read, decoding, or write errors with committed progress.
    pub async fn try_unassign_tasks_for_teammate(
        &self,
        agent_id: &str,
        name: &str,
        reason: TeammateEndReason,
    ) -> Result<UnassignOutcome, UnassignError> {
        let dir = self.dir.clone();
        self.try_unassign_with_writer(agent_id, name, reason, move |task| {
            let dir = dir.clone();
            let task = task.clone();
            async move { write_task_async(&dir, &task).await }
        })
        .await
    }

    // Atomic replacement leaves the original owner intact on failed writes so
    // a later Stop can retry, rather than finding a truncated task file.
    // Tests call this directly; production goes through [`write_task_async`].
    #[cfg(test)]
    fn write_departure_task(&self, task: &TodoTask) -> std::io::Result<()> {
        write_task_at(&self.dir, task)
    }

    async fn try_unassign_with_writer<W, F>(
        &self,
        agent_id: &str,
        name: &str,
        reason: TeammateEndReason,
        mut write: W,
    ) -> Result<UnassignOutcome, UnassignError>
    where
        W: FnMut(&TodoTask) -> F,
        F: std::future::Future<Output = std::io::Result<()>>,
    {
        // Held across the per-file locks. Acquiring those locks first would
        // invert order with `update` / `claim` and deadlock.
        let _guard = self.lock.lock().await;
        let mut progress = Vec::new();
        let result: std::io::Result<()> = async {
            let mut entries = match tokio::fs::read_dir(&self.dir).await {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error),
            };
            let mut ids = Vec::new();
            loop {
                match entries.next_entry().await {
                    Ok(Some(entry)) => {
                        if let Some(id) = entry.file_name().to_string_lossy().strip_suffix(".json")
                        {
                            ids.push(id.to_owned());
                        }
                    }
                    Ok(None) => break,
                    Err(error) => return Err(error),
                }
            }
            ids.sort_by_key(|id| id.parse::<i64>().unwrap_or(i64::MAX));
            for id in ids {
                let path = self.task_path(&id);
                let _file_lock = crate::proper_lockfile::lock(&path).await?;
                let bytes = match tokio::fs::read(&path).await {
                    Ok(bytes) => bytes,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error),
                };
                let mut task: TodoTask = serde_json::from_slice(&bytes)
                    .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
                if task.status == TodoState::Completed
                    || !(task.owner.as_deref() == Some(agent_id)
                        || task.owner.as_deref() == Some(name))
                {
                    continue;
                }
                task.id = id;
                task.owner = None;
                task.status = TodoState::Pending;
                write(&task).await?;
                progress.push(UnassignedTask {
                    id: task.id,
                    subject: task.subject,
                });
            }
            Ok(())
        }
        .await;
        match result {
            Ok(()) => Ok(UnassignOutcome {
                notification_message: format_unassignment_notification(name, reason, &progress),
                unassigned_tasks: progress,
            }),
            Err(source) => Err(UnassignError {
                source,
                unassigned_tasks: progress,
            }),
        }
    }

    /// Unassign every non-completed task owned by a departing teammate and
    /// build the lead's notification. 1:1 port of the oracle's `dCe`
    /// (`utils/tasks.ts`, 2.1.263 `src_160357157.js` @20832):
    ///
    /// * matches `owner === agent_id || owner === name`;
    /// * resets each match to ownerless `pending` (oracle
    ///   `WXe(e, id, {owner: void 0, status: "pending"})`);
    /// * notification: `` `${name} has shut down.` `` (or `"was terminated"`
    ///   for [`TeammateEndReason::Terminated`] — latent in 2.1.263), and when
    ///   any task was unassigned appends `` ` ${n} task(s) were unassigned:
    ///   #id "subj", …. Use TaskList to check availability and TaskUpdate
    ///   with owner to reassign them to idle teammates.` ``
    pub async fn unassign_tasks_for_teammate(
        &self,
        agent_id: &str,
        name: &str,
        reason: TeammateEndReason,
    ) -> UnassignOutcome {
        let matches: Vec<TodoTask> = self
            .list()
            .await
            .into_iter()
            .filter(|t| {
                t.status != TodoState::Completed
                    && (t.owner.as_deref() == Some(agent_id) || t.owner.as_deref() == Some(name))
            })
            .collect();
        for t in &matches {
            // Oracle `WXe` merge `{owner: void 0, status: "pending"}` —
            // [`Self::update`] carries the same per-task file lock.
            self.update(&t.id, |task| {
                task.owner = None;
                task.status = TodoState::Pending;
            })
            .await;
        }

        let unassigned_tasks = matches
            .into_iter()
            .map(|task| UnassignedTask {
                id: task.id,
                subject: task.subject,
            })
            .collect::<Vec<_>>();
        UnassignOutcome {
            notification_message: format_unassignment_notification(name, reason, &unassigned_tasks),
            unassigned_tasks,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source_text(value: &str) -> Utf16JsonProjection {
        Utf16JsonProjection::root_string(value.to_owned(), value.encode_utf16().collect())
            .expect("test text is a valid source string")
    }

    fn task(subject: &str, description: &str) -> TodoTask {
        TodoTask::new(source_text(subject), source_text(description), None, None)
    }

    fn exact_string(units: &[u16]) -> Utf16JsonProjection {
        Utf16JsonProjection::root_string(String::from_utf16_lossy(units), units.to_vec())
            .expect("test text is a valid UJP string")
    }

    fn temp_store() -> (TodoStore, std::path::PathBuf) {
        // A process-wide counter guarantees per-call uniqueness: the wall-clock
        // nanos alone collide when several test threads call this concurrently
        // on a coarse-resolution clock.
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let mut dir = std::env::temp_dir();
        let unique = format!(
            "lingxi-todo-store-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        );
        dir.push(unique);
        (TodoStore::in_dir(dir.clone()), dir)
    }

    #[test]
    fn sanitize_replaces_unsafe_chars() {
        // ":" "/" "." "." "/" each map to "-" (5 chars between abc and x).
        assert_eq!(sanitize_path_component("sess:abc/../x"), "sess-abc----x");
        assert_eq!(sanitize_path_component("ok_-09AZ"), "ok_-09AZ");
        assert_eq!(sanitize_path_component("space here"), "space-here");
    }

    #[tokio::test]
    async fn create_assigns_incrementing_decimal_ids() {
        let (store, dir) = temp_store();
        let a = store
            .create(TodoTask::new(
                source_text("first"),
                source_text("do first"),
                None,
                None,
            ))
            .await
            .unwrap();
        let b = store
            .create(TodoTask::new(
                source_text("second"),
                source_text("do second"),
                None,
                None,
            ))
            .await
            .unwrap();
        assert_eq!(a, "1");
        assert_eq!(b, "2");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn get_round_trips_all_fields() {
        let (store, dir) = temp_store();
        let meta = Utf16JsonProjection::parse(r#"{"k":"v"}"#).unwrap();
        let id = store
            .create(TodoTask::new(
                source_text("subj"),
                source_text("desc"),
                Some(source_text("Doing subj")),
                Some(meta.clone()),
            ))
            .await
            .unwrap();
        let got = store.get(&id).await.unwrap();
        assert_eq!(got.id, "1");
        assert_eq!(got.subject.string_at(""), Some("subj"));
        assert_eq!(got.description.string_at(""), Some("desc"));
        assert_eq!(
            got.active_form
                .as_ref()
                .and_then(|value| value.string_at("")),
            Some("Doing subj")
        );
        assert_eq!(got.status, TodoState::Pending);
        assert_eq!(
            got.metadata.as_ref().unwrap().to_json_string().unwrap(),
            meta.to_json_string().unwrap()
        );
        assert!(got.blocks.is_empty());
        assert!(got.blocked_by.is_empty());
        assert!(store.get("999").await.is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn cold_restart_keeps_exact_strings_and_arbitrary_metadata() {
        let (store, dir) = temp_store();
        let subject_units = vec![u16::from(b'A'), 0xD800, u16::from(b'B')];
        let description_units = vec![0xDFFF, u16::from(b'!')];
        let active_units = vec![u16::from(b'R'), 0xD801];
        let metadata =
            Utf16JsonProjection::parse(r#"{"label":"\ud800","nested":{"v":"\udfff"}}"#).unwrap();
        let id = store
            .create(TodoTask::new(
                exact_string(&subject_units),
                exact_string(&description_units),
                Some(exact_string(&active_units)),
                Some(metadata.clone()),
            ))
            .await
            .unwrap();

        let reopened = TodoStore::in_dir(dir.clone());
        let task = reopened.get(&id).await.expect("persisted task");
        assert_eq!(task.subject.string_units(""), Some(subject_units));
        assert_eq!(task.description.string_units(""), Some(description_units));
        assert_eq!(
            task.active_form
                .as_ref()
                .and_then(|value| value.string_units("")),
            Some(active_units)
        );
        assert_eq!(
            task.metadata.as_ref().unwrap().to_json_string().unwrap(),
            metadata.to_json_string().unwrap()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn optional_fields_keep_absence_distinct_from_explicit_null() {
        let absent: TodoTask = serde_json::from_str(
            r#"{"id":"1","subject":"s","description":"d","status":"pending"}"#,
        )
        .unwrap();
        let explicit_null: TodoTask = serde_json::from_str(
            r#"{"id":"1","subject":"s","description":"d","status":"pending","activeForm":null,"metadata":null}"#,
        )
        .unwrap();
        assert!(absent.active_form.is_none());
        assert!(absent.metadata.is_none());
        assert!(explicit_null
            .active_form
            .as_ref()
            .unwrap()
            .at_pointer("")
            .unwrap()
            .is_null());
        assert!(explicit_null
            .metadata
            .as_ref()
            .unwrap()
            .at_pointer("")
            .unwrap()
            .is_null());
        let absent_wire = serde_json::to_string(&absent).unwrap();
        let null_wire = serde_json::to_string(&explicit_null).unwrap();
        assert!(!absent_wire.contains("activeForm"));
        assert!(!absent_wire.contains("metadata"));
        assert!(null_wire.contains(r#""activeForm":null"#));
        assert!(null_wire.contains(r#""metadata":null"#));
    }

    #[tokio::test]
    async fn list_returns_all_in_id_order() {
        let (store, dir) = temp_store();
        for i in 0..3 {
            store.create(task(&format!("s{i}"), "d")).await.unwrap();
        }
        let all = store.list().await;
        let ids: Vec<&str> = all.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, ["1", "2", "3"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn update_mutates_and_preserves_id() {
        let (store, dir) = temp_store();
        let id = store.create(task("s", "d")).await.unwrap();
        let updated = store
            .update(&id, |t| {
                t.status = TodoState::InProgress;
                t.subject = source_text("renamed");
            })
            .await
            .unwrap();
        assert_eq!(updated.id, "1");
        assert_eq!(updated.status, TodoState::InProgress);
        assert_eq!(updated.subject.string_at(""), Some("renamed"));
        assert!(store.update("999", |_| {}).await.is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn delete_removes_file_cascades_refs_and_bumps_hwm() {
        let (store, dir) = temp_store();
        let a = store.create(task("a", "d")).await.unwrap();
        let b = store.create(task("b", "d")).await.unwrap();
        // a blocks b.
        assert!(store.block_task(&a, &b).await);
        assert_eq!(store.get(&a).await.unwrap().blocks, vec![b.clone()]);
        assert_eq!(store.get(&b).await.unwrap().blocked_by, vec![a.clone()]);

        // Delete a: file gone, b's blockedBy cleared, hwm bumped so ids don't reuse.
        assert!(store.delete(&a).await);
        assert!(store.get(&a).await.is_none());
        assert!(store.get(&b).await.unwrap().blocked_by.is_empty());

        // Next create skips the deleted id (hwm = max existing id at delete time).
        let c = store.create(task("c", "d")).await.unwrap();
        assert_eq!(c, "3");
        assert!(!store.delete("999").await);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn mutations_leave_no_stale_lock_directories() {
        let (store, dir) = temp_store();
        let id = store.create(task("s", "d")).await.unwrap();
        // create() locks the list-level target: the empty `.lock` file persists
        // (claude-code leaves it too) but the lock *directory* is released.
        assert!(
            dir.join(".lock").is_file(),
            "list lock target `.lock` should be a persisted empty file"
        );
        assert!(
            !dir.join(".lock.lock").exists(),
            "list lock dir `.lock.lock` must be released after create()"
        );

        store
            .update(&id, |t| t.status = TodoState::InProgress)
            .await
            .unwrap();
        assert!(
            !dir.join(format!("{id}.json.lock")).exists(),
            "per-task lock dir `<id>.json.lock` must be released after update()"
        );

        // The lock artifacts never masquerade as tasks.
        let all = store.list().await;
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].id, id);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn block_task_is_bidirectional_and_idempotent() {
        let (store, dir) = temp_store();
        let a = store.create(task("a", "d")).await.unwrap();
        let b = store.create(task("b", "d")).await.unwrap();
        assert!(store.block_task(&a, &b).await);
        // Repeat: no duplicate edges.
        assert!(store.block_task(&a, &b).await);
        assert_eq!(store.get(&a).await.unwrap().blocks, vec![b.clone()]);
        assert_eq!(store.get(&b).await.unwrap().blocked_by, vec![a.clone()]);
        assert!(!store.block_task(&a, "999").await);
        let _ = std::fs::remove_dir_all(dir);
    }

    // ── claim cluster (oracle 2.1.263 RZn / $t / dCe) ───────────────────────

    async fn seed(
        store: &TodoStore,
        subject: &str,
        status: TodoState,
        owner: Option<&str>,
    ) -> String {
        let mut t = task(subject, "desc");
        t.status = status;
        t.owner = owner.map(str::to_string);
        store.create(t).await.unwrap()
    }

    #[tokio::test]
    async fn strict_departure_reports_list_and_read_errors() {
        let (store, dir) = temp_store();
        std::fs::write(&dir, "not a directory").unwrap();
        assert!(store
            .try_unassign_tasks_for_teammate("id", "nova", TeammateEndReason::Shutdown)
            .await
            .is_err());
        std::fs::remove_file(&dir).unwrap();
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("1.json"), "broken JSON").unwrap();
        let error = store
            .try_unassign_tasks_for_teammate("id", "nova", TeammateEndReason::Shutdown)
            .await
            .unwrap_err();
        assert_eq!(error.source.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.unassigned_tasks.is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn strict_departure_lock_failure_does_not_mutate_task() {
        let (store, dir) = temp_store();
        let id = seed(&store, "locked", TodoState::InProgress, Some("nova")).await;
        let before = std::fs::read(store.task_path(&id)).unwrap();
        std::fs::write(dir.join(format!("{id}.json.lock")), "cannot acquire").unwrap();
        let error = store
            .try_unassign_tasks_for_teammate("id", "nova", TeammateEndReason::Shutdown)
            .await
            .unwrap_err();
        assert!(error.unassigned_tasks.is_empty());
        assert_eq!(std::fs::read(store.task_path(&id)).unwrap(), before);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn strict_departure_preserves_partial_progress_for_write_retry() {
        let (store, dir) = temp_store();
        let first = seed(&store, "first", TodoState::InProgress, Some("nova")).await;
        let second = seed(&store, "second", TodoState::InProgress, Some("nova")).await;
        let before = std::fs::read(store.task_path(&second)).unwrap();
        let error = store
            .try_unassign_with_writer("id", "nova", TeammateEndReason::Shutdown, |task| {
                let result = if task.id == second {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "injected write failure",
                    ))
                } else {
                    store.write_departure_task(task)
                };
                async move { result }
            })
            .await
            .unwrap_err();
        assert_eq!(
            error.unassigned_tasks,
            [UnassignedTask {
                id: first,
                subject: source_text("first")
            }]
        );
        assert_eq!(std::fs::read(store.task_path(&second)).unwrap(), before);
        let retry = store
            .try_unassign_tasks_for_teammate("id", "nova", TeammateEndReason::Shutdown)
            .await
            .unwrap();
        assert_eq!(
            retry.unassigned_tasks,
            [UnassignedTask {
                id: second,
                subject: source_text("second")
            }]
        );
        let mut all = error.unassigned_tasks;
        all.extend(retry.unassigned_tasks);
        assert_eq!(
            format_unassignment_notification("nova", TeammateEndReason::Shutdown, &all)
                .string_at(""),
            Some("nova has shut down. 2 task(s) were unassigned: #1 \"first\", #2 \"second\". Use TaskList to check availability and TaskUpdate with owner to reassign them to idle teammates.")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn strict_departure_rechecks_owner_and_completion_after_file_lock() {
        use std::future::Future;
        use std::task::Poll;
        for completed in [false, true] {
            let (store, dir) = temp_store();
            let id = seed(&store, "racing", TodoState::InProgress, Some("nova")).await;
            let held = crate::proper_lockfile::lock(&store.task_path(&id))
                .await
                .unwrap();
            let departure =
                store.try_unassign_tasks_for_teammate("id", "nova", TeammateEndReason::Shutdown);
            tokio::pin!(departure);
            std::future::poll_fn(|cx| {
                assert!(departure.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            let mut changed = store.get(&id).await.unwrap();
            if completed {
                changed.status = TodoState::Completed;
            } else {
                changed.owner = Some("other".into());
            }
            store.write_task(&changed).await.unwrap(); // another process holding the file lock
            drop(held);
            assert!(departure.await.unwrap().unassigned_tasks.is_empty());
            assert_eq!(store.get(&id).await.unwrap(), changed);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[tokio::test]
    async fn strict_departure_atomic_write_failure_removes_temporary_file() {
        let (store, dir) = temp_store();
        std::fs::create_dir(&dir).unwrap();
        let mut task = task("failure", "desc");
        task.id = "1".into();
        let destination = store.task_path(&task.id);
        std::fs::create_dir(&destination).unwrap();
        // Renaming a staged regular file over a directory fails independently
        // of user privileges or path-component sanitization.
        assert!(store.write_departure_task(&task).is_err());
        let entries = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        assert_eq!(entries.as_slice(), std::slice::from_ref(&destination));
        assert!(destination.is_dir());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn reader_open_before_claim_keeps_a_complete_task_snapshot() {
        let (store, dir) = temp_store();
        let id = seed(&store, "open", TodoState::Pending, None).await;
        let before = store.get(&id).await.unwrap();
        // Pause a reader between open and read so the claim races it deterministically.
        let reader = std::fs::File::open(store.task_path(&id)).unwrap();
        let claim = store
            .claim_task(&id, "buddy", ClaimOptions::default())
            .await;
        assert!(matches!(claim, ClaimResult::Success { .. }));
        assert_eq!(
            serde_json::from_reader::<_, TodoTask>(reader).unwrap(),
            before
        );
        assert_eq!(
            store.get(&id).await.unwrap().owner.as_deref(),
            Some("buddy")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn atomic_update_respects_private_and_read_only_tasks() {
        use std::os::unix::fs::PermissionsExt;
        let (store, dir) = temp_store();
        let id = seed(&store, "private", TodoState::Pending, None).await;
        let path = store.task_path(&id);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut task = store.get(&id).await.unwrap();
        task.owner = Some("buddy".into());
        store.write_task(&task).await.unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        task.owner = None;
        assert_eq!(
            store.write_task(&task).await.unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            store.get(&id).await.unwrap().owner.as_deref(),
            Some("buddy")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn claim_success_sets_owner_and_only_owner() {
        let (store, dir) = temp_store();
        let id = seed(&store, "open", TodoState::Pending, None).await;
        let res = store
            .claim_task(&id, "worker-a", ClaimOptions::default())
            .await;
        let ClaimResult::Success { task } = &res else {
            panic!("expected Success, got {res:?}");
        };
        assert_eq!(task.owner.as_deref(), Some("worker-a"));
        // The claim writes ONLY {owner} — status stays pending (rIp sets
        // in_progress in a separate follow-up write).
        assert_eq!(task.status, TodoState::Pending);
        // Persisted on disk, not just in the returned struct.
        assert_eq!(
            store.get(&id).await.unwrap().owner.as_deref(),
            Some("worker-a")
        );
        assert_eq!(res.reason(), None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn reclaiming_your_own_task_succeeds() {
        let (store, dir) = temp_store();
        let id = seed(&store, "mine", TodoState::Pending, Some("worker-a")).await;
        let res = store
            .claim_task(&id, "worker-a", ClaimOptions::default())
            .await;
        assert!(matches!(res, ClaimResult::Success { .. }), "{res:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn empty_string_owner_counts_as_unowned() {
        // JS `l.owner && l.owner !== r` — "" is falsy.
        let (store, dir) = temp_store();
        let id = seed(&store, "empty-owner", TodoState::Pending, Some("")).await;
        let res = store
            .claim_task(&id, "worker-a", ClaimOptions::default())
            .await;
        assert!(matches!(res, ClaimResult::Success { .. }), "{res:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn claim_of_foreign_task_is_already_claimed() {
        let (store, dir) = temp_store();
        let id = seed(&store, "theirs", TodoState::Pending, Some("worker-b")).await;
        let res = store
            .claim_task(&id, "worker-a", ClaimOptions::default())
            .await;
        let ClaimResult::AlreadyClaimed { task } = &res else {
            panic!("expected AlreadyClaimed, got {res:?}");
        };
        assert_eq!(task.owner.as_deref(), Some("worker-b"));
        assert_eq!(res.reason(), Some("already_claimed"));
        // Owner unchanged on disk.
        assert_eq!(
            store.get(&id).await.unwrap().owner.as_deref(),
            Some("worker-b")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn claim_of_completed_task_is_already_resolved() {
        let (store, dir) = temp_store();
        let id = seed(&store, "done", TodoState::Completed, None).await;
        let res = store
            .claim_task(&id, "worker-a", ClaimOptions::default())
            .await;
        assert!(
            matches!(res, ClaimResult::AlreadyResolved { .. }),
            "{res:?}"
        );
        assert_eq!(res.reason(), Some("already_resolved"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn claim_of_missing_task_is_task_not_found() {
        let (store, dir) = temp_store();
        let res = store
            .claim_task("41", "worker-a", ClaimOptions::default())
            .await;
        assert_eq!(res, ClaimResult::TaskNotFound);
        assert_eq!(res.reason(), Some("task_not_found"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn claim_blocked_by_open_blocker_lists_only_open_ones() {
        let (store, dir) = temp_store();
        let done_blocker = seed(&store, "done blocker", TodoState::Completed, None).await;
        let open_blocker = seed(&store, "open blocker", TodoState::Pending, None).await;
        let id = seed(&store, "target", TodoState::Pending, None).await;
        store.block_task(&done_blocker, &id).await;
        store.block_task(&open_blocker, &id).await;
        let res = store
            .claim_task(&id, "worker-a", ClaimOptions::default())
            .await;
        let ClaimResult::Blocked {
            blocked_by_tasks, ..
        } = &res
        else {
            panic!("expected Blocked, got {res:?}");
        };
        // Only the NON-completed blocker blocks (oracle filters via the
        // incomplete-id set).
        assert_eq!(blocked_by_tasks, &vec![open_blocker.clone()]);
        assert_eq!(res.reason(), Some("blocked"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn claim_succeeds_once_all_blockers_complete() {
        let (store, dir) = temp_store();
        let blocker = seed(&store, "blocker", TodoState::Pending, None).await;
        let id = seed(&store, "target", TodoState::Pending, None).await;
        store.block_task(&blocker, &id).await;
        store
            .update(&blocker, |t| t.status = TodoState::Completed)
            .await;
        let res = store
            .claim_task(&id, "worker-a", ClaimOptions::default())
            .await;
        assert!(matches!(res, ClaimResult::Success { .. }), "{res:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn busy_check_rejects_owner_with_other_open_tasks() {
        let (store, dir) = temp_store();
        let other = seed(
            &store,
            "other open",
            TodoState::InProgress,
            Some("worker-a"),
        )
        .await;
        let done = seed(&store, "other done", TodoState::Completed, Some("worker-a")).await;
        let id = seed(&store, "target", TodoState::Pending, None).await;
        let res = store
            .claim_task(
                &id,
                "worker-a",
                ClaimOptions {
                    check_agent_busy: true,
                },
            )
            .await;
        let ClaimResult::AgentBusy {
            busy_with_tasks, ..
        } = &res
        else {
            panic!("expected AgentBusy, got {res:?}");
        };
        // The completed task and the target itself are excluded.
        assert_eq!(busy_with_tasks, &vec![other.clone()]);
        assert!(!busy_with_tasks.contains(&done));
        assert_eq!(res.reason(), Some("agent_busy"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn busy_check_free_owner_claims_successfully() {
        let (store, dir) = temp_store();
        seed(
            &store,
            "someone elses",
            TodoState::InProgress,
            Some("worker-b"),
        )
        .await;
        let id = seed(&store, "target", TodoState::Pending, None).await;
        let res = store
            .claim_task(
                &id,
                "worker-a",
                ClaimOptions {
                    check_agent_busy: true,
                },
            )
            .await;
        let ClaimResult::Success { task } = res else {
            panic!("expected Success");
        };
        assert_eq!(task.owner.as_deref(), Some("worker-a"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn claim_leaves_no_stale_lock_directories() {
        let (store, dir) = temp_store();
        let id = seed(&store, "open", TodoState::Pending, None).await;
        let _ = store
            .claim_task(&id, "worker-a", ClaimOptions::default())
            .await;
        let _ = store
            .claim_task(
                &id,
                "worker-a",
                ClaimOptions {
                    check_agent_busy: true,
                },
            )
            .await;
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(
                !name.ends_with(".lock.lock") && !name.ends_with(".json.lock"),
                "stale lock artifact left behind: {name}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn unassign_matches_agent_id_or_name_and_resets_to_pending() {
        let (store, dir) = temp_store();
        let by_id = seed(
            &store,
            "Fix parser",
            TodoState::InProgress,
            Some("agent-uuid-1"),
        )
        .await;
        let by_name = seed(&store, "Write docs", TodoState::Pending, Some("nova")).await;
        let done = seed(&store, "Shipped", TodoState::Completed, Some("nova")).await;
        let foreign = seed(&store, "Other", TodoState::Pending, Some("someone-else")).await;

        let outcome = store
            .unassign_tasks_for_teammate("agent-uuid-1", "nova", TeammateEndReason::Shutdown)
            .await;

        // Matched by agent id OR display name; completed + foreign untouched.
        assert_eq!(
            outcome
                .unassigned_tasks
                .iter()
                .map(|t| t.id.as_str())
                .collect::<Vec<_>>(),
            vec![by_id.as_str(), by_name.as_str()]
        );
        for id in [&by_id, &by_name] {
            let t = store.get(id).await.unwrap();
            assert_eq!(t.owner, None, "owner cleared");
            assert_eq!(t.status, TodoState::Pending, "status reset");
        }
        assert_eq!(
            store.get(&done).await.unwrap().owner.as_deref(),
            Some("nova"),
            "completed task keeps its owner"
        );
        assert_eq!(
            store.get(&foreign).await.unwrap().owner.as_deref(),
            Some("someone-else")
        );
        // Byte-exact notification (oracle segment table @247332622 region):
        // base sentence + ` N task(s) were unassigned: #id "subj", …. Use …`.
        let expected_notification = format!(
            "nova has shut down. 2 task(s) were unassigned: #{by_id} \"Fix parser\", #{by_name} \"Write docs\". Use TaskList to check availability and TaskUpdate with owner to reassign them to idle teammates."
        );
        assert_eq!(
            outcome.notification_message.string_at(""),
            Some(expected_notification.as_str())
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn unassign_with_no_matches_is_bare_sentence() {
        let (store, dir) = temp_store();
        seed(&store, "unrelated", TodoState::Pending, None).await;
        let outcome = store
            .unassign_tasks_for_teammate("agent-uuid-1", "nova", TeammateEndReason::Shutdown)
            .await;
        assert!(outcome.unassigned_tasks.is_empty());
        assert_eq!(
            outcome.notification_message.string_at(""),
            Some("nova has shut down.")
        );
        // Latent "terminated" branch (zero call sites in 2.1.263) byte-check.
        let outcome = store
            .unassign_tasks_for_teammate("agent-uuid-1", "nova", TeammateEndReason::Terminated)
            .await;
        assert_eq!(
            outcome.notification_message.string_at(""),
            Some("nova was terminated.")
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}

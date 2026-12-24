// Reduced from LingXi `harness-runtime/crates/tool-api/src/builtin_context.rs`: only what the tools here use.
//! `BuiltinToolContext` — the construction-time handle every builtin tool
//! takes in its `new()` constructor.
//!
//! Moved here from `tools/src/builtin/mod.rs` in M8-P5 so the per-category
//! tool crates (`tool-file`, `tool-shell`, …) can construct their tools
//! without depending on the `tools` monolith. The design §5.1 `ToolCtx`
//! reshape (individual `Arc<dyn Platform>` handles, no god-object) will
//! eventually slim this surface.
use crate::read_file_state::ReadFileStateMap;
use crate::sandbox_runner::SandboxRunner;
use crate::session_cwd::SessionCwd;
use lingxi_core::host::agent_name_registry::AgentNameRegistry;
use lingxi_core::host::clock::Clock;
use lingxi_core::host::filesystem::FileSystem;
use lingxi_core::host::http::HttpTransport;
use lingxi_core::host::mailbox::MailboxRouterHandle;
use lingxi_core::host::permission_gate::PermissionGate;
use lingxi_core::host::process::ProcessRunner;
use lingxi_core::host::sandbox::Sandbox;
use lingxi_core::host::task_registry::TaskRegistryHandle;
use lingxi_core::types::utf16_json::Utf16JsonProjection;
use permission::PermissionMode;
use sandbox::runtime_config::{Platform, SandboxRuntimeConfig};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use telemetry::AnalyticsBus;

/// A shared, live "current working directory" cell — the `getCwd()` /
/// `setCwdState` analog (claude-code's single session-global `Pt.cwd`).
///
/// The desktop `BashTool` is the single writer: a foreground `cd` commits the
/// post-`cd` directory here (via its `pwd -P` readback), and the file/search/LSP
/// tools READ it as their live cwd — matching claude-code, where Glob's default
/// dir, the Glob/Grep/Read "does not exist" cwd notes, and the LSP root all read
/// live `Ct()`. Injected via each tool's `with_live_cwd` builder rather than as a
/// [`BuiltinToolContext`] field: that struct is built by a full literal in the
/// FORBIDDEN `engine-mobile` code, so a new field would break it. Tools with no
/// cell injected (mobile, tests) fall back to [`BuiltinToolContext::workspace`]
/// — byte-identical to the pre-cell behavior.
pub type LiveCwdCell = Arc<std::sync::Mutex<PathBuf>>;

/// Where a Bash edit-diff snapshot keeps its private git directories.
#[derive(Debug, Clone)]
pub struct BashEditDiffSetup {
    /// Root under which one shadow git directory is kept per repository.
    /// ⛔ Never a path inside the user's own `.git`.
    pub shadow_root: std::path::PathBuf,
}

/// Supplies live registered skill roots without coupling file tools to commands.
#[async_trait::async_trait]
pub trait SkillReadRoots: Send + Sync {
    /// Return the directories currently owned by registered skills.
    async fn roots(&self) -> Vec<PathBuf>;
}

/// Static surface every builtin tool needs at construction time.
///
/// Cloning is cheap — every field is `Arc` or a small owned vec.
#[derive(Clone)]
pub struct BuiltinToolContext {
    /// Trusted host-selected execution behavior, independent of permissions.
    pub tool_execution_policy: lingxi_core::host::tool_invoker::ToolExecutionPolicy,
    /// RAM-only side conversation: foreground execution and inline skills only.
    pub side_chat: bool,
    /// Latched when foreground work could not be reaped; keeps the side Closing.
    pub side_chat_cleanup_failed: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// Sandboxed FS access (M1).
    pub fs: Arc<dyn FileSystem>,
    /// Telemetry bus (M3-06).
    pub bus: Arc<AnalyticsBus>,
    /// Process runner — backs BashTool/PowerShellTool/REPLTool (M4-02).
    pub process: Arc<dyn ProcessRunner>,
    /// Sandbox seam — provides the `prepare`/`bypass_with_audit` constructors
    /// that turn `ProcessCommand` into `SandboxedCommand` (M4-02).
    pub sandbox: Arc<dyn Sandbox>,
    /// Wall-clock — backs SleepTool + duration measurement (M4-02).
    pub clock: Arc<dyn Clock>,
    /// Sandbox policy runtime config — drives `wrap_with_sandbox` (M4-02).
    pub sandbox_runtime: SandboxRuntimeConfig,
    /// Async sandbox-wrap seam — the shell/skill tools call `wrap` through this
    /// handle instead of `sandbox::wrap::wrap_with_sandbox` directly, so the
    /// host can inject a live `sandbox-runtime`-backed runner. Defaults to
    /// [`crate::sandbox_runner::LegacyWrapRunner`] (byte-identical to today).
    pub sandbox_runner: Arc<dyn SandboxRunner>,
    /// Active permission mode (M4-02).
    pub permission_mode: PermissionMode,
    /// The live boot permission policy (rules + mode + roots + working-dirs +
    /// sandbox-auto-allow config). Shared behind an `Arc` with the orchestrator's
    /// `PolicyPermissionGate`. The prompt shell-expansion provider
    /// (`tool_skill::prompt_shell`) reads it as the BASE policy for embedded
    /// `!`cmd`` bodies: it builds a FRESH per-command effective policy = these
    /// base rules + that command's declared `allowed_tools` (claude-code's
    /// `alwaysAllowRules.command` injection) before calling
    /// [`permission::PermissionPolicy::authorize_with_mode`] on each command —
    /// 1:1 with `hasPermissionsToUseTool(BashTool, {command})`. Defaults to an
    /// empty [`permission::PermissionMode::Default`] policy at every test /
    /// non-live construction site (read-only git + auto-safe commands still
    /// auto-allow via the rule-independent read-only layer); the two live engine
    /// roots (`engine-desktop` + `engine-mobile`) clone their real boot
    /// `Arc<PermissionPolicy>` in here.
    pub permission_policy: Arc<permission::PermissionPolicy>,
    /// Whether the host has a working sandbox backend right now (M4-02).
    pub sandbox_available: bool,
    /// Switchable session cwd + trusted-directory set (worktree parity plan,
    /// Task 2). Replaces the former frozen `workspace: PathBuf` +
    /// `trusted_dirs: Vec<PathBuf>` fields — every tool now reads the current
    /// cwd/trusted set through [`Self::cwd`] / [`Self::trusted_dirs`] /
    /// [`Self::cwd_and_trusted`] instead of a frozen field, so a later
    /// `EnterWorktree`/`ExitWorktree` swap (not yet wired) is observed by
    /// every tool without re-plumbing. Until something calls
    /// `session_cwd.swap(..)`, `cwd()`/`trusted_dirs()` return exactly the
    /// boot values this was constructed with — byte-identical to the old
    /// frozen fields.
    pub session_cwd: Arc<SessionCwd>,
    /// Id of the session this tool call belongs to.
    ///
    /// Needed for session-scoped on-disk artifacts — claude-code persists
    /// oversized tool output under
    /// `<config>/projects/<sanitized-cwd>/<session-id>/tool-results/`
    /// (`qzg()`/`xke()`, 2.1.220 @230268971), a path that cannot be built from
    /// `session_cwd` alone. Without it the web/MCP persist sites fell back to
    /// `<cwd>/.lingxi/tool-results`, dropping artifacts inside the user's repo.
    ///
    /// `None` at construction sites that have no session (tests, and the
    /// mobile/git shims that never persist); those keep the workspace-local
    /// fallback. The production desktop context sets it.
    pub session_id: Option<lingxi_core::types::SessionId>,
    /// Detected platform — drives `wrap_with_sandbox` branch (M4-02).
    pub platform: Platform,
    /// HTTP transport for web tools (WebFetch + WebSearch) (M4-03). M1 trait;
    /// tests inject `MockHttpTransport`.
    pub http: Arc<dyn HttpTransport>,
    /// Session-bound hosted search; provider requests are owned by llm-client.
    pub hosted_search: Option<Arc<dyn crate::HostedWebSearchClient>>,
    /// Model used by `WebSearch` when calling `POST /v1/messages` (M4-03).
    /// Sourced from the session's `coordinator_model` at registration time.
    pub default_model: String,
    /// Name → agent-id registry for spawned ASYNC subagents (claude
    /// `AppState.agentNameRegistry`, `AgentTool.tsx:704-711`). `AgentTool`
    /// registers `name → agentId` for a named async spawn so a later
    /// `SendMessage({ to: name })` resolves the running agent. `None` when no
    /// host registry is wired (sync-only paths never register). Distinct from
    /// the coordinator teammate roster.
    pub agent_name_registry: Option<Arc<dyn AgentNameRegistry>>,
    /// Task registry — the 6 `Task*` tools dispatch CRUD through this seam.
    /// Production wires `tasks::TaskRegistry`.
    pub task_registry: Option<Arc<dyn TaskRegistryHandle>>,
    /// Mailbox router — `SendMessageTool` dispatches teammate routing
    /// through this seam. Production wires `coordinator::MailboxRouter`.
    pub mailbox_router: Option<Arc<dyn MailboxRouterHandle>>,
    /// Permission gate (enforcement 3b) — `AgentTool` threads this into the
    /// `RegistryToolInvoker` it hands the spawner, so a spawned subagent's tool
    /// calls are gated by the SAME policy as the main loop (closing the bypass
    /// where the inherited invoker dispatched any tool unconditionally). `None`
    /// = no enforcement wired (the default; legacy always-dispatch behavior).
    /// Production wires the boot gate (`PolicyPermissionGate` when
    /// `LINGXI_ENFORCE_PERMISSIONS` is set, else the no-op gate).
    pub permission_gate: Option<Arc<dyn PermissionGate>>,

    /// Bash edit-diff setup (CLI-5), or `None` when the feature is off.
    ///
    /// PRESENCE is the gate: the composition root evaluates
    /// `tool_shell::bash_edit_diff::enabled` — which needs the settings TIERS,
    /// not just the merged value — and fills this only when the answer is yes.
    /// The tool therefore carries no settings plumbing, and a host that never
    /// sets it behaves exactly as before.
    pub bash_edit_diff: Option<Arc<BashEditDiffSetup>>,

    // ===== file-tools-remainder Batch B: read-state registry =====
    /// Per-path read-state map (`path → {content, mtime_ms, offset, limit}`).
    /// 1:1 port of claude-code's `readFileState`
    /// (`FileReadTool.ts:1032`): a successful `Read` records the file's
    /// content, floor-truncated mtime (ms), and the `offset`/`limit` it read
    /// with. The orchestrator shares ONE `Arc<Mutex<HashMap<…>>>` across the
    /// file tools it constructs so a write from one tool is visible to the
    /// others (and to the future staleness guards / Read dedup that will read
    /// this map). Cheap to clone (`Arc`).
    pub read_file_state: ReadFileStateMap,

    // ===== Read(deny) search-exclusion seam =====
    /// Ripgrep `--glob` exclude strings (WITHOUT the leading `!`) derived from
    /// the active `Read`-`deny` permission rules — 1:1 with claude-code
    /// `F4e(U4e(toolPermissionContext), cwd)`, used as a construction-time
    /// fallback when no live rule-evaluating permission gate is wired. The
    /// `Grep` and `Glob` tools turn
    /// each entry into a negated `ignore`-crate override so a denied/sensitive
    /// path never appears in search results (`GrepTool.ts:417-427`, `glob.ts`
    /// `lLa()`). Empty by default — every non-live construction site (tests,
    /// other tools) leaves it `vec![]`, so behavior is unchanged when no
    /// `Read`-deny rule applies. A live [`Self::permission_gate`] supersedes it
    /// on every search call so runtime `updatedPermissions` are observed.
    pub read_deny_exclude_globs: Vec<String>,
    /// Host-owned skill directories available to Read/Grep/Glob only. Never
    /// included in the write or shell trusted-directory set.
    pub skill_read_roots: Option<Arc<dyn SkillReadRoots>>,

    // ===== V2 task lifecycle BLOCKING hooks (TaskCreate/TaskUpdate tool path) =====
    /// BLOCKING `TaskCreated` / `TaskCompleted` lifecycle-hook firer for the V2
    /// `Task*` tool path. `None` (the default) → the tool never fires these
    /// hooks (non-blocking); the desktop composition root wires
    /// `Some(orchestrator::OrchestratorTaskLifecycleHookFirer)` over the shared
    /// `Arc<hooks::HookExecutorImpl>`.
    ///
    /// This is a SEPARATE seam from the fire-and-forget
    /// `hooks::TaskCreatedFirer` / `hooks::TaskCompletedFirer` the `TaskRegistry`
    /// holds (which "MUST NOT propagate hook failures"). It reproduces
    /// claude-code's BLOCKING paths — `executeTaskCreatedHooks`
    /// (`TaskCreateTool.ts:93-113`, on a blocking error `deleteTask` + throw) and
    /// `executeTaskCompletedHooks` (`TaskUpdateTool.ts:232-265`, on a blocking
    /// error return `success:false` and DO NOT apply the status). `tool-api`
    /// deliberately does NOT depend on `hooks`, so the trait is defined here and
    /// the orchestrator implements it.
    pub task_lifecycle_hooks: Option<Arc<dyn TaskLifecycleHookFirer>>,
    /// Live session override for `sandbox_runtime.enabled` (the `/sandbox`
    /// toggle). `None` at every non-live construction site (frozen behavior).
    /// The desktop root wires a shared `Arc<AtomicBool>` here that is ALSO held
    /// by the TUI, so `/sandbox` flips sandboxing for the live session and the
    /// bash tool's next command observes it via [`Self::effective_sandbox_runtime`].
    pub sandbox_enabled_override: Option<Arc<std::sync::atomic::AtomicBool>>,

    /// Trusted private shell policy, never taken from tool input or settings.
    /// When set, mutable settings and /sandbox cannot weaken confinement.
    pub isolated_shell: Option<Arc<crate::isolated_shell::IsolatedShellPolicy>>,

    /// Mirror of `settings.skipWebFetchPreflight` (CC 2.1.207 zod:
    /// `skipWebFetchPreflight:E.boolean().optional().describe("Skip the WebFetch
    /// blocklist check for enterprise environments with restrictive security
    /// policies")`). When `true`, `WebFetchTool` skips the domain-blocklist
    /// preflight entirely — the enterprise escape hatch for hosts whose network
    /// policy blocks outbound connections to `claude.ai`/`api.anthropic.com`
    /// (binary `if(!Mi().skipWebFetchPreflight)switch((await DSd(g)).status){…}`;
    /// leaked `utils.ts:423-424`). Populated at the two live composition roots
    /// (`engine-desktop` + `engine-mobile`) from the merged `settings.json`;
    /// `false` at every non-live / test construction site (frozen behavior).
    ///
    /// RESIDUAL: CC re-reads the live merged setting on every fetch (hot-reloads
    /// on a settings change); this bool is frozen at tool registration. A
    /// provider closure would be needed to close that minor divergence.
    pub skip_web_fetch_preflight: bool,
}

impl BuiltinToolContext {
    /// Whether tool output and subprocesses must remain inline/foreground.
    #[must_use]
    pub fn is_persistent_app_chat(&self) -> bool {
        self.tool_execution_policy
            == lingxi_core::host::tool_invoker::ToolExecutionPolicy::LocalAppChat
    }

    #[must_use]
    /// Whether this isolated execution must retain results inline and drain
    /// all physical work before returning from the tool call.
    pub fn requires_inline_foreground(&self) -> bool {
        self.side_chat || self.is_persistent_app_chat()
    }
    /// Record an explicit runner cleanup error, excluding ordinary command failures.
    pub fn note_side_chat_cleanup_failure(&self, error: &str) -> bool {
        let failed = self.requires_inline_foreground()
            && error.contains(lingxi_core::host::process::SIDE_CHAT_CLEANUP_FAILURE);
        if failed {
            if let Some(flag) = &self.side_chat_cleanup_failed {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        failed
    }

    /// Directory for persisted oversized tool output.
    ///
    /// claude-code's `xke()` — `vas.join(qzg(), "tool-results")` where
    /// `qzg()` is `<projects>/<sessionId>` (2.1.220 @230268971) — i.e.
    /// `<config>/projects/<sanitized-cwd>/<session-id>/tool-results/`. Verified
    /// on disk against real transcripts.
    ///
    /// Falls back to the workspace-local `<cwd>/<DOT_DIR>/tool-results` only
    /// when [`Self::session_id`] is `None`. That is the inert case (tests, and
    /// the mobile shims that never persist); the live desktop context sets the
    /// id, so the fallback is not the production path. It is kept rather than
    /// inventing a placeholder session segment — but note it writes inside the
    /// user's workspace, which is exactly what the session-scoped path fixes.
    #[must_use]
    pub fn tool_results_dir(&self) -> PathBuf {
        let cwd = self.cwd();
        let Some(session_id) = self.session_id.as_ref() else {
            return cwd.join(branding::DOT_DIR).join("tool-results");
        };
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map_or_else(PathBuf::new, PathBuf::from);
        let lingxi_home = branding::config_home(&home, std::env::var_os(branding::CONFIG_DIR_ENV));
        session::jsonl::tool_results_dir(
            &lingxi_home,
            &cwd.to_string_lossy(),
            &session_id.as_uuid().to_string(),
        )
    }

    /// Current session cwd (worktree parity plan, Task 2). Reads through
    /// [`SessionCwd::cwd`] — byte-identical to the old frozen `workspace`
    /// field until a worktree tool calls `session_cwd.swap(..)`.
    #[must_use]
    pub fn cwd(&self) -> PathBuf {
        self.session_cwd.cwd()
    }

    /// Current trusted-directory set (worktree parity plan, Task 2). Reads
    /// through [`SessionCwd::trusted_dirs`] — byte-identical to the old
    /// frozen `trusted_dirs` field until a worktree tool calls
    /// `session_cwd.swap(..)`.
    #[must_use]
    pub fn trusted_dirs(&self) -> Vec<PathBuf> {
        self.session_cwd.trusted_dirs()
    }

    /// Containment roots for one exact host-admitted memory file call.
    /// Ordinary and unrelated nested tools retain the session roots.
    #[must_use]
    pub fn trusted_dirs_for_tool(
        &self,
        name: &str,
        input: &lingxi_core::types::utf16_json::Utf16JsonProjection,
    ) -> Vec<PathBuf> {
        let mut roots = self.trusted_dirs();
        roots.extend(
            lingxi_core::host::memory_tool_scope::memory_tool_scope_file_roots(name, input),
        );
        roots
    }

    /// Read-only tools may also access registered skill assets. Canonical and
    /// rooted-open checks still reject paths/symlinks escaping these roots.
    pub async fn read_roots(&self) -> Vec<PathBuf> {
        let mut roots = self.trusted_dirs();
        if let Some(provider) = &self.skill_read_roots {
            roots.extend(provider.roots().await);
        }
        roots
    }

    /// Read roots including the exact memory call's host-owned transcript
    /// directories, without making those directories writable.
    pub async fn read_roots_for_tool(
        &self,
        name: &str,
        input: &lingxi_core::types::utf16_json::Utf16JsonProjection,
    ) -> Vec<PathBuf> {
        let mut roots = self.read_roots().await;
        roots.extend(
            lingxi_core::host::memory_tool_scope::memory_tool_scope_file_roots(name, input),
        );
        roots
    }

    /// Best-effort Edit/Write → LSP document synchronization.
    ///
    /// No registry or no matching plugin server is a normal inert case. Other
    /// failures are logged without changing the file tool's successful result.
    pub async fn sync_lsp_after_file_write(&self, path: &std::path::Path, text: &str) {
        // DDK has no language server to tell.
        let _ = (path, text);
    }

    /// The sandbox config the shell tools should actually use: the frozen
    /// [`Self::sandbox_runtime`] with its `enabled` flag overridden live by the
    /// `/sandbox` toggle cell when one is wired, plus a per-call reconcile of
    /// deny-write symlink seeds so mid-session symlink replacements are
    /// hardened before the next sandboxed command runs.
    ///
    /// Only `enabled` is overridden — every other field (excluded commands,
    /// allow-unsandboxed, platform, …) rides the frozen config, and the cell is
    /// seeded from `sandbox_runtime.enabled`, so the result is byte-identical to
    /// the frozen config until `/sandbox` actually flips the toggle.
    #[must_use]
    pub fn effective_sandbox_runtime(&self) -> SandboxRuntimeConfig {
        let mut cfg = self.toggled_sandbox_runtime();
        sandbox::policy_convert::reconcile_deny_write_symlinks(&mut cfg);
        cfg
    }

    /// The root of the sandbox for an agent that runs its commands in `dir`, and what
    /// the agent may use of it. Only a worktree of its own takes the place of the
    /// session workspace: the model may name any other folder, such as `.git/hooks`.
    #[must_use]
    pub fn agent_sandbox_root(&self, dir: &Path) -> (PathBuf, sandbox::root::SandboxRootScope) {
        use sandbox::root::SandboxRootScope::{Agent, AgentIn, Session};
        let real = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        let folder = real(dir);
        let session = real(&self.cwd());
        let project = self.session_cwd.project_root();
        let worktrees = real(&project.join(branding::DOT_DIR).join("worktrees"));
        // DDK has no hooks that make worktrees.
        let worktree = folder
            .ancestors()
            .find(|path| path.parent() == Some(&worktrees));
        let root = worktree
            .map(real)
            // The session itself may be in a worktree.
            .filter(|own| folder.starts_with(own) && !session.starts_with(own))
            .unwrap_or(session);
        if folder == root {
            (root, Agent)
        } else if folder.starts_with(&root) {
            (root, AgentIn(folder))
        } else {
            (root, Session)
        }
    }

    /// [`Self::effective_sandbox_runtime`] for a command whose sandbox is
    /// rooted at `root` — an agent's own worktree or else the session workspace
    /// (see [`Self::agent_sandbox_root`]), never the host process's cwd or the
    /// shell's current `cd`. Relative entries such as the `.` seed resolve
    /// against `root`; see [`sandbox::root::rooted_at`]. In a worktree, what they
    /// deny in the project and in the folder of the session stays denied.
    /// Pass the same `root` as the `cwd` of [`crate::SandboxRunner::wrap`].
    #[must_use]
    pub fn sandbox_runtime_at(
        &self,
        root: &Path,
        scope: sandbox::root::SandboxRootScope,
    ) -> SandboxRuntimeConfig {
        self.rooted_sandbox(self.toggled_sandbox_runtime(), root, scope)
    }

    /// [`Self::sandbox_runtime_at`] for a [`Self::toggled_sandbox_runtime`] with which
    /// the caller has already decided about the command.
    #[must_use]
    pub fn rooted_sandbox(
        &self,
        cfg: SandboxRuntimeConfig,
        root: &Path,
        scope: sandbox::root::SandboxRootScope,
    ) -> SandboxRuntimeConfig {
        let mut rooted = if self.isolated_shell.is_some() {
            // The generic Session root follows .git/commondir and grants its
            // main repository writes. A private workspace is model-writable;
            // its Git pointers must never expand host authority.
            cfg
        } else {
            let mut rooted = sandbox::root::rooted_at(&cfg, root, scope);
            for folder in [self.cwd(), self.session_cwd.project_root()] {
                sandbox::root::deny_also_in(&mut rooted, &cfg, &folder);
            }
            rooted
        };
        sandbox::policy_convert::reconcile_deny_write_symlinks(&mut rooted);
        rooted
    }

    /// Snapshot for the wrapping decision only. Reconcile filesystem paths
    /// against the command root immediately before launching the process.
    #[must_use]
    pub fn toggled_sandbox_runtime(&self) -> SandboxRuntimeConfig {
        if let Some(policy) = &self.isolated_shell {
            return policy.sandbox().clone();
        }
        match &self.sandbox_enabled_override {
            Some(cell) => {
                let mut cfg = self.sandbox_runtime.clone();
                cfg.enabled = cell.load(std::sync::atomic::Ordering::Relaxed);
                cfg
            }
            None => self.sandbox_runtime.clone(),
        }
    }
}

/// BLOCKING `TaskCreated` / `TaskCompleted` lifecycle-hook firer for the V2
/// `Task*` TOOL path.
///
/// Distinct from the fire-and-forget `hooks::TaskCreatedFirer` /
/// `hooks::TaskCompletedFirer` the `TaskRegistry` holds (whose contract is "MUST
/// NOT propagate hook failures"). This seam REPORTS a blocking decision so the
/// tool can roll back / refuse, reproducing claude-code's blocking paths:
///
/// - [`fire_task_created`](Self::fire_task_created) mirrors `executeTaskCreatedHooks`
///   (`TaskCreateTool.ts:93-113`): on a blocking error claude-code `deleteTask`s
///   the just-created task and throws.
/// - [`fire_task_completed`](Self::fire_task_completed) mirrors
///   `executeTaskCompletedHooks` (`TaskUpdateTool.ts:232-265`): on a blocking
///   error claude-code returns `success:false` and does NOT apply the status.
///
/// Both methods default to a no-op `Ok(())` (allow) so unwired contexts never
/// block — an absent firer (`None`) and a wired-but-defaulted impl behave
/// identically: creation/completion proceeds. `tool-api` must NOT depend on
/// `hooks`, so the trait lives here and the orchestrator (which depends on both
/// `tool-api` and `hooks`) provides the real impl over its
/// `Arc<hooks::HookExecutorImpl>`.
#[async_trait::async_trait]
pub trait TaskLifecycleHookFirer: Send + Sync {
    /// claude-code `executeTaskCreatedHooks` BLOCKING path. `Ok(())` = allow
    /// creation; `Err(reason)` = a hook BLOCKED creation (the tool rolls the
    /// just-created task back and surfaces `reason`).
    ///
    /// `teammate_name` / `team_name` carry the creating teammate's identity
    /// (claude-code `getAgentName()` / `getTeamName()`, `TaskCreateTool.ts:97-98`)
    /// into the `TaskCreated` hook payload; `None` for the main thread / leader.
    async fn fire_task_created(
        &self,
        task_id: &str,
        subject: &Utf16JsonProjection,
        description: Option<&Utf16JsonProjection>,
        teammate_name: Option<&str>,
        team_name: Option<&str>,
    ) -> Result<(), Utf16JsonProjection> {
        let _ = (task_id, subject, description, teammate_name, team_name);
        Ok(())
    }
    /// claude-code `executeTaskCompletedHooks` BLOCKING path. `Ok(())` = allow
    /// completion; `Err(reason)` = a hook BLOCKED completion (the tool returns
    /// `success:false` carrying `reason` and does NOT apply the status).
    /// `teammate_name` / `team_name` identify the completing teammate, matching
    /// TaskUpdateTool's live `getAgentName()` / `getTeamName()` arguments.
    async fn fire_task_completed(
        &self,
        task_id: &str,
        status: &str,
        subject: &Utf16JsonProjection,
        description: Option<&Utf16JsonProjection>,
        teammate_name: Option<&str>,
        team_name: Option<&str>,
    ) -> Result<(), Utf16JsonProjection> {
        let _ = (
            task_id,
            status,
            subject,
            description,
            teammate_name,
            team_name,
        );
        Ok(())
    }
}

/// Forward low-level shell-discovery diagnostics through the host's tracing sink.
/// Both Bash and standalone Monitor construct through this shared boundary.
pub fn install_shell_discovery_logging() {
    lingxi_core::host::shell_support::set_shell_discovery_logger(|warning, message| {
        if warning {
            tracing::warn!("{message}");
        } else {
            tracing::info!("{message}");
        }
    });
}

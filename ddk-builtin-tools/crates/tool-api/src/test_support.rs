// Reduced from LingXi `harness-runtime/crates/tool-api/src/test_support.rs`: only what the tools here use.
//! Shared test helpers for builtin tool unit tests.
//!
//! Cleanly avoids re-declaring a 100-line `PanickingFs` impl in every tool's
//! test module. The 6 M4-01 tools all use `tokio::fs` directly; the
//! `Arc<dyn FileSystem>` field in `BuiltinToolContext` is required for future
//! M5 sandbox wiring but never touched by the tools themselves.

use crate::context::{ToolUseContext, ToolUseOptions};
use crate::progress::{progress_channel, ToolProgressSender};
use async_trait::async_trait;
use std::sync::Arc;

/// Construct test input with the builtin result projection helper.
pub use crate::tool_trait::generated_builtin_result;

/// A stub `FileSystem` that panics on general-purpose methods.
///
/// Security-sensitive root-confined methods use the production on-disk helper
/// so cron/workflow-style tests exercise real no-follow/atomic behavior. Other
/// methods remain fail-fast to expose accidental test dependencies.
pub struct PanickingFs;

#[async_trait]
impl lingxi_core::host::filesystem::FileSystem for PanickingFs {
    async fn read_file(
        &self,
        _: &str,
        _: Option<u64>,
        _: Option<u64>,
    ) -> Result<lingxi_core::host::filesystem::FileContent, lingxi_core::host::filesystem::FsError>
    {
        panic!("M4-01 builtin tools do not call FileSystem::read_file");
    }
    async fn write_file(
        &self,
        _: &str,
        _: &str,
    ) -> Result<(), lingxi_core::host::filesystem::FsError> {
        panic!("M4-01 builtin tools do not call FileSystem::write_file")
    }
    fn is_within_workspace(&self, _: &str) -> bool {
        true
    }
    async fn watch(
        &self,
        _: &str,
    ) -> Result<
        std::pin::Pin<
            Box<dyn futures::Stream<Item = lingxi_core::host::filesystem::FileEvent> + Send>,
        >,
        lingxi_core::host::filesystem::FsError,
    > {
        panic!("not called")
    }
    async fn append_file(
        &self,
        _: &str,
        _: &str,
    ) -> Result<(), lingxi_core::host::filesystem::FsError> {
        panic!("not called")
    }
    async fn truncate(
        &self,
        _: &str,
        _: u64,
    ) -> Result<(), lingxi_core::host::filesystem::FsError> {
        panic!("not called")
    }
    async fn file_mtime(
        &self,
        _: &str,
    ) -> Result<std::time::SystemTime, lingxi_core::host::filesystem::FsError> {
        panic!("not called")
    }
    async fn file_size(&self, _: &str) -> Result<u64, lingxi_core::host::filesystem::FsError> {
        panic!("not called")
    }
    async fn delete_file(&self, _: &str) -> Result<(), lingxi_core::host::filesystem::FsError> {
        panic!("not called")
    }
    async fn symlink(
        &self,
        _: &str,
        _: &str,
    ) -> Result<(), lingxi_core::host::filesystem::FsError> {
        panic!("not called")
    }
    async fn flock_exclusive(
        &self,
        _: &str,
    ) -> Result<
        Box<dyn lingxi_core::host::filesystem::FlockGuard>,
        lingxi_core::host::filesystem::FsError,
    > {
        panic!("not called")
    }
    async fn fsync(&self, _: &str) -> Result<(), lingxi_core::host::filesystem::FsError> {
        panic!("not called")
    }
    async fn read_file_rooted_no_follow(
        &self,
        root: &std::path::Path,
        relative: &std::path::Path,
    ) -> Result<lingxi_core::host::filesystem::FileContent, lingxi_core::host::filesystem::FsError>
    {
        let content = lingxi_core::host::rooted_fs::read_to_string(root, relative)?;
        Ok(lingxi_core::host::filesystem::FileContent {
            total_lines: content.lines().count() as u64,
            content,
            truncated: false,
        })
    }
    async fn write_file_rooted_atomic(
        &self,
        root: &std::path::Path,
        relative: &std::path::Path,
        content: &str,
    ) -> Result<(), lingxi_core::host::filesystem::FsError> {
        lingxi_core::host::rooted_fs::atomic_write(
            root,
            relative,
            content.as_bytes(),
            lingxi_core::host::AtomicWriteOptions::default(),
        )
    }
    async fn flock_exclusive_rooted(
        &self,
        root: &std::path::Path,
        relative: &std::path::Path,
    ) -> Result<
        Box<dyn lingxi_core::host::filesystem::FlockGuard>,
        lingxi_core::host::filesystem::FsError,
    > {
        lingxi_core::host::rooted_fs::lock_exclusive(
            root,
            relative,
            lingxi_core::host::rooted_fs::PRIVATE_DIR_MODE,
            lingxi_core::host::rooted_fs::PRIVATE_FILE_MODE,
        )
        .map(|guard| Box::new(guard) as Box<dyn lingxi_core::host::filesystem::FlockGuard>)
    }
    async fn delete_file_rooted_no_follow(
        &self,
        root: &std::path::Path,
        relative: &std::path::Path,
    ) -> Result<(), lingxi_core::host::filesystem::FsError> {
        lingxi_core::host::rooted_fs::remove_file(root, relative)
    }
}

/// Convenience: return a `PanickingFs` wrapped as `Arc<dyn FileSystem>`.
#[must_use]
pub fn make_dummy_fs() -> Arc<dyn lingxi_core::host::filesystem::FileSystem> {
    Arc::new(PanickingFs) as _
}

/// Test filesystem whose ONLY live behavior is `translate_model_path`:
/// `guest_prefix/…` maps onto `host_prefix/…` and anything under
/// `fence_prefix` is refused — the mobile-linux guest-path contract the file
/// tools consult before canonicalization. Every I/O method panics like
/// [`PanickingFs`], which doubles as proof that the tools still run their I/O
/// on raw `tokio::fs`, never through this trait.
struct GuestAliasFs {
    guest_prefix: String,
    host_prefix: std::path::PathBuf,
    fence_prefix: String,
}

#[async_trait]
impl lingxi_core::host::filesystem::FileSystem for GuestAliasFs {
    async fn read_file(
        &self,
        _: &str,
        _: Option<u64>,
        _: Option<u64>,
    ) -> Result<lingxi_core::host::filesystem::FileContent, lingxi_core::host::filesystem::FsError>
    {
        panic!("file tools run on raw tokio::fs, not FileSystem::read_file")
    }
    async fn write_file(
        &self,
        _: &str,
        _: &str,
    ) -> Result<(), lingxi_core::host::filesystem::FsError> {
        panic!("file tools run on raw tokio::fs, not FileSystem::write_file")
    }
    fn is_within_workspace(&self, _: &str) -> bool {
        true
    }
    async fn watch(
        &self,
        _: &str,
    ) -> Result<
        std::pin::Pin<
            Box<dyn futures::Stream<Item = lingxi_core::host::filesystem::FileEvent> + Send>,
        >,
        lingxi_core::host::filesystem::FsError,
    > {
        panic!("not called")
    }
    async fn append_file(
        &self,
        _: &str,
        _: &str,
    ) -> Result<(), lingxi_core::host::filesystem::FsError> {
        panic!("not called")
    }
    async fn truncate(
        &self,
        _: &str,
        _: u64,
    ) -> Result<(), lingxi_core::host::filesystem::FsError> {
        panic!("not called")
    }
    async fn file_mtime(
        &self,
        _: &str,
    ) -> Result<std::time::SystemTime, lingxi_core::host::filesystem::FsError> {
        panic!("not called")
    }
    async fn file_size(&self, _: &str) -> Result<u64, lingxi_core::host::filesystem::FsError> {
        panic!("not called")
    }
    async fn delete_file(&self, _: &str) -> Result<(), lingxi_core::host::filesystem::FsError> {
        panic!("not called")
    }
    async fn symlink(
        &self,
        _: &str,
        _: &str,
    ) -> Result<(), lingxi_core::host::filesystem::FsError> {
        panic!("not called")
    }
    async fn flock_exclusive(
        &self,
        _: &str,
    ) -> Result<
        Box<dyn lingxi_core::host::filesystem::FlockGuard>,
        lingxi_core::host::filesystem::FsError,
    > {
        panic!("not called")
    }
    async fn fsync(&self, _: &str) -> Result<(), lingxi_core::host::filesystem::FsError> {
        panic!("not called")
    }
    fn translate_model_path(
        &self,
        path: &str,
        _write: bool,
    ) -> Result<Option<String>, lingxi_core::host::filesystem::FsError> {
        if path == self.fence_prefix
            || path
                .strip_prefix(&self.fence_prefix)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return Err(lingxi_core::host::filesystem::FsError::PermissionDenied(
                format!("guest path is not host-backed: {path}"),
            ));
        }
        if let Some(rest) = path.strip_prefix(&self.guest_prefix) {
            if rest.is_empty() || rest.starts_with('/') {
                return Ok(Some(format!(
                    "{}{rest}",
                    self.host_prefix.to_string_lossy()
                )));
            }
        }
        Ok(None)
    }
}

/// Build a [`GuestAliasFs`] as `Arc<dyn FileSystem>` — see its docs.
#[must_use]
pub fn make_guest_alias_fs(
    guest_prefix: &str,
    host_prefix: &std::path::Path,
    fence_prefix: &str,
) -> Arc<dyn lingxi_core::host::filesystem::FileSystem> {
    Arc::new(GuestAliasFs {
        guest_prefix: guest_prefix.to_string(),
        host_prefix: host_prefix.to_path_buf(),
        fence_prefix: fence_prefix.to_string(),
    }) as _
}

/// Build a fresh, minimal [`ToolUseContext`] for unit tests.
#[must_use]
pub fn fresh_ctx() -> ToolUseContext {
    ToolUseContext {
        options: ToolUseOptions {
            read_context_room: None,
            prompt_policy: None,
            debug: false,
            verbose: false,
            main_loop_model: "test".into(),
            model_profile: None,
            is_non_interactive_session: false,
        },
        messages: Default::default(),
        tool_use_id: None,
        assistant_message_id: None,
        agent_id: None,
        nested_memory_triggers: Arc::default(),
        agent_name: None,
        team_name: None,
        origin_session_id: None,
        instruction_context: None,
        tool_execution_policy: lingxi_core::host::tool_invoker::ToolExecutionPolicy::Ordinary,
        trusted_effective_permission_mode: None,
        session: None,
        cancel: None,
        cancellation_scope: crate::context::ToolCancellationScope::ModelTurn,
        cwd: None,
        file_history: None,
    }
}

/// Build a fresh, minimal [`ToolUseContext`] whose per-call `cancel` token has
/// ALREADY been triggered. Lets a test exercise a tool's mid-flight
/// cancellation path (e.g. `TaskOutput`'s blocking wait loop) without taking a
/// direct `tokio-util` dependency in the tool crate.
#[must_use]
pub fn fresh_ctx_cancelled() -> ToolUseContext {
    let mut ctx = fresh_ctx();
    let token = tokio_util::sync::CancellationToken::new();
    token.cancel();
    ctx.cancel = Some(token);
    ctx
}

/// Build a fresh progress sender wired to a dropped receiver.
#[must_use]
pub fn fresh_tx() -> ToolProgressSender {
    let (tx, _rx) = progress_channel();
    tx
}

// ===== M4-02 shell-tool test stubs ==========================================

use lingxi_core::host::process::{ProcessHandle, ProcessRunner};
use lingxi_core::host::sandbox::{
    ProcessCommand as SbxCommand, Sandbox, SandboxCapability, SandboxError, SandboxFeatures,
    SandboxPolicy, SandboxedCommand, SandboxedTag,
};
use mobile_linux_api::SandboxBackend;
use mobile_linux_api::{ProcessError, ProcessOutput};
use std::sync::Mutex;

/// In-test `ProcessRunner` that returns a canned [`ProcessOutput`] for each
/// `run` call. Panics on `spawn_background` (most tests don't need it; the
/// bash background test wires up its own bespoke stub).
pub struct StubProcess {
    queued: Mutex<Vec<ProcessOutput>>,
}

impl StubProcess {
    /// Construct a stub that will return `outputs[i]` on the i-th `run` call.
    #[must_use]
    pub fn with(outputs: Vec<ProcessOutput>) -> Self {
        Self {
            queued: Mutex::new(outputs),
        }
    }

    /// Single-output convenience constructor.
    #[must_use]
    pub fn single(output: ProcessOutput) -> Self {
        Self::with(vec![output])
    }

    /// Number of queued outputs not yet consumed by a `run` call. Lets a test
    /// assert HOW MANY process runs happened (e.g. that a cached shell snapshot
    /// runs once, not per call).
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.queued.lock().unwrap().len()
    }
}

#[async_trait]
impl ProcessRunner for StubProcess {
    async fn run(&self, _cmd: &SandboxedCommand) -> Result<ProcessOutput, ProcessError> {
        let mut q = self.queued.lock().unwrap();
        if q.is_empty() {
            return Err(ProcessError::Io("stub exhausted".into()));
        }
        Ok(q.remove(0))
    }

    async fn spawn_background(
        &self,
        _cmd: &SandboxedCommand,
    ) -> Result<ProcessHandle, ProcessError> {
        Err(ProcessError::Unsupported)
    }

    async fn kill(&self, _handle: &ProcessHandle) -> Result<(), ProcessError> {
        Ok(())
    }

    fn is_available(&self) -> bool {
        true
    }
}

/// Auditing-bypass-only `Sandbox` impl. Every command is tagged as a bypass
/// with the supplied reason — convenient for unit tests that don't care
/// about sandbox semantics.
pub struct BypassSandbox;

#[async_trait]
impl Sandbox for BypassSandbox {
    fn is_available(&self) -> bool {
        true
    }
    fn backend(&self) -> SandboxBackend {
        SandboxBackend::None
    }
    fn prepare(
        &self,
        cmd: SbxCommand,
        _policy: &SandboxPolicy,
    ) -> Result<SandboxedCommand, SandboxError> {
        Ok(SandboxedCommand::__new_sandboxed(
            cmd,
            SandboxedTag::BypassAuditedWithReason {
                reason: "test_bypass".into(),
            },
        ))
    }
    fn bypass_with_audit(&self, cmd: SbxCommand, reason: &str) -> SandboxedCommand {
        SandboxedCommand::__new_sandboxed(
            cmd,
            SandboxedTag::BypassAuditedWithReason {
                reason: reason.into(),
            },
        )
    }
    async fn probe_capability(&self) -> SandboxCapability {
        SandboxCapability {
            available: true,
            reason: None,
            features: SandboxFeatures::default(),
        }
    }
}

/// Convenience: wrap [`StubProcess::single`] in `Arc<dyn ProcessRunner>`.
#[must_use]
pub fn make_stub_process(out: ProcessOutput) -> Arc<dyn ProcessRunner> {
    Arc::new(StubProcess::single(out))
}

/// Convenience: wrap [`BypassSandbox`] in `Arc<dyn Sandbox>`.
#[must_use]
pub fn make_bypass_sandbox() -> Arc<dyn Sandbox> {
    Arc::new(BypassSandbox)
}

/// Minimal in-test wall-clock that ticks deterministically.
pub struct StubClock {
    now: Mutex<std::time::SystemTime>,
}

impl StubClock {
    /// Construct anchored at the Unix epoch.
    #[must_use]
    pub fn new() -> Self {
        Self {
            now: Mutex::new(std::time::UNIX_EPOCH),
        }
    }
}

impl Default for StubClock {
    fn default() -> Self {
        Self::new()
    }
}

impl lingxi_core::host::Clock for StubClock {
    fn now(&self) -> std::time::SystemTime {
        *self.now.lock().unwrap()
    }
}

/// Convenience: wrap a fresh `StubClock` in `Arc<dyn Clock>`.
#[must_use]
pub fn make_stub_clock() -> Arc<dyn lingxi_core::host::Clock> {
    Arc::new(StubClock::new())
}

/// A `HttpTransport` stub that always errors. Satisfies the
/// `BuiltinToolContext::http` field for tests that don't exercise it.
pub struct PanickingHttp;

#[async_trait]
impl lingxi_core::host::http::HttpTransport for PanickingHttp {
    async fn request(
        &self,
        _: lingxi_core::types::HttpRequest,
    ) -> Result<lingxi_core::types::HttpResponse, lingxi_core::host::http::HttpError> {
        Err(lingxi_core::host::http::HttpError::InvalidRequest(
            "stub PanickingHttp: not configured for this test".into(),
        ))
    }
    async fn stream_sse(
        &self,
        _: lingxi_core::types::HttpRequest,
    ) -> Result<lingxi_core::host::http::SseStream, lingxi_core::host::http::HttpError> {
        Err(lingxi_core::host::http::HttpError::InvalidRequest(
            "stub PanickingHttp: stream_sse not supported".into(),
        ))
    }
}

/// Convenience: wrap [`PanickingHttp`] in `Arc<dyn HttpTransport>`.
#[must_use]
pub fn make_stub_http() -> Arc<dyn lingxi_core::host::http::HttpTransport> {
    Arc::new(PanickingHttp)
}
use std::path::PathBuf;

/// A sandbox that lets every command through and records its root and the folders in
/// which the command may write.
#[derive(Default)]
pub struct SandboxRootRecorder(pub std::sync::Mutex<Vec<(PathBuf, Vec<String>)>>);

#[async_trait]
impl crate::SandboxRunner for SandboxRootRecorder {
    async fn wrap(
        &self,
        command: &str,
        cfg: &sandbox::runtime_config::SandboxRuntimeConfig,
        _: sandbox::runtime_config::Platform,
        _: Option<&str>,
        cwd: Option<&std::path::Path>,
    ) -> Result<String, sandbox::wrap::SandboxWrapError> {
        let root = cwd.expect("a sandbox has a root").to_path_buf();
        let writable = cfg.filesystem.allow_write.clone();
        self.0.lock().unwrap().push((root, writable));
        Ok(command.to_owned())
    }
}

/// Build a [`super::BuiltinToolContext`] for M4-01 file-tool unit tests
/// (process/sandbox/clock get stubbed defaults so the M4-02 fields satisfy
/// the struct shape without affecting file-tool behavior).
#[must_use]
pub fn ctx_for_file_tools(
    fs: Arc<dyn lingxi_core::host::filesystem::FileSystem>,
    bus: Arc<telemetry::AnalyticsBus>,
    trusted_dirs: Vec<std::path::PathBuf>,
) -> super::BuiltinToolContext {
    use permission::PermissionMode;
    use sandbox::runtime_config::{Platform, SandboxRuntimeConfig};

    let workspace = trusted_dirs
        .first()
        .cloned()
        .unwrap_or_else(|| std::path::PathBuf::from("/tmp"));

    super::BuiltinToolContext {
        tool_execution_policy: Default::default(),
        side_chat: false,
        side_chat_cleanup_failed: None,
        // No session: this context never persists tool output.
        session_id: None,
        fs,
        bus,
        process: make_stub_process(ProcessOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
            timed_out: false,
        }),
        sandbox: make_bypass_sandbox(),
        clock: make_stub_clock(),
        sandbox_runtime: SandboxRuntimeConfig::default(),
        sandbox_enabled_override: None,
        isolated_shell: None,
        skip_web_fetch_preflight: false,
        sandbox_runner: crate::sandbox_runner::default_sandbox_runner(),
        permission_mode: PermissionMode::Default,
        permission_policy: Arc::new(permission::PermissionPolicy::new(PermissionMode::Default)),
        sandbox_available: false,
        session_cwd: crate::session_cwd::SessionCwd::new(workspace, trusted_dirs),
        platform: if cfg!(target_os = "macos") {
            Platform::Mac
        } else {
            Platform::Linux
        },
        http: make_stub_http(),
        hosted_search: None,
        default_model: "claude-sonnet-4-20250514".to_string(),
        agent_name_registry: None,
        task_registry: None,
        mailbox_router: None,
        permission_gate: None,
        bash_edit_diff: None,
        read_file_state: crate::read_file_state::new_read_file_state_map(),
        read_deny_exclude_globs: vec![],
        skill_read_roots: None,
        task_lifecycle_hooks: None,
    }
}

/// Build a full [`super::BuiltinToolContext`] for shell-tool unit tests.
#[must_use]
#[allow(dead_code)] // used by M4-02 shell-tool tests (bash/powershell/repl/sleep)
pub fn shell_test_ctx(out: ProcessOutput) -> super::BuiltinToolContext {
    use permission::PermissionMode;
    use sandbox::runtime_config::{Platform, SandboxRuntimeConfig};
    use std::path::PathBuf;
    use telemetry::AnalyticsBus;

    super::BuiltinToolContext {
        tool_execution_policy: Default::default(),
        side_chat: false,
        side_chat_cleanup_failed: None,
        // No session: this context never persists tool output.
        session_id: None,
        fs: make_dummy_fs(),
        bus: Arc::new(AnalyticsBus::new()),
        process: make_stub_process(out),
        sandbox: make_bypass_sandbox(),
        clock: make_stub_clock(),
        sandbox_runtime: SandboxRuntimeConfig::default(),
        sandbox_enabled_override: None,
        isolated_shell: None,
        skip_web_fetch_preflight: false,
        sandbox_runner: crate::sandbox_runner::default_sandbox_runner(),
        permission_mode: PermissionMode::Default,
        permission_policy: Arc::new(permission::PermissionPolicy::new(PermissionMode::Default)),
        sandbox_available: false,
        session_cwd: crate::session_cwd::SessionCwd::new(
            PathBuf::from("/tmp"),
            vec![PathBuf::from("/tmp")],
        ),
        platform: if cfg!(target_os = "macos") {
            Platform::Mac
        } else {
            Platform::Linux
        },
        http: make_stub_http(),
        hosted_search: None,
        default_model: "claude-sonnet-4-20250514".to_string(),
        agent_name_registry: None,
        task_registry: None,
        mailbox_router: None,
        permission_gate: None,
        bash_edit_diff: None,
        read_file_state: crate::read_file_state::new_read_file_state_map(),
        read_deny_exclude_globs: vec![],
        skill_read_roots: None,
        task_lifecycle_hooks: None,
    }
}

/// Like [`shell_test_ctx`] but with the project `workspace` pinned to
/// `workspace`. Used by the cron tools' tests, which key their single
/// `<workspace>/.lingxi/scheduled_tasks.json` persistence off the project root,
/// so each test can isolate it in its own tempdir.
#[must_use]
#[allow(dead_code)]
pub fn shell_test_ctx_in(
    out: ProcessOutput,
    workspace: std::path::PathBuf,
) -> super::BuiltinToolContext {
    let ctx = shell_test_ctx(out);
    let trusted = ctx.trusted_dirs();
    super::BuiltinToolContext {
        tool_execution_policy: Default::default(),
        side_chat: false,
        side_chat_cleanup_failed: None,
        // No session: this context never persists tool output.
        session_id: None,
        session_cwd: crate::session_cwd::SessionCwd::new(workspace, trusted),
        ..ctx
    }
}

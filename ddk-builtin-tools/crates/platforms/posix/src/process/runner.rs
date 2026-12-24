//! `tokio::process`-backed [`ProcessRunner`] for desktop hosts.
//!
//! Foreground `run` applies the claude-code spawn-env contract
//! (`LINGXI=1`, `GIT_EDITOR=true`, `AI_AGENT=<…>`, `SHELL=<bin>` for the
//! bash provider) plus a 30-minute
//! default timeout. `spawn_background` lands a real child with
//! file-mode stdio (POSIX `O_NOFOLLOW`) wired to a per-task output file
//! and a setsid call so [`super::kill_tree::kill_tree_force`] can later
//! terminate the descendant process group. `kill(handle)` delegates to
//! `kill_tree_force(handle.pid)` — immediate SIGKILL with no grace period,
//! matching `treeKill(pid, 'SIGKILL')` in `src/utils/ShellCommand.ts:337-343`.

use crate::process::active_children;
use crate::process::kill_tree::kill_tree_force;
use crate::process::spawn_unsafe::attach_setsid;
use crate::process::wrap::{
    ai_agent_value, is_bash_provider_shell, task_output_dir, DEFAULT_TIMEOUT, ENV_AI_AGENT,
    ENV_GIT_EDITOR, ENV_LINGXI_CHILD_SESSION, ENV_LINGXI_MARKER, ENV_LINGXI_SESSION_ID, ENV_SHELL,
};
use async_trait::async_trait;
use lingxi_core::host::{
    HookRunOutcome, ProcessHandle, ProcessRunner, SandboxedCommand, SandboxedTag,
};
use mobile_linux_api::ProcessStreamSink;
use mobile_linux_api::{ProcessError, ProcessOutput};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

/// Audit reason stamped on a hook command by the hooks crate
/// (`hooks/src/executor.rs` — `bypass_with_audit(pcmd, "hook_command")`).
///
/// claude-code assembles a hook command's env as `{...WO(), ...Uot(o),
/// LINGXI_PROJECT_DIR}` with `o.source==="harness"` (BIN off 205727901 /
/// 199137330). For `source==="harness"`, `Uot` does NOT emit `AI_AGENT`
/// (that is gated `source==="agent"`), and the hook env carries no
/// `GIT_EDITOR` (that is a Bash-spawn-only var). The hooks crate already
/// folds the full `Uot(harness)` set (`LINGXI` / `LINGXI_SESSION_ID`
/// / `LINGXI_CHILD_SESSION` / `LINGXI_EFFORT`) into the command env, so
/// the runner must NOT layer the Bash-spawn `AI_AGENT` / `GIT_EDITOR` on top
/// of a hook child. We detect a hook command by this audit reason and skip
/// those two vars — every other command (Bash / REPL / PowerShell tool calls)
/// keeps the full Bash-spawn contract unchanged.
const HOOK_COMMAND_AUDIT_REASON: &str = "hook_command";

/// SH-07 — drain `r` to EOF into `buf`, pushing every chunk to `observer` as it
/// is read.
///
/// This is the live half of claude-code's `hook_progress` polling: upstream's
/// `tWi` reads a growing accumulator every second, which only works because the
/// child's `stdout`/`stderr` `data` listeners append to it as bytes arrive. A
/// `read_to_end` publishes nothing until EOF, so a progress poll layered over it
/// would emit exactly zero frames.
///
/// Chunks are handed over as raw bytes — decoding per chunk would corrupt a
/// multi-byte UTF-8 sequence that straddles a read boundary.
async fn drain_observed<R>(
    r: &mut R,
    buf: &mut Vec<u8>,
    observer: Option<&std::sync::Arc<dyn lingxi_core::host::HookOutputObserver>>,
    is_stderr: bool,
) -> std::io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
{
    // No observer ⇒ the cheap bulk read, byte-identical to the previous code.
    if observer.is_none() {
        r.read_to_end(buf).await?;
        return Ok(());
    }
    let mut chunk = vec![0u8; 8192];
    loop {
        let n = r.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(obs) = observer {
            if is_stderr {
                obs.on_chunk(&[], &chunk[..n]).await;
            } else {
                obs.on_chunk(&chunk[..n], &[]).await;
            }
        }
    }
}

/// Auth / session / OTEL env keys claude-code STRIPS from a hook command's
/// environment. Mirrors `WO()` (claude-code BIN off ~195508064), which builds
/// the hook child env from `process.env` and then `delete`s each of these keys
/// (plus every `OTEL_*` key, handled separately below) so a hook script can
/// never read the user's OAuth token, subscription/rate-limit tier, the
/// background-session auth handles, or the resume/session bookkeeping. These
/// are EXACT key names — `WO()` deletes specific keys (NOT wildcard patterns)
/// for everything except the `OTEL_` prefix sweep. `AI_AGENT` / `GIT_EDITOR`
/// are deliberately NOT here: they are not in `WO()`'s denylist (they are
/// handled by the `is_hook_command` Bash-spawn gate above) and stripping them
/// is already correct via that path.
const HOOK_ENV_DENYLIST: &[&str] = &[
    "CLAUDE_CODE_OAUTH_TOKEN",
    "LINGXI_SUBSCRIPTION_TYPE",
    "LINGXI_RATE_LIMIT_TIER",
    "LINGXI_BG_AUTH_SNAPSHOT_PATH",
    "LINGXI_BG_SOCKET_TOKENS_PATH",
    "LINGXI_BG_RV_AUTH",
    "LINGXI_BG_PTY_AUTH",
    "LINGXI_SESSION_KIND",
    "LINGXI_BG_SOURCE",
    "LINGXI_BG_ISOLATION",
    "LINGXI_BG_BACKEND",
    "LINGXI_SESSION_NAME",
    // ⚠️ Scrub-list only — nothing in this port SETS or READS this, and the
    // backlog entry that calls it "中断回合自动续跑 + 6h 上限" (auto-resume an
    // interrupted turn, with a 6h cap) understates it by a lot. Upstream it
    // gates a crash-RESPAWN recovery protocol, not a resume convenience:
    //
    // * The only writer is the background-PTY supervisor, which sets it when
    //   re-launching a worker it already tried once (`attempt > 1` with the
    //   same session), alongside `CLAUDE_CODE_RESUME_PROMPT` and
    //   `..._MAX_AGE_MS`. A user never sets it and `--resume` never sets it.
    // * Behind it sits the whole `turnInterruptionState` reconstruction:
    //   replaying a trailing `interrupted_prompt`, resolving trailing
    //   unresolved `tool_use` ids, superseded-tool bookkeeping, adopting a
    //   parked permission request, re-notifying orphaned background tasks, and
    //   resuming a `workflow_launch` — most of it on the SERVED/remote
    //   transport, which is out of scope here.
    // * The "6h cap" is `E6o()`: env override, else a statsig flag inside a
    //   min/max band, else a compiled default — an age bound on how stale a
    //   turn may be before the resume is suppressed, not the feature itself.
    //
    // So this is a subsystem to schedule against the background-session
    // supervisor, not a gap to patch. Verified at the 2.1.270 oracle
    // 2026-09-14; scrubbing it stays correct either way, since a hook child
    // must not learn that its parent is a crash respawn.
    "LINGXI_RESUME_INTERRUPTED_TURN",
    "LINGXI_RESUME_PROMPT",
    "LINGXI_BG_SESSION_PERMISSION_RULES",
    "LINGXI_BG_MEMORY_TOGGLED_OFF",
    "LINGXI_OTEL_DIAG_STDERR",
];

/// Prefix `WO()` sweeps from the hook child env: every key starting with
/// `OTEL_` is `delete`d (`for(let u of Object.keys(process.env))if(u
/// .startsWith("OTEL_"))delete c[u]`). Applied in addition to
/// [`HOOK_ENV_DENYLIST`].
const HOOK_ENV_DENY_PREFIX: &str = "OTEL_";

/// Env var gating the GHA subprocess secret-scrub (`subprocessEnv()`,
/// `utils/subprocessEnv.ts:86`). claude-code-action sets it when running with
/// untrusted content; truthy ⇒ scrub [`GHA_SUBPROCESS_SCRUB`] from EVERY
/// subprocess env (Bash AND hook children both spawn via `subprocessEnv()`).
const ENV_SUBPROCESS_ENV_SCRUB: &str = "LINGXI_SUBPROCESS_ENV_SCRUB";

/// Secret-bearing keys `subprocessEnv()` `delete`s from a child env when
/// [`ENV_SUBPROCESS_ENV_SCRUB`] is truthy (`subprocessEnv.ts:15-53`,
/// `GHA_SUBPROCESS_SCRUB`): Anthropic auth, OTLP exporter headers (carry bearer
/// tokens), cloud-provider creds, GitHub-Actions OIDC/runtime tokens, and
/// claude-code-action input duplicates. Each key's GitHub-Actions `INPUT_<KEY>`
/// twin is stripped too. Without the flag (the common case) this is inert.
const GHA_SUBPROCESS_SCRUB: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_FOUNDRY_API_KEY",
    "ANTHROPIC_CUSTOM_HEADERS",
    "OTEL_EXPORTER_OTLP_HEADERS",
    "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
    "OTEL_EXPORTER_OTLP_METRICS_HEADERS",
    "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_BEARER_TOKEN_BEDROCK",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "AZURE_CLIENT_SECRET",
    "AZURE_CLIENT_CERTIFICATE_PATH",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "ACTIONS_RUNTIME_TOKEN",
    "ACTIONS_RUNTIME_URL",
    "ALL_INPUTS",
    "OVERRIDE_GITHUB_TOKEN",
    "DEFAULT_WORKFLOW_TOKEN",
    "SSH_SIGNING_KEY",
];

/// RAII guard that drops a foreground child's pgid from the print/SDK-mode
/// [`active_children`] registry when its `run` completes or its future is dropped
/// (cancel). Paired with a `setsid` spawn + [`active_children::register`] so the
/// print/SDK signal handler tree-kills only children that are still running.
struct ChildRegistration(u32);

impl Drop for ChildRegistration {
    fn drop(&mut self) {
        active_children::unregister(self.0);
    }
}

/// Cancellation guard for streaming commands. Monitor workers are cancelled by
/// dropping their `run_streaming` future, so `Child::kill_on_drop` alone would
/// only kill the shell and could orphan grandchildren. Streaming children are
/// always session leaders; this guard synchronously kills their full process
/// group on every early-return/drop path and is disarmed after a clean reap.
struct StreamingProcessGroupGuard(Option<u32>);

impl Drop for StreamingProcessGroupGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.0.take() {
            let _ = kill_tree_force(pid);
        }
    }
}

const STDERR_FILE_PREFIX: &[u8] = b"[stderr] ";
/// Exit code reported for a command killed at its deadline because it was not
/// eligible to be moved to the background (claude-code `fAt = 143`, the shell's
/// SIGTERM code).
/// Why the foreground wait loop stopped.
///
/// The port of claude-code's two exits from the `Wes` poll loop: the child
/// finished, the deadline fired, or something asked for the child to be
/// backgrounded while it was still running (`I_t` → `shellCommand.background`).
/// The last two share the move-to-background path; only the deadline consults
/// `shouldAutoBackground`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ForegroundBreak {
    /// The child exited and both pipes reached EOF.
    Finished,
    /// The timeout fired first.
    Deadline,
    /// A background request arrived while the child was still running.
    Requested,
}

const TIMEOUT_KILL_EXIT_CODE: i32 = 143;

const TASK_OUTPUT_COLLISION_RETRIES: usize = 16;

/// Mirror the oracle's `TaskOutput` transition: stdout/stderr remain separate
/// while inline, then the first over-limit chunk converts the buffered prefix
/// into `stdout + "[stderr] " + stderr`; later stderr chunks each carry their
/// own marker in observed read order.
use lingxi_core::host::task_output::Utf8StreamDecoder;

#[derive(Default)]
struct BackgroundOutput {
    initial: Vec<u8>,
    stdout_decoder: Utf8StreamDecoder,
    stderr_decoder: Utf8StreamDecoder,
}

#[derive(Clone)]
struct FramedOutputCapture {
    limit: usize,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    spilled: Option<Vec<u8>>,
    stdout_decoder: Utf8StreamDecoder,
    stderr_decoder: Utf8StreamDecoder,
}

impl FramedOutputCapture {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            stdout: Vec::new(),
            stderr: Vec::new(),
            spilled: None,
            stdout_decoder: Utf8StreamDecoder::default(),
            stderr_decoder: Utf8StreamDecoder::default(),
        }
    }

    fn observe_stdout(&mut self, chunk: &[u8]) {
        self.observe(chunk, false);
    }

    fn observe_stderr(&mut self, chunk: &[u8]) {
        self.observe(chunk, true);
    }

    fn observe(&mut self, chunk: &[u8], stderr: bool) {
        let decoded = if stderr {
            self.stderr_decoder.decode(chunk, false)
        } else {
            self.stdout_decoder.decode(chunk, false)
        };
        self.observe_decoded(decoded.as_bytes(), stderr);
    }

    fn observe_decoded(&mut self, chunk: &[u8], stderr: bool) {
        if chunk.is_empty() {
            return;
        }
        if let Some(spilled) = self.spilled.as_mut() {
            append_framed_chunk(spilled, chunk, stderr);
            return;
        }
        let buffered = self.stdout.len().saturating_add(self.stderr.len());
        if buffered.saturating_add(chunk.len()) <= self.limit {
            if stderr {
                self.stderr.extend_from_slice(chunk);
            } else {
                self.stdout.extend_from_slice(chunk);
            }
            return;
        }

        let mut spilled = std::mem::take(&mut self.stdout);
        if !self.stderr.is_empty() {
            spilled.extend_from_slice(STDERR_FILE_PREFIX);
            spilled.extend_from_slice(&self.stderr);
            self.stderr.clear();
        }
        append_framed_chunk(&mut spilled, chunk, stderr);
        self.spilled = Some(spilled);
    }

    fn into_spilled(mut self) -> Option<Vec<u8>> {
        let stdout = self.stdout_decoder.decode(&[], true);
        let stderr = self.stderr_decoder.decode(&[], true);
        self.observe_decoded(stdout.as_bytes(), false);
        self.observe_decoded(stderr.as_bytes(), true);
        self.spilled
    }

    fn into_background(mut self) -> BackgroundOutput {
        let stdout_decoder = std::mem::take(&mut self.stdout_decoder);
        let stderr_decoder = std::mem::take(&mut self.stderr_decoder);
        BackgroundOutput {
            initial: self.force_spilled(),
            stdout_decoder,
            stderr_decoder,
        }
    }

    fn force_spilled(mut self) -> Vec<u8> {
        let stdout = self.stdout_decoder.decode(&[], true);
        let stderr = self.stderr_decoder.decode(&[], true);
        self.observe_decoded(stdout.as_bytes(), false);
        self.observe_decoded(stderr.as_bytes(), true);
        if let Some(spilled) = self.spilled.take() {
            return spilled;
        }
        let mut framed = self.stdout;
        if !self.stderr.is_empty() {
            framed.extend_from_slice(STDERR_FILE_PREFIX);
            framed.extend_from_slice(&self.stderr);
        }
        framed
    }
}

fn append_framed_chunk(output: &mut Vec<u8>, chunk: &[u8], stderr: bool) {
    if stderr {
        output.extend_from_slice(STDERR_FILE_PREFIX);
    }
    output.extend_from_slice(chunk);
}

async fn publish_background_output(
    file: &mut Option<tokio::fs::File>,
    binding: Option<&lingxi_core::host::BackgroundTaskBinding>,
    content: &str,
) -> std::io::Result<()> {
    if content.is_empty() {
        return Ok(());
    }
    if let Some(bound) = binding {
        if let Some(sink) = bound.on_exit.as_ref().filter(|sink| sink.manages_output()) {
            return sink
                .append_output(&bound.task_id, content)
                .await
                .map_err(|error| std::io::Error::other(error.to_string()));
        }
    }
    match file.as_mut() {
        Some(file) => file.write_all(content.as_bytes()).await,
        None => Err(std::io::Error::other("background output has no writer")),
    }
}

/// Observe exit while retaining Darwin's direct-child identity anchor until
/// every live member of the owned group has stopped. Other targets keep their
/// existing Tokio wait path and process-group confirmation semantics.
async fn wait_inline_leader_exit(
    child: &mut tokio::process::Child,
    pid: u32,
) -> Result<Option<std::process::ExitStatus>, ProcessError> {
    #[cfg(target_os = "macos")]
    {
        let _ = child;
        loop {
            match super::spawn_unsafe::team_child_exited_unreaped(pid) {
                Ok(true) => return Ok(None),
                Ok(false) => tokio::time::sleep(std::time::Duration::from_millis(5)).await,
                Err(error) => return Err(ProcessError::Io(error.to_string())),
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pid;
        child
            .wait()
            .await
            .map(Some)
            .map_err(|error| ProcessError::Io(error.to_string()))
    }
}

/// Confirm SIGKILL's effect before releasing Darwin's unreaped leader anchor.
/// An uninspectable or persistently live group never counts as completed.
async fn confirm_inline_group_stopped(pid: u32) -> Result<(), ProcessError> {
    let pgid =
        nix::unistd::Pid::from_raw(i32::try_from(pid).map_err(|_| ProcessError::Unsupported)?);
    #[allow(unused_mut)]
    let mut last_denial: Option<nix::errno::Errno> = None;
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            #[cfg(target_os = "macos")]
            match super::spawn_unsafe::team_group_has_live_members(pid) {
                Ok(false) => return Ok::<(), ProcessError>(()),
                Ok(true) => {}
                Err(error) => {
                    return Err(ProcessError::Io(format!(
                        "{} process group {pid} cleanup cannot be confirmed: {error}",
                        lingxi_core::host::process::SIDE_CHAT_CLEANUP_FAILURE,
                    )))
                }
            }
            match nix::sys::signal::killpg(pgid, None) {
                Err(nix::errno::Errno::ESRCH) => return Ok(()),
                Ok(()) => {}
                // Darwin can deny kill(0) while the last killed descendant is
                // turning into a zombie. Keep waiting for positive no-live
                // evidence; the denial itself is never treated as success.
                #[cfg(target_os = "macos")]
                Err(error @ nix::errno::Errno::EPERM) => last_denial = Some(error),
                Err(error) => {
                    return Err(ProcessError::Io(format!(
                        "{} process group {pid} cleanup cannot be confirmed: {error}",
                        lingxi_core::host::process::SIDE_CHAT_CLEANUP_FAILURE,
                    )))
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| {
        ProcessError::Io(match last_denial {
            Some(error) => format!(
                "{} process group {pid} cleanup cannot be confirmed: {error}",
                lingxi_core::host::process::SIDE_CHAT_CLEANUP_FAILURE
            ),
            None => format!(
                "{} process group {pid} did not settle",
                lingxi_core::host::process::SIDE_CHAT_CLEANUP_FAILURE
            ),
        })
    })?
}

fn stop_held_foreground(pid: u32) -> Result<(), ProcessError> {
    #[cfg(test)]
    if matches!(
        std::env::var("LXS_TEST_MODE").as_deref(),
        Ok("fg_stop_failure" | "fg_timeout_failure")
    ) {
        let root = std::env::var_os("LXS_TEST_BARRIER_DIR").map(std::path::PathBuf::from);
        if root.is_some_and(|root| !root.join("foreground.retry.release").exists()) {
            return Err(ProcessError::Io("injected foreground kill failure".into()));
        }
    }
    kill_tree_force(pid)
}

fn stop_held_background(pid: u32) -> Result<(), ProcessError> {
    #[cfg(test)]
    if std::env::var("LXS_TEST_MODE").as_deref() == Ok("request_stop_denied") {
        return Err(ProcessError::Io("injected kill permission denied".into()));
    }
    kill_tree_force(pid)
}

async fn report_background_stop_error(
    binding: Option<&lingxi_core::host::BackgroundTaskBinding>,
    cause: &ProcessError,
) {
    if let Some(binding) = binding {
        if let Some(sink) = &binding.on_exit {
            sink.on_supervised_runner_settled(&binding.task_id, Err(cause.clone()))
                .await;
        }
    }
}

async fn drain_framed_output<SO, SE>(
    stdout: &mut SO,
    stderr: &mut SE,
    file: &mut Option<tokio::fs::File>,
    mut output: BackgroundOutput,
    health: Option<(&lingxi_core::host::BackgroundTaskBinding, u32)>,
    child: &mut tokio::process::Child,
    deadline: Option<tokio::time::Instant>,
) -> (std::io::Result<()>, bool)
where
    SO: AsyncRead + Unpin,
    SE: AsyncRead + Unpin,
{
    let binding = health.map(|(binding, _)| binding);
    let mut deadline_expired = false;
    let mut deadline_handled = false;
    let managed = binding
        .and_then(|bound| bound.on_exit.as_ref())
        .is_some_and(|sink| sink.manages_output());
    let stop_notify = binding
        .and_then(|b| b.on_exit.as_ref())
        .and_then(|s| s.stop_notify());
    let mut stop_handled = false;
    let mut watchdog = super::watchdog::ShellWatchdog::new(tokio::time::Instant::now());
    watchdog.observe(&output.initial);
    let mut health_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + super::watchdog::POLL_INTERVAL,
        super::watchdog::POLL_INTERVAL,
    );
    health_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut pressure_stopped = false;
    let mut first_write_error =
        publish_background_output(file, binding, &String::from_utf8_lossy(&output.initial))
            .await
            .err();
    let mut stdout_done = false;
    let mut stderr_done = false;
    let mut stdout_chunk = vec![0u8; 8192];
    let mut stderr_chunk = vec![0u8; 8192];
    loop {
        if stdout_done && stderr_done && !matches!(child.try_wait(), Ok(None)) {
            break;
        }
        let framed = tokio::select! {
            _ = async {
                if let Some(deadline) = deadline { tokio::time::sleep_until(deadline).await; }
                else { std::future::pending::<()>().await; }
            }, if !deadline_handled => {
                deadline_handled = true;
                // Do not reap the leader here: it may have exited while a
                // descendant still owns a pipe. The held, unreaped leader
                // reserves this process-group identity until the final wait.
                if let Some(pid) = child.id() {
                    deadline_expired = true;
                    if let Err(error) = kill_tree_force(pid) {
                        report_background_stop_error(binding, &error).await;
                        first_write_error.get_or_insert_with(|| std::io::Error::other(error.to_string()));
                    }
                }
                continue;
            }
            _ = async { if let Some(stop) = &stop_notify { stop.notified().await; } else { std::future::pending::<()>().await; } }, if !stop_handled => {
                stop_handled = true;
                // Keep an exited leader unreaped while its descendants hold
                // pipes, just as the deadline path does. A user stop owns the
                // outcome even if output draining crosses the later deadline.
                deadline_handled = true;
                if let Some(pid) = child.id() {
                    if let Err(error) = stop_held_background(pid) {
                        report_background_stop_error(binding, &error).await;
                        first_write_error.get_or_insert_with(|| std::io::Error::other(error.to_string()));
                    }
                }
                continue;
            }
            _ = child.wait(), if stdout_done && stderr_done => break,
            _ = health_tick.tick(), if health.is_some() && !pressure_stopped => {
                if let Some((binding, _)) = health {
                    if let Some(sink) = binding.on_exit.as_ref() {
                        if let Some(tail) = watchdog.poll(tokio::time::Instant::now()) {
                            sink.on_stall(&binding.task_id, &tail).await;
                        }
                        if super::watchdog::memory_pressure().await
                            && sink.on_memory_pressure(&binding.task_id).await {
                            pressure_stopped = true;
                            if let Some(pid) = child.id() {
                                if let Err(error) = kill_tree_force(pid) {
                                    report_background_stop_error(Some(binding), &error).await;
                                    first_write_error.get_or_insert_with(|| std::io::Error::other(error.to_string()));
                                }
                            }
                        }
                    }
                }
                continue;
            }
            result = stdout.read(&mut stdout_chunk), if !stdout_done => {
                match result {
                    Ok(0) => { stdout_done = true; output.stdout_decoder.decode(&[], true) }
                    Err(error) => { stdout_done = true; first_write_error.get_or_insert(error); output.stdout_decoder.decode(&[], true) }
                    Ok(count) => output.stdout_decoder.decode(&stdout_chunk[..count], false),
                }
            }
            result = stderr.read(&mut stderr_chunk), if !stderr_done => {
                let decoded = match result {
                    Ok(0) => { stderr_done = true; output.stderr_decoder.decode(&[], true) }
                    Err(error) => { stderr_done = true; first_write_error.get_or_insert(error); output.stderr_decoder.decode(&[], true) }
                    Ok(count) => output.stderr_decoder.decode(&stderr_chunk[..count], false),
                };
                if decoded.is_empty() { decoded } else { format!("[stderr] {decoded}") }
            }
        };
        watchdog.observe(framed.as_bytes());
        // The bounded task writer retries later generations after a failure;
        // do not silently discard all subsequent output in the process runner.
        if managed || first_write_error.is_none() {
            if let Err(error) = publish_background_output(file, binding, &framed).await {
                first_write_error.get_or_insert(error);
            }
        }
    }
    let flushed = if managed {
        match binding.and_then(|bound| bound.on_exit.as_ref().map(|sink| (bound, sink))) {
            Some((bound, sink)) => sink
                .flush_output(&bound.task_id)
                .await
                .map_err(|error| std::io::Error::other(error.to_string())),
            None => Ok(()),
        }
    } else if let Some(file) = file.as_mut() {
        file.flush().await
    } else {
        Ok(())
    };
    if let Err(error) = flushed {
        first_write_error.get_or_insert(error);
    }
    (first_write_error.map_or(Ok(()), Err), deadline_expired)
}

async fn finish_failed_foreground(
    mut child: tokio::process::Child,
    stdout: Option<tokio::process::ChildStdout>,
    stderr: Option<tokio::process::ChildStderr>,
    initial: BackgroundOutput,
    binding: Option<lingxi_core::host::BackgroundTaskBinding>,
    pid: u32,
    birth: Option<String>,
) {
    // Retain ownership across failures. After a wait error, a bare PID is not
    // enough: signal only the original process birth and wait on uncertainty.
    while let Some(held_pid) = child.id() {
        let still_original = birth.as_deref().is_some_and(|expected| {
            lingxi_core::host::live_sessions::process_start_identity(held_pid).as_deref()
                == Some(expected)
        });
        if still_original && stop_held_foreground(held_pid).is_ok() {
            break;
        }
        // A missing or changed birth identity forbids another PID-based
        // signal, but it does not prevent polling our held Child. If it exits
        // naturally, reap it and continue draining instead of retaining the
        // supervisor forever while waiting for an identity that cannot return.
        if matches!(child.try_wait(), Ok(Some(_))) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    if let (Some(mut stdout), Some(mut stderr)) = (stdout, stderr) {
        let mut file = None;
        let _ = drain_framed_output(
            &mut stdout,
            &mut stderr,
            &mut file,
            initial,
            binding.as_ref().map(|binding| (binding, pid)),
            &mut child,
            None,
        )
        .await;
    }
    while child.wait().await.is_err() {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    if let Some(binding) = binding {
        if let Some(sink) = binding.on_exit {
            sink.on_supervised_cleanup_finished(&binding.task_id).await;
        }
    }
}

#[cfg(test)]
async fn promotion_test_gate(name: &str) {
    if !matches!(
        std::env::var("LXS_TEST_MODE").as_deref(),
        Ok("promotion_cancel" | "promotion_abort")
    ) {
        return;
    }
    let Some(root) = std::env::var_os("LXS_TEST_BARRIER_DIR").map(std::path::PathBuf::from) else {
        return;
    };
    std::fs::write(root.join(format!("promotion.{name}.ready")), "ready").unwrap();
    while !root.join(format!("promotion.{name}.release")).exists() {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

async fn persist_supervised_foreground(
    command: &SandboxedCommand,
    capture: &Option<FramedOutputCapture>,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<(), ProcessError> {
    let Some((binding, sink)) = command.background_task().and_then(|binding| {
        binding
            .on_exit
            .as_ref()
            .filter(|sink| sink.stop_notify().is_some() && sink.manages_output())
            .map(|sink| (binding, sink))
    }) else {
        return Ok(());
    };
    let capture = capture.clone().unwrap_or_else(|| {
        let mut capture = FramedOutputCapture::new(usize::MAX);
        capture.observe_stdout(stdout);
        capture.observe_stderr(stderr);
        capture
    });
    let content = capture.force_spilled();
    sink.append_output(&binding.task_id, &String::from_utf8_lossy(&content))
        .await?;
    sink.flush_output(&binding.task_id).await
}

async fn report_foreground_settlement(
    command: &SandboxedCommand,
    settlement: Result<Option<i32>, ProcessError>,
) {
    if let Some(binding) = command.background_task() {
        if let Some(sink) = &binding.on_exit {
            sink.on_supervised_runner_settled(&binding.task_id, settlement)
                .await;
        }
    }
}

/// Production [`ProcessRunner`] using `tokio::process`.
pub struct PosixProcess {
    task_output_dir: PathBuf,
    task_output_root_identity: Mutex<Option<lingxi_core::host::rooted_fs::RootIdentity>>,
}

impl Default for PosixProcess {
    fn default() -> Self {
        Self {
            task_output_dir: task_output_dir(),
            task_output_root_identity: Mutex::new(None),
        }
    }
}

impl PosixProcess {
    /// Construct a new `PosixProcess` runner.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a runner whose task-output files land in `task_output_dir`.
    ///
    /// Composition roots point this at the SAME directory the task registry's
    /// output manager owns, so a backgrounded command's file is readable
    /// through the registry (claude-code has one task-output root per session:
    /// `join(bR(), sessionId, "tasks")`, 2.1.263 `src_159581235.js` @10603).
    #[must_use]
    pub fn with_task_output_dir(task_output_dir: PathBuf) -> Self {
        Self {
            task_output_dir,
            task_output_root_identity: Mutex::new(None),
        }
    }

    /// Open the output file a caller bound to this command, for append.
    ///
    /// The bound file was created by the task registry's output manager, so it
    /// already exists; the runner pins its parent directory's identity and
    /// opens without following symlinks, exactly like the runner-owned path.
    fn open_bound_output_file(
        &self,
        binding: &lingxi_core::host::BackgroundTaskBinding,
    ) -> Result<std::fs::File, ProcessError> {
        let path = &binding.output_path;
        let parent = path
            .parent()
            .ok_or_else(|| self.task_output_pin_error("bound task output has no parent"))?;
        let name = path
            .file_name()
            .map(Path::new)
            .ok_or_else(|| self.task_output_pin_error("bound task output has no file name"))?;
        let grandparent = parent
            .parent()
            .ok_or_else(|| self.task_output_pin_error("bound task output root has no parent"))?;
        let dir_name = parent
            .file_name()
            .map(Path::new)
            .ok_or_else(|| self.task_output_pin_error("bound task output root has no name"))?;
        let identity = lingxi_core::host::rooted_fs::ensure_private_directory(
            grandparent,
            dir_name,
            lingxi_core::host::rooted_fs::PRIVATE_DIR_MODE,
        )
        .map_err(|error| self.task_output_pin_error(error))?;
        lingxi_core::host::rooted_fs::open_append_file_pinned(parent, name, Some(&identity))
            .map_err(|error| self.task_output_pin_error(error))
    }

    fn task_output_pin_error(&self, error: impl std::fmt::Display) -> ProcessError {
        let message = format!(
            "task output: pin of {} refused: {error}; tasks dir moved or linked",
            self.task_output_dir.display()
        );
        tracing::warn!("{message}");
        ProcessError::Io(message)
    }

    fn pinned_task_output_root(
        &self,
    ) -> Result<lingxi_core::host::rooted_fs::RootIdentity, ProcessError> {
        let parent = self
            .task_output_dir
            .parent()
            .ok_or_else(|| self.task_output_pin_error("task output directory has no parent"))?;
        let directory_name = self
            .task_output_dir
            .file_name()
            .map(Path::new)
            .ok_or_else(|| self.task_output_pin_error("task output directory has no name"))?;
        let observed = lingxi_core::host::rooted_fs::ensure_private_directory(
            parent,
            directory_name,
            lingxi_core::host::rooted_fs::PRIVATE_DIR_MODE,
        )
        .map_err(|error| self.task_output_pin_error(error))?;
        Ok({
            let mut pinned = self
                .task_output_root_identity
                .lock()
                .map_err(|_| self.task_output_pin_error("root identity lock poisoned"))?;
            match *pinned {
                Some(expected) if expected != observed => {
                    return Err(self.task_output_pin_error("directory identity changed"));
                }
                Some(expected) => expected,
                None => {
                    *pinned = Some(observed);
                    observed
                }
            }
        })
    }

    fn open_task_output_file_with_root(
        &self,
        task_id: &str,
        expected: &lingxi_core::host::rooted_fs::RootIdentity,
    ) -> Result<(PathBuf, std::fs::File), lingxi_core::host::FsError> {
        let relative = PathBuf::from(format!("{task_id}.out"));
        let file = lingxi_core::host::rooted_fs::open_create_new_file_pinned(
            &self.task_output_dir,
            &relative,
            Some(expected),
        )?;
        Ok((self.task_output_dir.join(relative), file))
    }

    #[cfg(test)]
    fn open_task_output_file(
        &self,
        task_id: &str,
    ) -> Result<(PathBuf, std::fs::File), ProcessError> {
        let expected = self.pinned_task_output_root()?;
        self.open_task_output_file_with_root(task_id, &expected)
            .map_err(|error| self.task_output_pin_error(error))
    }

    fn create_task_output_file(&self) -> Result<(String, PathBuf, std::fs::File), ProcessError> {
        self.create_task_output_file_with(generate_task_id)
    }

    fn create_task_output_file_with<F>(
        &self,
        mut next_task_id: F,
    ) -> Result<(String, PathBuf, std::fs::File), ProcessError>
    where
        F: FnMut() -> Result<String, ProcessError>,
    {
        let expected = self.pinned_task_output_root()?;
        for _ in 0..TASK_OUTPUT_COLLISION_RETRIES {
            let task_id = next_task_id()?;
            match self.open_task_output_file_with_root(&task_id, &expected) {
                Ok((path, file)) => return Ok((task_id, path, file)),
                Err(lingxi_core::host::FsError::AlreadyExists(_)) => continue,
                Err(error) => return Err(self.task_output_pin_error(error)),
            }
        }
        Err(self.task_output_pin_error(format!(
            "could not allocate an exclusive task output after {TASK_OUTPUT_COLLISION_RETRIES} collisions"
        )))
    }

    fn spill_completed_output(
        &self,
        framed_output: &[u8],
    ) -> Result<lingxi_core::host::process::ProcessOutputFile, ProcessError> {
        use std::io::Write as _;

        let (task_id, path, mut file) = self.create_task_output_file()?;
        file.write_all(
            &framed_output[..framed_output
                .len()
                .min(lingxi_core::host::task_output::MAX_PERSISTED_OUTPUT_BYTES as usize)],
        )
        .and_then(|()| file.flush())
        .map_err(|error| ProcessError::Io(format!("write task output: {error}")))?;
        let size = u64::try_from(framed_output.len()).unwrap_or(u64::MAX);
        Ok(lingxi_core::host::process::ProcessOutputFile {
            task_id,
            path: path.to_string_lossy().into_owned(),
            size,
        })
    }

    fn completed_foreground_result(
        &self,
        stdout: &[u8],
        stderr: &[u8],
        status: std::process::ExitStatus,
        spilled_output: Option<Vec<u8>>,
    ) -> Result<lingxi_core::host::ForegroundRunResult, ProcessError> {
        let output = ProcessOutput {
            stdout: String::from_utf8_lossy(stdout).into_owned(),
            stderr: String::from_utf8_lossy(stderr).into_owned(),
            exit_code: status.code().unwrap_or(-1),
            timed_out: false,
        };
        let output_file = spilled_output
            .as_deref()
            .map(|output| self.spill_completed_output(output))
            .transpose()?;
        Ok(lingxi_core::host::ForegroundRunResult {
            outcome: lingxi_core::host::ForegroundOutcome::Completed(output),
            output_file,
        })
    }

    /// Build a `tokio::process::Command` from a sandboxed command, applying
    /// the claude-code spawn-env contract.
    ///
    /// Env-var precedence (matches claude-code `Shell.ts:317-328`):
    /// 1. Caller-supplied env vars on the [`SandboxedCommand`].
    /// 2. `LINGXI=1`, `GIT_EDITOR=true`, `AI_AGENT=<Mer("agent")>`, and
    ///    `SHELL=<inner.command>` (the last only for the bash provider) —
    ///    overwritten on top so callers cannot accidentally clobber them.
    /// 3. `LINGXI_SESSION_ID` is propagated only when the caller has
    ///    explicitly injected it through the env map (the engine layer
    ///    decides whether to set it).
    ///
    /// `SHELL` (#6) follows claude-code's `SHELL: n==="bash"?S:void 0`: it is
    /// set to the resolved shell binary ONLY for the bash provider
    /// (`bash`/`zsh` spawns) and OMITTED for the powershell provider (whose
    /// binary is `pwsh`/`powershell.exe`).
    ///
    /// `AI_AGENT` (#7) mirrors `Uot`'s `t.AI_AGENT=Mer("agent")`, which is
    /// gated on `source==="agent"` — the Bash spawn site hardcodes that, so the
    /// Bash/REPL/PowerShell tool commands get it. A HOOK command runs with
    /// `source:"harness"` (#43), so it gets NEITHER `AI_AGENT` NOR `GIT_EDITOR`;
    /// the runner detects a hook by its [`HOOK_COMMAND_AUDIT_REASON`] tag and
    /// skips both. `SHELL` needs no special-casing: a hook's `command` is a
    /// script path (not `bash`/`zsh`), so `is_bash_provider_shell` is already
    /// false and the inherited `SHELL` is removed — matching the hook env's
    /// absence of `SHELL`.
    fn build_command(cmd: &SandboxedCommand) -> Command {
        let inner = cmd.inner();
        // A hook command (`source:"harness"`) must NOT receive the Bash-spawn
        // `AI_AGENT` / `GIT_EDITOR` vars — see [`HOOK_COMMAND_AUDIT_REASON`].
        // Every other command keeps the full Bash-spawn contract.
        let is_hook_command = matches!(
            cmd.tag(),
            SandboxedTag::BypassAuditedWithReason { reason }
                if reason == HOOK_COMMAND_AUDIT_REASON
        );
        let mut tcmd = Command::new(&inner.command);
        if cmd.clear_environment() {
            tcmd.env_clear();
        }
        tcmd.args(&inner.args);
        if let Some(cwd) = &inner.cwd {
            tcmd.current_dir(cwd);
        }

        // 1. Caller env first.
        for (k, v) in &inner.env {
            tcmd.env(k, v);
        }
        // 2. Spawn-env contract (overrides anything the caller set).
        tcmd.env(ENV_LINGXI_MARKER.0, ENV_LINGXI_MARKER.1);
        // #7: claude-code `Uot` always marks child processes as a child session.
        tcmd.env(ENV_LINGXI_CHILD_SESSION.0, ENV_LINGXI_CHILD_SESSION.1);
        // #7: claude-code `Uot` injects `AI_AGENT=Mer("agent")` for the Bash
        // spawn (`source:"agent"`); a hook child (`source:"harness"`) gets
        // neither `AI_AGENT` nor `GIT_EDITOR` (#43 — the hook env is
        // `{...WO(), ...Uot(harness), LINGXI_PROJECT_DIR}`).
        if !is_hook_command {
            tcmd.env(ENV_AI_AGENT, ai_agent_value());
            tcmd.env(ENV_GIT_EDITOR.0, ENV_GIT_EDITOR.1);
        } else {
            // R-O4: strip claude-code's `WO()` auth/OTEL denylist from a hook
            // child's INHERITED env (BIN off ~195508064). A hook command runs
            // with `source:"harness"` and `WO()` `delete`s these keys from the
            // env it builds for the child, so the script can never read the
            // user's OAuth token / subscription / rate-limit tier, the
            // background-session auth handles, the resume/session bookkeeping,
            // or any OTEL telemetry config. `tokio::process::Command` inherits
            // the parent env by default (no `env_clear` here), so we
            // `env_remove` each denylisted key + sweep every inherited `OTEL_*`
            // key. A caller-supplied entry of the same name was applied above
            // (step 1) and is removed too — matching `WO()`, which deletes from
            // the FINAL merged env (`{...process.env,...}`), so a hook never
            // sees these regardless of source.
            for key in HOOK_ENV_DENYLIST {
                tcmd.env_remove(key);
            }
            // Sweep every inherited `OTEL_*` key from the parent env. We read
            // the keys (lossily, ignoring any non-UTF-8 name — an OTEL var is
            // always ASCII) and `env_remove` each match.
            for key in std::env::vars_os().filter_map(|(k, _)| k.into_string().ok()) {
                if key.starts_with(HOOK_ENV_DENY_PREFIX) {
                    tcmd.env_remove(&key);
                }
            }
        }
        // #6: SHELL only for the bash provider; powershell omits it. claude-code
        // spreads `{...WO(), SHELL: n==="bash"?S:void 0}` — for powershell the
        // `void 0` overwrites any inherited `SHELL` to `undefined`, which Node
        // drops from the child env. We mirror that by REMOVING the inherited
        // `SHELL` rather than merely not setting it.
        if is_bash_provider_shell(&inner.command) {
            tcmd.env(ENV_SHELL, &inner.command);
        } else {
            tcmd.env_remove(ENV_SHELL);
        }
        // 3. LINGXI_SESSION_ID propagated only if explicitly provided.
        if let Some(sess) = inner.env.get(ENV_LINGXI_SESSION_ID) {
            tcmd.env(ENV_LINGXI_SESSION_ID, sess);
        }
        // 4. GHA subprocess secret-scrub (`subprocessEnv()`, subprocessEnv.ts:86-97):
        //    when `LINGXI_SUBPROCESS_ENV_SCRUB` is truthy (claude-code-action's
        //    untrusted-content mode), `delete` each secret-bearing key + its
        //    `INPUT_<KEY>` GitHub-Actions twin from the child env — for BOTH the
        //    Bash and the hook child (both spawn via `subprocessEnv()`), so a
        //    prompt-injected command can't read Anthropic/cloud/Actions creds in
        //    that CI mode. Inert (no-op) without the flag — the common case.
        if lingxi_core::host::env::is_env_truthy(
            std::env::var(ENV_SUBPROCESS_ENV_SCRUB).ok().as_deref(),
        ) {
            for key in GHA_SUBPROCESS_SCRUB {
                tcmd.env_remove(key);
                tcmd.env_remove(format!("INPUT_{key}"));
            }
        }
        tcmd
    }
}

impl PosixProcess {
    async fn stream_process(
        &self,
        cmd: &SandboxedCommand,
        sink: std::sync::Arc<dyn ProcessStreamSink>,
        capture: bool,
    ) -> Result<ProcessOutput, ProcessError> {
        let inner = cmd.inner();
        let mut tcmd = Self::build_command(cmd);
        tcmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // A Monitor/streaming worker can be cancelled at any await point. Give
        // it an independent process group so the drop guard removes descendants
        // as well as the direct shell.
        attach_setsid(&mut tcmd);

        let mut child = tcmd.spawn().map_err(|e| ProcessError::Io(e.to_string()))?;
        let _agent_registration = super::agent_processes::register(cmd.process_owner(), child.id());
        let pid = child
            .id()
            .ok_or_else(|| ProcessError::Io("streaming child has no pid".into()))?;
        let mut group_guard = StreamingProcessGroupGuard(Some(pid));

        if let Some(stdin_text) = &inner.stdin {
            if let Some(mut stdin) = child.stdin.take() {
                write_child_stdin(&mut stdin, stdin_text)
                    .await
                    .map_err(|e| ProcessError::Io(e.to_string()))?;
            }
        }

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| ProcessError::Io("streaming child has no stdout pipe".into()))?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| ProcessError::Io("streaming child has no stderr pipe".into()))?;
        let stdout_sink = sink.clone();
        let stderr_sink = sink;

        let stdout_task = async move {
            let mut reader = BufReader::new(stdout);
            let mut captured = Vec::new();
            loop {
                let mut line = Vec::new();
                // A status-only stream can outlive the session. Deliver long
                // lines in bounded fragments instead of retaining the entire pipe.
                let mut limited = (&mut reader).take(if capture { u64::MAX } else { 64 * 1024 });
                let read = limited
                    .read_until(b'\n', &mut line)
                    .await
                    .map_err(|e| ProcessError::Io(e.to_string()))?;
                if read == 0 {
                    break;
                }
                if capture {
                    captured.extend_from_slice(&line);
                }
                while matches!(line.last(), Some(b'\n' | b'\r')) {
                    line.pop();
                }
                stdout_sink
                    .stdout_line(String::from_utf8_lossy(&line).into_owned())
                    .await?;
            }
            Ok::<Vec<u8>, ProcessError>(captured)
        };
        let stderr_task = async move {
            let mut captured = Vec::new();
            let mut chunk = vec![0_u8; 8 * 1024];
            loop {
                let read = stderr
                    .read(&mut chunk)
                    .await
                    .map_err(|e| ProcessError::Io(e.to_string()))?;
                if read == 0 {
                    break;
                }
                let bytes = chunk[..read].to_vec();
                if capture {
                    captured.extend_from_slice(&bytes);
                }
                stderr_sink.stderr_chunk(bytes).await?;
            }
            Ok::<Vec<u8>, ProcessError>(captured)
        };
        let execution = async {
            let (stdout, stderr, status) = tokio::try_join!(stdout_task, stderr_task, async {
                child
                    .wait()
                    .await
                    .map_err(|e| ProcessError::Io(e.to_string()))
            })?;
            Ok::<_, ProcessError>((stdout, stderr, status))
        };

        let deadline = if capture {
            Some(inner.timeout.unwrap_or(DEFAULT_TIMEOUT))
        } else {
            inner.timeout
        };
        let result = match deadline {
            Some(limit) => tokio::time::timeout(limit, execution).await.ok(),
            None => Some(execution.await),
        };
        match result {
            Some(Ok((stdout, stderr, status))) => {
                group_guard.0 = None;
                Ok(ProcessOutput {
                    stdout: String::from_utf8_lossy(&stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&stderr).into_owned(),
                    exit_code: status.code().unwrap_or(-1),
                    timed_out: false,
                })
            }
            Some(Err(error)) => {
                let _ = kill_tree_force(pid);
                group_guard.0 = None;
                let _ = child.wait().await;
                Err(error)
            }
            None => {
                let _ = kill_tree_force(pid);
                group_guard.0 = None;
                let _ = child.wait().await;
                Err(ProcessError::Timeout)
            }
        }
    }
}

#[async_trait]
impl ProcessRunner for PosixProcess {
    fn supports_inline_foreground(&self) -> bool {
        true
    }

    // On macOS the leader is reaped only after the group stops, so the exit
    // status read inside the loop is always replaced there.
    #[cfg_attr(target_os = "macos", allow(unused_assignments))]
    async fn run_inline_foreground(
        &self,
        cmd: &SandboxedCommand,
        max_output_bytes: usize,
    ) -> Result<lingxi_core::host::ForegroundRunResult, ProcessError> {
        if cmd.process_owner().is_none()
            || cmd.background_task().is_some()
            || cmd.inner().stdin.is_some()
        {
            return Err(ProcessError::Unsupported);
        }
        let mut command = Self::build_command(cmd);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        attach_setsid(&mut command);
        let mut child = command
            .spawn()
            .map_err(|error| ProcessError::Io(error.to_string()))?;
        let pid = child
            .id()
            .ok_or_else(|| ProcessError::Io("inline child has no pid".into()))?;
        let mut group_guard = StreamingProcessGroupGuard(Some(pid));
        let _owner = super::agent_processes::register(cmd.process_owner(), Some(pid));
        // Shell calls carry no stdin. Refuse unsupported callers before spawn
        // above by the same strict API rather than leaving a blocked writer.
        drop(child.stdin.take());
        let mut stdout = child.stdout.take().expect("piped inline stdout");
        let mut stderr = child.stderr.take().expect("piped inline stderr");
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut out_chunk = [0u8; 8192];
        let mut err_chunk = [0u8; 8192];
        let mut out_done = false;
        let mut err_done = false;
        let mut status = None;
        let mut leader_exited = false;
        let mut truncated = false;
        let deadline = tokio::time::sleep(cmd.inner().timeout.unwrap_or(DEFAULT_TIMEOUT));
        tokio::pin!(deadline);
        let timed_out = loop {
            if out_done && err_done && leader_exited {
                break false;
            }
            tokio::select! {
                biased;
                () = &mut deadline => break true,
                read = stdout.read(&mut out_chunk), if !out_done => {
                    match read {
                        Ok(0) | Err(_) => out_done = true,
                        Ok(count) => {
                            let keep = count.min(max_output_bytes.saturating_sub(out.len() + err.len()));
                            out.extend_from_slice(&out_chunk[..keep]);
                            truncated |= keep != count;
                        }
                    }
                }
                read = stderr.read(&mut err_chunk), if !err_done => {
                    match read {
                        Ok(0) | Err(_) => err_done = true,
                        Ok(count) => {
                            let keep = count.min(max_output_bytes.saturating_sub(out.len() + err.len()));
                            err.extend_from_slice(&err_chunk[..keep]);
                            truncated |= keep != count;
                        }
                    }
                }
                waited = wait_inline_leader_exit(&mut child, pid), if !leader_exited => {
                    status = waited?;
                    leader_exited = true;
                }
            }
        };
        if timed_out {
            let _ = kill_tree_force(pid);
            #[cfg(not(target_os = "macos"))]
            {
                status = Some(
                    tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
                        .await
                        .map_err(|_| {
                            ProcessError::Io(format!(
                                "{} process {pid} did not reap",
                                lingxi_core::host::process::SIDE_CHAT_CLEANUP_FAILURE
                            ))
                        })?
                        .map_err(|error| {
                            ProcessError::Io(format!(
                                "{} {error}",
                                lingxi_core::host::process::SIDE_CHAT_CLEANUP_FAILURE
                            ))
                        })?,
                );
            }
        }
        // A shell may exit after a child closes its pipes and keeps running.
        // Foreground completion must settle that owned group too.
        kill_tree_force(pid).map_err(|error| {
            ProcessError::Io(format!(
                "{} {error}",
                lingxi_core::host::process::SIDE_CHAT_CLEANUP_FAILURE,
            ))
        })?;
        confirm_inline_group_stopped(pid).await?;
        // The group has no live members. Disarm numeric-PGID signalling
        // before the authoritative wait can release/recycle the leader PID.
        group_guard.0 = None;
        #[cfg(target_os = "macos")]
        {
            status = Some(
                tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
                    .await
                    .map_err(|_| {
                        ProcessError::Io(format!(
                            "{} process {pid} did not reap",
                            lingxi_core::host::process::SIDE_CHAT_CLEANUP_FAILURE
                        ))
                    })?
                    .map_err(|error| {
                        ProcessError::Io(format!(
                            "{} {error}",
                            lingxi_core::host::process::SIDE_CHAT_CLEANUP_FAILURE
                        ))
                    })?,
            );
        }
        let mut stdout = String::from_utf8_lossy(&out).into_owned();
        if truncated {
            stdout.push_str("\n[Local App Chat shell output truncated at the inline limit]");
        }
        Ok(lingxi_core::host::ForegroundRunResult {
            outcome: lingxi_core::host::ForegroundOutcome::Completed(ProcessOutput {
                stdout,
                stderr: String::from_utf8_lossy(&err).into_owned(),
                exit_code: status
                    .and_then(|status| status.code())
                    .unwrap_or(TIMEOUT_KILL_EXIT_CODE),
                timed_out,
            }),
            output_file: None,
        })
    }

    fn supports_request_cancellation(&self, command: &SandboxedCommand) -> bool {
        super::supervisor::enabled(command)
    }

    fn supports_foreground_backgrounding(&self) -> bool {
        true
    }

    async fn stop_request_background(&self, handle: &ProcessHandle) -> Result<(), ProcessError> {
        lingxi_core::host::shell_supervisor::stop_and_wait(handle).await
    }

    async fn kill_owner_processes(&self, owner: &str) -> Vec<u32> {
        let owned = lingxi_core::host::agent_processes::snapshot_entries(owner);
        for &entry in &owned {
            if lingxi_core::host::shell_supervisor::kill_owned_registration(owner, entry)
                .await
                .is_none()
                && lingxi_core::host::agent_processes::is_current(owner, entry)
            {
                let _ = kill_tree_force(entry.pid);
            }
        }
        owned.into_iter().map(|entry| entry.pid).collect()
    }

    async fn run(&self, cmd: &SandboxedCommand) -> Result<ProcessOutput, ProcessError> {
        let inner = cmd.inner();
        let mut tcmd = Self::build_command(cmd);
        tcmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // On the timeout path below we `return Err(..)` and drop the
            // `Child`. Tokio's default drop does NOT kill the OS process, so a
            // timed-out `bash -c` would otherwise be orphaned and keep running
            // (the handler reports `Killed` while the process is still alive).
            // `kill_on_drop` makes the drop send SIGKILL, so the timeout
            // actually terminates the child. (Descendants escaping the direct
            // child are the `spawn_background` setsid path's concern, not the
            // foreground capture path.)
            .kill_on_drop(true);

        // PARITY 2.1.212 (print/SDK SIGTERM cleanup): in print/SDK mode, spawn the
        // foreground child in its OWN process group (`setsid`, like claude-code's
        // `detached: true`) and register its pgid so a process-level
        // SIGTERM/SIGHUP/SIGINT handler can `killpg` the whole subtree before exit
        // — `kill_on_drop` alone never fires on an abrupt signal. Interactive mode
        // leaves this off, so its spawn path is byte-identical to before.
        let print_mode_cleanup = active_children::print_mode_child_cleanup_enabled();
        if print_mode_cleanup || cmd.process_owner().is_some() {
            attach_setsid(&mut tcmd);
        }

        let mut child = tcmd.spawn().map_err(|e| ProcessError::Io(e.to_string()))?;
        let _agent_registration = super::agent_processes::register(cmd.process_owner(), child.id());
        // Register the setsid child's pgid (== pid) for the duration of this run;
        // the guard unregisters it on completion OR on future-drop (cancel).
        let _child_registration = if print_mode_cleanup {
            child.id().map(|pid| {
                active_children::register(pid);
                ChildRegistration(pid)
            })
        } else {
            None
        };
        if let Some(stdin_text) = &inner.stdin {
            if let Some(mut stdin) = child.stdin.take() {
                write_child_stdin(&mut stdin, stdin_text)
                    .await
                    .map_err(|e| ProcessError::Io(e.to_string()))?;
            }
        }

        let timeout = inner.timeout.unwrap_or(DEFAULT_TIMEOUT);
        let output = match tokio::time::timeout(timeout, child.wait_with_output()).await {
            Ok(r) => r.map_err(|e| ProcessError::Io(e.to_string()))?,
            Err(_) => return Err(ProcessError::Timeout),
        };

        Ok(ProcessOutput {
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            exit_code: output.status.code().unwrap_or(-1),
            timed_out: false,
        })
    }

    async fn run_streaming(
        &self,
        cmd: &SandboxedCommand,
        sink: std::sync::Arc<dyn ProcessStreamSink>,
    ) -> Result<ProcessOutput, ProcessError> {
        self.stream_process(cmd, sink, true).await
    }

    async fn run_streaming_status(
        &self,
        cmd: &SandboxedCommand,
        sink: std::sync::Arc<dyn ProcessStreamSink>,
    ) -> Result<ProcessOutput, ProcessError> {
        self.stream_process(cmd, sink, false).await
    }

    // PARITY 2.1.210 (timeout → move-to-background): a foreground Bash command
    // that exceeds its timeout is NOT killed — the still-running child is handed
    // off to a detached reaper that keeps draining its output into a per-task
    // file, and `MovedToBackground` is returned so the tool layer surfaces the
    // "…did not complete within its Ns timeout and was moved to the background"
    // note. The spawn preamble mirrors `run` exactly (identical env, the same
    // print/SDK-mode setsid + active-children registration) so the
    // finished-in-time path is byte-identical to `run`.
    async fn run_foreground_with_output_limit(
        &self,
        cmd: &SandboxedCommand,
        max_output_bytes: Option<usize>,
    ) -> Result<lingxi_core::host::ForegroundRunResult, ProcessError> {
        if super::supervisor::enabled(cmd) {
            return super::supervisor::execute(cmd, max_output_bytes, false).await;
        }
        let inner = cmd.inner();
        let mut tcmd = Self::build_command(cmd);
        tcmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // As in `run`: a dropped `Child` (cancellation / early return)
            // SIGKILLs the process. On the timeout→background handoff below the
            // child is MOVED into a detached reaper before this future returns,
            // so it is NOT dropped and survives; only cancellation still kills.
            .kill_on_drop(true);

        let print_mode_cleanup = active_children::print_mode_child_cleanup_enabled();
        // This path can hand its child to the background reaper or terminate
        // it at a foreground deadline. Both operations signal its owned group,
        // so the group must exist before the first fork even in an interactive
        // main-agent call with no print-mode cleanup or subagent owner.
        attach_setsid(&mut tcmd);

        let mut child =
            super::spawn_unsafe::spawn_with_capability(tcmd, cmd.background_task()).await?;
        let agent_registration = super::agent_processes::register(cmd.process_owner(), child.id());
        // Capture this before polling `wait()`: Tokio clears `Child::id()` once
        // the direct child has been reaped. A busy executor can observe the
        // timeout and the already-completed child in the same poll, so looking
        // the id up only during the background handoff is racy.
        let spawned_pid = child
            .id()
            .ok_or_else(|| ProcessError::Io("spawned child has no pid".into()))?;
        let spawned_birth = lingxi_core::host::live_sessions::process_start_identity(spawned_pid);
        let _private_group_guard = cmd
            .clear_environment()
            .then(|| StreamingProcessGroupGuard(Some(spawned_pid)));
        let child_registration = if print_mode_cleanup {
            active_children::register(spawned_pid);
            Some(ChildRegistration(spawned_pid))
        } else {
            None
        };
        let stop_notify = cmd
            .background_task()
            .and_then(|binding| binding.on_exit.as_ref())
            .and_then(|sink| sink.stop_notify());
        // A supervisor stops its command itself. Any other is cancelled by
        // dropping this future: `kill_on_drop` ends the shell only, so the
        // programs that it waits for have to be ended here.
        let mut group_guard =
            StreamingProcessGroupGuard(stop_notify.is_none().then_some(spawned_pid));
        let mut stopped = false;
        if let Some(stdin_text) = &inner.stdin {
            if let Some(mut stdin) = child.stdin.take() {
                tokio::select! {
                    result = write_child_stdin(&mut stdin, stdin_text) => {
                        if let Err(cause) = result {
                            let cause = ProcessError::Io(cause.to_string());
                            if stop_notify.is_some() {
                                let binding = cmd.background_task().cloned();
                                if let Some(bound) = &binding { if let Some(sink) = &bound.on_exit { sink.on_supervised_cleanup_pending(&bound.task_id).await; } }
                                report_foreground_settlement(cmd, Err(cause.clone())).await;
                                let stdout = child.stdout.take();
                                let stderr = child.stderr.take();
                                tokio::spawn(async move {
                                    let _child_registration = child_registration;
                                    let _agent_registration = agent_registration;
                                    finish_failed_foreground(child, stdout, stderr, BackgroundOutput::default(), binding, spawned_pid, spawned_birth).await;
                                });
                            }
                            return Err(cause);
                        }
                    }
                    _ = async { if let Some(stop) = &stop_notify { stop.notified().await; } else { std::future::pending::<()>().await; } } => {
                        stopped = true;
                        if let Err(cause) = stop_held_foreground(spawned_pid) {
                            let binding = cmd.background_task().cloned();
                            if let Some(bound) = &binding { if let Some(sink) = &bound.on_exit { sink.on_supervised_cleanup_pending(&bound.task_id).await; } }
                            report_foreground_settlement(cmd, Err(cause.clone())).await;
                            let stdout = child.stdout.take();
                            let stderr = child.stderr.take();
                            tokio::spawn(async move {
                                let _child_registration = child_registration;
                                let _agent_registration = agent_registration;
                                finish_failed_foreground(child, stdout, stderr, BackgroundOutput::default(), binding, spawned_pid, spawned_birth).await;
                            });
                            return Err(cause);
                        }
                    }
                }
            }
        }

        let timeout = inner.timeout.unwrap_or(DEFAULT_TIMEOUT);
        let mut sout = child
            .stdout
            .take()
            .ok_or_else(|| ProcessError::Io("child has no stdout pipe".into()))?;
        let mut serr = child
            .stderr
            .take()
            .ok_or_else(|| ProcessError::Io("child has no stderr pipe".into()))?;
        let mut out_buf: Vec<u8> = Vec::new();
        let mut err_buf: Vec<u8> = Vec::new();
        let mut out_done = false;
        let mut err_done = false;
        let mut read_error: Option<String> = None;
        let mut exit_status: Option<std::process::ExitStatus> = None;
        let mut framed_output = max_output_bytes.map(FramedOutputCapture::new);
        let mut framed_stdout_observed = 0usize;
        let mut framed_stderr_observed = 0usize;

        #[cfg(test)]
        if std::env::var("LXS_TEST_MODE").as_deref() == Ok("fg_timeout_failure") {
            let root = std::env::var_os("LXS_TEST_BARRIER_DIR")
                .map(std::path::PathBuf::from)
                .expect("timeout test barrier root");
            while !root.join("child.pid").exists() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
        let sleep = tokio::time::sleep(timeout);
        tokio::pin!(sleep);
        // claude-code `I_t` backgrounds a still-running FOREGROUND child by
        // calling `t.background(e)` on the live `shellCommand`. That request
        // arrives here, on the same footing as the deadline: whichever fires
        // first takes the identical move-to-background path below, so an
        // on-demand background and a timeout produce the same task record and
        // append to the same output file.
        let on_demand = cmd
            .background_task()
            .and_then(|bound| bound.on_demand.clone());
        let background_requested = async {
            match on_demand.as_ref() {
                Some(notify) => notify.notified().await,
                // No requester wired: park forever so the branch never fires.
                None => std::future::pending().await,
            }
        };
        tokio::pin!(background_requested);

        // Drive both pipes and the child's exit concurrently, bounded by the
        // deadline. Reading into buffers (rather than `wait_with_output`) keeps
        // the child + its still-open pipes in hand if the deadline fires.
        let backgrounding = loop {
            if out_done && err_done && exit_status.is_some() {
                break ForegroundBreak::Finished;
            }
            tokio::select! {
                biased;
                _ = async { if let Some(stop) = &stop_notify { stop.notified().await; } else { std::future::pending::<()>().await; } }, if !stopped => {
                    stopped = true;
                    if let Some(pid) = child.id() {
                        if let Err(cause) = stop_held_foreground(pid) {
                            let binding = cmd.background_task().cloned();
                            if let Some(bound) = &binding { if let Some(sink) = &bound.on_exit { sink.on_supervised_cleanup_pending(&bound.task_id).await; } }
                            report_foreground_settlement(cmd, Err(cause.clone())).await;
                            let initial = framed_output.unwrap_or_else(|| {
                                let mut capture = FramedOutputCapture::new(usize::MAX);
                                capture.observe_stdout(&out_buf);
                                capture.observe_stderr(&err_buf);
                                capture
                            }).into_background();
                            tokio::spawn(async move {
                                let _child_registration = child_registration;
                                let _agent_registration = agent_registration;
                                finish_failed_foreground(child, Some(sout), Some(serr), initial, binding, pid, spawned_birth).await;
                            });
                            return Err(cause);
                        }
                    } else if !out_done || !err_done {
                        let cause = ProcessError::Io("cannot stop inherited output after the child was reaped".into());
                        report_foreground_settlement(cmd, Err(ProcessError::Io(cause.to_string()))).await;
                        return Err(cause);
                    }
                }
                () = &mut sleep, if !stopped => break ForegroundBreak::Deadline,
                () = &mut background_requested, if !stopped => break ForegroundBreak::Requested,
                r = sout.read_buf(&mut out_buf), if !out_done => {
                    match r {
                        Ok(0) => out_done = true,
                        Err(error) => { out_done = true; read_error.get_or_insert_with(|| error.to_string()); },
                        Ok(_) => {
                            if let Some(capture) = framed_output.as_mut() {
                                capture.observe_stdout(&out_buf[framed_stdout_observed..]);
                                framed_stdout_observed = out_buf.len();
                            }
                        }
                    }
                }
                r = serr.read_buf(&mut err_buf), if !err_done => {
                    match r {
                        Ok(0) => err_done = true,
                        Err(error) => { err_done = true; read_error.get_or_insert_with(|| error.to_string()); },
                        Ok(_) => {
                            if let Some(capture) = framed_output.as_mut() {
                                capture.observe_stderr(&err_buf[framed_stderr_observed..]);
                                framed_stderr_observed = err_buf.len();
                            }
                        }
                    }
                }
                s = child.wait(), if exit_status.is_none() && (stop_notify.is_none() || (out_done && err_done)) => {
                    match s {
                        Ok(status) => {
                            exit_status = Some(status);
                            // What the shell has left behind may go on.
                            group_guard.0 = None;
                        }
                        Err(cause) => {
                            let cause = ProcessError::Io(cause.to_string());
                            if stop_notify.is_some() {
                                let binding = cmd.background_task().cloned();
                                if let Some(bound) = &binding { if let Some(sink) = &bound.on_exit { sink.on_supervised_cleanup_pending(&bound.task_id).await; } }
                                report_foreground_settlement(cmd, Err(cause.clone())).await;
                                let initial = framed_output.unwrap_or_else(|| {
                                    let mut capture = FramedOutputCapture::new(usize::MAX);
                                    capture.observe_stdout(&out_buf);
                                    capture.observe_stderr(&err_buf);
                                    capture
                                }).into_background();
                                tokio::spawn(async move {
                                    let _child_registration = child_registration;
                                    let _agent_registration = agent_registration;
                                    finish_failed_foreground(child, Some(sout), Some(serr), initial, binding, spawned_pid, spawned_birth).await;
                                });
                            }
                            return Err(cause);
                        }
                    }
                }
            }
        };
        group_guard.0 = None;

        if matches!(backgrounding, ForegroundBreak::Finished) {
            let status = exit_status.expect("loop breaks with a status when not timed out");
            let code = status.code();
            let persisted =
                persist_supervised_foreground(cmd, &framed_output, &out_buf, &err_buf).await;
            let result = self.completed_foreground_result(
                &out_buf,
                &err_buf,
                status,
                framed_output.and_then(FramedOutputCapture::into_spilled),
            );
            let settlement = if let Some(cause) = read_error {
                Err(ProcessError::Io(cause))
            } else if let Err(cause) = persisted {
                Err(cause)
            } else if let Err(cause) = &result {
                Err(ProcessError::Io(cause.to_string()))
            } else if !out_done || !err_done {
                Err(ProcessError::Io("output drain did not reach EOF".into()))
            } else {
                Ok(code)
            };
            report_foreground_settlement(cmd, settlement).await;
            return result;
        }

        // The timer may become ready while this future is starved by other
        // workspace work, after the OS process has already exited. Because the
        // select is deliberately timer-biased, that used to enter the
        // background branch and then fail (`Child::id()` is `None` after
        // `wait()`). An exited process cannot be moved to the background. Drain
        // any immediately available tail from its pipes, with a small bounded
        // grace period, and report the real completion instead.
        let completed_status = match exit_status.take() {
            Some(status) => Some(status),
            None => match child.try_wait() {
                Ok(status) => status,
                Err(cause) => {
                    let cause = ProcessError::Io(cause.to_string());
                    if stop_notify.is_some() {
                        let binding = cmd.background_task().cloned();
                        if let Some(bound) = &binding {
                            if let Some(sink) = &bound.on_exit {
                                sink.on_supervised_cleanup_pending(&bound.task_id).await;
                            }
                        }
                        report_foreground_settlement(cmd, Err(cause.clone())).await;
                        let initial = framed_output
                            .unwrap_or_else(|| {
                                let mut capture = FramedOutputCapture::new(usize::MAX);
                                capture.observe_stdout(&out_buf);
                                capture.observe_stderr(&err_buf);
                                capture
                            })
                            .into_background();
                        tokio::spawn(async move {
                            let _child_registration = child_registration;
                            let _agent_registration = agent_registration;
                            finish_failed_foreground(
                                child,
                                Some(sout),
                                Some(serr),
                                initial,
                                binding,
                                spawned_pid,
                                spawned_birth,
                            )
                            .await;
                        });
                    }
                    return Err(cause);
                }
            },
        };
        if let Some(status) = completed_status {
            const MAX_POST_EXIT_READS: usize = 256;
            let grace = tokio::time::sleep(std::time::Duration::from_millis(50));
            tokio::pin!(grace);
            let mut reads = 0usize;
            while !(out_done && err_done) && reads < MAX_POST_EXIT_READS {
                tokio::select! {
                    // Prefer already-buffered output/EOF over an elapsed grace
                    // timer. The read-count cap prevents a descendant that
                    // inherited the pipes from starving this loop indefinitely.
                    biased;
                    r = sout.read_buf(&mut out_buf), if !out_done => {
                        reads += 1;
                        match r {
                            Ok(0) => out_done = true,
                        Err(error) => { out_done = true; read_error.get_or_insert_with(|| error.to_string()); },
                            Ok(_) => {
                                if let Some(capture) = framed_output.as_mut() {
                                    capture.observe_stdout(&out_buf[framed_stdout_observed..]);
                                    framed_stdout_observed = out_buf.len();
                                }
                            }
                        }
                    }
                    r = serr.read_buf(&mut err_buf), if !err_done => {
                        reads += 1;
                        match r {
                            Ok(0) => err_done = true,
                        Err(error) => { err_done = true; read_error.get_or_insert_with(|| error.to_string()); },
                            Ok(_) => {
                                if let Some(capture) = framed_output.as_mut() {
                                    capture.observe_stderr(&err_buf[framed_stderr_observed..]);
                                    framed_stderr_observed = err_buf.len();
                                }
                            }
                        }
                    }
                    () = &mut grace => break,
                }
            }
            let code = status.code();
            let persisted =
                persist_supervised_foreground(cmd, &framed_output, &out_buf, &err_buf).await;
            let result = self.completed_foreground_result(
                &out_buf,
                &err_buf,
                status,
                framed_output.and_then(FramedOutputCapture::into_spilled),
            );
            let settlement = if let Some(cause) = read_error {
                Err(ProcessError::Io(cause))
            } else if let Err(cause) = persisted {
                Err(cause)
            } else if let Err(cause) = &result {
                Err(ProcessError::Io(cause.to_string()))
            } else if !out_done || !err_done {
                Err(ProcessError::Io("output drain did not reach EOF".into()))
            } else {
                Ok(code)
            };
            report_foreground_settlement(cmd, settlement).await;
            return result;
        }

        // A command the caller marked non-auto-backgroundable is KILLED at its
        // deadline instead (claude-code `Jje::#T`: with `shouldAutoBackground`
        // off the timer runs `#b(143)` rather than `background()`). The partial
        // output collected so far still comes back, with `timed_out` set, which
        // is the interrupted-result shape the tool layer already renders.
        // An EXPLICIT request always backgrounds: the caller has already decided,
        // and `shouldAutoBackground` only ever governed what the DEADLINE does.
        if matches!(backgrounding, ForegroundBreak::Deadline) && !cmd.auto_background_on_timeout() {
            let kill = stop_held_foreground(spawned_pid);
            if let Err(cause) = kill {
                let result = lingxi_core::host::ForegroundRunResult {
                    outcome: lingxi_core::host::ForegroundOutcome::Completed(ProcessOutput {
                        stdout: String::from_utf8_lossy(&out_buf).into_owned(),
                        stderr: String::from_utf8_lossy(&err_buf).into_owned(),
                        exit_code: TIMEOUT_KILL_EXIT_CODE,
                        timed_out: true,
                    }),
                    output_file: None,
                };
                let binding = cmd.background_task().cloned();
                if let Some(bound) = &binding {
                    if let Some(sink) = &bound.on_exit {
                        sink.on_supervised_cleanup_pending(&bound.task_id).await;
                    }
                }
                report_foreground_settlement(cmd, Err(cause)).await;
                let initial = framed_output
                    .unwrap_or_else(|| {
                        let mut capture = FramedOutputCapture::new(usize::MAX);
                        capture.observe_stdout(&out_buf);
                        capture.observe_stderr(&err_buf);
                        capture
                    })
                    .into_background();
                tokio::spawn(async move {
                    let _child_registration = child_registration;
                    let _agent_registration = agent_registration;
                    finish_failed_foreground(
                        child,
                        Some(sout),
                        Some(serr),
                        initial,
                        binding,
                        spawned_pid,
                        spawned_birth,
                    )
                    .await;
                });
                return Ok(result);
            }
            let status = match child.wait().await {
                Ok(status) => Some(Ok(status)),
                Err(cause) if stop_notify.is_some() => {
                    let cause = ProcessError::Io(cause.to_string());
                    let result = lingxi_core::host::ForegroundRunResult {
                        outcome: lingxi_core::host::ForegroundOutcome::Completed(ProcessOutput {
                            stdout: String::from_utf8_lossy(&out_buf).into_owned(),
                            stderr: String::from_utf8_lossy(&err_buf).into_owned(),
                            exit_code: TIMEOUT_KILL_EXIT_CODE,
                            timed_out: true,
                        }),
                        output_file: None,
                    };
                    let binding = cmd.background_task().cloned();
                    if let Some(bound) = &binding {
                        if let Some(sink) = &bound.on_exit {
                            sink.on_supervised_cleanup_pending(&bound.task_id).await;
                        }
                    }
                    report_foreground_settlement(cmd, Err(cause)).await;
                    let initial = framed_output
                        .unwrap_or_else(|| {
                            let mut capture = FramedOutputCapture::new(usize::MAX);
                            capture.observe_stdout(&out_buf);
                            capture.observe_stderr(&err_buf);
                            capture
                        })
                        .into_background();
                    tokio::spawn(async move {
                        let _child_registration = child_registration;
                        let _agent_registration = agent_registration;
                        finish_failed_foreground(
                            child,
                            Some(sout),
                            Some(serr),
                            initial,
                            binding,
                            spawned_pid,
                            spawned_birth,
                        )
                        .await;
                    });
                    return Ok(result);
                }
                Err(cause) => Some(Err(cause)),
            };
            // Preserve the public timeout result, but certify only a real wait
            // and complete drain. A descendant can retain a pipe after exit.
            let grace = tokio::time::sleep(std::time::Duration::from_millis(50));
            tokio::pin!(grace);
            while !(out_done && err_done) {
                tokio::select! {
                    biased;
                    r = sout.read_buf(&mut out_buf), if !out_done => match r {
                        Ok(0) => out_done = true,
                        Err(error) => { out_done = true; read_error.get_or_insert_with(|| error.to_string()); },
                        Ok(_) => {},
                    },
                    r = serr.read_buf(&mut err_buf), if !err_done => match r {
                        Ok(0) => err_done = true,
                        Err(error) => { err_done = true; read_error.get_or_insert_with(|| error.to_string()); },
                        Ok(_) => {},
                    },
                    () = &mut grace => break,
                }
            }
            let persisted = persist_supervised_foreground(cmd, &None, &out_buf, &err_buf).await;
            let settlement = match (kill, status, read_error, persisted) {
                (Err(cause), _, _, _) => Err(cause),
                (_, Some(Err(cause)), _, _) => Err(ProcessError::Io(cause.to_string())),
                (_, _, Some(cause), _) => Err(ProcessError::Io(cause)),
                (_, _, _, Err(cause)) => Err(cause),
                (Ok(()), Some(Ok(status)), None, Ok(())) if out_done && err_done => {
                    Ok(status.code())
                }
                _ => Err(ProcessError::Io("output drain did not reach EOF".into())),
            };
            report_foreground_settlement(cmd, settlement).await;
            return Ok(lingxi_core::host::ForegroundRunResult {
                outcome: lingxi_core::host::ForegroundOutcome::Completed(ProcessOutput {
                    stdout: String::from_utf8_lossy(&out_buf).into_owned(),
                    stderr: String::from_utf8_lossy(&err_buf).into_owned(),
                    exit_code: TIMEOUT_KILL_EXIT_CODE,
                    timed_out: true,
                }),
                output_file: None,
            });
        }

        // ===== Deadline or on-demand request → move to background =====
        // Open the per-task output through the runner's pinned, no-follow root
        // before handing the live child to a detached reaper. The partial
        // output captured before the deadline is flushed first so a `Read` on
        // the file shows everything from the start; the reaper then keeps
        // copying both pipes to the same confined file handles until EOF.
        let binding = cmd.background_task().cloned();
        let (task_id, std_file) = match binding.as_ref() {
            Some(bound) => (
                bound.task_id.clone(),
                if bound
                    .on_exit
                    .as_ref()
                    .is_some_and(|sink| sink.manages_output())
                {
                    None
                } else {
                    Some(self.open_bound_output_file(bound)?)
                },
            ),
            None => {
                let (task_id, _out_path, std_file) = self.create_task_output_file()?;
                (task_id, Some(std_file))
            }
        };
        let initial_output = framed_output
            .unwrap_or_else(|| {
                let mut capture = FramedOutputCapture::new(usize::MAX);
                capture.observe_stdout(&out_buf);
                capture.observe_stderr(&err_buf);
                capture
            })
            .into_background();
        let pid = spawned_pid;
        let exit_task_id = task_id.clone();
        let background_deadline = cmd
            .background_timeout()
            .map(|timeout| tokio::time::Instant::now() + timeout);

        tokio::spawn(async move {
            // Hold the print-mode registration for the child's remaining life so
            // an abrupt process SIGTERM can still `killpg` the backgrounded tree.
            let _child_registration = child_registration;
            let _agent_registration = agent_registration;
            let mut child = child;
            let mut file = std_file.map(tokio::fs::File::from_std);
            let (drain_result, deadline_expired) = drain_framed_output(
                &mut sout,
                &mut serr,
                &mut file,
                initial_output,
                binding.as_ref().map(|binding| (binding, pid)),
                &mut child,
                background_deadline,
            )
            .await;
            let status = child.wait().await;
            // Same one-shot exit report as the explicit-background path, so an
            // auto-backgrounded (timed-out) command settles its task record.
            if let Some(sink) = binding.and_then(|bound| bound.on_exit) {
                let code = status.as_ref().ok().and_then(|status| status.code());
                let settlement = match (drain_result, status) {
                    (Err(error), _) => Err(ProcessError::Io(error.to_string())),
                    (_, Err(error)) => Err(ProcessError::Io(error.to_string())),
                    (Ok(()), Ok(_)) => Ok(code),
                };
                sink.on_supervised_runner_settled(&exit_task_id, settlement)
                    .await;
                if deadline_expired {
                    sink.on_background_deadline_exit(&exit_task_id, code).await;
                } else {
                    sink.on_exit(&exit_task_id, code).await;
                }
            }
        });

        Ok(lingxi_core::host::ForegroundRunResult {
            outcome: lingxi_core::host::ForegroundOutcome::MovedToBackground(ProcessHandle {
                task_id,
                pid,
            }),
            output_file: None,
        })
    }

    async fn run_foreground(
        &self,
        cmd: &SandboxedCommand,
    ) -> Result<lingxi_core::host::ForegroundOutcome, ProcessError> {
        Ok(self
            .run_foreground_with_output_limit(cmd, None)
            .await?
            .outcome)
    }

    async fn run_hook_with_async_detection(
        &self,
        cmd: &SandboxedCommand,
        default_async_timeout: std::time::Duration,
    ) -> Result<HookRunOutcome, ProcessError> {
        self.run_hook_with_async_detection_observed(cmd, default_async_timeout, None)
            .await
    }

    /// SH-07 — the observed variant. Identical to the buffered one except that
    /// every chunk read off the child's stdout/stderr is pushed to `observer` as
    /// it arrives, which is what lets the hook layer run claude-code's `tWi`
    /// progress poll (oracle 2.1.238 @ 296463298) over a live accumulator.
    ///
    /// RESIDUAL: the BACKGROUNDED (`{"async":true}` first line) arm detaches the
    /// child into a drain task; upstream keeps polling it through the pending-
    /// async-hook registry (`n3m`). The port's detached drain carries no
    /// observer, so a backgrounded hook emits no further `hook_progress` frames.
    async fn run_hook_with_async_detection_observed(
        &self,
        cmd: &SandboxedCommand,
        default_async_timeout: std::time::Duration,
        observer: Option<std::sync::Arc<dyn lingxi_core::host::HookOutputObserver>>,
    ) -> Result<HookRunOutcome, ProcessError> {
        self.run_hook_with_async_detection_observed_cancellable(
            cmd,
            default_async_timeout,
            observer,
            None,
        )
        .await
    }

    async fn run_hook_with_async_detection_observed_cancellable(
        &self,
        cmd: &SandboxedCommand,
        default_async_timeout: std::time::Duration,
        observer: Option<std::sync::Arc<dyn lingxi_core::host::HookOutputObserver>>,
        cancellation: Option<tokio_util::sync::CancellationToken>,
    ) -> Result<HookRunOutcome, ProcessError> {
        if cancellation
            .as_ref()
            .is_some_and(tokio_util::sync::CancellationToken::is_cancelled)
        {
            return Err(ProcessError::Io("hook execution cancelled".into()));
        }
        let inner = cmd.inner();
        let mut tcmd = Self::build_command(cmd);
        tcmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // As in `run`: a dropped `Child` (timeout / early return) must SIGKILL
            // the process so a timed-out hook is not orphaned.
            .kill_on_drop(true);

        if cmd.process_owner().is_some() {
            attach_setsid(&mut tcmd);
        }

        let mut child = tcmd.spawn().map_err(|e| ProcessError::Io(e.to_string()))?;
        let agent_registration = super::agent_processes::register(cmd.process_owner(), child.id());
        if let Some(stdin_text) = &inner.stdin {
            if let Some(mut stdin) = child.stdin.take() {
                write_child_stdin(&mut stdin, stdin_text)
                    .await
                    .map_err(|e| ProcessError::Io(e.to_string()))?;
            }
            // `stdin` drops here → the child sees EOF on stdin.
        }

        let timeout = inner.timeout.unwrap_or(DEFAULT_TIMEOUT);
        // A single deadline bounds the whole operation, matching `run`'s single
        // `timeout(wait_with_output)` budget.
        let deadline = tokio::time::Instant::now() + timeout;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| ProcessError::Io("hook child has no stdout pipe".into()))?;
        let mut reader = BufReader::new(stdout);
        let mut first_line: Vec<u8> = Vec::new();
        match tokio::time::timeout_at(deadline, reader.read_until(b'\n', &mut first_line)).await {
            Err(_) => return Err(ProcessError::Timeout),
            Ok(Err(e)) => return Err(ProcessError::Io(e.to_string())),
            Ok(Ok(_)) => {}
        }
        // Upstream attaches its `data` listeners BEFORE writing stdin, so the
        // first line is part of the observed output too.
        if let (Some(obs), false) = (observer.as_ref(), first_line.is_empty()) {
            obs.on_chunk(&first_line, &[]).await;
        }

        // Runtime async detection: a first line of `{"async":true,...}` backgrounds
        // the hook (claude-code `hooks.ts:1117-1166`).
        if let Some(async_timeout) = parse_async_first_line(&first_line, default_async_timeout) {
            let stderr = child.stderr.take();
            // The eventual (post-marker) drained output is delivered once through
            // this channel so the hook layer can fold it back as an
            // `async_hook_response` (claude-code `registerPendingAsyncHook`).
            let (output_tx, output_rx) = tokio::sync::oneshot::channel::<ProcessOutput>();
            // Detach: drain remaining output (so the pipe never blocks the child)
            // and reap it, bounded by the async timeout; on timeout the child is
            // dropped → `kill_on_drop` SIGKILLs it.
            let owner = cmd.process_owner().map(str::to_owned);
            tokio::spawn(async move {
                let _agent_registration = agent_registration;
                let mut child = child;
                let mut drain_and_wait = Box::pin(async {
                    let mut stdout_buf = Vec::new();
                    let mut stderr_buf = Vec::new();
                    let stderr_read = async {
                        if let Some(mut se) = stderr {
                            se.read_to_end(&mut stderr_buf).await
                        } else {
                            Ok(0)
                        }
                    };
                    let (_stdout_res, _stderr_res) =
                        tokio::join!(reader.read_to_end(&mut stdout_buf), stderr_read);
                    let status = child.wait().await;
                    (stdout_buf, stderr_buf, status)
                });
                // The drained stdout is the hook's output AFTER the consumed
                // `{"async":true}` marker line — exactly the payload the fold-back
                // maps through the command-hook contract (`map_command_output`).
                let drained = if let Some(cancellation) = cancellation.clone() {
                    tokio::select! {
                        biased;
                        () = cancellation.cancelled() => {
                            if let Some(owner) = owner.as_deref() {
                                PosixProcess::new().kill_owner_processes(owner).await;
                            }
                            match tokio::time::timeout(
                                std::time::Duration::from_millis(500),
                                &mut drain_and_wait,
                            ).await {
                                Ok(result) => Some(result),
                                Err(_) => {
                                    drop(drain_and_wait);
                                    if let Some(owner) = owner.as_deref() {
                                        PosixProcess::new().kill_owner_processes(owner).await;
                                    }
                                    None
                                }
                            }
                        }
                        result = tokio::time::timeout(async_timeout, &mut drain_and_wait) => {
                            match result {
                                Ok(result) => Some(result),
                                Err(_) => {
                                    drop(drain_and_wait);
                                    if let Some(owner) = owner.as_deref() {
                                        PosixProcess::new().kill_owner_processes(owner).await;
                                    }
                                    None
                                }
                            }
                        }
                    }
                } else {
                    tokio::time::timeout(async_timeout, &mut drain_and_wait)
                        .await
                        .ok()
                };
                let was_cancelled = cancellation
                    .as_ref()
                    .is_some_and(tokio_util::sync::CancellationToken::is_cancelled);
                let output = match drained {
                    Some((stdout_buf, stderr_buf, status)) => ProcessOutput {
                        stdout: String::from_utf8_lossy(&stdout_buf).into_owned(),
                        stderr: String::from_utf8_lossy(&stderr_buf).into_owned(),
                        exit_code: status.map_or(-1, |s| s.code().unwrap_or(-1)),
                        timed_out: false,
                    },
                    None => ProcessOutput {
                        stdout: String::new(),
                        stderr: if was_cancelled {
                            "async hook was cancelled; process was terminated".to_string()
                        } else {
                            "async hook timed out; process was terminated".to_string()
                        },
                        exit_code: -1,
                        timed_out: true,
                    },
                };
                // `child` drops at end of scope → `kill_on_drop` SIGKILLs a
                // still-running (timed-out) child.
                let _ = output_tx.send(output);
            });
            return Ok(HookRunOutcome::Backgrounded {
                async_timeout,
                output: Some(output_rx),
            });
        }

        // Not async: read the rest of stdout and all of stderr CONCURRENTLY (as
        // `wait_with_output` does, so a large stderr can't deadlock the stdout
        // read), then wait — all bounded by the same deadline.
        let mut stderr_pipe = child.stderr.take();
        let obs_out = observer.clone();
        let obs_err = observer.clone();
        let complete = async {
            let mut rest: Vec<u8> = Vec::new();
            let mut stderr_buf: Vec<u8> = Vec::new();
            let stderr_read = async {
                if let Some(se) = stderr_pipe.as_mut() {
                    drain_observed(se, &mut stderr_buf, obs_err.as_ref(), true).await
                } else {
                    Ok(())
                }
            };
            let (rest_res, stderr_res) = tokio::join!(
                drain_observed(&mut reader, &mut rest, obs_out.as_ref(), false),
                stderr_read
            );
            rest_res.map_err(|e| ProcessError::Io(e.to_string()))?;
            stderr_res.map_err(|e| ProcessError::Io(e.to_string()))?;
            let status = child
                .wait()
                .await
                .map_err(|e| ProcessError::Io(e.to_string()))?;
            Ok::<_, ProcessError>((rest, stderr_buf, status))
        };

        let _agent_registration = agent_registration;
        let mut complete = Box::pin(complete);
        let completed = if let Some(cancellation) = cancellation {
            tokio::select! {
                biased;
                () = cancellation.cancelled() => {
                    if let Some(owner) = cmd.process_owner() {
                        self.kill_owner_processes(owner).await;
                    }
                    if tokio::time::timeout(
                        std::time::Duration::from_millis(500),
                        &mut complete,
                    )
                    .await
                    .is_err()
                    {
                        drop(complete);
                        if let Some(owner) = cmd.process_owner() {
                            self.kill_owner_processes(owner).await;
                        }
                    }
                    return Err(ProcessError::Io("hook execution cancelled".into()));
                }
                result = tokio::time::timeout_at(deadline, &mut complete) => {
                    result.map_err(|_| ProcessError::Timeout)?
                }
            }
        } else {
            tokio::time::timeout_at(deadline, &mut complete)
                .await
                .map_err(|_| ProcessError::Timeout)?
        };
        match completed {
            Err(e) => Err(e),
            Ok((rest, stderr_buf, status)) => {
                // Reconstruct stdout exactly: consumed first line + the rest.
                let mut stdout_bytes = first_line;
                stdout_bytes.extend_from_slice(&rest);
                Ok(HookRunOutcome::Completed(ProcessOutput {
                    stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
                    stderr: String::from_utf8_lossy(&stderr_buf).into_owned(),
                    exit_code: status.code().unwrap_or(-1),
                    timed_out: false,
                }))
            }
        }
    }

    async fn spawn_background(
        &self,
        cmd: &SandboxedCommand,
    ) -> Result<ProcessHandle, ProcessError> {
        if super::supervisor::enabled(cmd) {
            return match super::supervisor::execute(cmd, None, true).await?.outcome {
                lingxi_core::host::ForegroundOutcome::MovedToBackground(handle) => Ok(handle),
                _ => Err(ProcessError::Io(
                    "supervisor returned foreground result".into(),
                )),
            };
        }
        // When the caller bound a task identity (the Bash tool does, so the
        // model-facing id, the registry record and this file are one identity —
        // claude-code `vV`/`Xne`), write into the caller's already-created file
        // and report the caller's id. Otherwise fall back to a runner-owned
        // identity.
        //
        // Root and leaf are both opened without following symlinks. The
        // runner pins the root identity on first use, so a later rename/swap
        // fails closed instead of redirecting command output.
        let binding = cmd.background_task().cloned();
        let (task_id, file) = match binding.as_ref() {
            Some(bound) => (
                bound.task_id.clone(),
                if bound
                    .on_exit
                    .as_ref()
                    .is_some_and(|sink| sink.manages_output())
                {
                    None
                } else {
                    Some(self.open_bound_output_file(bound)?)
                },
            ),
            None => {
                let (task_id, _out_path, file) = self.create_task_output_file()?;
                (task_id, Some(file))
            }
        };

        let mut tcmd = Self::build_command(cmd);
        tcmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        attach_setsid(&mut tcmd);
        if binding
            .as_ref()
            .and_then(|b| b.on_exit.as_ref())
            .and_then(|s| s.stop_notify())
            .is_some()
        {
            tcmd.kill_on_drop(true);
        }

        let mut child = super::spawn_unsafe::spawn_with_capability(tcmd, binding.as_ref()).await?;
        let pid = child
            .id()
            .ok_or_else(|| ProcessError::Io("spawn_background: child has no pid".into()))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| ProcessError::Io("spawn_background: child has no stdout".into()))?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| ProcessError::Io("spawn_background: child has no stderr".into()))?;

        // Drain both pipes in one task so stderr chunks receive the oracle's
        // marker and the file reflects the order in which reads become ready.
        // The task also reaps the child to avoid zombies.
        let agent_registration = super::agent_processes::register(cmd.process_owner(), Some(pid));
        let exit_task_id = task_id.clone();
        let background_deadline = cmd
            .background_timeout()
            .map(|timeout| tokio::time::Instant::now() + timeout);
        tokio::spawn(async move {
            let _agent_registration = agent_registration;
            let mut file = file.map(tokio::fs::File::from_std);
            let (drain_result, deadline_expired) = drain_framed_output(
                &mut stdout,
                &mut stderr,
                &mut file,
                BackgroundOutput::default(),
                binding.as_ref().map(|binding| (binding, pid)),
                &mut child,
                background_deadline,
            )
            .await;
            #[cfg(test)]
            promotion_test_gate("reaper").await;
            let status = child.wait().await;
            // One-shot exit report so the caller can settle the task record
            // (claude-code `Ger`: terminal status from the child's result, then
            // the completion notification).
            if let Some(sink) = binding.and_then(|bound| bound.on_exit) {
                let code = status.as_ref().ok().and_then(|status| status.code());
                let settlement = match (drain_result, status) {
                    (Err(error), _) => Err(ProcessError::Io(error.to_string())),
                    (_, Err(error)) => Err(ProcessError::Io(error.to_string())),
                    (Ok(()), Ok(_)) => Ok(code),
                };
                sink.on_supervised_runner_settled(&exit_task_id, settlement)
                    .await;
                if deadline_expired {
                    sink.on_background_deadline_exit(&exit_task_id, code).await;
                } else {
                    sink.on_exit(&exit_task_id, code).await;
                }
            }
        });

        #[cfg(test)]
        promotion_test_gate("handoff").await;
        Ok(ProcessHandle { task_id, pid })
    }

    async fn acknowledge_shell(&self, handle: &ProcessHandle) -> Result<(), ProcessError> {
        lingxi_core::host::shell_supervisor::acknowledge(handle).await
    }
    async fn export_shell(
        &self,
        handle: &ProcessHandle,
    ) -> Result<lingxi_core::host::process::ShellProcessHandoff, ProcessError> {
        self.acknowledge_shell(handle).await?;
        super::supervisor::export(handle)
    }
    async fn validate_shell(
        &self,
        handoff: &lingxi_core::host::process::ShellProcessHandoff,
    ) -> Result<(), ProcessError> {
        super::supervisor::validate(handoff).await
    }
    async fn adopt_shell(
        &self,
        handoff: &lingxi_core::host::process::ShellProcessHandoff,
        sink: std::sync::Arc<dyn lingxi_core::host::BackgroundExitSink>,
    ) -> Result<ProcessHandle, ProcessError> {
        super::supervisor::adopt(handoff, sink).await
    }
    async fn release_shell(
        &self,
        handoff: &lingxi_core::host::process::ShellProcessHandoff,
    ) -> Result<(), ProcessError> {
        super::supervisor::release(handoff).await
    }
    async fn kill(&self, handle: &ProcessHandle) -> Result<(), ProcessError> {
        if let Some(result) = super::supervisor::kill(handle).await {
            return result;
        }
        // Parity: claude-code's `#doKill` calls `treeKill(pid, 'SIGKILL')` directly
        // (ShellCommand.ts:337-343) — no SIGTERM grace period. Use kill_tree_force
        // (immediate SIGKILL) instead of kill_tree_unix (SIGTERM + 5 s + SIGKILL).
        kill_tree_force(handle.pid)
    }

    fn is_available(&self) -> bool {
        true
    }
}

/// Write a command's input and close its stdin. A child that exits (or closes
/// stdin) without reading the input is not a failure — `printf ok`, `exit 0` —
/// so `EPIPE` is swallowed and the child's own exit/output stay authoritative,
/// as with Node's ignored stdin `EPIPE` upstream. Whether the child is gone
/// before the write is a scheduling race, so failing here was nondeterministic.
async fn write_child_stdin<W>(stdin: &mut W, text: &str) -> std::io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    match stdin.write_all(text.as_bytes()).await {
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        result => result,
    }
}

/// Parse a hook's first stdout line for the async-response marker
/// `{"async": true, "asyncTimeout"?: <ms>}` (claude-code's `FZe` schema).
/// Returns the effective background timeout (`asyncTimeout` ms, or
/// `default_async_timeout` when absent/zero — claude's `asyncTimeout || 15000`),
/// or `None` when the line is not that marker.
fn parse_async_first_line(
    line: &[u8],
    default_async_timeout: std::time::Duration,
) -> Option<std::time::Duration> {
    let text = std::str::from_utf8(line).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    if value.get("async") != Some(&serde_json::Value::Bool(true)) {
        return None;
    }
    let timeout = value
        .get("asyncTimeout")
        .and_then(serde_json::Value::as_u64)
        .filter(|&ms| ms > 0)
        .map_or(default_async_timeout, std::time::Duration::from_millis);
    Some(timeout)
}

/// Generate a task id unique across processes and concurrent calls. The
/// process nonce comes from the OS CSPRNG; PID prevents a fork from inheriting
/// an identical nonce/sequence namespace, and the atomic counter prevents
/// same-tick collisions inside one process.
fn generate_task_id() -> Result<String, ProcessError> {
    static PROCESS_NONCE: OnceLock<Result<u64, String>> = OnceLock::new();
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);

    let nonce = PROCESS_NONCE.get_or_init(|| {
        let mut bytes = [0u8; 8];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut random| random.read_exact(&mut bytes))
            .map(|()| u64::from_ne_bytes(bytes))
            .map_err(|error| format!("read process randomness: {error}"))
    });
    let nonce = nonce
        .as_ref()
        .map_err(|error| ProcessError::Io(error.clone()))?;
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    Ok(format!(
        "local_bash_{:x}_{nonce:016x}_{sequence:016x}",
        std::process::id()
    ))
}

#[cfg(test)]
mod failed_foreground_cleanup_tests {
    use super::*;
    use lingxi_core::host::{BackgroundExitSink, BackgroundTaskBinding};
    use std::sync::Arc;

    #[derive(Default)]
    struct Sink {
        output: std::sync::Mutex<String>,
        finished: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl BackgroundExitSink for Sink {
        fn manages_output(&self) -> bool {
            true
        }

        async fn append_output(&self, _: &str, text: &str) -> Result<(), ProcessError> {
            self.output.lock().unwrap().push_str(text);
            Ok(())
        }

        async fn on_supervised_cleanup_finished(&self, _: &str) {
            self.finished.store(true, Ordering::SeqCst);
        }

        async fn on_exit(&self, _: &str, _: Option<i32>) {}
    }

    #[tokio::test]
    async fn unknown_birth_waits_for_natural_exit_and_drains_output() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "sleep 0.15; printf natural-exit-output"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let pid = child.id().unwrap();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let sink = Arc::new(Sink::default());
        let root = tempfile::tempdir().unwrap();
        let binding = BackgroundTaskBinding {
            task_id: "unknown-birth".into(),
            output_path: root.path().join("output"),
            on_exit: Some(sink.clone()),
            on_demand: None,
        };
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            finish_failed_foreground(
                child,
                stdout,
                stderr,
                BackgroundOutput::default(),
                Some(binding),
                pid,
                None,
            ),
        )
        .await
        .expect("an exited held child must not be retained forever");
        assert_eq!(*sink.output.lock().unwrap(), "natural-exit-output");
        assert!(sink.finished.load(Ordering::SeqCst));
    }
}

#[cfg(test)]
mod async_hook_tests {
    use super::*;
    use lingxi_core::host::ProcessCommand;
    use std::collections::{HashMap, HashSet};
    use std::io::Write as _;
    use std::sync::{Arc, Barrier};
    use std::time::Duration;

    struct HookPidObserver {
        bytes: std::sync::Mutex<Vec<u8>>,
        ready: tokio::sync::Notify,
    }

    #[async_trait]
    impl lingxi_core::host::HookOutputObserver for HookPidObserver {
        async fn on_chunk(&self, stdout_delta: &[u8], _stderr_delta: &[u8]) {
            if !stdout_delta.is_empty() {
                self.bytes.lock().unwrap().extend_from_slice(stdout_delta);
                self.ready.notify_one();
            }
        }
    }

    #[test]
    fn background_utf8_decoder_preserves_every_multibyte_boundary() {
        for text in ["中", "🦀", "é", "a中🦀éz"] {
            for split in 0..=text.len() {
                let mut decoder = Utf8StreamDecoder::default();
                let first = decoder.decode(&text.as_bytes()[..split], false);
                let second = decoder.decode(&text.as_bytes()[split..], false);
                assert_eq!(
                    format!("{first}{second}{}", decoder.decode(&[], true)),
                    text
                );
            }
        }
    }

    #[test]
    fn background_transition_retains_partial_characters_before_stderr_framing() {
        let mut capture = FramedOutputCapture::new(0);
        capture.observe_stdout(&[0xe4, 0xb8]);
        capture.observe_stderr(&[0xf0, 0x9f]);
        let mut background = capture.into_background();
        assert!(background.initial.is_empty());
        assert_eq!(background.stdout_decoder.decode(&[0xad], false), "中");
        assert_eq!(background.stderr_decoder.decode(&[0xa6, 0x80], false), "🦀");
        let mut complete = FramedOutputCapture::new(0);
        complete.observe_stderr(&[0xe4, 0xb8]);
        complete.observe_stderr(&[0xad]);
        assert_eq!(complete.into_spilled().unwrap(), "[stderr] 中".as_bytes());
    }

    #[test]
    fn foreground_spill_flushes_incomplete_utf8_at_eof() {
        let mut capture = FramedOutputCapture::new(0);
        capture.observe_stdout(b"prefix\xe4\xb8");
        assert_eq!(capture.force_spilled(), "prefix\u{fffd}".as_bytes());
        let mut capture = FramedOutputCapture::new(0);
        capture.observe_stderr(&[0xf0, 0x9f]);
        assert_eq!(
            capture.into_spilled().unwrap(),
            "[stderr] \u{fffd}".as_bytes()
        );
    }

    #[tokio::test]
    async fn managed_background_drain_calls_sink_and_flushes_before_exit() {
        #[derive(Default)]
        struct Sink {
            chunks: std::sync::Mutex<String>,
            flushed: std::sync::atomic::AtomicBool,
            done: tokio::sync::Notify,
        }
        #[async_trait]
        impl lingxi_core::host::BackgroundExitSink for Sink {
            fn manages_output(&self) -> bool {
                true
            }
            async fn append_output(&self, _: &str, content: &str) -> Result<(), ProcessError> {
                self.chunks.lock().unwrap().push_str(content);
                Ok(())
            }
            async fn flush_output(&self, _: &str) -> Result<(), ProcessError> {
                self.flushed.store(true, Ordering::SeqCst);
                Ok(())
            }
            async fn on_exit(&self, _: &str, _: Option<i32>) {
                self.done.notify_one();
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let sink = Arc::new(Sink::default());
        let path = dir.path().join("no-direct-file/output");
        let command =
            sh("printf routed").with_background_task(lingxi_core::host::BackgroundTaskBinding {
                task_id: "bmanaged1".into(),
                output_path: path.clone(),
                on_exit: Some(sink.clone()),
                on_demand: None,
            });
        let process = PosixProcess::new();
        let handle = process.spawn_background(&command).await.unwrap();
        let done = tokio::time::timeout(Duration::from_secs(5), sink.done.notified()).await;
        if done.is_err() {
            let _ = process.kill(&handle).await;
        }
        done.unwrap();
        assert_eq!(*sink.chunks.lock().unwrap(), "routed");
        assert!(sink.flushed.load(Ordering::SeqCst));
        assert!(
            !path.exists(),
            "managed output must not also be written directly"
        );
    }

    #[tokio::test]
    async fn background_deadline_kills_explicit_and_handed_off_children_and_flushes_output() {
        #[derive(Default)]
        struct Sink {
            output: std::sync::Mutex<String>,
            expired: std::sync::atomic::AtomicBool,
            done: tokio::sync::Notify,
        }
        #[async_trait]
        impl lingxi_core::host::BackgroundExitSink for Sink {
            fn manages_output(&self) -> bool {
                true
            }
            async fn append_output(&self, _: &str, text: &str) -> Result<(), ProcessError> {
                self.output.lock().unwrap().push_str(text);
                Ok(())
            }
            async fn on_background_deadline_exit(&self, _: &str, _: Option<i32>) {
                self.expired.store(true, Ordering::SeqCst);
                self.done.notify_one();
            }
            async fn on_exit(&self, _: &str, _: Option<i32>) {
                self.done.notify_one();
            }
        }
        for (explicit, parent_exits) in [(true, false), (false, false), (true, true), (false, true)]
        {
            let dir = tempfile::tempdir().unwrap();
            let sink = Arc::new(Sink::default());
            let script = if parent_exits {
                "printf before; sleep 0.15; sleep 60 & printf after"
            } else {
                "printf before; sleep 0.15; printf after; exec sleep 60"
            };
            let command = sh_with_timeout(script, Duration::from_millis(100))
                .with_background_timeout(Some(Duration::from_millis(250)))
                .with_background_task(lingxi_core::host::BackgroundTaskBinding {
                    task_id: "bdeadline".into(),
                    output_path: dir.path().join("output"),
                    on_exit: Some(sink.clone()),
                    on_demand: None,
                });
            let process = PosixProcess::new();
            let handle = if explicit {
                process.spawn_background(&command).await.unwrap()
            } else {
                match process.run_foreground(&command).await.unwrap() {
                    lingxi_core::host::ForegroundOutcome::MovedToBackground(handle) => handle,
                    other => panic!("must hand off: {other:?}"),
                }
            };
            let settled = tokio::time::timeout(Duration::from_secs(5), sink.done.notified()).await;
            if settled.is_err() {
                let _ = process.kill(&handle).await;
            }
            settled.unwrap_or_else(|error| panic!(
                "background deadline settles without a foreground waiter: explicit={explicit}, parent_exits={parent_exits}, pid={}, output={:?}: {error}",
                handle.pid, *sink.output.lock().unwrap()
            ));
            assert!(
                sink.expired.load(Ordering::SeqCst),
                "explicit={explicit}, parent_exits={parent_exits}"
            );
            assert_eq!(
                *sink.output.lock().unwrap(),
                "beforeafter",
                "explicit={explicit}, parent_exits={parent_exits}"
            );
            assert!(
                lingxi_core::host::live_sessions::process_start_identity(handle.pid).is_none(),
                "held child is reaped before settlement: explicit={explicit}, parent_exits={parent_exits}"
            );
        }
    }

    #[tokio::test]
    async fn stop_after_background_leader_exit_kills_descendants_without_deadline_cause() {
        #[derive(Default)]
        struct Sink {
            stop: Arc<tokio::sync::Notify>,
            output: std::sync::Mutex<String>,
            expired: std::sync::atomic::AtomicBool,
            done: tokio::sync::Notify,
        }
        #[async_trait]
        impl lingxi_core::host::BackgroundExitSink for Sink {
            fn manages_output(&self) -> bool {
                true
            }
            fn stop_notify(&self) -> Option<Arc<tokio::sync::Notify>> {
                Some(self.stop.clone())
            }
            async fn append_output(&self, _: &str, text: &str) -> Result<(), ProcessError> {
                self.output.lock().unwrap().push_str(text);
                Ok(())
            }
            async fn on_background_deadline_exit(&self, _: &str, _: Option<i32>) {
                self.expired.store(true, Ordering::SeqCst);
                self.done.notify_one();
            }
            async fn on_exit(&self, _: &str, _: Option<i32>) {
                self.done.notify_one();
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let sink = Arc::new(Sink::default());
        let command = sh("sleep 60 & printf before-stop")
            .with_background_timeout(Some(Duration::from_secs(5)))
            .with_background_task(lingxi_core::host::BackgroundTaskBinding {
                task_id: "bstop-exited-leader".into(),
                output_path: dir.path().join("output"),
                on_exit: Some(sink.clone()),
                on_demand: None,
            });
        let process = PosixProcess::new();
        let handle = process.spawn_background(&command).await.unwrap();
        // Observe the zombie without wait/try_wait: the runner must retain its
        // process-group identity until its pipe-holding descendant is stopped.
        let exited = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let status = tokio::process::Command::new("/bin/ps")
                    .args(["-o", "stat=", "-p", &handle.pid.to_string()])
                    .output()
                    .await
                    .unwrap();
                if String::from_utf8_lossy(&status.stdout).contains('Z') {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        sink.stop.notify_one();
        let stopped = tokio::time::timeout(Duration::from_secs(1), sink.done.notified()).await;
        if stopped.is_err() {
            let _ = process.kill(&handle).await;
        }
        exited.expect("leader exits before stop without being reaped");
        stopped.expect("stop settles before the five-second background deadline");
        assert_eq!(*sink.output.lock().unwrap(), "before-stop");
        assert!(!sink.expired.load(Ordering::SeqCst));
        assert!(
            lingxi_core::host::live_sessions::process_start_identity(handle.pid).is_none(),
            "stop joins the held leader before settlement"
        );
    }

    fn sh(script: &str) -> SandboxedCommand {
        sh_with_timeout(script, Duration::from_secs(5))
    }

    /// Whether a program that the shell has started ends with it.
    async fn group_child_must(stop: bool, private: bool, cancel: bool) {
        use nix::sys::signal::{kill, Signal};
        use nix::unistd::Pid;
        let dir = tempfile::tempdir().unwrap();
        let ready = dir.path().join("ready");
        let pid_path = dir.path().join("pid");
        let quote =
            |p: &std::path::Path| format!("'{}'", p.to_str().unwrap().replace('\'', "'\\''"));
        // Redirect the grandchild's pipes so normal parent exit really returns
        // before its 30-second child. The ready handshake proves it was alive.
        let script = format!(
            "(printf ready > {}; exec /bin/sleep 30) >/dev/null 2>&1 & printf '%s' $! > {}; while [ ! -f {} ]; do /bin/sleep 0.01; done; {}",
            quote(&ready), quote(&pid_path), quote(&ready), if cancel { "wait" } else { "printf done" }
        );
        let command = sh(&script).with_clear_environment(private);
        let task = tokio::spawn(async move { PosixProcess::new().run_foreground(&command).await });
        tokio::time::timeout(Duration::from_secs(3), async {
            while !ready.exists() || !pid_path.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("owned grandchild starts");
        let pid: i32 = std::fs::read_to_string(pid_path).unwrap().parse().unwrap();
        struct Cleanup(Pid);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = kill(self.0, Signal::SIGKILL);
            }
        }
        let _cleanup = Cleanup(Pid::from_raw(pid));
        if cancel {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            assert!(matches!(
                task.await.unwrap().unwrap(),
                lingxi_core::host::ForegroundOutcome::Completed(_)
            ));
        }
        let limit = Duration::from_millis(if stop { 3_000 } else { 300 });
        let stopped = tokio::time::timeout(limit, async {
            loop {
                if matches!(
                    kill(Pid::from_raw(pid), None),
                    Err(nix::errno::Errno::ESRCH)
                ) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert_eq!(stopped.is_ok(), stop);
    }

    #[tokio::test]
    async fn private_foreground_success_kills_same_group_descendants() {
        group_child_must(true, true, false).await;
    }

    #[tokio::test]
    async fn private_foreground_cancellation_kills_same_group_descendants() {
        group_child_must(true, true, true).await;
    }

    #[tokio::test]
    async fn foreground_success_keeps_same_group_descendants() {
        group_child_must(false, false, false).await;
    }

    #[tokio::test]
    async fn foreground_cancellation_kills_same_group_descendants() {
        group_child_must(true, false, true).await;
    }

    fn sh_with_timeout(script: &str, timeout: Duration) -> SandboxedCommand {
        let pcmd = ProcessCommand {
            command: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), script.to_string()],
            cwd: None,
            env: HashMap::new(),
            timeout: Some(timeout),
            stdin: None,
        };
        SandboxedCommand::__new_sandboxed(
            pcmd,
            SandboxedTag::BypassAuditedWithReason {
                reason: HOOK_COMMAND_AUDIT_REASON.to_string(),
            },
        )
    }

    #[test]
    fn completed_output_copy_caps_bytes_but_reports_original_size() {
        let dir = tempfile::tempdir().unwrap();
        let process = PosixProcess::with_task_output_dir(dir.path().join("tasks"));
        let cap = lingxi_core::host::task_output::MAX_PERSISTED_OUTPUT_BYTES as usize;
        let bytes = vec![b'x'; cap + 3];
        let output = process.spill_completed_output(&bytes).unwrap();
        assert_eq!(output.size, cap as u64 + 3);
        assert_eq!(std::fs::metadata(output.path).unwrap().len(), cap as u64);
    }

    #[cfg(unix)]
    #[test]
    fn task_output_root_is_owner_only_and_replacement_fails_closed() {
        use std::os::unix::fs::PermissionsExt as _;

        let parent = tempfile::tempdir().unwrap();
        let output_dir = parent.path().join("tasks");
        let runner = PosixProcess::with_task_output_dir(output_dir.clone());
        let (output_path, mut file) = runner.open_task_output_file("first").unwrap();
        file.write_all(b"private output").unwrap();
        drop(file);

        assert_eq!(
            std::fs::symlink_metadata(&output_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            lingxi_core::host::rooted_fs::PRIVATE_DIR_MODE
        );
        assert_eq!(
            std::fs::symlink_metadata(&output_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            lingxi_core::host::rooted_fs::PRIVATE_FILE_MODE
        );

        std::fs::rename(&output_dir, parent.path().join("tasks-original")).unwrap();
        std::fs::create_dir(&output_dir).unwrap();
        let error = runner
            .open_task_output_file("second")
            .expect_err("a same-path directory replacement must be refused");
        assert!(error.to_string().contains("tasks dir moved or linked"));
        assert!(!output_dir.join("second.out").exists());
    }

    #[cfg(unix)]
    #[test]
    fn task_output_root_symlink_is_refused_without_touching_target() {
        let parent = tempfile::tempdir().unwrap();
        let victim = tempfile::tempdir().unwrap();
        let output_dir = parent.path().join("tasks");
        std::os::unix::fs::symlink(victim.path(), &output_dir).unwrap();
        let runner = PosixProcess::with_task_output_dir(output_dir);

        let error = runner
            .open_task_output_file("escaped")
            .expect_err("a symlinked task-output root must be refused");
        assert!(error.to_string().contains("tasks dir moved or linked"));
        assert!(!victim.path().join("escaped.out").exists());
    }

    #[test]
    fn task_output_collision_retries_without_appending_existing_bytes() {
        let parent = tempfile::tempdir().unwrap();
        let runner = PosixProcess::with_task_output_dir(parent.path().join("tasks"));
        let (occupied_path, mut occupied) = runner.open_task_output_file("collision").unwrap();
        occupied.write_all(b"do not append").unwrap();
        drop(occupied);

        let mut attempt = 0usize;
        let (task_id, fresh_path, _fresh) = runner
            .create_task_output_file_with(|| {
                attempt += 1;
                Ok(if attempt == 1 {
                    "collision".to_string()
                } else {
                    "fresh".to_string()
                })
            })
            .unwrap();

        assert_eq!(task_id, "fresh");
        assert_eq!(std::fs::read(occupied_path).unwrap(), b"do not append");
        assert_eq!(std::fs::metadata(fresh_path).unwrap().len(), 0);
    }

    #[test]
    fn concurrent_task_output_allocations_are_unique() {
        const THREADS: usize = 32;
        let parent = tempfile::tempdir().unwrap();
        let runner = Arc::new(PosixProcess::with_task_output_dir(
            parent.path().join("tasks"),
        ));
        let barrier = Arc::new(Barrier::new(THREADS));
        let threads = (0..THREADS)
            .map(|_| {
                let runner = runner.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    let (task_id, _, _) = runner.create_task_output_file().unwrap();
                    task_id
                })
            })
            .collect::<Vec<_>>();
        let ids = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<HashSet<_>>();
        assert_eq!(ids.len(), THREADS);
        assert_eq!(
            std::fs::read_dir(parent.path().join("tasks"))
                .unwrap()
                .count(),
            THREADS
        );
    }

    #[test]
    fn framed_spill_preserves_observed_chunk_order_and_stderr_markers() {
        let mut capture = FramedOutputCapture::new(0);
        capture.observe_stdout(b"out");
        capture.observe_stderr(b"err");
        capture.observe_stdout(b"tail");
        capture.observe_stderr(b"last");
        assert_eq!(
            capture.into_spilled().unwrap(),
            b"out[stderr] errtail[stderr] last"
        );

        let mut crossing = FramedOutputCapture::new(4);
        crossing.observe_stdout(b"ab");
        crossing.observe_stderr(b"cd");
        crossing.observe_stderr(b"ef");
        assert_eq!(
            crossing.into_spilled().unwrap(),
            b"ab[stderr] cd[stderr] ef"
        );
    }

    #[tokio::test]
    async fn drain_observed_preserves_output_larger_than_eight_mebibytes() {
        let payload = vec![b'x'; 8 * 1024 * 1024 + 257];
        let mut reader = payload.as_slice();
        let mut captured = Vec::new();

        drain_observed(&mut reader, &mut captured, None, false)
            .await
            .expect("drain");

        assert_eq!(captured, payload);
    }

    #[tokio::test]
    async fn foreground_output_spill_reports_rooted_identity_and_exact_bytes() {
        let parent = tempfile::tempdir().unwrap();
        let runner = PosixProcess::with_task_output_dir(parent.path().join("tasks"));
        let result = runner
            .run_foreground_with_output_limit(&sh("printf out; printf err >&2"), Some(3))
            .await
            .expect("foreground command");
        let output = match result.outcome {
            lingxi_core::host::ForegroundOutcome::Completed(output) => output,
            other => panic!("expected completed output, got {other:?}"),
        };
        assert_eq!(output.stdout, "out");
        assert_eq!(output.stderr, "err");
        let file = result.output_file.expect("output over limit spills");
        assert!(file.task_id.starts_with("local_bash_"));
        assert_eq!(file.size, 15);
        assert_eq!(std::fs::read(&file.path).unwrap(), b"out[stderr] err");
    }

    #[tokio::test]
    async fn foreground_output_under_limit_stays_inline_without_identity() {
        let parent = tempfile::tempdir().unwrap();
        let runner = PosixProcess::with_task_output_dir(parent.path().join("tasks"));
        let result = runner
            .run_foreground_with_output_limit(&sh("printf out"), Some(3))
            .await
            .expect("foreground command");
        assert!(result.output_file.is_none());
        assert!(matches!(
            result.outcome,
            lingxi_core::host::ForegroundOutcome::Completed(_)
        ));
        assert!(!parent.path().join("tasks").exists());
    }

    #[tokio::test]
    async fn local_app_inline_foreground_caps_memory_without_spool() {
        let parent = tempfile::tempdir().unwrap();
        let runner = PosixProcess::with_task_output_dir(parent.path().join("tasks"));
        let owner = format!("inline-chat-{}", std::process::id());
        let command = sh("i=0; while [ $i -lt 10000 ]; do printf abcdefgh; i=$((i+1)); done")
            .with_process_owner(Some(owner.clone()));
        let result = runner.run_inline_foreground(&command, 128).await.unwrap();
        let lingxi_core::host::ForegroundOutcome::Completed(output) = result.outcome else {
            panic!("inline process detached")
        };
        assert!(output.stdout.len() < 256);
        assert!(output.stdout.contains("truncated"));
        assert!(result.output_file.is_none());
        assert!(!parent.path().join("tasks").exists());
        assert!(lingxi_core::host::agent_processes::snapshot(&owner).is_empty());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn inline_foreground_confirms_zombie_group_before_reaping_its_leader() {
        let mut command = tokio::process::Command::new("/bin/sh");
        command.args(["-c", "exit 7"]).kill_on_drop(true);
        attach_setsid(&mut command);
        let mut child = command.spawn().unwrap();
        let pid = child.id().unwrap();
        let status = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            wait_inline_leader_exit(&mut child, pid),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            status.is_none(),
            "Darwin observer must not consume the child's exit status"
        );
        assert!(super::super::spawn_unsafe::team_child_exited_unreaped(pid).unwrap());
        kill_tree_force(pid).unwrap();
        confirm_inline_group_stopped(pid).await.unwrap();
        assert!(
            super::super::spawn_unsafe::team_child_exited_unreaped(pid).unwrap(),
            "group confirmation must retain the identity anchor"
        );
        assert_eq!(child.wait().await.unwrap().code(), Some(7));
    }

    #[tokio::test]
    async fn local_app_inline_foreground_reaps_children_that_closed_their_pipes() {
        let parent = tempfile::tempdir().unwrap();
        let runner = PosixProcess::with_task_output_dir(parent.path().join("tasks"));
        let command = sh("sleep 30 >/dev/null 2>&1 & printf '%s' \"$$\"")
            .with_process_owner(Some("inline-closed-pipes".into()));
        let result = runner.run_inline_foreground(&command, 128).await.unwrap();
        let lingxi_core::host::ForegroundOutcome::Completed(output) = result.outcome else {
            panic!("inline process detached")
        };
        let pgid = nix::unistd::Pid::from_raw(output.stdout.parse().unwrap());
        #[cfg(not(target_os = "macos"))]
        assert_eq!(
            nix::sys::signal::killpg(pgid, None),
            Err(nix::errno::Errno::ESRCH)
        );
        #[cfg(target_os = "macos")]
        {
            // An orphaned grandchild is reaped by launchd, not by this runner.
            // It may retain the old group briefly as a zombie. This is only a
            // read-only postcondition check: no signal is sent after reap.
            let absent = nix::sys::signal::killpg(pgid, None) == Err(nix::errno::Errno::ESRCH);
            assert!(
                absent
                    || matches!(
                        super::super::spawn_unsafe::team_group_has_live_members(
                            pgid.as_raw() as u32
                        ),
                        Ok(false)
                    )
            );
        }
        assert!(!parent.path().join("tasks").exists());
    }

    #[tokio::test]
    async fn local_app_inline_cancel_kills_and_reaps_before_returning() {
        let parent = tempfile::tempdir().unwrap();
        let runner = std::sync::Arc::new(PosixProcess::with_task_output_dir(
            parent.path().join("tasks"),
        ));
        let owner = format!("inline-cancel-{}", std::process::id());
        let command = sh("sleep 30 & wait").with_process_owner(Some(owner.clone()));
        let worker = {
            let runner = runner.clone();
            tokio::spawn(async move { runner.run_inline_foreground(&command, 128).await })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while lingxi_core::host::agent_processes::snapshot(&owner).is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        runner.kill_owner_processes(&owner).await;
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(
            result.outcome,
            lingxi_core::host::ForegroundOutcome::Completed(_)
        ));
        assert!(lingxi_core::host::agent_processes::snapshot(&owner).is_empty());
        assert!(!parent.path().join("tasks").exists());
    }

    #[tokio::test]
    async fn foreground_output_spill_refuses_a_replaced_root() {
        let parent = tempfile::tempdir().unwrap();
        let output_dir = parent.path().join("tasks");
        let runner = PosixProcess::with_task_output_dir(output_dir.clone());
        runner
            .run_foreground_with_output_limit(&sh("printf first"), Some(1))
            .await
            .expect("initial spill");

        std::fs::rename(&output_dir, parent.path().join("tasks-original")).unwrap();
        std::fs::create_dir(&output_dir).unwrap();
        let error = runner
            .run_foreground_with_output_limit(&sh("printf second"), Some(1))
            .await
            .expect_err("a replaced root must fail closed");
        assert!(error.to_string().contains("tasks dir moved or linked"));
        assert!(!output_dir.join("second.out").exists());
    }

    #[test]
    fn parse_async_first_line_recognizes_marker_and_timeout() {
        let def = Duration::from_millis(15_000);
        // Not the marker.
        assert!(parse_async_first_line(b"hello\n", def).is_none());
        assert!(parse_async_first_line(b"{\"async\":false}\n", def).is_none());
        assert!(parse_async_first_line(b"", def).is_none());
        // Marker without timeout → default; with 0 → default; with N → N.
        assert_eq!(
            parse_async_first_line(b"{\"async\":true}\n", def),
            Some(def)
        );
        assert_eq!(
            parse_async_first_line(b"{\"async\":true,\"asyncTimeout\":0}", def),
            Some(def)
        );
        assert_eq!(
            parse_async_first_line(b"{\"async\":true,\"asyncTimeout\":250}\n", def),
            Some(Duration::from_millis(250))
        );
    }

    #[tokio::test]
    async fn normal_hook_output_is_reconstructed_exactly() {
        // A multi-line, non-marker hook: stdout/stderr/exit must match `run`.
        let cmd = sh("printf 'line1\\nline2\\n'; printf 'err1\\n' 1>&2; exit 3");
        let outcome = PosixProcess::new()
            .run_hook_with_async_detection(&cmd, Duration::from_millis(15_000))
            .await
            .expect("runs");
        match outcome {
            HookRunOutcome::Completed(o) => {
                assert_eq!(o.stdout, "line1\nline2\n");
                assert_eq!(o.stderr, "err1\n");
                assert_eq!(o.exit_code, 3);
            }
            HookRunOutcome::Backgrounded { .. } => panic!("normal hook must not background"),
        }
    }

    /// Input larger than a pipe buffer to a child that never reads it: the
    /// parent's write always hits `EPIPE` once the child exits.
    fn ignores_large_stdin(script: &str) -> SandboxedCommand {
        let pcmd = ProcessCommand {
            command: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), script.to_string()],
            cwd: None,
            env: HashMap::new(),
            timeout: Some(Duration::from_secs(30)),
            stdin: Some("x".repeat(4 << 20)),
        };
        SandboxedCommand::__new_sandboxed(
            pcmd,
            SandboxedTag::BypassAuditedWithReason {
                reason: HOOK_COMMAND_AUDIT_REASON.to_string(),
            },
        )
    }

    #[tokio::test]
    async fn hook_that_ignores_stdin_keeps_its_output() {
        let cmd = ignores_large_stdin("exec 0<&-; printf 'A-hook\\n'");
        let outcome = PosixProcess::new()
            .run_hook_with_async_detection(&cmd, Duration::from_millis(15_000))
            .await
            .expect("a child that skips its input still completes");
        match outcome {
            HookRunOutcome::Completed(o) => {
                assert_eq!(o.stdout, "A-hook\n");
                assert_eq!(o.exit_code, 0);
            }
            HookRunOutcome::Backgrounded { .. } => panic!("normal hook must not background"),
        }
    }

    #[tokio::test]
    async fn command_that_ignores_stdin_keeps_its_output() {
        let cmd = ignores_large_stdin("exec 0<&-; printf ok");
        let output = ProcessRunner::run(&PosixProcess::new(), &cmd)
            .await
            .expect("a child that skips its input still completes");
        assert_eq!(output.stdout, "ok");
        assert_eq!(output.exit_code, 0);
    }

    #[tokio::test]
    async fn empty_output_hook_completes() {
        let cmd = sh("exit 0");
        let outcome = PosixProcess::new()
            .run_hook_with_async_detection(&cmd, Duration::from_millis(15_000))
            .await
            .expect("runs");
        match outcome {
            HookRunOutcome::Completed(o) => {
                assert_eq!(o.stdout, "");
                assert_eq!(o.exit_code, 0);
            }
            HookRunOutcome::Backgrounded { .. } => panic!("empty hook must not background"),
        }
    }

    #[tokio::test]
    async fn async_marker_backgrounds_without_blocking() {
        // Prints the marker, then sleeps far longer than the async timeout. The
        // call must return Backgrounded immediately (well under the sleep).
        let cmd = sh("echo '{\"async\":true,\"asyncTimeout\":100}'; sleep 30");
        let start = tokio::time::Instant::now();
        let outcome = PosixProcess::new()
            .run_hook_with_async_detection(&cmd, Duration::from_millis(15_000))
            .await
            .expect("runs");
        let HookRunOutcome::Backgrounded {
            async_timeout,
            output: Some(_output_rx),
        } = outcome
        else {
            panic!("async hook must background with an eventual-output handle");
        };
        // The marker's `asyncTimeout` (100ms) overrides the caller default.
        assert_eq!(async_timeout, Duration::from_millis(100));
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "async hook must not block the turn (took {:?})",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn async_marker_retains_eventual_stdout_and_stderr() {
        // The post-marker stdout/stderr + exit are drained and delivered once
        // through the eventual-output channel (the fold-back payload).
        // asyncTimeout is generous ON PURPOSE. This test asserts the FOLD-BACK
        // PAYLOAD, not the timeout, and the marker's timeout is a hard kill
        // deadline for the backgrounded process. At 1000ms it raced the
        // scheduler: under a saturated run three `echo`s can exceed a second of
        // wall clock, the hook was terminated, and the test failed with an
        // empty stdout and `timed_out: true`. A test that asserts on output
        // must not also be a wall-clock benchmark.
        let cmd =
            sh("echo '{\"async\":true,\"asyncTimeout\":60000}'; echo after; echo err 1>&2; exit 0");
        let outcome = PosixProcess::new()
            .run_hook_with_async_detection(&cmd, Duration::from_millis(15_000))
            .await
            .expect("runs");
        let HookRunOutcome::Backgrounded {
            output: Some(output_rx),
            ..
        } = outcome
        else {
            panic!("async hook must background with an eventual-output handle");
        };

        let out = tokio::time::timeout(Duration::from_secs(60), output_rx)
            .await
            .expect("eventual output must arrive before the async timeout")
            .expect("sender must not drop");
        // The consumed marker line is NOT part of the eventual output; only the
        // post-marker content is.
        assert_eq!(out.stdout, "after\n", "eventual stdout: {out:?}");
        assert_eq!(out.stderr, "err\n", "eventual stderr: {out:?}");
        assert_eq!(out.exit_code, 0);
        assert!(!out.timed_out);
    }
    #[tokio::test]
    async fn cancelling_idle_hook_reaps_its_owned_process_group() {
        let owner = format!("idle-hook-{}", std::process::id());
        let cancellation = tokio_util::sync::CancellationToken::new();
        let observer = Arc::new(HookPidObserver {
            bytes: std::sync::Mutex::new(Vec::new()),
            ready: tokio::sync::Notify::new(),
        });
        let command = sh("sleep 30 & echo $!; wait").with_process_owner(Some(owner));
        let task = tokio::spawn({
            let cancellation = cancellation.clone();
            let observer: Arc<dyn lingxi_core::host::HookOutputObserver> = observer.clone();
            async move {
                PosixProcess::new()
                    .run_hook_with_async_detection_observed_cancellable(
                        &command,
                        Duration::from_secs(10),
                        Some(observer),
                        Some(cancellation),
                    )
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(2), observer.ready.notified())
            .await
            .expect("hook emits the descendant PID before blocking");
        let child_pid = String::from_utf8(observer.bytes.lock().unwrap().clone())
            .expect("PID output is UTF-8")
            .trim()
            .to_string();
        assert!(!child_pid.is_empty(), "hook emitted a descendant PID");

        cancellation.cancel();
        let result = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("cancellation kills and reaps the hook group")
            .expect("hook runner task does not panic");
        assert!(
            matches!(result, Err(ProcessError::Io(message)) if message == "hook execution cancelled")
        );

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let mut alive = true;
        while std::time::Instant::now() < deadline {
            alive = std::process::Command::new("/bin/kill")
                .args(["-0", &child_pid])
                .status()
                .expect("kill -0 runs")
                .success();
            if !alive {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(!alive, "idle hook descendant {child_pid} must not survive");
    }
}

#[cfg(test)]
mod hook_env_tests {
    use super::*;
    use lingxi_core::host::ProcessCommand;
    use std::collections::HashMap;

    /// A sentinel pre-seeded into the caller env for `AI_AGENT` / `GIT_EDITOR`.
    /// The runner OVERWRITES these for a non-hook (Bash-spawn) command but
    /// LEAVES them for a hook command — so the child observing the sentinel vs.
    /// the runner's value tells us exactly which path ran, independently of the
    /// (claude-code-spawned) test process's own inherited env.
    const SENTINEL: &str = "__sentinel_caller_value__";

    /// Spawn `/usr/bin/env` through the runner with the given audit `reason`,
    /// pre-seeding `AI_AGENT` / `GIT_EDITOR` with [`SENTINEL`]. Returns the
    /// child's env dump.
    async fn run_env_dump(reason: &str) -> String {
        let mut env = HashMap::new();
        env.insert("AI_AGENT".to_string(), SENTINEL.to_string());
        env.insert("GIT_EDITOR".to_string(), SENTINEL.to_string());
        let pcmd = ProcessCommand {
            command: "/usr/bin/env".to_string(),
            args: vec![],
            cwd: None,
            env,
            timeout: None,
            stdin: None,
        };
        let cmd = SandboxedCommand::__new_sandboxed(
            pcmd,
            SandboxedTag::BypassAuditedWithReason {
                reason: reason.to_string(),
            },
        );
        let out = PosixProcess::new().run(&cmd).await.expect("env runs");
        out.stdout
    }

    /// A hook command (`source:"harness"`) gets neither `AI_AGENT` nor
    /// `GIT_EDITOR` from the runner — matching claude-code's `{...WO(),
    /// ...Uot(harness), LINGXI_PROJECT_DIR}` hook env, which carries neither.
    /// The pre-seeded sentinel therefore survives untouched.
    #[tokio::test]
    async fn hook_command_omits_ai_agent_and_git_editor() {
        let dump = run_env_dump(HOOK_COMMAND_AUDIT_REASON).await;
        let lines: Vec<&str> = dump.lines().collect();
        assert!(
            lines.iter().any(|l| *l == format!("AI_AGENT={SENTINEL}")),
            "runner must NOT overwrite AI_AGENT on a hook child; env was:\n{dump}",
        );
        assert!(
            lines.iter().any(|l| *l == format!("GIT_EDITOR={SENTINEL}")),
            "runner must NOT overwrite GIT_EDITOR on a hook child; env was:\n{dump}",
        );
        // The always-present `Uot` markers are still set on a hook child.
        assert!(lines.contains(&"LINGXI=1"));
        assert!(lines.contains(&"LINGXI_CHILD_SESSION=1"));
    }

    /// A non-hook command (Bash/REPL/PowerShell tool call, `source:"agent"`)
    /// keeps the full Bash-spawn contract: the runner OVERWRITES the sentinel
    /// with `AI_AGENT=<Mer("agent")>` + `GIT_EDITOR=true`.
    #[tokio::test]
    async fn tool_command_overwrites_ai_agent_and_git_editor() {
        let dump = run_env_dump("bash_tool_call").await;
        let lines: Vec<&str> = dump.lines().collect();
        assert!(
            !lines.iter().any(|l| *l == format!("AI_AGENT={SENTINEL}")),
            "runner overwrites AI_AGENT on a non-hook child; env was:\n{dump}",
        );
        assert!(
            lines
                .iter()
                .any(|l| *l == format!("AI_AGENT={}", ai_agent_value())),
            "non-hook child carries the runner's AI_AGENT value; env was:\n{dump}",
        );
        assert!(
            lines.contains(&"GIT_EDITOR=true"),
            "non-hook child carries GIT_EDITOR=true; env was:\n{dump}",
        );
    }
}

#[cfg(test)]
mod streaming_tests {
    use super::*;
    use lingxi_core::host::ProcessCommand;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::Notify;

    #[derive(Default)]
    struct RecordingSink {
        lines: Mutex<Vec<String>>,
        stderr: Mutex<Vec<u8>>,
        line_ready: Notify,
    }

    #[async_trait]
    impl ProcessStreamSink for RecordingSink {
        async fn stdout_line(&self, line: String) -> Result<(), ProcessError> {
            self.lines.lock().expect("lines lock").push(line);
            self.line_ready.notify_one();
            Ok(())
        }

        async fn stderr_chunk(&self, chunk: Vec<u8>) -> Result<(), ProcessError> {
            self.stderr.lock().expect("stderr lock").extend(chunk);
            Ok(())
        }
    }

    fn stream_sh(script: &str, timeout: Duration) -> SandboxedCommand {
        SandboxedCommand::__new_sandboxed(
            ProcessCommand {
                command: "/bin/sh".to_string(),
                args: vec!["-c".to_string(), script.to_string()],
                cwd: None,
                env: HashMap::new(),
                timeout: Some(timeout),
                stdin: None,
            },
            SandboxedTag::BypassAuditedWithReason {
                reason: "monitor_task_test".to_string(),
            },
        )
    }

    #[tokio::test]
    async fn streaming_status_keeps_no_copy_and_bounds_long_lines() {
        let sink = Arc::new(RecordingSink::default());
        let cmd = stream_sh(
            "head -c 262144 /dev/zero; printf err >&2",
            Duration::from_secs(10),
        );
        let out = PosixProcess::new()
            .run_streaming_status(&cmd, sink.clone())
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert!(out.stdout.is_empty() && out.stderr.is_empty());
        let lines = sink.lines.lock().unwrap();
        assert!(lines.iter().all(|x| x.len() <= 64 * 1024));
        assert_eq!(lines.iter().map(String::len).sum::<usize>(), 262144);
        assert_eq!(&*sink.stderr.lock().unwrap(), b"err");
    }

    #[tokio::test]
    async fn streaming_delivers_a_line_before_process_exit() {
        let sink = Arc::new(RecordingSink::default());
        // The child BLOCKS until this test releases it, so `!task.is_finished()`
        // is not a race at all: the process physically cannot have exited while
        // the gate file is absent.
        //
        // This used to be `sleep 0.4`, then `sleep 3`, on the theory that a wide
        // enough window beats scheduler jitter. It does not — the assertion is
        // still "did the child outlive my thread being descheduled", and under
        // full-suite load the answer is occasionally no. Widening a timing window
        // makes a race rarer and slower, never absent. A gate the test owns
        // removes the timing question instead of enlarging it.
        let gate_dir = tempfile::tempdir().expect("gate dir");
        let gate = gate_dir.path().join("release");
        let command = stream_sh(
            &format!(
                "printf 'ready\\n'; while [ ! -f '{}' ]; do sleep 0.01; done; printf 'done\\n'",
                gate.display()
            ),
            Duration::from_secs(60),
        );
        let task_sink: Arc<dyn ProcessStreamSink> = sink.clone();
        let task =
            tokio::spawn(
                async move { PosixProcess::new().run_streaming(&command, task_sink).await },
            );

        tokio::time::timeout(Duration::from_secs(30), sink.line_ready.notified())
            .await
            .expect("first line is delivered live");
        // NOTE which assertion is doing the work. Reaching this line at all is
        // the proof: the child cannot exit before the gate below, so a runner
        // that buffered until exit would never notify, and the timeout above
        // would fire. Verified by planting exactly that — a child that prints
        // nothing until released fails with `first line is delivered live`.
        //
        // The check below is then nearly structural. It is kept as a tripwire on
        // the GATE rather than on streaming: if the gate ever stopped holding the
        // child, this is what would notice.
        assert!(
            !task.is_finished(),
            "streaming must not wait for process exit"
        );
        // Only now can the child finish.
        std::fs::write(&gate, b"go").expect("release the child");
        let output = task
            .await
            .expect("runner task joins")
            .expect("command succeeds");
        assert_eq!(output.stdout, "ready\ndone\n");
        assert_eq!(
            sink.lines.lock().expect("lines lock").as_slice(),
            ["ready", "done"]
        );
    }

    #[tokio::test]
    async fn streaming_drains_large_stderr_without_deadlock() {
        let sink = Arc::new(RecordingSink::default());
        let command = stream_sh(
            "dd if=/dev/zero bs=1024 count=256 1>&2 2>/dev/null; printf 'ok\\n'",
            Duration::from_secs(5),
        );
        let output = PosixProcess::new()
            .run_streaming(&command, sink.clone())
            .await
            .expect("large stderr is drained concurrently");
        assert_eq!(output.stdout, "ok\n");
        assert_eq!(output.stderr.len(), 256 * 1024);
        assert_eq!(sink.stderr.lock().expect("stderr lock").len(), 256 * 1024);
    }

    /// claude-code `I_t` starts by calling `t.background(e)` on the LIVE
    /// `shellCommand`, which is how Ctrl+B and background-all reach a command
    /// that is still running in the foreground. The request lands on the same
    /// footing as the deadline: same move-to-background path, same task id,
    /// same output file.
    #[tokio::test]
    async fn an_on_demand_request_moves_a_running_foreground_child_to_the_background() {
        let dir = tempfile::tempdir().expect("tempdir");
        let output_path = dir.path().join("armed.output");
        std::fs::write(&output_path, b"").expect("seed the bound output file");
        let notify = Arc::new(tokio::sync::Notify::new());

        // A 60 s timeout that will NOT fire: only the request can end this wait,
        // so a pass cannot be the deadline in disguise.
        let command = stream_sh("echo started; sleep 60", Duration::from_secs(60))
            .with_background_task(lingxi_core::host::BackgroundTaskBinding {
                task_id: "btestid01".to_string(),
                output_path: output_path.clone(),
                on_exit: None,
                on_demand: Some(notify.clone()),
            });

        let requester = notify.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            requester.notify_one();
        });

        let result = tokio::time::timeout(
            Duration::from_secs(10),
            PosixProcess::new().run_foreground_with_output_limit(&command, None),
        )
        .await
        .expect("the request must end the foreground wait well before the deadline")
        .expect("the run itself must not error");

        let handle = match result.outcome {
            lingxi_core::host::ForegroundOutcome::MovedToBackground(handle) => handle,
            other => panic!("expected MovedToBackground, got {other:?}"),
        };
        // The BOUND identity is reported, not a runner-minted one: an on-demand
        // background must be addressable by the row that asked for it.
        assert_eq!(handle.task_id, "btestid01");

        // And the child really is still running, still writing to the bound
        // file — otherwise this would be a kill wearing a background's clothes.
        for _ in 0..40 {
            if std::fs::read(&output_path).is_ok_and(|b| b.windows(7).any(|w| w == b"started")) {
                let _ = kill_tree_force(handle.pid);
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = kill_tree_force(handle.pid);
        panic!(
            "the detached child never reached the bound output file: {:?}",
            std::fs::read_to_string(&output_path)
        );
    }

    #[tokio::test]
    async fn streaming_timeout_kills_the_command() {
        let sink: Arc<dyn ProcessStreamSink> = Arc::new(RecordingSink::default());
        let command = stream_sh("sleep 30", Duration::from_millis(50));
        let error = PosixProcess::new()
            .run_streaming(&command, sink)
            .await
            .expect_err("deadline must stop the command");
        assert!(matches!(error, ProcessError::Timeout));
    }

    #[tokio::test]
    async fn dropping_streaming_future_kills_process_group() {
        let sink = Arc::new(RecordingSink::default());
        let command = stream_sh("echo $$; sleep 30", Duration::from_secs(60));
        let task_sink: Arc<dyn ProcessStreamSink> = sink.clone();
        let task =
            tokio::spawn(
                async move { PosixProcess::new().run_streaming(&command, task_sink).await },
            );
        tokio::time::timeout(Duration::from_secs(2), sink.line_ready.notified())
            .await
            .expect("shell pid is emitted");
        let pid = sink.lines.lock().expect("lines lock")[0].clone();

        task.abort();
        let _ = task.await;
        // Poll until the shell is reaped rather than sleeping a fixed 100ms and
        // asserting once. Reaping is the kernel's schedule, not ours: a single
        // fixed wait turns "slower than usual" into "leaked a process", which is
        // a false failure under load. The deadline still fails a real leak — a
        // surviving `sleep 30` is alive for every one of these polls.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut alive = true;
        while std::time::Instant::now() < deadline {
            alive = std::process::Command::new("/bin/kill")
                .args(["-0", &pid])
                .status()
                .expect("kill -0 runs")
                .success();
            if !alive {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(!alive, "cancelled streaming shell {pid} must not survive");
    }
}

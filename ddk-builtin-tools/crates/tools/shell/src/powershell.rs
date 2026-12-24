//! `PowerShellTool` — runs a PowerShell command.
//!
//! Windows: sandboxed commands require the native Bridge AppContainer runner.
//! Other:   resolves `pwsh` via PATH; sandbox dispatch is identical to BashTool.
//!
//! See spec §7 wire identifiers (PowerShell row).

use crate::bash::{
    background_description_source, background_ends_with_final_response,
    bash_background_max_timeout_ms, ephemeral_id, output_path, resolve_background_timeout_ms,
    with_cwd_reset_warning, without_background, BackgroundRequestSettled, BackgroundedCommand,
    BashTool, BASH_BACKGROUND_DEFAULT_TIMEOUT_MS,
};
use crate::prompt::{background_tasks_disabled, background_usage_note};
use crate::shared::strip_ansi_count;
use async_trait::async_trait;
use lingxi_core::host::agent_processes::is_stop_pending;
use lingxi_core::host::shell_support::format_duration_ms;
use lingxi_core::host::task_registry::TaskBackgroundReason;
use lingxi_core::host::ForegroundOutcome;
use mobile_linux_api::{ProcessError, ProcessOutput};
use once_cell::sync::Lazy;
use permission::powershell_containment::normalize_cmdlet;
use permission::result::PermissionMetadata;
use permission::{PermissionDecisionReason, PermissionResult};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use telemetry::sink::{AnalyticsValue, LogEventMetadata};
use telemetry::tengu::tool::{POWERSHELL_COMPLETED, POWERSHELL_FAILED, POWERSHELL_STARTED};
use tool_api::context::{ToolCancellationScope, ToolUseContext};
use tool_api::progress::ToolProgressSender;
use tool_api::tool_trait::{
    DescriptionOptions, PromptOptions, Tool, ToolCallResult, ToolError, ToolInputRepairMetadata,
    ToolInputRepairSchema, ToolInputSchemaProvenance, ToolStaticContext, ValidationError,
};
use tool_api::util::output_truncation::MAX_TOOL_OUTPUT_LENGTH;
use tool_api::BuiltinToolContext;

/// Windows PowerShell executable.
pub const POWERSHELL_BIN_WINDOWS: &str = "powershell.exe";
/// Cross-platform PowerShell executable.
pub const POWERSHELL_BIN_UNIX: &str = "pwsh";
/// 2-minute default timeout — matches BashTool.
pub const POWERSHELL_DEFAULT_TIMEOUT_MS: u64 = 120_000;
/// 10-minute maximum timeout.
pub const POWERSHELL_MAX_TIMEOUT_MS: u64 = 600_000;
/// Tool name byte-lock.
pub const TOOL_NAME: &str = "PowerShell";

/// What claude-code appends to every command: `pwsh -Command` alone turns each
/// failure of a native program into exit code 1, and `grep` 2 or `robocopy` 8
/// would read as success. In between, the command tells its folder. In strict
/// mode it would be an error that no program has set `$LASTEXITCODE`.
const TAKE_EXIT_CODE: &str = "\
\n; $_ok = $?; Set-StrictMode -Off\
; $_ec = if ($null -ne $LASTEXITCODE) { $LASTEXITCODE } elseif ($_ok) { 0 } else { 1 }";
/// `SetShouldExit` rather than `exit`, which drops output that is still being
/// formatted.
const KEEP_EXIT_CODE: &str = "\
\n; if ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') { $host.SetShouldExit($_ec) } else { exit $_ec }";
/// Tells the folder from inside a sandbox: as for Bash, the tracking file is
/// opened outside, as descriptor 3. macOS denies `/dev/fd/3` there.
const CWD_TO_DESCRIPTOR_3: &str = "\
\n; try { $_f = [IO.FileStream]::new([Microsoft.Win32.SafeHandles.SafeFileHandle]::new([IntPtr]3, $false), [IO.FileAccess]::Write)\
; $_b = [Text.Encoding]::UTF8.GetBytes((Get-Location -PSProvider FileSystem).ProviderPath); $_f.Write($_b, 0, $_b.Length); $_f.Dispose() } catch { }";
/// Without a profile: the exit code of a program it runs would count as the
/// command's.
const PWSH_FLAGS: [&str; 3] = ["-NoProfile", "-NonInteractive", "-Command"];

/// Refusal surfaced on Windows when the sandbox is enabled but the policy
/// disallows unsandboxed commands. Windows has no sandbox backend (PowerShell
/// cannot be wrapped), so a sandbox-required policy means the command MUST NOT
/// run — we refuse rather than silently running it unsandboxed.
pub const WINDOWS_SANDBOX_POLICY_REFUSAL: &str =
    "Sandbox is required by policy but is not available on Windows; PowerShell commands \
     cannot be run. Use the `/sandbox` command to adjust restrictions, or allow \
     unsandboxed commands.";

/// Does the Windows sandbox policy forbid running this command at all? — the
/// testable core of the `call`/`validate_input` refusal guards. On Windows the
/// sandbox cannot wrap PowerShell, so when the sandbox is `enabled` AND the
/// policy does NOT allow unsandboxed commands, the command must be refused.
/// Factored out so the matrix is testable on non-Windows hosts.
#[must_use]
fn windows_sandbox_policy_refuses(enabled: bool, allow_unsandboxed: bool) -> bool {
    enabled && !allow_unsandboxed
}

/// Locate the PowerShell binary appropriate for the host.
///
/// - On Windows: returns `Some("powershell.exe")` unconditionally; the OS resolves it.
/// - On other OSes: scans `$PATH` for an entry containing `pwsh`. Returns `None` if absent.
#[must_use]
pub fn resolve_powershell_path() -> Option<PathBuf> {
    if cfg!(target_os = "windows") {
        Some(PathBuf::from(POWERSHELL_BIN_WINDOWS))
    } else {
        let path_env = std::env::var_os("PATH")?;
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join(POWERSHELL_BIN_UNIX);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }
}

fn source_u64_at(
    input: &lingxi_core::types::utf16_json::Utf16JsonProjection,
    pointer: &str,
) -> Option<u64> {
    let value = input.number_at(pointer)?;
    (value.is_finite() && value >= 0.0 && value.fract() == 0.0 && value < u64::MAX as f64)
        .then_some(value as u64)
}

/// Writes the folder in which the command ends to `file`, also after a failure.
fn cwd_to_file(file: &std::path::Path) -> String {
    format!(
        "\n; try {{ (Get-Location -PSProvider FileSystem).ProviderPath | Out-File -LiteralPath '{}' -Encoding utf8 -NoNewline -ErrorAction Stop }} catch {{ }}",
        file.display().to_string().replace('\'', "''")
    )
}

/// The point of a sleep is to finish: claude-code does not move a command that
/// starts with one to the background at its timeout.
fn starts_with_sleep(command: &str) -> bool {
    command
        .split_whitespace()
        .next()
        .is_some_and(|word| normalize_cmdlet(word) == "start-sleep")
}

/// Whether the command contains something like `cd`.
fn changes_cwd(command: &str) -> bool {
    command
        .split(|c: char| c.is_whitespace() || ";|&(){}".contains(c))
        .any(|word| {
            matches!(
                normalize_cmdlet(word).as_str(),
                "set-location" | "push-location" | "pop-location"
            )
        })
}

/// The `timeout` of a call. In the background it limits how long the command may
/// run, as for Bash.
fn timeout_ms(
    input: &lingxi_core::types::utf16_json::Utf16JsonProjection,
    run_bg: bool,
) -> Result<u64, String> {
    let timeout = source_u64_at(input, "/timeout").unwrap_or(POWERSHELL_DEFAULT_TIMEOUT_MS);
    let limit = if run_bg {
        bash_background_max_timeout_ms()
    } else {
        POWERSHELL_MAX_TIMEOUT_MS
    };
    if timeout > limit {
        return Err(format!("timeout {timeout} exceeds limit {limit}"));
    }
    Ok(timeout)
}

/// Build the PowerShell tool-result `data` payload for a finished command.
///
/// `is_error` runs through the 2.1.196 exit-code reinterpretation
/// (claude-code `Wja`, `powershell_semantics.rs`): grep-family / `git diff` /
/// `git grep` exit 1 = "no matches" / "differences found", NOT an error;
/// robocopy grades 0-7 succeed. When the exit code carries a semantic
/// meaning or the command failed, `returnCodeInterpretation` is added (the
/// binary's result data `returnCodeInterpretation: E.message`); it is omitted
/// otherwise. A timeout is always an error.
#[must_use]
fn powershell_result_data(
    cmd_str: &str,
    exit_code: i32,
    timed_out: bool,
    stdout: &str,
    stderr: &str,
    truncated: bool,
) -> Value {
    let interp =
        crate::powershell_semantics::interpret_powershell_command_result(cmd_str, exit_code);
    let mut data = json!({
        "exit_code": exit_code,
        "stdout":    stdout,
        "stderr":    stderr,
        "is_error":  interp.is_error || timed_out,
        "timed_out": timed_out,
        "truncated": truncated,
    });
    if let Some(msg) = interp.into_return_code_interpretation(exit_code) {
        data["returnCodeInterpretation"] = json!(msg);
    }
    data
}

/// `PowerShellTool` — same shape as BashTool but routes through pwsh on Unix
/// and powershell.exe on Windows.
#[derive(Clone)]
pub struct PowerShellTool {
    ctx: BuiltinToolContext,
    /// Keeps the working directory and the commands in the background, in the same
    /// way for both shells.
    shell: BashTool,
}

impl PowerShellTool {
    /// Construct a fresh tool bound to the given builtin context.
    #[must_use]
    pub fn new(ctx: BuiltinToolContext) -> Self {
        let bash = BashTool::new(ctx.clone());
        Self::beside(ctx, &bash)
    }

    /// The PowerShell of a session that has `bash` too: a `cd` in one of the two
    /// shells moves both.
    #[must_use]
    pub fn beside(ctx: BuiltinToolContext, bash: &BashTool) -> Self {
        Self {
            ctx,
            shell: bash.clone(),
        }
    }

    fn has_background_mode(&self) -> bool {
        !self.ctx.requires_inline_foreground()
            && self.ctx.isolated_shell.is_none()
            && !background_tasks_disabled()
    }

    /// The native sandbox of Windows gives a command none of the host's folders.
    fn has_persistent_cwd(&self) -> bool {
        self.ctx.isolated_shell.is_none()
            && !(cfg!(windows) && self.ctx.effective_sandbox_runtime().enabled)
    }
}

static INPUT_SCHEMA: Lazy<lingxi_core::types::utf16_json::Utf16JsonProjection> = Lazy::new(|| {
    tool_api::tool_trait::generated_builtin_schema(&json!({
        "type": "object",
        "properties": {
            "command":           { "type": "string", "description": "The PowerShell command to execute" },
            "timeout":           { "type": "number", "description": "Optional timeout in milliseconds (max 600000)" },
            "run_in_background": { "type": "boolean", "description": "Set to true to run this command in the background." },
            "description":       { "type": "string", "description": "Clear, concise description of what this command does in active voice." },
            "dangerouslyDisableSandbox": { "type": "boolean", "description": "Set this to true to dangerously override sandbox mode and run commands without sandboxing." }
        },
        "required": ["command"],
        "additionalProperties": false
    }))
});
static INPUT_SCHEMA_NO_BACKGROUND: Lazy<lingxi_core::types::utf16_json::Utf16JsonProjection> =
    Lazy::new(|| without_background(&INPUT_SCHEMA));

#[async_trait]
impl Tool for PowerShellTool {
    fn name(&self) -> &str {
        TOOL_NAME
    }
    fn input_schema(&self) -> &lingxi_core::types::utf16_json::Utf16JsonProjection {
        if self.has_background_mode() {
            &INPUT_SCHEMA
        } else {
            &INPUT_SCHEMA_NO_BACKGROUND
        }
    }
    fn input_repair_metadata(&self) -> ToolInputRepairMetadata {
        ToolInputRepairMetadata::Known {
            schema: ToolInputRepairSchema::Advertised,
            schema_provenance: ToolInputSchemaProvenance::GeneratedBuiltin,
            exempt_top_level_keys: None,
        }
    }
    fn is_enabled(&self, _: &ToolStaticContext) -> bool {
        true
    }
    fn max_result_size_chars(&self) -> usize {
        MAX_TOOL_OUTPUT_LENGTH
    }
    /// `maxResultSizeChars:30000` on the PowerShell tool descriptor (2.1.220
    /// BIN off **235536522**), folded through `M0u` → `min(30000, 50000)`.
    /// Same persistence contract as Bash — see
    /// `tool_api::ToolHandler::persistence_threshold`.
    fn persistence_threshold(&self) -> Option<usize> {
        Some(MAX_TOOL_OUTPUT_LENGTH)
    }
    fn is_concurrency_safe(&self, _: &lingxi_core::types::utf16_json::Utf16JsonProjection) -> bool {
        false
    }
    fn is_read_only(&self, _: &lingxi_core::types::utf16_json::Utf16JsonProjection) -> bool {
        false
    }
    fn is_destructive(&self, _: &lingxi_core::types::utf16_json::Utf16JsonProjection) -> bool {
        true
    }

    async fn check_permissions(
        &self,
        _: &lingxi_core::types::utf16_json::Utf16JsonProjection,
        _: &ToolUseContext,
    ) -> PermissionResult {
        PermissionResult::Allow {
            reason: PermissionDecisionReason::Other {
                reason: "allow-all-gate (M4-02 default)".into(),
            },
            updated_input: None,
            update_destination: None,
            metadata: PermissionMetadata::default(),
        }
    }

    async fn description(
        &self,
        input: &lingxi_core::types::utf16_json::Utf16JsonProjection,
        _: &DescriptionOptions,
    ) -> String {
        input
            .string_at("/description")
            .map_or_else(|| "Running PowerShell command".to_string(), str::to_string)
    }

    async fn prompt(
        &self,
        _: &PromptOptions,
    ) -> lingxi_core::types::utf16_json::Utf16JsonProjection {
        let mut prompt = String::from("Run a PowerShell command.");
        if self.has_persistent_cwd() {
            prompt.push_str(" The working directory persists between commands; shell state (variables, functions) does not.");
        }
        if self.has_background_mode() {
            if let Some(note) = background_usage_note(BASH_BACKGROUND_DEFAULT_TIMEOUT_MS) {
                prompt.push(' ');
                prompt.push_str(&note);
            }
        }
        prompt.into()
    }

    async fn validate_input(
        &self,
        input: &lingxi_core::types::utf16_json::Utf16JsonProjection,
        _: &ToolUseContext,
    ) -> Result<(), ValidationError> {
        let cmd = input
            .string_at("/command")
            .ok_or_else(|| ValidationError("missing `command`".into()))?;
        if cmd.is_empty() {
            return Err(ValidationError("`command` must not be empty".into()));
        }
        // `call` tells who may not use the background.
        let run_bg = self.shell.runs_in_background(input).unwrap_or(false);
        timeout_ms(input, run_bg).map_err(|error| ValidationError(error.into()))?;
        // Windows sandbox-policy refusal: PowerShell cannot be sandbox-wrapped on
        // Windows, so a sandbox-required policy means the command must not run.
        // (/sandbox) Use the effective config so a live toggle is respected.
        let sandbox_runtime = self.ctx.effective_sandbox_runtime();
        if cfg!(target_os = "windows")
            && !(self.ctx.sandbox_available
                && self.ctx.sandbox.backend() == mobile_linux_api::SandboxBackend::WindowsJobObject)
            && windows_sandbox_policy_refuses(
                sandbox_runtime.enabled,
                sandbox_runtime.are_unsandboxed_commands_allowed(),
            )
        {
            return Err(ValidationError(WINDOWS_SANDBOX_POLICY_REFUSAL.into()));
        }
        Ok(())
    }

    async fn call(
        &self,
        input: lingxi_core::types::utf16_json::Utf16JsonProjection,
        ctx: ToolUseContext,
        progress_tx: ToolProgressSender,
    ) -> Result<ToolCallResult, ToolError> {
        use lingxi_core::host::sandbox::ProcessCommand as SbxCommand;
        use sandbox::decision::{should_use_sandbox, SandboxDecision};

        let cwd_change_origin = self.shell.cwd_change_origin().await;
        let cmd_str = input
            .string_at("/command")
            .ok_or_else(|| ToolError::InvalidInput("missing command".into()))?
            .to_string();
        // Like Bash: an agent that is being stopped starts nothing more.
        if ctx
            .agent_id
            .is_some_and(|agent_id| is_stop_pending(&agent_id.to_string()))
        {
            return Err(ToolError::Aborted);
        }
        // The command of a host request ends with the request.
        let may_leave_the_turn = self.has_background_mode()
            && ctx.cancellation_scope == ToolCancellationScope::ModelTurn;
        let run_bg = self.shell.runs_in_background(&input)? && may_leave_the_turn;
        let timeout_ms =
            timeout_ms(&input, run_bg).map_err(|error| ToolError::InvalidInput(error.into()))?;

        // (/sandbox) Effective sandbox config for this command: frozen config
        // with `enabled` overridden by the live `/sandbox` toggle when wired.
        let sandbox_runtime = self.ctx.effective_sandbox_runtime();

        // Windows sandbox-policy refusal — checked BEFORE `resolve_powershell_path`
        // so a missing-pwsh diagnostic cannot mask the policy refusal. PowerShell
        // cannot be sandbox-wrapped on Windows, so a sandbox-required policy means
        // the command must not run.
        if cfg!(target_os = "windows")
            && !(self.ctx.sandbox_available
                && self.ctx.sandbox.backend() == mobile_linux_api::SandboxBackend::WindowsJobObject)
            && windows_sandbox_policy_refuses(
                sandbox_runtime.enabled,
                sandbox_runtime.are_unsandboxed_commands_allowed(),
            )
        {
            return Err(ToolError::PermissionDenied(
                WINDOWS_SANDBOX_POLICY_REFUSAL.into(),
            ));
        }

        let bin = match resolve_powershell_path() {
            Some(p) => p,
            None => {
                return Err(ToolError::InvalidInput(
                    "pwsh not found in PATH; install PowerShell to use this tool".into(),
                ));
            }
        };

        let started_at = SystemTime::now();
        let request_id = ephemeral_id("pwsh");

        let mut meta_start: LogEventMetadata = HashMap::new();
        meta_start.insert(
            "request_id".into(),
            AnalyticsValue::String(request_id.clone()),
        );
        meta_start.insert("timeout_ms".into(), AnalyticsValue::Int(timeout_ms as i64));
        self.ctx.bus.log_event(POWERSHELL_STARTED, meta_start).await;

        // Sandbox decision — disabled on Windows (where wrap_with_sandbox bails);
        // the Windows exclusion is folded into the `sandbox_available` arg so the
        // decision falls to `NoSandbox` (branch 1 of `should_use_sandbox`).
        let dangerously_disable_sandbox = input
            .at_pointer("/dangerouslyDisableSandbox")
            .and_then(|value| value.as_bool())
            .unwrap_or(false);
        let (workspace, cwd) = self.shell.command_cwd(&ctx, run_bg)?;
        // A worktree-isolated or explicit-`cwd` agent runs in, and is
        // sandboxed to, its own directory — the same contract as Bash.
        let (sandbox_root, sandbox_scope) = match &ctx.cwd {
            Some(dir) => (dir.clone(), sandbox::root::SandboxRootScope::Agent),
            None => (workspace.clone(), sandbox::root::SandboxRootScope::Session),
        };
        let decision = should_use_sandbox(
            &cmd_str,
            self.ctx.sandbox_available && cfg!(not(target_os = "windows")),
            dangerously_disable_sandbox,
            sandbox_runtime.are_unsandboxed_commands_allowed(),
            &sandbox_runtime,
            workspace.clone(),
        );
        let wrapped = matches!(&decision, SandboxDecision::Sandbox { .. });
        let command_runner = wrapped.then(|| {
            let runner = &self.ctx.sandbox_runner;
            runner.execution().unwrap_or_else(|| runner.clone())
        });
        let runner = command_runner.as_ref().unwrap_or(&self.ctx.sandbox_runner);
        // Like Bash, a command in the background never moves the session.
        let tracks_cwd = !run_bg && self.has_persistent_cwd();
        let cwd_file = std::env::temp_dir().join(format!("claude-{request_id}-cwd"));
        let tell_cwd = match (tracks_cwd, wrapped) {
            (false, _) => String::new(),
            (true, true) => CWD_TO_DESCRIPTOR_3.to_owned(),
            (true, false) => cwd_to_file(&cwd_file),
        };
        let script = format!("{cmd_str}{TAKE_EXIT_CODE}{tell_cwd}{KEEP_EXIT_CODE}");
        let final_cmd = match decision {
            // HP-6: `sandbox.credentials` holds on the unsandboxed path too —
            // see the same arm in `bash.rs` for why `excludedCommands` and
            // `allowUnsandboxedCommands` must not double as credential consent.
            SandboxDecision::NoSandbox if cfg!(windows) && sandbox_runtime.enabled => script,
            SandboxDecision::NoSandbox => format!(
                "{}{}",
                sandbox::credentials::unset_prefix_for_shell(
                    &sandbox_runtime.credential_deny_env,
                    Some(bin.display().to_string().as_str()),
                ),
                script
            ),
            SandboxDecision::Sandbox { policy: _ } => {
                // A sandbox starts `<shell> -c <command>`, so `sh` hands pwsh
                // its flags. `-EncodedCommand` would turn errors into CLIXML.
                let quote = |text: &str| format!("'{}'", text.replace('\'', r"'\''"));
                let command = format!(
                    "exec {} {} {}",
                    quote(&bin.display().to_string()),
                    PWSH_FLAGS.join(" "),
                    quote(&script)
                );
                // Rooted at the session's or the agent's directory, like Bash.
                let rooted_runtime = self.ctx.sandbox_runtime_at(&sandbox_root, sandbox_scope);
                let command = match runner
                    .wrap(
                        &command,
                        &rooted_runtime,
                        self.ctx.platform,
                        Some("/bin/sh"),
                        Some(sandbox_root.as_path()),
                    )
                    .await
                {
                    Ok(w) => w,
                    Err(sandbox::wrap::SandboxWrapError::Unsupported(s)) => {
                        return Err(ToolError::InvalidInput(s.into()));
                    }
                    Err(sandbox::wrap::SandboxWrapError::SbplWrite(s)) => {
                        return Err(ToolError::Io(s.into()));
                    }
                };
                if tracks_cwd {
                    let file = quote(&cwd_file.display().to_string());
                    format!("{{ {command}; }} 3>| {file}")
                } else {
                    command
                }
            }
        };

        let flags: &[&str] = if wrapped {
            &["-c"]
        } else if cfg!(windows) && sandbox_runtime.enabled {
            // The isolated shell has flags of its own and takes the script only.
            &["-Command"]
        } else {
            &PWSH_FLAGS
        };
        let mut args: Vec<String> = flags.iter().map(ToString::to_string).collect();
        args.push(final_cmd);
        let pcmd = SbxCommand {
            command: if wrapped {
                "/bin/sh".into()
            } else {
                bin.display().to_string()
            },
            args,
            cwd: Some(cwd.clone()),
            env: HashMap::new(),
            timeout: Some(Duration::from_millis(timeout_ms)),
            stdin: None,
        };
        let sandboxed = if cfg!(windows) && sandbox_runtime.enabled {
            // The POSIX wrapping path is inapplicable. Never retry a failed
            // Windows preparation as an ordinary host process.
            if !self.ctx.sandbox_available
                || self.ctx.sandbox.backend() != mobile_linux_api::SandboxBackend::WindowsJobObject
            {
                return Err(ToolError::PermissionDenied(
                    WINDOWS_SANDBOX_POLICY_REFUSAL.into(),
                ));
            }
            self.ctx
                .sandbox
                .prepare(
                    pcmd,
                    &lingxi_core::host::SandboxPolicy {
                        network: mobile_linux_api::NetworkPolicy::Disabled,
                        writable_paths: Vec::new(),
                        denied_paths: Vec::new(),
                        allow_subprocess: false,
                        limits: Default::default(),
                    },
                )
                .map_err(|e| ToolError::PermissionDenied(e.to_string().into()))?
        } else {
            self.ctx
                .sandbox
                .bypass_with_audit(pcmd, "powershell_tool_call")
        };

        // From here on as for Bash: the command gets the identity of a background
        // task before it starts, and a row in `/tasks` once it has run for 2 s. At
        // its timeout, on request and at a stop it goes on in the background. One
        // that may not is killed together with the programs it has started.
        let goes_on_after_timeout = may_leave_the_turn && !starts_with_sleep(&cmd_str);
        let bound = if may_leave_the_turn {
            self.shell.allocate_task_identity().await
        } else {
            None
        };
        let on_demand =
            (!run_bg && bound.is_some() && self.ctx.process.supports_foreground_backgrounding())
                .then(|| Arc::new(tokio::sync::Notify::new()));
        let sandboxed = self
            .shell
            .bind_identity(
                sandboxed,
                bound.as_ref(),
                command_runner.clone(),
                on_demand.clone(),
            )
            .with_auto_background_on_timeout(goes_on_after_timeout)
            .with_background_timeout(
                resolve_background_timeout_ms(&input, run_bg).map(Duration::from_millis),
            )
            .with_process_owner(ctx.agent_id.map(|agent_id| agent_id.to_string()));
        let reason = Arc::new(AtomicU8::new(0));
        let settled = Arc::new(tokio::sync::watch::channel(false).0);
        let _background_settled = BackgroundRequestSettled(settled.clone());
        let arming = match (&bound, &on_demand) {
            (Some((task_id, _)), Some(notify)) => self.shell.arm_foreground_record(
                &ctx,
                task_id,
                &cmd_str,
                background_description_source(&input),
                notify.clone(),
                reason.clone(),
                settled,
                progress_tx,
                goes_on_after_timeout,
            ),
            _ => None,
        };
        let cancel = ctx.cancel.clone().unwrap_or_default();
        let outcome = if cancel.is_cancelled() {
            // Nothing has started, and a stop must not start it.
            None
        } else if run_bg {
            let started = self.ctx.process.spawn_background(&sandboxed).await;
            Some(started.map(ForegroundOutcome::MovedToBackground))
        } else {
            let run = self.ctx.process.run_foreground(&sandboxed);
            tokio::pin!(run);
            tokio::select! {
                biased;
                outcome = &mut run => Some(outcome),
                () = cancel.cancelled() => match &on_demand {
                    Some(notify) => {
                        let stop = TaskBackgroundReason::TurnAbort as u8;
                        let _ = reason.compare_exchange(0, stop, Ordering::SeqCst, Ordering::SeqCst);
                        notify.notify_one();
                        Some(run.await)
                    }
                    // Dropping the run kills the programs of the command.
                    None => None,
                },
            }
        };
        let goes_on = matches!(outcome, Some(Ok(ForegroundOutcome::MovedToBackground(_))));
        if let Some(arming) = arming {
            if goes_on {
                arming.keep_for_background().await;
            } else {
                arming.disarm().await;
            }
        }
        let cwd_reset = match &outcome {
            Some(Ok(ForegroundOutcome::Completed(_))) if tracks_cwd => {
                self.shell
                    .follow_cwd(
                        &ctx,
                        &cwd_file,
                        &cwd,
                        &workspace,
                        cwd_change_origin.as_ref(),
                    )
                    .await
            }
            _ => None,
        };
        if !goes_on {
            // The command has ended: tear down any per-command sandbox state
            // (no-op for the default `LegacyWrapRunner`) and what was made for a
            // command in the background.
            if wrapped {
                runner.cleanup_after_command().await;
            }
            let _ = std::fs::remove_file(&cwd_file);
            if let (Some(registry), Some((task_id, _))) = (&self.ctx.task_registry, &bound) {
                registry.discard_bash_output(task_id).await;
            }
        }
        let run_result = match outcome {
            None => return Err(ToolError::Aborted),
            Some(Ok(ForegroundOutcome::Completed(out))) => Ok(out),
            Some(Ok(ForegroundOutcome::MovedToBackground(handle))) => {
                let bound = self.shell.take_honoured_identity(bound, &handle).await;
                let task_id = self
                    .shell
                    .acknowledge_background_task(
                        &ctx,
                        bound.as_ref(),
                        &cmd_str,
                        background_description_source(&input),
                        &cwd,
                        &handle,
                    )
                    .await?;
                let reason = reason.load(Ordering::SeqCst);
                return Ok(BackgroundedCommand {
                    task_id: &task_id,
                    output_path: output_path(bound.as_ref(), &handle),
                    timed_out_after_ms: (!run_bg && reason == 0).then_some(timeout_ms),
                    reason,
                    cwd: changes_cwd(&cmd_str).then_some(&cwd),
                    no_output_expected: false,
                    ends_with_final_response: background_ends_with_final_response(&ctx),
                }
                .into_result());
            }
            // A simple runner drops the output so far.
            Some(Err(ProcessError::Timeout)) => Ok(ProcessOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: crate::command_semantics::TIMEOUT_EXIT_CODE,
                timed_out: true,
            }),
            Some(Err(error)) => Err(error),
        };
        match run_result {
            Ok(out) => {
                // OTEL `claude_code.commit.count` / `claude_code.pull_request.count`
                // — claude-code drives `mEo(command, code, output)` from BOTH tool
                // completion seams, not just BashTool. The PowerShell arm alone
                // carries a skip guard:
                //   g = m.code===0 && !m.stdout && m.stderr && !m.backgroundTaskId
                //   if (!g && mEo(e.command, m.code, _).prResolved && …)
                // (a command that goes on in the background has returned above).
                // Byte-noop when OTEL is off.
                let quiet_success_with_stderr =
                    out.exit_code == 0 && out.stdout.is_empty() && !out.stderr.is_empty();
                if !quiet_success_with_stderr {
                    telemetry::otel::record_git_operation_counters(&cmd_str, out.exit_code);
                }

                let (stdout_clean, _ansi_out) = strip_ansi_count(&out.stdout);
                let (mut stderr_clean, _ansi_err) = strip_ansi_count(&out.stderr);
                if out.timed_out {
                    let limit = format_duration_ms(timeout_ms);
                    let told = format!("Command timed out after {limit} {stderr_clean}");
                    stderr_clean = told.trim_end().to_owned();
                }
                let stderr_clean = with_cwd_reset_warning(stderr_clean, cwd_reset.as_deref());
                // no-truncation: A1/STEP-4 — same contract as Bash. 2.1.220
                // has no shell output truncator left; `maxResultSizeChars:30000`
                // (BIN off 235536522) is a PERSISTENCE threshold consumed by
                // `orchestrator::tool_result_persistence`. `truncated` keeps
                // reporting whether the limit was EXCEEDED (the oracle's
                // `D.length>Jst()` predicate), which is what the analytics
                // field and the TUI badge mean.
                let truncated = stdout_clean.len() > MAX_TOOL_OUTPUT_LENGTH;
                let stdout_final = stdout_clean;
                let data = powershell_result_data(
                    &cmd_str,
                    out.exit_code,
                    out.timed_out,
                    &stdout_final,
                    &stderr_clean,
                    truncated,
                );
                let elapsed = SystemTime::now()
                    .duration_since(started_at)
                    .unwrap_or_default()
                    .as_millis() as u64;

                let mut meta: LogEventMetadata = HashMap::new();
                meta.insert("request_id".into(), AnalyticsValue::String(request_id));
                meta.insert(
                    "exit_code".into(),
                    AnalyticsValue::Int(i64::from(out.exit_code)),
                );
                meta.insert("duration_ms".into(), AnalyticsValue::Int(elapsed as i64));
                meta.insert("truncated".into(), AnalyticsValue::Bool(truncated));
                self.ctx.bus.log_event(POWERSHELL_COMPLETED, meta).await;

                Ok(ToolCallResult {
                    data: tool_api::tool_trait::generated_builtin_result(&data),
                    model_content: None,
                    new_messages: vec![],
                    context_modifier: None,
                    is_error: data["is_error"] == true,
                    mcp_meta: None,
                    subagent_hooks_fired: false,
                })
            }
            Err(e) => {
                let mut meta: LogEventMetadata = HashMap::new();
                meta.insert(
                    "error_kind".into(),
                    AnalyticsValue::String("spawn_failed".into()),
                );
                self.ctx.bus.log_event(POWERSHELL_FAILED, meta).await;
                Err(ToolError::Io(format!("{e}").into()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use lingxi_core::types::utf16_json::Utf16JsonProjection;
    fn source_json_value(value: serde_json::Value) -> Utf16JsonProjection {
        Utf16JsonProjection::from_serde_value(&value).expect("test JSON is valid")
    }

    macro_rules! source_json {
        ($($tokens:tt)*) => {
            source_json_value(json!($($tokens)*))
        };
    }

    fn data_value(value: &Utf16JsonProjection) -> serde_json::Value {
        serde_json::from_str(&value.to_json_string().expect("test data serializes"))
            .expect("test data is JSON")
    }

    fn model_text(value: &Option<Utf16JsonProjection>) -> Option<&str> {
        value.as_ref()?.string_at("")
    }

    use super::*;
    fn checked_source(
        source: &lingxi_core::types::utf16_json::Utf16JsonProjection,
    ) -> (String, Vec<u16>) {
        let display = source
            .string_at("")
            .expect("error source is a root string")
            .to_owned();
        let units = source
            .string_units("")
            .expect("error source retains UTF-16 units");
        assert_eq!(String::from_utf16_lossy(&units), display);
        (display, units)
    }

    fn source_text(source: &lingxi_core::types::utf16_json::Utf16JsonProjection) -> String {
        checked_source(source).0
    }

    use lingxi_core::host::{ProcessHandle, ProcessRunner, SandboxedCommand};
    use std::ffi::OsString;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use tool_api::test_support::{fresh_ctx, fresh_tx, shell_test_ctx, shell_test_ctx_in};

    // PATH is process-global, and several tests install different temporary
    // `pwsh` binaries. The override CARRIES the crate-wide writer guard, so it
    // is restored on every exit path (including panic) and cannot be taken
    // without excluding both the sibling overrides here AND the tests in other
    // modules that resolve a program by bare name — see `crate::test_path_env`.
    struct PathOverride(
        Option<OsString>,
        Option<std::sync::RwLockWriteGuard<'static, ()>>,
    );

    impl PathOverride {
        fn set(value: impl AsRef<std::ffi::OsStr>) -> Self {
            let guard = crate::test_path_env::write();
            let prior = std::env::var_os("PATH");
            std::env::set_var("PATH", value);
            Self(prior, Some(guard))
        }
    }

    impl Drop for PathOverride {
        fn drop(&mut self) {
            match self.0.take() {
                Some(path) => std::env::set_var("PATH", path),
                None => std::env::remove_var("PATH"),
            }
            drop(self.1.take());
        }
    }

    /// A1/STEP-4 — PowerShell mirrors Bash: no model-facing truncation, a
    /// 30 000-byte PERSISTENCE threshold instead (2.1.220 BIN off 235536522).
    #[test]
    fn powershell_declares_a_30k_persistence_threshold_and_no_truncator() {
        use tool_api::tool_trait::Tool as _;
        let tool = PowerShellTool::new(shell_test_ctx(ProcessOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
            timed_out: false,
        }));
        assert_eq!(tool.persistence_threshold(), Some(30_000));
        // Source-level lock: the shared shell truncator must not reappear on
        // the model-facing path. Built at runtime so this assertion's own text
        // cannot satisfy it.
        let needle = format!("{}{}", "truncate_shell", "_output");
        assert!(
            !include_str!("powershell.rs").contains(&needle),
            "the model-facing stdout must reach the result mapper verbatim"
        );
    }

    /// The OTEL runtime and its counter registry are process-global.
    static OTEL_LOCK: Mutex<()> = Mutex::new(());

    /// Drive one PowerShell completion through the real `call()` and return the
    /// rendered Prometheus registry.
    async fn powershell_completion_metrics(command: &str, out: ProcessOutput) -> String {
        let tool = PowerShellTool::new(shell_test_ctx(out));
        #[cfg(unix)]
        let (_dir, _path) = {
            use std::os::unix::fs::PermissionsExt;
            let dir = tempfile::tempdir().unwrap();
            let fake = dir.path().join("pwsh");
            std::fs::write(
                &fake,
                "#!/bin/sh
echo stub
",
            )
            .unwrap();
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
            let path = PathOverride::set(dir.path());
            (dir, path)
        };

        tool.call(source_json!({"command": command}), fresh_ctx(), fresh_tx())
            .await
            .expect("ok");
        telemetry::otel::prometheus_text().expect("prometheus registry")
    }

    /// claude-code drives `mEo(command, code, output)` from BOTH tool
    /// completion seams — Bash @235699561 and PowerShell @235540668 — so a
    /// `gh pr create` routed through PowerShell must bump
    /// `claude_code.pull_request.count` exactly as the Bash seam does. The
    /// PowerShell arm is the one that carries a skip guard:
    ///   g = m.code===0 && !m.stdout && m.stderr && !m.backgroundTaskId
    ///   if (!g && mEo(e.command, m.code, _).prResolved && …)
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn powershell_completion_records_git_counters_with_the_oracle_skip_guard() {
        let _otel = OTEL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = telemetry::otel::OtelConfig::from_lookup(|key| match key {
            telemetry::otel::ENV_ENABLE_TELEMETRY => Some("1".to_string()),
            "OTEL_METRICS_EXPORTER" => Some("prometheus".to_string()),
            "OTEL_LOGS_EXPORTER" | "OTEL_TRACES_EXPORTER" => Some("none".to_string()),
            _ => None,
        });
        let _guard = telemetry::otel::install_process_with_config("test-powershell", false, cfg);

        // Silent success that only wrote to stderr ⇒ the whole `mEo` call is
        // skipped, so the counter must not even be registered yet.
        let quiet = powershell_completion_metrics(
            "gh pr create --title x",
            ProcessOutput {
                stdout: String::new(),
                stderr: "warning: something\n".into(),
                exit_code: 0,
                timed_out: false,
            },
        )
        .await;
        assert!(
            !quiet.contains("claude_code_pull_request_count"),
            "the !g guard must skip mEo entirely, got: {quiet}"
        );

        // Normal completion ⇒ counted, same as the Bash seam.
        let counted = powershell_completion_metrics(
            "gh pr create --title x",
            ProcessOutput {
                stdout: "https://github.com/o/r/pull/1\n".into(),
                stderr: String::new(),
                exit_code: 0,
                timed_out: false,
            },
        )
        .await;
        assert!(
            counted.contains("claude_code_pull_request_count"),
            "PowerShell seam must record the PR counter, got: {counted}"
        );
    }

    /// 2.1.196 regression lock: grep-family / git diff / git grep exit 1 is
    /// NOT reported as an error (and carries `returnCodeInterpretation`),
    /// while default commands keep any-nonzero-is-error.
    #[test]
    fn exit_one_search_commands_are_not_failures() {
        let d = powershell_result_data("grep \"foo|bar\" file.txt", 1, false, "", "", false);
        assert_eq!(d["is_error"], false);
        assert_eq!(d["returnCodeInterpretation"], "No matches found");

        let g = powershell_result_data("git diff", 1, false, "", "", false);
        assert_eq!(g["is_error"], false);
        assert_eq!(g["returnCodeInterpretation"], "Files differ");

        let e = powershell_result_data("egrep pat f.txt", 1, false, "", "", false);
        assert_eq!(e["is_error"], false);

        // Default semantics: exit 1 stays an error with the failure note.
        let x = powershell_result_data("Get-ChildItem", 1, false, "", "", false);
        assert_eq!(x["is_error"], true);
        assert_eq!(
            x["returnCodeInterpretation"],
            "Command failed with exit code 1"
        );

        // Exit 0 carries NO returnCodeInterpretation key at all.
        let ok = powershell_result_data("git diff", 0, false, "out", "", false);
        assert_eq!(ok["is_error"], false);
        assert!(ok.get("returnCodeInterpretation").is_none());

        // A failed search tells its exit code too.
        let f = powershell_result_data("grep pat f", 2, false, "", "", false);
        assert_eq!(f["is_error"], true);
        assert_eq!(
            f["returnCodeInterpretation"],
            "Command failed with exit code 2"
        );

        // A timeout is an error even when the exit code is benign.
        let t = powershell_result_data("grep pat f", 1, true, "", "", false);
        assert_eq!(t["is_error"], true);
    }

    #[test]
    fn locked_constants_unchanged() {
        assert_eq!(POWERSHELL_BIN_WINDOWS, "powershell.exe");
        assert_eq!(POWERSHELL_BIN_UNIX, "pwsh");
        assert_eq!(POWERSHELL_DEFAULT_TIMEOUT_MS, 120_000);
        assert_eq!(POWERSHELL_MAX_TIMEOUT_MS, 600_000);
        assert_eq!(TOOL_NAME, "PowerShell");
    }

    #[test]
    fn resolve_path_smoke() {
        // On non-Windows hosts this may legitimately return None.
        let _ = resolve_powershell_path();
    }

    /// The Windows sandbox-policy refusal predicate: enabled + disallowed ⇒
    /// refuse; allowed OR disabled ⇒ no refusal. Tested via the factored
    /// `windows_sandbox_policy_refuses` so it runs on every host.
    #[test]
    fn windows_sandbox_policy_refusal_blocks_call() {
        // enabled && !allow_unsandboxed ⇒ refuse.
        assert!(windows_sandbox_policy_refuses(true, false));
        // allow_unsandboxed=true ⇒ no refusal.
        assert!(!windows_sandbox_policy_refuses(true, true));
        // enabled=false ⇒ no refusal.
        assert!(!windows_sandbox_policy_refuses(false, false));
        assert!(!windows_sandbox_policy_refuses(false, true));
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn resolve_path_unix_scans_path_env() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("pwsh");
        std::fs::write(&fake, "#!/bin/sh\necho stub\n").unwrap();
        let mut perm = std::fs::metadata(&fake).unwrap().permissions();
        perm.set_mode(0o755);
        std::fs::set_permissions(&fake, perm).unwrap();

        let _path = PathOverride::set(dir.path());
        let resolved = resolve_powershell_path();
        let resolved = resolved.expect("should find pwsh");
        assert_eq!(resolved.file_name().unwrap(), "pwsh");
    }

    #[tokio::test]
    async fn validate_rejects_overlong_timeout() {
        let ctx = shell_test_ctx(ProcessOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
            timed_out: false,
        });
        let tool = PowerShellTool::new(ctx);
        let r = tool
            .validate_input(
                &source_json!({"command": "Get-Date", "timeout": 600_001}),
                &fresh_ctx(),
            )
            .await;
        assert!(r.is_err());
        let msg = source_text(&r.unwrap_err().0);
        assert!(msg.contains("600000"), "got: {msg}");
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn pwsh_missing_returns_invalid_input_with_diagnostic() {
        let _path = PathOverride::set("");
        let ctx = shell_test_ctx(ProcessOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
            timed_out: false,
        });
        let tool = PowerShellTool::new(ctx);
        let r = tool
            .call(
                source_json!({"command": "Get-Date"}),
                fresh_ctx(),
                fresh_tx(),
            )
            .await;
        let err = r.expect_err("pwsh missing");
        let msg = source_text(&err.model_facing_message());
        assert!(msg.contains("pwsh not found in PATH"), "got: {msg}");
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn foreground_zero_exit_returns_stdout() {
        use std::os::unix::fs::PermissionsExt;
        let ctx = shell_test_ctx(ProcessOutput {
            stdout: "ok\n".into(),
            stderr: String::new(),
            exit_code: 0,
            timed_out: false,
        });
        let tool = PowerShellTool::new(ctx);

        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("pwsh");
        std::fs::write(&fake, "#!/bin/sh\necho stub\n").unwrap();
        let mut p = std::fs::metadata(&fake).unwrap().permissions();
        p.set_mode(0o755);
        std::fs::set_permissions(&fake, p).unwrap();

        let _path = PathOverride::set(dir.path());
        let res = tool
            .call(
                source_json!({"command": "Get-Date"}),
                fresh_ctx(),
                fresh_tx(),
            )
            .await;
        let r = res.expect("ok");
        assert_eq!(data_value(&r.data)["exit_code"], 0);
        assert_eq!(data_value(&r.data)["stdout"], "ok\n");
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_failed_command_is_an_error_with_its_result_data() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("pwsh");
        std::fs::write(&fake, "#!/bin/sh\necho stub\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _path = PathOverride::set(dir.path());
        for (command, exit_code, timed_out, failed) in [
            ("git diff", 1, false, false),
            ("Get-Item missing", 1, false, true),
            ("Start-Sleep 9", -1, true, true),
        ] {
            let tool = PowerShellTool::new(shell_test_ctx(ProcessOutput {
                stdout: "out\n".into(),
                stderr: String::new(),
                exit_code,
                timed_out,
            }));
            let r = tool
                .call(source_json!({"command": command}), fresh_ctx(), fresh_tx())
                .await
                .expect("a failure keeps its result data");
            assert_eq!(r.is_error, failed, "{command}");
            assert_eq!(data_value(&r.data)["exit_code"], exit_code);
            assert_eq!(data_value(&r.data)["stdout"], "out\n");
        }
        let stopped = ProcessOutput {
            stdout: "so far\n".into(),
            stderr: "careful\n".into(),
            exit_code: 143,
            timed_out: true,
        };
        for (end, stdout, stderr) in [
            (
                Err(ProcessError::Timeout),
                "",
                "Command timed out after 2m 0s",
            ),
            (
                Ok(stopped.clone()),
                "so far\n",
                "Command timed out after 2m 0s careful",
            ),
        ] {
            let mut ctx = shell_test_ctx(stopped.clone());
            ctx.process = std::sync::Arc::new(Ends {
                with: Some(end),
                ..Default::default()
            });
            let input = source_json!({"command": "Start-Sleep 200"});
            let r = PowerShellTool::new(ctx)
                .call(input, fresh_ctx(), fresh_tx())
                .await
                .unwrap();
            let data = data_value(&r.data);
            assert!(r.is_error, "{data}");
            assert_eq!(data["exit_code"], 143);
            assert_eq!(data["stdout"], stdout);
            assert_eq!(data["stderr"], stderr);
        }
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_cancelled_turn_does_not_wait_for_the_command() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("pwsh");
        std::fs::write(&fake, "#!/bin/sh\necho stub\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _path = PathOverride::set(dir.path());
        let runner = std::sync::Arc::new(Ends::default());
        let mut ctx = shell_test_ctx(ProcessOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
            timed_out: false,
        });
        ctx.process = runner.clone();
        let tool = PowerShellTool::new(ctx);
        let cancel = tokio_util::sync::CancellationToken::new();
        let call = || {
            let mut ctx = fresh_ctx();
            ctx.cancel = Some(cancel.clone());
            tool.call(source_json!({"command": "make"}), ctx, fresh_tx())
        };
        let stop = async {
            while runner.starts.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
            cancel.cancel();
        };
        let both = async { tokio::join!(call(), stop).0 };
        let result = tokio::time::timeout(Duration::from_secs(60), both).await;
        assert!(matches!(result, Ok(Err(ToolError::Aborted))), "{result:?}");
        // Another one does not start any more.
        assert!(matches!(call().await, Err(ToolError::Aborted)));
        assert_eq!(runner.starts.load(Ordering::SeqCst), 1);
    }

    /// A `pwsh` to be found. The runners here never start it.
    #[cfg(not(target_os = "windows"))]
    fn fake_pwsh() -> (tempfile::TempDir, PathOverride) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("pwsh"), "").unwrap();
        let path = PathOverride::set(dir.path());
        (dir, path)
    }

    fn quiet() -> ProcessOutput {
        ProcessOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
            timed_out: false,
        }
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_cd_lasts_in_both_shells() {
        let _pwsh = fake_pwsh();
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().canonicalize().unwrap();
        let (session, sub, outside) = (dir.join("it's"), dir.join("it's/sub"), dir.join("out"));
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let runner = Arc::new(Ends {
            with: Some(Ok(quiet())),
            ..Default::default()
        });
        let mut ctx = shell_test_ctx_in(quiet(), session.clone());
        ctx.process = runner.clone();
        let bash = BashTool::new(ctx.clone());
        let powershell = PowerShellTool::beside(ctx, &bash);
        let agent = Some(lingxi_core::types::AgentId::new());
        for (tool, agent_id, starts_in, goes_to) in [
            (&powershell as &dyn Tool, None, &session, &sub),
            (&powershell, agent, &sub, &session),
            (&powershell, None, &sub, &sub),
            (&bash, None, &sub, &session),
            (&powershell, None, &session, &sub),
            (&bash, None, &sub, &sub),
            // Out of the folder of the session it only gets for one command.
            (&powershell, None, &sub, &outside),
            (&powershell, None, &session, &session),
        ] {
            *runner.goes_to.lock().unwrap() = Some(goes_to.clone());
            let mut ctx = fresh_ctx();
            ctx.agent_id = agent_id;
            let r = tool
                .call(source_json!({"command": "cd x"}), ctx, fresh_tx())
                .await
                .unwrap();
            let (cwd, _) = runner.seen.lock().unwrap().pop().unwrap();
            assert_eq!(&cwd, starts_in);
            let told = data_value(&r.data)["stderr"].to_string();
            let reset = told.contains("Shell cwd was reset to");
            assert_eq!(reset, *goes_to == outside, "{told}");
        }
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_command_goes_on_in_the_background() {
        let _pwsh = fake_pwsh();
        let runner = Arc::new(Ends {
            with: Some(Err(ProcessError::Timeout)),
            ..Default::default()
        });
        let mut ctx = shell_test_ctx(quiet());
        ctx.process = runner.clone();
        let tool = PowerShellTool::new(ctx);
        let call = |input: serde_json::Value, scope| {
            let mut ctx = fresh_ctx();
            ctx.cancellation_scope = scope;
            tool.call(source_json_value(input), ctx, fresh_tx())
        };
        let turn = ToolCancellationScope::ModelTurn;

        let input =
            json!({"command": "cd sub; make", "run_in_background": true, "timeout": 7_200_000});
        let r = call(input, turn).await.unwrap();
        assert!(!r.is_error);
        let data = data_value(&r.data);
        assert_eq!(data["backgroundTaskId"], "started");
        assert!(data.get("timedOutAfterMs").is_none(), "{data}");
        let told = model_text(&r.model_content).unwrap();
        assert!(told.starts_with("Command running in background with ID: started."));
        assert!(told.contains("Session cwd remains"), "{told}");
        let (_, script) = runner.seen.lock().unwrap().pop().unwrap();
        assert!(!script.contains("Get-Location"), "{script}");

        let r = call(json!({"command": "make", "timeout": 5_000}), turn).await;
        let r = r.unwrap();
        assert!(!r.is_error);
        let data = data_value(&r.data);
        assert_eq!(data["backgroundTaskId"], "moved");
        assert_eq!(data["timedOutAfterMs"], 5_000);
        let told = model_text(&r.model_content).unwrap();
        assert!(told.contains("within its 5s timeout"), "{told}");
        assert!(!told.contains("Session cwd remains"), "{told}");

        // A command that only waits, and one that belongs to a request, do not.
        for (command, scope) in [
            ("sleep 9; 'late'", turn),
            ("Start-Sleep -Seconds 9", turn),
            ("make", ToolCancellationScope::HostRequest),
        ] {
            let input = json!({"command": command, "run_in_background": scope != turn});
            let r = call(input, scope).await.unwrap();
            assert_eq!(data_value(&r.data)["timed_out"], true, "{command}");
        }
    }

    #[tokio::test]
    async fn the_background_is_only_offered_where_there_is_one() {
        for side_chat in [false, true] {
            let mut ctx = shell_test_ctx(quiet());
            ctx.side_chat = side_chat;
            let tool = PowerShellTool::new(ctx);
            let offered = tool
                .input_schema()
                .at_pointer("/properties/run_in_background");
            assert_eq!(offered.is_none(), side_chat);
            let prompt = tool.prompt(&PromptOptions::default()).await;
            let prompt = prompt.string_at("").unwrap();
            assert!(prompt.contains("working directory persists"), "{prompt}");
            assert_eq!(prompt.contains("run_in_background"), !side_chat);
            // There it is a limit for the time in the background.
            let input =
                source_json!({"command": "make", "run_in_background": true, "timeout": 7_200_000});
            let valid = tool.validate_input(&input, &fresh_ctx()).await;
            assert_eq!(valid.is_ok(), !side_chat);
        }
    }

    /// Ends a command as `with` says. Without it a command goes on for ever.
    #[derive(Default)]
    struct Ends {
        with: Option<Result<ProcessOutput, ProcessError>>,
        starts: AtomicUsize,
        /// The folder in which the commands end.
        goes_to: Mutex<Option<PathBuf>>,
        /// The folder and the script of each command.
        seen: Mutex<Vec<(PathBuf, String)>>,
    }

    impl Ends {
        fn start(&self, cmd: &SandboxedCommand) {
            self.starts.fetch_add(1, Ordering::SeqCst);
            let script = cmd.inner().args.last().unwrap().clone();
            if let Some(folder) = &*self.goes_to.lock().unwrap() {
                // As PowerShell and `sh` read the name of the file.
                let (file, quote) = match script.split_once("Out-File -LiteralPath '") {
                    Some((_, file)) => (file.split_once("' -Encoding").unwrap().0, "''"),
                    None => {
                        let (_, file) = script.rsplit_once("pwd -P >| '").unwrap();
                        (file.trim_end().strip_suffix('\'').unwrap(), r"'\''")
                    }
                };
                let file = file.replace(quote, "'");
                std::fs::write(file, folder.display().to_string()).unwrap();
            }
            let cwd = cmd.inner().cwd.clone().unwrap();
            self.seen.lock().unwrap().push((cwd, script));
        }
    }

    #[async_trait]
    impl ProcessRunner for Ends {
        async fn run_foreground(
            &self,
            cmd: &SandboxedCommand,
        ) -> Result<ForegroundOutcome, ProcessError> {
            self.start(cmd);
            let Some(end) = self.with.clone() else {
                return std::future::pending().await;
            };
            if matches!(end, Err(ProcessError::Timeout)) && cmd.auto_background_on_timeout() {
                return Ok(ForegroundOutcome::MovedToBackground(ProcessHandle {
                    task_id: "moved".into(),
                    pid: 1,
                }));
            }
            end.map(ForegroundOutcome::Completed)
        }

        async fn run(&self, _: &SandboxedCommand) -> Result<ProcessOutput, ProcessError> {
            Err(ProcessError::Unsupported)
        }

        async fn spawn_background(
            &self,
            cmd: &SandboxedCommand,
        ) -> Result<ProcessHandle, ProcessError> {
            self.start(cmd);
            Ok(ProcessHandle {
                task_id: "started".into(),
                pid: 1,
            })
        }

        async fn kill(&self, _: &ProcessHandle) -> Result<(), ProcessError> {
            Err(ProcessError::Unsupported)
        }

        fn is_available(&self) -> bool {
            true
        }
    }

    /// Task 10 — assert the M2-04 locked sandbox-refusal literal is still in
    /// place at its lock site. If `wrap_with_sandbox` returns
    /// `Unsupported(s)`, this is the string that PowerShellTool surfaces
    /// verbatim through `ToolError::InvalidInput(s)`.
    #[test]
    fn sandbox_refusal_literal_byte_locked_at_m204_site() {
        // The literal lives at `SandboxError::Unsupported` in lingxi-traits:
        // `#[error("sandbox not supported on this platform")]`.
        let err = lingxi_core::host::sandbox::SandboxError::Unsupported;
        assert_eq!(err.to_string(), "sandbox not supported on this platform");
    }

    /// Records `wrap`/`cleanup_after_command` calls so a test can prove the
    /// PowerShell tool routes through `ctx.sandbox_runner`.
    struct WrapCall {
        command: String,
        bin_shell: Option<String>,
        cwd: Option<std::path::PathBuf>,
    }

    #[derive(Default)]
    struct RecordingSandboxRunner {
        wrap_calls: std::sync::Mutex<Vec<WrapCall>>,
        cleanups: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl tool_api::SandboxRunner for RecordingSandboxRunner {
        async fn wrap(
            &self,
            command: &str,
            _cfg: &sandbox::runtime_config::SandboxRuntimeConfig,
            _platform: sandbox::runtime_config::Platform,
            bin_shell: Option<&str>,
            cwd: Option<&std::path::Path>,
        ) -> Result<String, sandbox::wrap::SandboxWrapError> {
            self.wrap_calls.lock().unwrap().push(WrapCall {
                command: command.to_string(),
                bin_shell: bin_shell.map(ToString::to_string),
                cwd: cwd.map(std::path::Path::to_path_buf),
            });
            Ok(format!("WRAPPED::{command}"))
        }

        async fn cleanup_after_command(&self) {
            self.cleanups
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn sandbox_branch_routes_through_injected_runner_and_cleans_up() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;

        let runner = Arc::new(RecordingSandboxRunner::default());
        let mut ctx = shell_test_ctx(ProcessOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
            timed_out: false,
        });
        // Force the Sandbox branch: available sandbox + no excluded commands.
        ctx.sandbox_available = true;
        ctx.sandbox_runtime.enabled = true;
        ctx.sandbox_runtime.excluded_commands = vec![];
        ctx.session_cwd
            .swap(std::path::PathBuf::from("/tmp"), ctx.trusted_dirs());
        ctx.sandbox_runner = runner.clone();
        let tool = PowerShellTool::new(ctx);

        // Stub a `pwsh` on PATH so the tool gets past the binary probe.
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("pwsh");
        std::fs::write(&fake, "#!/bin/sh\necho stub\n").unwrap();
        let mut p = std::fs::metadata(&fake).unwrap().permissions();
        p.set_mode(0o755);
        std::fs::set_permissions(&fake, p).unwrap();

        let _path = PathOverride::set(dir.path());
        let res = tool
            .call(
                source_json!({"command": "Get-Date"}),
                fresh_ctx(),
                fresh_tx(),
            )
            .await;
        res.expect("ok");

        let calls = runner.wrap_calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "wrap should be called once");
        let call = &calls[0];
        let pwsh = format!(
            "exec '{}' -NoProfile -NonInteractive -Command 'Get-Date\n;",
            fake.display()
        );
        assert!(call.command.starts_with(&pwsh), "{}", call.command);
        assert_eq!(call.bin_shell.as_deref(), Some("/bin/sh"));
        assert_eq!(call.cwd.as_deref(), Some(std::path::Path::new("/tmp")));
        assert_eq!(
            runner.cleanups.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "cleanup_after_command must be invoked once"
        );
    }

    /// Binary-grounded schema assertions (offset 203601400):
    /// `A.strictObject({command, timeout:sB(A.number()), run_in_background, description, dangerouslyDisableSandbox})`
    #[test]
    fn powershell_input_schema_byte_parity() {
        let schema = &*INPUT_SCHEMA;

        // Field named `timeout` (not `timeout_ms`), type `number` (not integer), no minimum/maximum.
        assert!(
            schema.at_pointer("/properties/timeout").is_some(),
            "schema must expose `timeout`"
        );
        assert!(
            schema.at_pointer("/properties/timeout_ms").is_none(),
            "schema must NOT expose `timeout_ms`"
        );
        assert_eq!(
            schema.string_at("/properties/timeout/type"),
            Some("number"),
            "timeout type must be number"
        );
        assert!(
            schema.at_pointer("/properties/timeout/minimum").is_none(),
            "timeout must have no minimum"
        );
        assert!(
            schema.at_pointer("/properties/timeout/maximum").is_none(),
            "timeout must have no maximum"
        );

        // dangerouslyDisableSandbox present with boolean type and byte-exact description.
        assert!(
            schema
                .at_pointer("/properties/dangerouslyDisableSandbox")
                .is_some(),
            "dangerouslyDisableSandbox must be present"
        );
        assert_eq!(
            schema.string_at("/properties/dangerouslyDisableSandbox/type"),
            Some("boolean")
        );
        assert_eq!(
            schema.string_at("/properties/dangerouslyDisableSandbox/description"),
            Some("Set this to true to dangerously override sandbox mode and run commands without sandboxing.")
        );

        // additionalProperties:false (strictObject).
        assert_eq!(
            schema
                .at_pointer("/additionalProperties")
                .and_then(|value| value.as_bool()),
            Some(false),
            "must have additionalProperties:false"
        );

        // Per-field descriptions present.
        assert_eq!(
            schema.string_at("/properties/command/description"),
            Some("The PowerShell command to execute")
        );
        assert_eq!(
            schema.string_at("/properties/description/description"),
            Some("Clear, concise description of what this command does in active voice.")
        );
        assert_eq!(
            schema.string_at("/properties/run_in_background/description"),
            Some("Set to true to run this command in the background.")
        );
    }

    /// Bash gap: timeout must be type:number (not integer) and have no minimum constraint.
    #[test]
    fn bash_timeout_schema_type_number_no_minimum() {
        // Read the Bash INPUT_SCHEMA via the lazy static exposed in bash.rs via #[cfg(test)] helper.
        // Instead, use the powershell schema as our target here and let bash.rs tests cover bash.
        // This test covers the PowerShell side only (bash.rs has its own test module).
        let schema = &*INPUT_SCHEMA;
        assert_eq!(schema.string_at("/properties/timeout/type"), Some("number"));
        assert!(schema.at_pointer("/properties/timeout/minimum").is_none());
    }
}

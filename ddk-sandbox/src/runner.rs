//! Starts a sandbox policy and runs commands under it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use sandbox_runtime::{
    FilesystemConfig, NetworkConfig, SandboxManager, SandboxRuntimeConfig, product,
};

/// The host variables a command sees. Everything else, such as an API key, stays outside.
const INHERITED_ENV: [&str; 10] =
    ["PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ"];

/// Where credentials usually live. [`Sandbox::workspace_policy`] hides them.
const CREDENTIAL_PATHS: [&str; 16] = [
    "~/.ssh",
    "~/.aws",
    "~/.azure",
    "~/.gnupg",
    "~/.kube",
    "~/.netrc",
    "~/.npmrc",
    "~/.pypirc",
    "~/.git-credentials",
    "~/.config/gcloud",
    "~/.config/gh",
    "~/.config/git/credentials",
    "~/.docker/config.json",
    "~/.cargo/credentials.toml",
    "~/.password-store",
    "~/Library/Keychains",
];

/// Why a command did not run in the sandbox.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SandboxError {
    /// This host cannot enforce the policy. Nothing was run.
    #[error("the sandbox is unavailable: {0}")]
    Unavailable(String),
    /// The command could not be started or awaited.
    #[error("the sandboxed command could not be run: {0}")]
    Io(#[from] std::io::Error),
}

/// One command for [`Sandbox::run`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ShellCommand {
    /// Script for `bash -c`.
    pub command: String,
    /// Absolute directory to run it in.
    pub cwd: PathBuf,
    /// The command and everything it started are killed after this long. 2 minutes by default.
    pub timeout: Duration,
    /// Bytes kept of standard output, and again of standard error. 30,000 by default.
    pub output_limit: usize,
    /// Variables to set besides the few the sandbox takes over from the host.
    pub env: BTreeMap<String, String>,
}

impl ShellCommand {
    /// Runs `command` in `cwd` with the default limits.
    pub fn new(command: impl Into<String>, cwd: impl Into<PathBuf>) -> Self {
        Self {
            command: command.into(),
            cwd: cwd.into(),
            timeout: Duration::from_secs(120),
            output_limit: 30_000,
            env: BTreeMap::new(),
        }
    }
}

/// What a finished command left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommandOutput {
    /// Exit code, or `None` when a signal or the timeout ended the command.
    pub exit_code: Option<i32>,
    /// Standard output.
    pub stdout: String,
    /// Standard error, including what the sandbox itself reported.
    pub stderr: String,
    /// The command was still running at its timeout and was killed.
    pub timed_out: bool,
    /// The middle of an output longer than [`ShellCommand::output_limit`] was left out.
    pub truncated: bool,
}

/// A running sandbox policy. Dropping it stops its network proxies.
pub struct Sandbox {
    manager: Arc<SandboxManager>,
    policy: SandboxRuntimeConfig,
}

impl Sandbox {
    /// A policy for work in one directory: commands write only there and to a temporary
    /// directory, cannot read the usual credential files, and have no network. Add to its lists
    /// before starting it, such as a domain to `network.allowed_domains`.
    pub fn workspace_policy(root: impl AsRef<Path>) -> SandboxRuntimeConfig {
        SandboxRuntimeConfig {
            network: NetworkConfig { strict_allowlist: Some(true), ..Default::default() },
            filesystem: FilesystemConfig {
                deny_read: CREDENTIAL_PATHS.map(String::from).into(),
                allow_write: vec![root.as_ref().to_string_lossy().into_owned(), tmpdir()],
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// Starts `policy`.
    ///
    /// # Errors
    ///
    /// [`SandboxError::Unavailable`] when the policy is invalid or this host cannot enforce it,
    /// for example when `bwrap` is missing on Linux.
    pub async fn start(policy: SandboxRuntimeConfig) -> Result<Self, SandboxError> {
        if cfg!(not(unix)) {
            return Err(SandboxError::Unavailable("only macOS and Linux are supported".into()));
        }
        let mut manager = SandboxManager::new();
        manager
            .initialize(policy.clone(), None, false)
            .await
            .map_err(|error| SandboxError::Unavailable(error.to_string()))?;
        std::fs::create_dir_all(tmpdir())?;
        Ok(Self { manager: Arc::new(manager), policy })
    }

    /// The policy this sandbox was started with.
    pub fn policy(&self) -> &SandboxRuntimeConfig {
        &self.policy
    }

    /// Runs one command and waits for it. Commands may run concurrently.
    ///
    /// When the command ends, everything it left in the background is killed. Dropping the
    /// returned future kills the command too. On macOS, a process that moved to a session of its
    /// own escapes the kill, though never the sandbox.
    ///
    /// # Errors
    ///
    /// Fails only when the command could not be run. A command that exits with an error or times
    /// out is a normal [`CommandOutput`].
    #[cfg(unix)]
    pub async fn run(&self, command: ShellCommand) -> Result<CommandOutput, SandboxError> {
        unix::run(self.manager.clone(), command).await
    }

    /// Unreachable: [`start`](Self::start) fails on this platform.
    #[cfg(not(unix))]
    pub async fn run(&self, _command: ShellCommand) -> Result<CommandOutput, SandboxError> {
        Err(SandboxError::Unavailable("only macOS and Linux are supported".into()))
    }
}

/// The directory the engine gives commands as `TMPDIR`.
fn tmpdir() -> String {
    std::env::var(product::TMPDIR_ENV).unwrap_or_else(|_| product::DEFAULT_TMPDIR.into())
}

#[cfg(unix)]
mod unix {
    use std::io;
    use std::pin::pin;
    use std::process::Stdio;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, PoisonError};

    use nix::sys::signal::{Signal, killpg};
    use nix::unistd::Pid;
    use sandbox_runtime::linux::cleanup_bwrap_mount_points;
    use tokio::process::Command;
    use tokio::time::timeout;

    use super::*;
    use crate::output::Capture;

    /// How long to wait for output from a process that outlived the command.
    const DRAIN_GRACE: Duration = Duration::from_secs(1);

    pub(super) async fn run(
        manager: Arc<SandboxManager>,
        command: ShellCommand,
    ) -> Result<CommandOutput, SandboxError> {
        let cwd = command
            .cwd
            .to_str()
            .filter(|_| command.cwd.is_absolute())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "cwd must be absolute and UTF-8")
            })?
            .to_owned();

        // Building the Linux sandbox searches the directory for files to protect.
        let abandoned = SetOnDrop(Arc::new(AtomicBool::new(false)));
        let (flag, script) = (abandoned.0.clone(), command.command);
        let (wrapped, mounts) = tokio::task::spawn_blocking(move || {
            manager
                .wrap_with_cancellation(&script, None, None, &cwd, &|| flag.load(Ordering::Relaxed))
        })
        .await
        .map_err(io::Error::other)?
        .map_err(|error| SandboxError::Unavailable(error.to_string()))?;
        let _mounts = MountPoints::claim(mounts);

        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg(wrapped)
            .current_dir(&command.cwd)
            .env_clear()
            .envs(INHERITED_ENV.iter().filter_map(|name| Some((name, std::env::var_os(name)?))))
            .envs(&command.env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true)
            .spawn()?;
        let mut group = ProcessGroup(child.id());
        let missing = || io::Error::other("the command has no output pipe");
        let mut stdout =
            Capture::new(child.stdout.take().ok_or_else(missing)?, command.output_limit);
        let mut stderr =
            Capture::new(child.stderr.take().ok_or_else(missing)?, command.output_limit);

        let status = {
            let mut reading = pin!(async { tokio::join!(stdout.drain(), stderr.drain()) });
            let mut finishing = pin!(async {
                let status = timeout(command.timeout, child.wait()).await;
                // Ends what the command left running, which also closes the pipes.
                group.kill();
                match status {
                    Ok(status) => status.map(Some),
                    Err(_) => child.wait().await.map(|_| None),
                }
            });
            let mut closed = false;
            let status = loop {
                tokio::select! {
                    status = &mut finishing => break status?,
                    _ = &mut reading, if !closed => closed = true,
                }
            };
            if !closed {
                let _ = timeout(DRAIN_GRACE, &mut reading).await;
            }
            status
        };

        let ((stdout, cut_stdout), (stderr, cut_stderr)) = (stdout.finish(), stderr.finish());
        Ok(CommandOutput {
            exit_code: status.and_then(|status| status.code()),
            stdout,
            stderr,
            timed_out: status.is_none(),
            truncated: cut_stdout || cut_stderr,
        })
    }

    struct SetOnDrop(Arc<AtomicBool>);

    impl Drop for SetOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    /// The command's process group, killed at most once so that a reused ID is never hit.
    struct ProcessGroup(Option<u32>);

    impl ProcessGroup {
        fn kill(&mut self) {
            if let Some(id) = self.0.take().and_then(|id| i32::try_from(id).ok()) {
                let _ = killpg(Pid::from_raw(id), Signal::SIGKILL);
            }
        }
    }

    impl Drop for ProcessGroup {
        fn drop(&mut self) {
            self.kill();
        }
    }

    /// Placeholders `bwrap` creates on the host for protected paths that do not exist. Commands
    /// that run at the same time can share one, so the last of them removes it.
    struct MountPoints(Vec<PathBuf>);

    static CLAIMS: Mutex<BTreeMap<PathBuf, usize>> = Mutex::new(BTreeMap::new());

    impl MountPoints {
        fn claim(paths: Vec<PathBuf>) -> Self {
            let mut claims = CLAIMS.lock().unwrap_or_else(PoisonError::into_inner);
            for path in &paths {
                *claims.entry(path.clone()).or_default() += 1;
            }
            Self(paths)
        }
    }

    impl Drop for MountPoints {
        fn drop(&mut self) {
            let mut claims = CLAIMS.lock().unwrap_or_else(PoisonError::into_inner);
            for path in &self.0 {
                let Some(count) = claims.get_mut(path) else { continue };
                *count -= 1;
                if *count == 0 {
                    claims.remove(path);
                    cleanup_bwrap_mount_points(std::slice::from_ref(path));
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_shared_mount_point_survives_until_its_last_command() {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("placeholder");
            std::fs::write(&path, "").unwrap();
            let first = MountPoints::claim(vec![path.clone()]);
            let second = MountPoints::claim(vec![path.clone()]);
            drop(first);
            assert!(path.exists());
            drop(second);
            assert!(!path.exists());
        }
    }
}

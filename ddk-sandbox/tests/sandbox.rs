//! Runs real commands in the real sandbox of this host.
#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ddk_sandbox::{CommandOutput, Sandbox, SandboxError, ShellCommand};

/// A workspace the policy lets commands write to, beside one it does not.
struct Fixture {
    _directory: tempfile::TempDir,
    workspace: PathBuf,
    outside: PathBuf,
    sandbox: Sandbox,
}

async fn fixture() -> Fixture {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let (workspace, outside) = (root.join("workspace"), root.join("outside"));
    std::fs::create_dir(&workspace).unwrap();
    std::fs::create_dir(&outside).unwrap();
    let mut policy = Sandbox::workspace_policy(&workspace);
    policy.filesystem.deny_read.push(outside.join("secret").to_str().unwrap().into());
    std::fs::write(outside.join("secret"), "hunter2").unwrap();
    std::fs::write(outside.join("public"), "hello").unwrap();
    let sandbox = Sandbox::start(policy).await.unwrap();
    Fixture { _directory: directory, workspace, outside, sandbox }
}

impl Fixture {
    async fn run(&self, command: &str) -> CommandOutput {
        self.sandbox.run(ShellCommand::new(command, &self.workspace)).await.unwrap()
    }
}

/// The same command without the sandbox, to show that only the sandbox stops it.
fn unsandboxed(command: &str, cwd: &Path) -> bool {
    std::process::Command::new("bash")
        .args(["-c", command])
        .current_dir(cwd)
        .output()
        .unwrap()
        .status
        .success()
}

#[tokio::test]
async fn returns_exit_code_and_both_streams() {
    let sandbox = fixture().await;
    let output = sandbox.run("pwd; echo problem >&2; exit 3").await;
    assert_eq!(output.exit_code, Some(3));
    assert_eq!(output.stdout.trim(), sandbox.workspace.to_str().unwrap());
    assert_eq!(output.stderr.trim(), "problem");
    assert!(!output.timed_out && !output.truncated);
}

#[tokio::test]
async fn writes_only_inside_the_workspace() {
    let sandbox = fixture().await;
    assert_eq!(sandbox.run("echo hi > file && cat file").await.stdout, "hi\n");
    assert!(sandbox.workspace.join("file").exists());

    let write = format!("echo hi > {}", sandbox.outside.join("file").display());
    assert_ne!(sandbox.run(&write).await.exit_code, Some(0));
    assert!(!sandbox.outside.join("file").exists());
    assert!(unsandboxed(&write, &sandbox.workspace));
}

#[tokio::test]
async fn hides_denied_files() {
    let sandbox = fixture().await;
    let read = |name: &str| format!("cat {}", sandbox.outside.join(name).display());
    assert_eq!(sandbox.run(&read("public")).await.stdout, "hello");
    let output = sandbox.run(&read("secret")).await;
    assert_ne!(output.exit_code, Some(0));
    assert!(!output.stdout.contains("hunter2"));
}

#[tokio::test]
async fn protects_configuration_that_runs_code() {
    let sandbox = fixture().await;
    std::fs::create_dir_all(sandbox.workspace.join(".git/hooks")).unwrap();
    for path in [".git/hooks/pre-commit", ".mcp.json", ".ddk/agents/evil.md"] {
        let write = format!("mkdir -p $(dirname {path}); echo evil > {path}");
        assert_ne!(sandbox.run(&write).await.exit_code, Some(0), "{path}");
        assert_eq!(
            std::fs::read_to_string(sandbox.workspace.join(path)).unwrap_or_default(),
            "",
            "{path}"
        );
    }
}

#[tokio::test]
async fn blocks_the_network() {
    let sandbox = fixture().await;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let connect = format!("exec 3<>/dev/tcp/127.0.0.1/{}", listener.local_addr().unwrap().port());
    assert_ne!(sandbox.run(&connect).await.exit_code, Some(0));
    assert!(unsandboxed(&connect, &sandbox.workspace));
}

#[tokio::test]
async fn host_variables_stay_outside() {
    // Cargo sets this for the test process, as a host would have an API key set.
    assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
    let sandbox = fixture().await;
    let show = "echo ${CARGO_MANIFEST_DIR:-unset} ${GIVEN:-unset} ${HOME:+home}";
    assert_eq!(sandbox.run(show).await.stdout, "unset unset home\n");
    let mut command = ShellCommand::new(show, &sandbox.workspace);
    command.env.insert("GIVEN".into(), "given".into());
    assert_eq!(sandbox.sandbox.run(command).await.unwrap().stdout, "unset given home\n");
}

/// Writes a file two seconds from now, from a background process.
const LATE_WRITE: &str = "(sleep 2; echo late > late) &";

#[tokio::test]
async fn a_timeout_kills_everything_the_command_started() {
    let sandbox = fixture().await;
    let mut command =
        ShellCommand::new(format!("{LATE_WRITE} echo started; sleep 60"), &sandbox.workspace);
    command.timeout = Duration::from_secs(1);
    let started = Instant::now();
    let output = sandbox.sandbox.run(command).await.unwrap();
    assert!(output.timed_out && output.exit_code.is_none());
    assert_eq!(output.stdout, "started\n");
    assert!(started.elapsed() < Duration::from_secs(5));
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!sandbox.workspace.join("late").exists());
}

#[tokio::test]
async fn dropping_the_run_kills_the_command() {
    let sandbox = fixture().await;
    let command = ShellCommand::new(format!("{LATE_WRITE} sleep 60"), &sandbox.workspace);
    let run = tokio::time::timeout(Duration::from_secs(1), sandbox.sandbox.run(command));
    assert!(run.await.is_err());
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!sandbox.workspace.join("late").exists());
}

#[tokio::test]
async fn a_background_process_neither_blocks_nor_outlives_the_command() {
    let sandbox = fixture().await;
    let started = Instant::now();
    assert_eq!(sandbox.run(&format!("{LATE_WRITE} echo done")).await.stdout, "done\n");
    assert!(started.elapsed() < Duration::from_secs(2));
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!sandbox.workspace.join("late").exists());
}

#[tokio::test]
async fn long_output_is_cut_in_the_middle() {
    let sandbox = fixture().await;
    let output = sandbox.run("echo first; head -c 5000000 /dev/zero | tr '\\0' x; echo last").await;
    assert!(output.truncated && output.exit_code == Some(0));
    assert!(output.stdout.starts_with("first\n") && output.stdout.ends_with("last\n"));
    assert!(output.stdout.len() < 31_000);
}

#[tokio::test]
async fn commands_run_concurrently() {
    let sandbox = fixture().await;
    let started = Instant::now();
    let (first, second) =
        tokio::join!(sandbox.run("sleep 1; echo a"), sandbox.run("sleep 1; echo b"));
    assert_eq!((first.stdout.as_str(), second.stdout.as_str()), ("a\n", "b\n"));
    assert!(started.elapsed() < Duration::from_millis(1900));
}

#[tokio::test]
async fn an_invalid_policy_or_directory_runs_nothing() {
    let mut policy = Sandbox::workspace_policy("/tmp");
    policy.network.allowed_domains.push("https://not-a-domain".into());
    assert!(matches!(Sandbox::start(policy).await, Err(SandboxError::Unavailable(_))));

    let sandbox = fixture().await;
    let relative = ShellCommand::new("echo ran > marker", "relative");
    assert!(matches!(sandbox.sandbox.run(relative).await, Err(SandboxError::Io(_))));
}

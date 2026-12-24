//! What the gate says about the files of a shell command: a deny rule holds in
//! whichever folder the shell is, and `acceptEdits` asks about protected files as it
//! does for an editor tool.

use async_trait::async_trait;
use lingxi_core::host::permission_gate::{
    NonInteractivePermissionDecision, PermissionCheckContext, PermissionDecision, PermissionGate,
    PermissionOutcome,
};
use lingxi_core::types::utf16_json::Utf16JsonProjection;
use permission::powershell_parse::{ParseResult, PwshParser, SystemPwshParser};
use permission::rule::{PermissionBehavior, PermissionRule, PermissionRuleValue};
use permission::PermissionMode::{self, AcceptEdits, Auto, BypassPermissions, Default};
use permission::{FsRoots, PermissionPolicy, PermissionRuleSource, PolicyPermissionGate};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use Answer::{Allow, Ask, Deny};

#[derive(Debug, PartialEq)]
enum Answer {
    Allow,
    Ask,
    Deny,
}

/// The user, who is asked.
struct User;

#[async_trait]
impl PermissionGate for User {
    async fn check(&self, _: &str, _: &Utf16JsonProjection) -> PermissionDecision {
        PermissionDecision::Deny {
            reason: "asked".into(),
        }
    }
}

/// `proj` with files in it, and `worktree` beside it.
fn folders() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().canonicalize().unwrap();
    for folder in [
        "proj/secrets",
        "proj/sub/deep",
        "proj/.git/hooks",
        "worktree/secrets",
    ] {
        std::fs::create_dir_all(dir.join(folder)).unwrap();
    }
    for file in ["secrets/token.txt", "denied.txt", "a.txt", "sub/a.txt"] {
        std::fs::write(dir.join("proj").join(file), "x\n").unwrap();
    }
    (temp, dir)
}

fn input(command: &str) -> Utf16JsonProjection {
    Utf16JsonProjection::from_serde_value(&serde_json::json!({ "command": command })).unwrap()
}

/// One call of a tool.
struct Call<'a> {
    project: &'a Path,
    mode: PermissionMode,
    /// Where an earlier command of the session's shells went.
    shell: PathBuf,
    /// The folder of the calling agent, if it has its own.
    agent: Option<PathBuf>,
    allow: Option<&'a str>,
}

impl Call<'_> {
    fn gate(&self) -> PolicyPermissionGate {
        use PermissionBehavior::{Allow as Allows, Deny as Denies};
        let rules = [
            ("Read(./secrets/**)", Denies),
            ("Edit(./secrets/**)", Denies),
            ("Edit(./denied.txt)", Denies),
        ];
        let rules = rules.into_iter().chain(self.allow.map(|it| (it, Allows)));
        let policy = PermissionPolicy::from_rules(
            self.mode,
            rules.map(|(rule, behavior)| PermissionRule {
                value: PermissionRuleValue::from_rule_string(rule),
                behavior,
                source: PermissionRuleSource::CliArg,
            }),
        )
        .with_roots(FsRoots {
            cwd: self.project.to_path_buf(),
            home: Some("/home/u".into()),
            lingxi_home: Path::new("/home/u").join(branding::DOT_DIR),
        })
        .with_pwsh_parser(Arc::new(SystemPwshParser));
        let gate = PolicyPermissionGate::new(Arc::new(policy), Arc::new(User));
        let shell = Arc::new(Mutex::new(self.shell.clone()));
        gate.shell_cwd_handle().set(shell).unwrap();
        gate
    }

    async fn answer(&self, tool: &str, command: &str) -> Answer {
        let context = PermissionCheckContext {
            cwd: self.agent.clone(),
            ..PermissionCheckContext::default()
        };
        let input = input(command);
        match self.gate().check_with_context(tool, &input, &context).await {
            PermissionOutcome::Deny { reason, .. } if reason.string_at("") == Some("asked") => Ask,
            PermissionOutcome::Deny { .. } => Deny,
            _ => Allow,
        }
    }
}

/// The answers to commands, each after an earlier one went to a folder.
async fn assert_answers(tool: &str, cases: &[(PermissionMode, &str, &str, Answer)]) {
    let (_temp, dir) = folders();
    let project = dir.join("proj");
    for (mode, shell, command, expected) in cases {
        let call = Call {
            project: &project,
            mode: *mode,
            shell: project.join(shell),
            agent: None,
            allow: None,
        };
        let answer = call.answer(tool, command).await;
        assert_eq!(answer, *expected, "{mode:?} in {shell}: {command}");
    }
}

#[tokio::test]
async fn a_deny_rule_holds_in_whichever_folder_the_shell_is() {
    assert_answers(
        "Bash",
        &[
            (Default, ".", "cat secrets/token.txt", Deny),
            (Default, "secrets", "cat token.txt", Deny),
            (Default, "secrets", "cat < token.txt", Deny),
            (Default, "secrets", "cat *", Deny),
            (Default, "secrets", "grep x token.txt | wc -l", Deny),
            (Default, "sub", "cat ../secrets/token.txt", Deny),
            (Default, "sub", "cat < ../secrets/token.txt", Deny),
            (Default, "sub", "cd ../secrets && cat token.txt", Deny),
            // As in claude-code, a rule also begins in the folder of the shell.
            (Default, "sub", "cat secrets/token.txt", Deny),
            (AcceptEdits, "sub", "touch denied.txt", Deny),
            (AcceptEdits, "secrets", "touch token.txt", Deny),
            (AcceptEdits, "sub", "cp a.txt ../denied.txt", Deny),
            (AcceptEdits, "sub", "sed -i 's/x/y/' ../denied.txt", Deny),
            (BypassPermissions, "secrets", "cat token.txt", Deny),
            (BypassPermissions, "secrets", "echo x > token.txt", Deny),
            (BypassPermissions, "sub", "echo x > ../denied.txt", Deny),
            // Another file of that name.
            (Default, "sub", "cat token.txt", Allow),
        ],
    )
    .await;
}

#[tokio::test]
async fn relative_paths_begin_in_the_folder_of_the_shell() {
    assert_answers(
        "Bash",
        &[
            (Default, "sub", "cat ../a.txt", Allow),
            (Default, "sub", "cat ../../a.txt", Ask),
            (Default, "sub/deep", "ls ../..", Allow),
            (Default, "sub/deep", "ls ../../..", Ask),
            (AcceptEdits, "sub", "cp a.txt ../b.txt", Allow),
            (AcceptEdits, "sub", "cp a.txt ../../b.txt", Ask),
            (AcceptEdits, "sub", "sed -i 's/x/y/' ../a.txt", Allow),
            (AcceptEdits, "sub", "sed -i 's/x/y/' ../../a.txt", Ask),
            // Not the folder in which the shell is, and not one above it.
            (AcceptEdits, "sub/deep", "rm -rf ../old", Allow),
            (BypassPermissions, "sub/deep", "rm -rf ../old", Allow),
            (BypassPermissions, "sub/deep", "rm -rf ..", Ask),
            (BypassPermissions, "sub/deep", "rm -rf ../..", Ask),
            (BypassPermissions, "sub", "rm -rf ../../proj", Ask),
            // The shell leaves a folder that is gone.
            (Default, "gone", "cat ./a.txt", Allow),
            (Default, "gone", "cat ../a.txt", Ask),
        ],
    )
    .await;
}

#[tokio::test]
async fn accept_edits_asks_about_protected_files() {
    assert_answers(
        "Bash",
        &[
            (AcceptEdits, ".", "cp a.txt .git/hooks/pre-commit", Ask),
            (AcceptEdits, ".", "cp a.txt .g\"i\"t/hooks/pre-commit", Ask),
            (AcceptEdits, ".", "mv a.txt .git/hooks/pre-commit", Ask),
            (AcceptEdits, ".", "touch .bashrc", Ask),
            (AcceptEdits, ".", "touch b.txt > .bashrc", Ask),
            (AcceptEdits, ".", "mkdir -p .vscode/x", Ask),
            (AcceptEdits, ".", "rm -rf .git", Ask),
            (AcceptEdits, ".", "sed -i 's/x/y/' .git/config", Ask),
            (AcceptEdits, ".", "touch b.txt && touch .bashrc", Ask),
            (AcceptEdits, ".", "true && cp a.txt .git/hooks/x", Ask),
            (AcceptEdits, ".git", "touch hooks/x", Ask),
            (AcceptEdits, ".", "cp a.txt b.txt", Allow),
            (AcceptEdits, ".", "mkdir -p b/c && touch b/c/d", Allow),
            (AcceptEdits, ".", "rm a.txt", Allow),
            (AcceptEdits, ".", "sed -i 's/x/y/' a.txt", Allow),
            (BypassPermissions, ".", "cp a.txt .git/hooks/x", Allow),
            // Auto mode allows without its classifier what `acceptEdits` allows.
            (Auto, ".", "cp a.txt .git/hooks/x", Ask),
            (Auto, ".", "cp a.txt b.txt", Allow),
        ],
    )
    .await;
}

/// The same with a real `pwsh`; GitHub's Linux runners have one.
#[tokio::test]
async fn powershell_treats_files_as_bash_does() {
    // It may take a while to start on a busy computer.
    let limit = format!("{}PWSH_PARSE_TIMEOUT_MS", branding::ENV_PREFIX);
    std::env::set_var(limit, "60000");
    if SystemPwshParser.parse("1") == ParseResult::default() {
        eprintln!("skipping: pwsh not installed");
        return;
    }
    assert_answers(
        "PowerShell",
        &[
            (Default, ".", "gc secrets/token.txt", Deny),
            (AcceptEdits, ".", "Write-Output x > denied.txt", Deny),
            (AcceptEdits, ".", "sed -i 's/x/y/' denied.txt", Deny),
            (BypassPermissions, ".", "'denied.txt' | Remove-Item", Deny),
            (BypassPermissions, ".", "if (1) { rm denied.txt }", Deny),
            (BypassPermissions, ".", "gc a.txt,secrets/tok`en.txt", Deny),
            (BypassPermissions, ".", "cd secrets; gc token.txt", Deny),
            (BypassPermissions, "sub", "gc ..\\secrets\\token.txt", Deny),
            (AcceptEdits, ".git", "Set-Content hooks/x y", Ask),
            (AcceptEdits, ".", "cp a.txt b.txt", Allow),
        ],
    )
    .await;
}

#[tokio::test]
async fn an_allow_rule_covers_protected_files() {
    let (_temp, dir) = folders();
    let project = dir.join("proj");
    let call = Call {
        project: &project,
        mode: AcceptEdits,
        shell: project.clone(),
        agent: None,
        allow: Some("Bash(cp:*)"),
    };
    let copy = "cp a.txt .git/hooks/pre-commit";
    assert_eq!(call.answer("Bash", copy).await, Allow);
}

/// A shell tells its folder without symbolic links.
#[cfg(unix)]
#[tokio::test]
async fn the_project_may_be_given_through_a_symbolic_link() {
    let (_temp, dir) = folders();
    let project = dir.join("link");
    std::os::unix::fs::symlink(dir.join("proj"), &project).unwrap();
    for (shell, command, expected) in [
        ("secrets", "cat token.txt", Deny),
        ("sub", "cat ../secrets/token.txt", Deny),
        ("sub", "cat ../a.txt", Allow),
        ("sub", "cat ../../a.txt", Ask),
        (".", "cat a.txt", Allow),
    ] {
        let call = Call {
            project: &project,
            mode: Default,
            shell: dir.join("proj").join(shell).canonicalize().unwrap(),
            agent: None,
            allow: None,
        };
        let answer = call.answer("Bash", command).await;
        assert_eq!(answer, expected, "in {shell}: {command}");
    }
}

/// The session may go to a worktree elsewhere.
#[tokio::test]
async fn the_shell_may_be_outside_the_project() {
    let (_temp, dir) = folders();
    let project = dir.join("proj");
    for (mode, command, expected) in [
        (Default, "cat secrets/token.txt", Deny),
        (Default, "cat ../proj/secrets/token.txt", Deny),
        (Default, "cat a.txt", Allow),
        (Default, "cat ../proj/a.txt", Allow),
        (Default, "cat ../a.txt", Ask),
        (BypassPermissions, "rm -rf old", Allow),
        (BypassPermissions, "rm -rf .", Ask),
        (BypassPermissions, "rm -rf ../proj", Ask),
    ] {
        let call = Call {
            project: &project,
            mode,
            shell: dir.join("worktree"),
            agent: None,
            allow: None,
        };
        assert_eq!(call.answer("Bash", command).await, expected, "{command}");
    }
}

/// Such an agent, and a `Monitor`, do not start where the session's shells are.
#[tokio::test]
async fn an_agent_with_its_own_folder_does_not_follow_the_shell() {
    let (_temp, dir) = folders();
    let project = dir.join("proj");
    for (agent, tool, shell, command, expected) in [
        (Some("proj/sub"), "Bash", "secrets", "cat token.txt", Allow),
        (Some("proj/secrets"), "Bash", ".", "cat token.txt", Deny),
        (Some("worktree"), "Bash", ".", "cat secrets/token.txt", Deny),
        (Some("worktree"), "Bash", "sub", "cat ../a.txt", Ask),
        (None, "Monitor", "secrets", "cat token.txt", Allow),
        (None, "Monitor", ".", "cat secrets/token.txt", Deny),
    ] {
        let call = Call {
            project: &project,
            mode: Default,
            shell: project.join(shell),
            agent: agent.map(|folder| dir.join(folder)),
            allow: None,
        };
        let answer = call.answer(tool, command).await;
        assert_eq!(answer, expected, "{tool} of {agent:?}: {command}");
    }
}

/// The same for a command in a prompt, such as that of a skill.
#[test]
fn a_prompt_does_not_follow_the_shell() {
    let (_temp, dir) = folders();
    let project = dir.join("proj");
    let call = Call {
        project: &project,
        mode: Default,
        shell: project.join("sub"),
        agent: None,
        allow: None,
    };
    for (command, allowed) in [
        ("cat a.txt", true),
        ("cat ../a.txt", false),
        ("cat secrets/token.txt", false),
    ] {
        let decision =
            call.gate()
                .check_noninteractive_with_allow_rules("Bash", &input(command), &[]);
        let allows = decision == Some(NonInteractivePermissionDecision::Allow);
        assert_eq!(allows, allowed, "{command}");
    }
}

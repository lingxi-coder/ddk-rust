//! The tools in the hands of a real model.
//!
//! ```sh
//! export LIVE_MODEL_URL=http://127.0.0.1:8000 LIVE_MODEL=unsloth/Qwen4-35B-A3B-MLX-4bit
//! cargo test -p ddk-builtin-tools --test live -- --ignored
//! ```

mod common;

use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::Arc;
use std::time::Duration;

use ddk_agent::{LlmAgent, LlmAgentBuilder};
use ddk_builtin_tools::{BuiltinTools, PermissionMode};
use ddk_core::{
    AdkIdentity, Effort, Event, GenerateContentConfig, Part, RunConfig, ToolConfirmationDecision,
};
use ddk_model::LlmClientModel;
use ddk_runner::Runner;
use serde_json::json;

use common::{Desk, decided, held, run_within, runner, sessions};

fn model() -> LlmClientModel {
    let setting = |name| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let server = format!("{}/v1", setting("LIVE_MODEL_URL"));
    LlmClientModel::openai_compatible(&server, &setting("LIVE_MODEL")).unwrap()
}

fn coder(tools: &BuiltinTools) -> LlmAgent {
    let quick = GenerateContentConfig { effort: Some(Effort::Low), ..Default::default() };
    let coder = LlmAgentBuilder::new("coder").model(Arc::new(model()));
    let coder = coder.instruction("Do what the person asks, with your tools.");
    coder.generate_content_config(quick).toolset(Arc::new(tools.clone())).build().unwrap()
}

/// A number no model can guess.
fn secret() -> String {
    (100_000 + RandomState::new().build_hasher().finish() % 900_000).to_string()
}

async fn run(runner: &Runner, message: &str, config: RunConfig) -> Vec<Event> {
    run_within(Duration::from_secs(300), runner, message, config).await
}

/// What the agent said last.
fn said(events: &[Event]) -> String {
    let parts = events.iter().rev().filter_map(Event::content).flat_map(|content| &content.parts);
    parts.filter_map(Part::text).next().unwrap_or_default().replace([',', ' '], "")
}

fn used(events: &[Event]) -> Vec<&str> {
    let parts = events.iter().filter_map(Event::content).flat_map(|content| &content.parts);
    parts
        .filter_map(|part| match part {
            Part::FunctionCall { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .collect()
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn a_bug_is_found_and_fixed() {
    let desk = Desk::new();
    desk.write("prices.py", "def total(prices):\n    return sum(prices[1:])\n");
    let check = "from prices import total\nassert total([3, 4, 5]) == 12\nprint('all good')\n";
    desk.write("check.py", check);
    // Nobody looks at what the model runs, so it runs in the sandbox.
    let sandbox = json!({"enabled": true, "autoAllowBashIfSandboxed": true});
    let tools = desk.tools().permission_mode(PermissionMode::AcceptEdits).sandbox(sandbox);
    let tools = tools.build().unwrap();
    let ask = "`python3 check.py` fails. Find out why, fix prices.py, and run the check again.";
    let events = run(&runner(coder(&tools), sessions().await), ask, RunConfig::default()).await;
    let used = used(&events);
    assert!(used.contains(&"Edit") || used.contains(&"Write"), "{used:?}: {events:#?}");
    assert_eq!(desk.read("check.py"), check);
    let mut check = std::process::Command::new("python3");
    let output = check.arg("check.py").current_dir(&desk.root).output().unwrap();
    assert!(output.status.success(), "{}\n{}", desk.read("prices.py"), said(&events));
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn something_is_found_in_many_files() {
    let desk = Desk::new();
    let number = secret();
    for shelf in 0..40 {
        let (keeper, locker) =
            if shelf == 23 { ("Ana Berg", number.clone()) } else { ("nobody", secret()) };
        let text = format!("shelf {shelf}\nkeeper: {keeper}\nlocker: {locker}\n");
        desk.write(&format!("store/{}/shelf-{shelf}.txt", shelf % 5), &text);
    }
    let tools = desk.tools().permission_mode(PermissionMode::DontAsk).build().unwrap();
    let ask = "In the folder `store`, find the shelf that Ana Berg keeps. What is its locker?";
    let events = run(&runner(coder(&tools), sessions().await), ask, RunConfig::default()).await;
    assert!(said(&events).contains(&number), "{number}: {}", said(&events));
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn a_person_allows_a_command() {
    let desk = Desk::new();
    let tools = desk.tools().without(["Write", "Edit"]).build().unwrap();
    let runner = runner(coder(&tools), sessions().await);
    let name = format!("made-{}", secret());
    let ask = format!("Make a folder called {name} with the shell command mkdir.");
    let events = run(&runner, &ask, RunConfig::default()).await;
    let held = held(&events);
    assert_eq!(held.tool_name, "Bash");
    assert!(!desk.root.join(&name).exists());
    run(&runner, "", decided(&held, ToolConfirmationDecision::Approve)).await;
    assert!(desk.root.join(&name).is_dir());
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL"]
async fn the_agent_goes_on_when_a_command_in_the_background_has_ended() {
    let desk = Desk::new();
    let number = secret();
    desk.write("build.sh", &format!("sleep 15\necho \"build {number} is ready\"\n"));
    let tools = desk.tools().allow("Bash").build().unwrap();
    let runner = runner(coder(&tools), sessions().await);
    let ask = "Start `sh build.sh` in the background. Do not wait for it and do not look at it: \
               say that it runs, and stop. You will be told when it is done.";
    let events = run(&runner, ask, RunConfig::default()).await;
    assert!(!said(&events).contains(&number), "{}", said(&events));

    let who = AdkIdentity::new(
        "app".try_into().unwrap(),
        "ana".try_into().unwrap(),
        "s1".try_into().unwrap(),
    );
    let news = tokio::time::timeout(Duration::from_secs(60), tools.next_news(&who)).await.unwrap();
    let ask = format!("{}\nWhich number does its output have?", news.join("\n"));
    let events = run(&runner, &ask, RunConfig::default()).await;
    assert!(said(&events).contains(&number), "{number}: {}", said(&events));
}

#[tokio::test]
#[ignore = "requires a model server at LIVE_MODEL_URL, and the internet"]
async fn a_page_is_read() {
    let desk = Desk::new();
    let tools = || desk.tools().allow("WebFetch(domain:example.com)");
    for tools in [tools(), tools().small_model(Arc::new(model()))] {
        let tools = tools.build().unwrap();
        let ask = "Open https://example.com/ with WebFetch. What is its heading?";
        let events = run(&runner(coder(&tools), sessions().await), ask, RunConfig::default()).await;
        assert!(used(&events).contains(&"WebFetch"));
        assert!(said(&events).contains("ExampleDomain"), "{}", said(&events));
    }
}

use axum::{
    Json, Router,
    body::Body,
    extract::State,
    http::{StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use ddk_agent::{Agent, AgentError, AgentEvent, CancellationToken, OutputEvent, RunInput};
use futures_util::StreamExt;
use harness_runtime::desktop::{
    CustomizationGates, DesktopConfig, build_harness, build_shared_credential_stack,
};
use harness_runtime::models::llm::{ProviderParseOptions, parse_provider_profiles_lenient};
use harness_runtime::provider_accounts::{ProviderAccountStore, account_store_scope};
use lingxi_core::host::permission_gate::{PermissionDecision, PermissionGate};
use lingxi_core::host::provider_accounts::{
    AccountAuthKind, ProviderAccountAction, ProviderAccountCommand,
};
use lingxi_core::types::utf16_json::Utf16JsonProjection;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    convert::Infallible,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{broadcast, oneshot};

struct ApprovalGate {
    workspace: PathBuf,
    counter: AtomicU64,
    pending: Mutex<Option<(u64, oneshot::Sender<bool>)>>,
    notices: broadcast::Sender<Value>,
}

impl ApprovalGate {
    fn decide(&self, id: u64, allow: bool) -> bool {
        let mut pending = self.pending.lock().unwrap();
        if pending.as_ref().is_some_and(|(key, _)| *key == id) {
            return pending.take().unwrap().1.send(allow).is_ok();
        }
        false
    }
}

struct PendingApproval<'a>(&'a ApprovalGate, u64);

impl Drop for PendingApproval<'_> {
    fn drop(&mut self) {
        self.0.decide(self.1, false);
    }
}

#[async_trait::async_trait]
impl PermissionGate for ApprovalGate {
    async fn check(&self, name: &str, input: &Utf16JsonProjection) -> PermissionDecision {
        let deny = || PermissionDecision::Deny {
            reason: "Test host did not approve this exact request.".into(),
        };
        let Some(file) = input.string_at("/file_path").map(Path::new) else {
            return deny();
        };
        let path = self.workspace.join(file);
        if name == "Read" && path == self.workspace.join("sample.txt") {
            return PermissionDecision::Allow;
        }
        if name != "Write"
            || !["approved.txt", "denied.txt"]
                .iter()
                .any(|name| path == self.workspace.join(name))
        {
            return deny();
        }
        let id = self.counter.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock().unwrap();
            if pending.is_some() {
                return deny();
            }
            *pending = Some((id, tx));
        }
        let _pending = PendingApproval(self, id);
        let notice = json!({
            "type":"approval", "id":id, "tool":name, "detail":path.file_name().and_then(|name| name.to_str()),
            "content":input.string_at("/content")
        });
        if self.notices.send(notice).is_err() {
            return deny();
        }
        match tokio::time::timeout(Duration::from_secs(90), rx).await {
            Ok(Ok(true)) => PermissionDecision::Allow,
            _ => deny(),
        }
    }
}

#[derive(Clone)]
struct App {
    agent: Arc<Agent>,
    gate: Arc<ApprovalGate>,
    active: Arc<Mutex<Option<CancellationToken>>>,
}

struct ActiveTurn(Arc<Mutex<Option<CancellationToken>>>);

impl Drop for ActiveTurn {
    fn drop(&mut self) {
        if let Some(token) = self.0.lock().unwrap().take() {
            token.cancel();
        }
    }
}

#[derive(Deserialize)]
struct Request {
    prompt: String,
    #[serde(default)]
    graph: bool,
}

#[derive(Deserialize)]
struct Decision {
    id: u64,
    allow: bool,
}

fn projected_event(event: OutputEvent) -> Option<Value> {
    match event {
        // Harness decodes provider reasoning separately. Only answer text goes to the reply.
        OutputEvent::Text { text } => {
            Some(json!({"type":"text","units":text.string_units("").unwrap_or_default()}))
        }
        OutputEvent::MessageRetracted { .. } => Some(json!({"type":"retracted"})),
        OutputEvent::ToolCall { id, tool, input } => Some(json!({
            "type":"call","id":id.as_str(),"tool":tool,"path":input.string_at("/file_path")
        })),
        OutputEvent::ToolResult {
            id,
            tool,
            model_text,
            ..
        } => Some(json!({
            "type":"result","id":id.as_str(),"tool":tool,"result":model_text.string_at("").unwrap_or_default()
        })),
        OutputEvent::TerminalApiError {
            terminal_reason, ..
        } => Some(json!({"type":"notice","error":true,"text":terminal_reason})),
        OutputEvent::SystemNotice { body, is_error } => {
            Some(json!({"type":"notice","error":is_error,"text":body.string_at("")}))
        }
        _ => None,
    }
}

async fn turn(State(app): State<App>, Json(req): Json<Request>) -> Response {
    if req.prompt.trim().is_empty() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let cancel = CancellationToken::new();
    {
        let mut active = app.active.lock().unwrap();
        if active.is_some() {
            return StatusCode::CONFLICT.into_response();
        }
        *active = Some(cancel.clone());
    }
    let guard = ActiveTurn(app.active);
    let mut notices = app.gate.notices.subscribe();
    let body = async_stream::stream! {
        let _guard = guard;
        if req.graph {
            let result = graph_turn(app.agent, req.prompt, cancel).await;
            let event = match result {
                Ok(value) => json!({"type":"done","outcome":"EndTurn","reply":value,"graph":true}),
                Err(error) => json!({"type":"failed","error":error.to_string()}),
            };
            yield Ok::<_, Infallible>(format!("{event}\n"));
            return;
        }
        let mut stream = app.agent.stream(RunInput{prompt:req.prompt, ..RunInput::default()}, cancel);
        loop {
            let (message, done) = tokio::select! {
                item = stream.next() => match item {
                    Some(Ok(AgentEvent::Output(output))) => (projected_event(*output),false),
                    Some(Ok(AgentEvent::Finished(turn))) => (Some(json!({
                        "type":"done", "outcome":format!("{:?}",turn.outcome),
                        "reply":turn.reply,"session":turn.session_id.to_string()
                    })),true),
                    Some(Err(AgentError::CancelledBeforeStart)) => (Some(json!({"type":"done","outcome":"Cancelled"})),true),
                    Some(Err(error)) => (Some(json!({"type":"failed","error":error.to_string()})),true),
                    None => break,
                },
                notice = notices.recv() => (notice.ok(),false),
            };
            if let Some(event) = message {
                yield Ok::<_, Infallible>(format!("{event}\n"));
            }
            if done {
                break;
            }
        }
    };
    (
        [
            (header::CONTENT_TYPE, "application/x-ndjson"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from_stream(body),
    )
        .into_response()
}

async fn graph_turn(
    agent: Arc<Agent>,
    prompt: String,
    cancel: CancellationToken,
) -> data_graph::Result<Value> {
    use data_graph::{DataGraph, END, ExecutionConfig, START, State};
    let graph = DataGraph::builder("ollama-check")
        .channels(&["prompt", "reply"])
        .node(ddk_agent::AgentNode::new(
            "ollama", agent, "prompt", "reply",
        ))
        .edge(START, "ollama")
        .edge("ollama", END)
        .build()?;
    let state = State::from([("prompt".into(), prompt.into())]);
    let result = graph
        .invoke(
            state,
            ExecutionConfig::new("ollama-check").with_cancellation_token(cancel),
        )
        .await?;
    Ok(result.get("reply").cloned().unwrap_or_default())
}

async fn approve(State(app): State<App>, Json(req): Json<Decision>) -> StatusCode {
    if app.gate.decide(req.id, req.allow) {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::CONFLICT
    }
}

async fn stop(State(app): State<App>, Json(_): Json<bool>) -> StatusCode {
    if let Some(token) = app.active.lock().unwrap().as_ref() {
        token.cancel();
    }
    StatusCode::NO_CONTENT
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_stack_size(64 * 1024 * 1024)
        .enable_all()
        .build()?
        .block_on(serve())
}

async fn serve() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("pass a fresh fixture directory as the first argument")?,
    );
    std::fs::create_dir_all(&root)?;
    let root = root.canonicalize()?;
    let workspace = root.join("workspace");
    std::fs::create_dir(&workspace)?;
    std::fs::write(workspace.join("sample.txt"), "CODE: DDK-OLLAMA-72941\n")?;
    let gate = Arc::new(ApprovalGate {
        workspace: workspace.clone(),
        counter: AtomicU64::new(1),
        pending: Mutex::new(None),
        notices: broadcast::channel(8).0,
    });

    let mut config = DesktopConfig::default();
    config.cwd = workspace;
    config.lingxi_home = root.join("harness-home");
    config.isolated_credential_storage = true;
    config.strict_mcp_config = true;
    config.setting_source_scope = (false, false);
    config.enable_automation_scheduler = false;
    config.customization_gates = CustomizationGates {
        safe_mode: true,
        bare: false,
    };
    let api_base =
        std::env::var("DDK_OLLAMA_URL").unwrap_or_else(|_| "http://127.0.0.1:11434".into());
    let model = std::env::var("DDK_OLLAMA_MODEL").unwrap_or_else(|_| "qwen3:4b".into());
    config.api_base = api_base.clone();
    config.default_model = format!("ollama/{model}");
    config.default_model_explicit = true;
    config.provider_profiles = Some(
        [(
            "ollama".into(),
            json!({
                "type":"openai", "baseUrl":format!("{}/v1", api_base.trim_end_matches('/')),
                "apiKeyEnv":"DDK_OLLAMA_API_KEY",
                "models":[{"id":model,"capabilities":{"streaming":true,"tools":true}}]
            }),
        )]
        .into(),
    );
    let (profiles, warnings) = parse_provider_profiles_lenient(
        config.provider_profiles.as_ref().unwrap(),
        ProviderParseOptions::lenient_deferred_static(),
    );
    if profiles.len() != 1 {
        return Err(format!("invalid local provider profile: {warnings:?}").into());
    }
    let profile = profiles.into_iter().next().unwrap().profile;
    let provider = profile.group().to_owned();
    let credential_stack = build_shared_credential_stack(&config.lingxi_home, true).await?;
    let scope = account_store_scope(
        &config.lingxi_home,
        &format!(
            "{:?}",
            credential_stack.credentials.account_storage_backend()
        ),
    );
    let accounts = ProviderAccountStore::new(
        config.lingxi_home.clone(),
        scope,
        credential_stack.credentials,
    )
    .with_profiles(vec![profile]);
    let snapshot = accounts.snapshot_metadata().await?;
    if snapshot.accounts.is_empty() {
        accounts
            .execute(
                ProviderAccountCommand {
                    expected_revision: snapshot.config_revision,
                    operation_id: None,
                    action: ProviderAccountAction::Add {
                        provider_id: provider,
                        display_name: "Local Ollama".into(),
                        execution_binding_id: "ollama".into(),
                        auth_kind: AccountAuthKind::ApiKey,
                        account_id: None,
                    },
                },
                Some("ollama".into()),
            )
            .await?;
    }
    config.permission_mode = permission::PermissionMode::Default;
    config.permission_mode_cli = Some("default".into());
    config.permission_mode_cli_explicit = true;
    config.restricted = true;
    config.restricted_tools = Some(vec!["Read".into(), "Write".into()]);
    config.max_turns = Some(6);
    config.system_prompt_override = Some("You help with a local file test. Use the requested tool exactly once and report its real result. Never claim success after a denial. Keep final replies concise.".into());
    let agent = Agent::builder("Ollama")
        .build(|output| build_harness(config, output, gate.clone()))
        .await?;
    let app = App {
        agent: Arc::new(agent),
        gate,
        active: Arc::new(Mutex::new(None)),
    };
    let routes = Router::new()
        .route("/", get(|| async { Html(include_str!("../index.html")) }))
        .route("/api/turn", post(turn))
        .route("/api/approve", post(approve))
        .route("/api/stop", post(stop))
        .with_state(app.clone());
    let port = std::env::var("DDK_OLLAMA_PORT")
        .unwrap_or_else(|_| "18393".to_owned())
        .parse::<u16>()?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    println!("DDK Agent · Ollama app ready at http://127.0.0.1:{port}/");
    let active = Arc::clone(&app.active);
    axum::serve(listener, routes)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            if let Some(token) = active.lock().unwrap().as_ref() {
                token.cancel();
            }
        })
        .await?;
    let _ = app.agent.shutdown().await;
    Ok(())
}

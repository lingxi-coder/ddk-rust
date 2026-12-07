//! A local chat, chart, and form approval flow using the kernel wiring from `insight_home`.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use adk_core::history::SYSTEM_NOTICE_PREFIX;
use adk_core::{
    AdkError, ApprovalPolicy, ApprovalService, ApproverSelector, Content, DataLocality,
    DurableRunStore, FinishReason, InMemoryApprovalStore, InMemoryRunStore, Llm, LlmRequest,
    LlmResponse, LlmResponseStream, Part, RequestContext, SingleAgentLoader, StoreApprovalService,
    Tool, ToolContext, ToolEffect,
};
use adk_harness::{Harness, HarnessAgent, HarnessMode, InstructionsConfig};
use adk_kernel::control::ControlPlaneConfig;
use adk_kernel::{InMemoryProcessStore, KernelConfig, PartitionMode};
use adk_runner::Runner;
use adk_server::auth_bridge::{RequestContextError, RequestContextExtractor};
use adk_server::background::DurableWorkerConfig;
use adk_server::{ServerBuilder, ServerConfig};
use adk_session::{InMemorySessionService, SessionService};
use async_trait::async_trait;
use data_surface::genui::{ActionArg, DrawnAction, FieldArg};
use data_surface::{GrantedUse, LocalSource, Place, SurfaceEngine, words};
use data_ui::draft::{Screen, column, text};
use data_ui::insight::{Chart, ChartKind, XAxis, bind};
use serde_json::{Value, json};

const APP: &str = "chat-sample";
const RECORD_REPORT: &str = "record_report";
const RENDER_SCREEN: &str = "render_screen";

fn report_screen(id: u64) -> Value {
    Screen::new(format!("report-{id}"))
        .title("Weekly activity report")
        .data(json!({
            "reportName": "",
            "reports": [
                { "day": "Mon", "count": 3 },
                { "day": "Tue", "count": 6 },
                { "day": "Wed", "count": 4 }
            ]
        }))
        .with(column("root", ["chart", "name", "save"]))
        .with(
            Chart::new("chart", ChartKind::Bar)
                .title("Reports by day")
                .data(bind("/reports"))
                .x(XAxis::category("day"))
                .series("count", "Reports"),
        )
        .with(json!({
            "id": "name", "component": "TextField", "label": "Report name",
            "value": bind("/reportName"),
            "checks": [{
                "condition": { "call": "required", "args": { "value": bind("/reportName") } },
                "message": "Enter a report name"
            }]
        }))
        .with(json!({
            "id": "save", "component": "Button", "child": "save-label",
            "variant": "primary", "action": { "event": { "name": "save" } }
        }))
        .with(text("save-label", "Save report"))
        .action(DrawnAction {
            id: "save".into(),
            label: "Save report".into(),
            tool: RECORD_REPORT.into(),
            args: [(
                "title".into(),
                ActionArg::Field(FieldArg {
                    path: "/reportName".into(),
                }),
            )]
            .into(),
        })
        .args()
}

fn report_result_reply(notice: &str) -> Option<Part> {
    let result = notice
        .strip_prefix(SYSTEM_NOTICE_PREFIX)?
        .strip_prefix(&format!(
            "The {RECORD_REPORT} call the person asked for answered:\n"
        ))?;
    // Requested calls are delivered to the model as notices with a delimited JSON result.
    let body = result
        .lines()
        .nth(1)
        .and_then(|line| serde_json::from_str::<Value>(line).ok());
    Some(Part::text_part(
        body.as_ref()
            .and_then(|value| value["savedReport"].as_str())
            .map_or_else(
                || "The report was not saved.".to_owned(),
                |title| format!("Saved report: {title}."),
            ),
    ))
}

/// A deterministic local model that follows the latest chat or tool response.
#[derive(Default)]
struct ReportModel(AtomicU64);

#[async_trait]
impl Llm for ReportModel {
    fn name(&self) -> &str {
        "local-report-demo"
    }

    fn data_locality(&self) -> DataLocality {
        DataLocality::InProcess
    }

    async fn generate_content(
        &self,
        request: LlmRequest,
        _: bool,
    ) -> adk_core::Result<LlmResponseStream> {
        let reply = request
            .contents
            .iter()
            .rev()
            // The harness appends its per-turn reminder after the conversation.
            .find(|content| {
                !matches!(content.parts.as_slice(), [Part::Text { text }]
                    if text.starts_with("<system-reminder>\n") && text.ends_with("\n</system-reminder>"))
            })
            .into_iter()
            .flat_map(|content| content.parts.iter().rev())
            .find_map(|part| match part {
                Part::FunctionResponse {
                    function_response, ..
                } if function_response.name == RENDER_SCREEN => Some(Part::text_part(
                    "Review the chart, then name and submit the report.",
                )),
                Part::Text { text } => report_result_reply(text),
                _ => None,
            });
        let part = reply.unwrap_or_else(|| {
            let id = self.0.fetch_add(1, Ordering::Relaxed);
            Part::FunctionCall {
                name: RENDER_SCREEN.into(),
                args: report_screen(id),
                id: Some(format!("render-report-{id}")),
                thought_signature: None,
            }
        });
        let mut reply = LlmResponse::new(Content {
            role: "model".into(),
            parts: vec![part],
        });
        reply.finish_reason = Some(FinishReason::Stop);
        reply.turn_complete = true;
        Ok(Box::pin(futures::stream::iter([Ok(reply)])))
    }
}

struct RecordReport(PathBuf);

#[async_trait]
impl Tool for RecordReport {
    fn name(&self) -> &str {
        RECORD_REPORT
    }

    fn description(&self) -> &str {
        "Saves the named report in this sample's local workspace."
    }

    fn effect(&self) -> ToolEffect {
        ToolEffect::NonIdempotent
    }

    fn parameters_schema(&self) -> Option<Value> {
        Some(json!({
            "type": "object",
            "properties": { "title": { "type": "string", "minLength": 1 } },
            "required": ["title"]
        }))
    }

    async fn execute(&self, _: Arc<dyn ToolContext>, args: Value) -> adk_core::Result<Value> {
        let title = args["title"]
            .as_str()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| AdkError::tool("Enter a report name"))?;
        let entry = json!({ "title": title });
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.0)
            .and_then(|mut file| file.write_all(format!("{entry}\n").as_bytes()))
            .map_err(|err| AdkError::tool(err.to_string()))?;
        Ok(json!({ "savedReport": title }))
    }
}

/// The single owner of this loopback demo.
struct LocalOwner;

#[async_trait]
impl RequestContextExtractor for LocalOwner {
    async fn extract(
        &self,
        _: &axum::http::request::Parts,
    ) -> Result<RequestContext, RequestContextError> {
        Ok(RequestContext {
            user_id: "demo-user".into(),
            scopes: vec!["owner".into(), "operator".into()],
            metadata: Default::default(),
        })
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port = std::env::args()
        .nth(1)
        .map_or(Ok(8808), |value| value.parse::<u16>())?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    let address = listener.local_addr()?;
    let workspace = tempfile::Builder::new()
        .prefix("ddk-chat-sample-")
        .tempdir()?;
    let receipt = workspace.path().join("reports.jsonl");

    let runs: Arc<dyn DurableRunStore> = Arc::new(InMemoryRunStore::new());
    let approvals: Arc<dyn ApprovalService> = Arc::new(
        StoreApprovalService::new(Arc::new(InMemoryApprovalStore::new()))
            .with_run_store(runs.clone())
            .with_router(
                ApprovalPolicy::new([ApproverSelector::group("owner")]).allow_self_approval(),
            ),
    );
    let agent = Arc::new(
        HarnessAgent::builder("reports")
            .model(Arc::new(ReportModel::default()))
            .workspace(adk_devtools::Workspace::new(workspace.path()))
            .project_instructions(InstructionsConfig {
                user_file: None,
                require_trust: false,
                ..InstructionsConfig::default()
            })
            .without_compaction()
            .without_default_members()
            .without_shell()
            .mode(HarnessMode::Ask)
            .approval_service(approvals.clone())
            .tool(Arc::new(RecordReport(receipt.clone())))
            .toolset(Arc::new(data_ui::toolset_for(data_ui::catalogs::insight())))
            .build()?,
    );
    let sessions: Arc<dyn SessionService> = Arc::new(InMemorySessionService::new());
    let runner = agent
        .configure_runner(
            Runner::builder()
                .app_name(APP)
                .agent(agent.clone())
                .session_service(sessions.clone()),
        )
        .build()?;
    let harness = Arc::new(Harness::with_runner(agent.clone(), runner)?.with_run_store(runs));
    let kernel = harness
        .kernel()
        .config(
            KernelConfig::default()
                .with_app_name(APP)
                .with_home(workspace.path().join("kernel"))
                .with_worker(
                    DurableWorkerConfig::default().with_poll_interval(Duration::from_millis(50)),
                )
                .with_control(
                    ControlPlaneConfig::default()
                        .without_socket()
                        .with_start_mode("default", PartitionMode::Ask),
                ),
        )
        .process_store(Arc::new(InMemoryProcessStore::new()))
        .build()?;
    kernel.start().await?;

    let source = LocalSource::builder(APP)
        .sessions(sessions.clone())
        .approvals(approvals)
        .harness(harness)
        .kernel(kernel.clone(), APP)
        .build()?;
    let engine = data_ui::catalogs::register(SurfaceEngine::builder(Arc::new(source)))
        .places([Place::web()])
        .agent_name(APP, "Report assistant")
        .grant(GrantedUse::new("genui", words::SHOW_FORMS_AND_TABLES))
        .build();
    let config = ServerConfig::new(Arc::new(SingleAgentLoader::new(agent)), sessions)
        .with_request_context(Arc::new(LocalOwner));
    let app = ServerBuilder::new(config)
        .add_api_routes(adk_kernel::control::router(kernel))
        .add_api_routes(data_surface::web::router(engine.clone()))
        .add_api_routes(data_surface::web::genui::router(engine))
        .add_root_routes(data_surface::web::home())
        .build();
    println!("Chat sample at http://{address}/ui/");
    println!("Approved reports are written to {}", receipt.display());
    axum::serve(listener, app).await?;
    Ok(())
}

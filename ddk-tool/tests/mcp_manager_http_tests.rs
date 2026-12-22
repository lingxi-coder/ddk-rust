//! `McpServerManager` with servers it connects to at a URL.
#![cfg(feature = "http-transport")]

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use ddk_core::{ReadonlyContext, Toolset};
use ddk_tool::SimpleToolContext;
use ddk_tool::mcp::{McpServerManager, ServerStatus};
use serde_json::{Value, json};

/// The key each request came with.
type Keys = Arc<Mutex<Vec<String>>>;

async fn mcp(State(keys): State<Keys>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let key = headers.get("x-key").and_then(|key| key.to_str().ok()).unwrap_or_default();
    keys.lock().unwrap().push(key.to_string());
    let Some(id) = body.get("id").cloned() else {
        return StatusCode::ACCEPTED.into_response();
    };
    let result = match body["method"].as_str().unwrap_or_default() {
        "initialize" => json!({
            "protocolVersion": "2025-11-25",
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "orders", "version": "1.0.0" },
        }),
        "tools/list" => {
            json!({ "tools": [{ "name": "find", "inputSchema": { "type": "object" } }] })
        }
        "tools/call" => json!({ "content": [{ "type": "text", "text": "a red kettle" }] }),
        method => panic!("unexpected {method}"),
    };
    let result = json!({ "jsonrpc": "2.0", "id": id, "result": result });
    ([("mcp-session-id", "1")], Json(result)).into_response()
}

async fn start(keys: Keys) -> String {
    let refuse = || async { StatusCode::METHOD_NOT_ALLOWED };
    let app = Router::new().route("/mcp", post(mcp).get(refuse).delete(refuse)).with_state(keys);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

#[tokio::test]
async fn a_server_at_a_url_is_managed_like_a_process() {
    let keys = Keys::default();
    let url = start(keys.clone()).await;
    // Cargo sets CARGO_PKG_NAME for its tests.
    let config = json!({ "mcpServers": {
        "orders": { "type": "http", "url": url, "headers": { "X-Key": "${CARGO_PKG_NAME}" } },
        "keyless": { "url": url, "headers": { "X-Key": "${DDK_TOOL_TEST_UNSET}" } },
        "nobody": { "url": "http://127.0.0.1:1/mcp" },
    } });
    let manager = McpServerManager::from_json(&config.to_string()).unwrap();
    let started = manager.start_all().await;
    assert!(started["orders"].is_ok(), "{started:?}");
    let error = started["keyless"].as_ref().unwrap_err().to_string();
    assert!(error.contains("'keyless' needs the environment variable DDK_TOOL_TEST_UNSET"));
    assert!(started["nobody"].is_err());
    assert_eq!(manager.server_status("nobody").await.unwrap(), ServerStatus::FailedToStart);

    let context = Arc::new(SimpleToolContext::new("manager-http-test"));
    let tools = manager.tools(context.clone() as Arc<dyn ReadonlyContext>).await.unwrap();
    assert_eq!(tools.iter().map(|tool| tool.name()).collect::<Vec<_>>(), ["find"]);
    let found = tools[0].execute(context.clone(), json!({})).await.unwrap();
    assert!(found.to_string().contains("a red kettle"), "{found}");
    assert!(keys.lock().unwrap().iter().all(|key| key == "ddk-tool"), "{keys:?}");

    // What is saved names the variable, and not its value.
    assert!(manager.to_json().await.unwrap().contains("${CARGO_PKG_NAME}"));

    manager.stop_server("orders").await.unwrap();
    assert!(manager.tools(context as Arc<dyn ReadonlyContext>).await.unwrap().is_empty());
}

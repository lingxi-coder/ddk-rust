//! What the tests of an agent's means share.

use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use lingxi_graph::core::{CallbackContext, Content, InvocationHooks, Result};
use lingxi_graph::tool::McpToolset;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, InitializeResult,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, Tool,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt};
use serde_json::json;

/// An MCP server that knows order 42.
struct Orders {
    receipt: String,
}

impl ServerHandler for Orders {
    fn get_info(&self) -> InitializeResult {
        InitializeResult::new(ServerCapabilities::builder().enable_tools().build())
    }

    async fn list_tools(
        &self,
        _params: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> std::result::Result<ListToolsResult, ErrorData> {
        let schema = json!({
            "type": "object",
            "properties": { "order": { "type": "string", "description": "The order number." } },
            "required": ["order"]
        });
        let schema = Arc::new(schema.as_object().unwrap().clone());
        Ok(ListToolsResult::with_all_items(vec![Tool::new(
            "find_order",
            "Finds an order.",
            schema,
        )]))
    }

    async fn call_tool(
        &self,
        params: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> std::result::Result<CallToolResponse, ErrorData> {
        let order = params.arguments.unwrap_or_default().remove("order");
        Ok(if order == Some(json!("42")) {
            let found = format!("order 42: a red kettle, receipt number {}", self.receipt);
            CallToolResult::success(vec![ContentBlock::text(found)])
        } else {
            CallToolResult::error(vec![ContentBlock::text("no such order")])
        }
        .into())
    }
}

/// The tools of an MCP server that knows order 42 and its `receipt` number.
pub async fn orders(receipt: &str) -> Arc<McpToolset> {
    let orders = Orders { receipt: receipt.to_string() };
    let (server, client) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        if let Ok(running) = orders.serve(server).await {
            let _ = running.waiting().await;
        }
    });
    Arc::new(McpToolset::new(().serve(client).await.unwrap()).with_name("orders"))
}

/// Writes down every tool call, under the agent that made it.
#[derive(Debug, Default)]
pub struct Log(Mutex<Vec<(String, String)>>);

impl Log {
    /// The tools `agent` called.
    pub fn of(&self, agent: &str) -> Vec<String> {
        let calls = self.0.lock().unwrap();
        calls.iter().filter(|(who, _)| who == agent).map(|(_, tool)| tool.clone()).collect()
    }
}

#[async_trait]
impl InvocationHooks for Log {
    async fn after_tool(&self, ctx: Arc<dyn CallbackContext>) -> Result<Option<Content>> {
        let tool = ctx.tool_name().unwrap_or_default().to_string();
        self.0.lock().unwrap().push((ctx.agent_name().to_string(), tool));
        Ok(None)
    }
}

pub fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

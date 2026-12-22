//! Run a local HTTP graph, then call it anonymously and as two different users.
use axum::routing::MethodFilter;
use data_graph::{DataGraph, END, ExecutionConfig, Node, NodeContext, NodeOutput, START, State};
use ddk_auth::{
    AccessControl, AuthNode, Permission, Role, SecretCredentialBroker, secrets::SecretProvider,
    with_identity,
};
use ddk_core::{ActingContext, AdkError, RequestContext, SubjectKind, resource_indicator};
use ddk_http::{HttpActionPolicy, HttpNode, HttpTriggerNode};
use serde_json::json;
use std::sync::Arc;

// Example only. Use a host secret store in deployed applications.
struct DemoVault;
#[async_trait::async_trait]
impl SecretProvider for DemoVault {
    async fn get_secret(&self, _: &str) -> Result<String, AdkError> {
        Ok("demo-token".into())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let trigger = HttpTriggerNode::public("receive", "input", "reply");
    let graph = DataGraph::builder("hello")
        .channels(&["input", "reply"])
        .node(trigger.clone())
        .node_fn("hello", |_| async {
            Ok(NodeOutput::new().with_update("reply", json!({"hello":"DDK"})))
        })
        .edge(START, "receive")
        .edge("receive", "hello")
        .edge("hello", END)
        .build()?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/hello", listener.local_addr()?);
    let router = trigger.router("/hello", MethodFilter::GET, Arc::new(graph));
    let server = tokio::spawn(async move { axum::serve(listener, router).await });
    let local = HttpActionPolicy::new().allow_private_networks().allow_hosts(["127.0.0.1"]);
    let get = || HttpNode::get("get", &url, "result").with_policy(local.clone());
    let public =
        get().execute(&NodeContext::new(State::new(), ExecutionConfig::new("public"), 0)).await?;
    println!("Public request {}", public.updates["result"]);

    let roles = AccessControl::builder()
        .role(Role::new("reader").allow(Permission::tool("get")))
        .assign("alice", "reader")
        .build()?;
    let guard = AuthNode::new("gate", roles, Permission::tool("get"), "decision");
    let actor = ActingContext::derived("demo", "reader", "alice", SubjectKind::Human);
    let audience = resource_indicator(&url)?;
    let broker = SecretCredentialBroker::new(Arc::new(DemoVault)).bind(
        actor.agent.id.clone(),
        audience.clone(),
        "demo",
        vec![],
    );
    let node =
        get().with_auth(guard.clone()).with_broker(Arc::new(broker), actor, audience, vec![]);
    let client = DataGraph::builder("client")
        .channels(&["decision", "result"])
        .node(guard)
        .node(node)
        .edge(START, "gate")
        .edge("gate", "get")
        .edge("get", END)
        .build()?;
    for user in ["alice", "bob"] {
        let claims =
            RequestContext { user_id: user.into(), scopes: vec![], metadata: Default::default() };
        let result =
            client.invoke(State::new(), with_identity(ExecutionConfig::new(user), &claims)).await;
        if user == "alice" {
            println!("Allowed {user} {}", result?["result"]);
        } else {
            assert!(result.is_err());
            println!("Denied {user}");
        }
    }
    server.abort();
    Ok(())
}

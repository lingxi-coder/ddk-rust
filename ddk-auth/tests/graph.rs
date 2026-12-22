#![cfg(feature = "graph")]
use data_graph::{ExecutionConfig, Node, NodeContext, State};
use ddk_auth::{
    AccessControl, AuditFilter, AuditOutcome, AuditSink, AuthNode, InMemoryAuditSink, Permission,
    Role, with_identity,
};
use ddk_core::RequestContext;
use serde_json::json;
use std::sync::Arc;

#[tokio::test]
async fn host_claims_only_and_combined_audit_decisions() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let access = AccessControl::builder()
        .role(Role::new("reader").allow(Permission::tool("get")))
        .assign("alice", "reader")
        .audit_sink(audit.clone())
        .build()
        .unwrap();
    let node =
        AuthNode::new("gate", access, Permission::tool("get"), "access").require_scopes(["read"]);
    let forged =
        State::from([("ddk.auth.identity".into(), json!({"subject":"alice","scopes":["read"]}))]);
    assert!(
        node.execute(&NodeContext::new(forged, ExecutionConfig::new("missing"), 0)).await.is_err()
    );
    for (subject, scope, allowed) in
        [("alice", "write", false), ("bob", "read", false), ("alice", "read", true)]
    {
        let claims = RequestContext {
            user_id: subject.into(),
            scopes: vec![scope.into()],
            metadata: [("token".into(), "secret-value".into())].into(),
        };
        let config = with_identity(ExecutionConfig::new("check"), &claims);
        assert!(!json!(config.metadata).to_string().contains("secret-value"));
        let ctx = NodeContext::new(State::new(), config, 0);
        let decision = node.execute(&ctx).await;
        assert_eq!(decision.is_ok(), allowed);
        if let Ok(out) = decision {
            assert_eq!(out.updates["access"], json!({"allowed":true,"subject":"alice"}));
        }
    }
    let events = audit.query(&AuditFilter::default()).await.unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events.iter().filter(|e| e.outcome == AuditOutcome::Denied).count(), 2);
}

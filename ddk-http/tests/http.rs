use axum::{
    Json, Router,
    http::{HeaderMap, request::Parts},
    response::Redirect,
    routing::{MethodFilter, get, post},
};
use data_graph::{DataGraph, END, ExecutionConfig, GraphError, Node, NodeContext, START, State};
use ddk_auth::{
    AccessControl, AuthNode, Permission, Role, SecretCredentialBroker, secrets::SecretProvider,
    with_identity,
};
use ddk_core::{ActingContext, AdkError, RequestContext, SubjectKind, resource_indicator};
use ddk_http::{
    HttpActionPolicy, HttpNode, HttpTriggerNode, RequestContextError, RequestContextExtractor,
    actions::*,
};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    url
}

fn local() -> HttpActionPolicy {
    HttpActionPolicy::new().allow_private_networks().allow_hosts(["127.0.0.1"])
}
fn claims(user: &str) -> RequestContext {
    RequestContext {
        user_id: user.into(),
        scopes: vec!["read".into()],
        metadata: Default::default(),
    }
}
fn guard() -> AuthNode {
    let access = AccessControl::builder()
        .role(Role::new("reader").allow(Permission::tool("fetch")))
        .assign("alice", "reader")
        .build()
        .unwrap();
    AuthNode::new("gate", access, Permission::tool("fetch"), "decision").require_scopes(["read"])
}
struct Vault;
#[async_trait::async_trait]
impl SecretProvider for Vault {
    async fn get_secret(&self, _: &str) -> Result<String, AdkError> {
        Ok("broker-secret".into())
    }
}
fn protected(base: &str, path: &str) -> HttpNode {
    let acting = ActingContext::derived("app", "agent", "alice", SubjectKind::Human);
    let resource = resource_indicator(&format!("{base}/api")).unwrap();
    let scopes = vec!["read".into()];
    let broker = SecretCredentialBroker::new(Arc::new(Vault)).bind(
        acting.agent.id.clone(),
        resource.clone(),
        "key",
        scopes.clone(),
    );
    HttpNode::get("fetch", &format!("{base}{path}"), "reply")
        .with_auth(guard())
        .with_broker(Arc::new(broker), acting, resource, scopes)
        .with_policy(local())
}
struct Extract;
#[async_trait::async_trait]
impl RequestContextExtractor for Extract {
    async fn extract(&self, parts: &Parts) -> Result<RequestContext, RequestContextError> {
        match parts.headers.get("authorization").and_then(|v| v.to_str().ok()) {
            Some("Bearer inbound-secret") => Ok(claims("alice")),
            Some("Bearer other") => Ok(claims("bob")),
            _ => Err(RequestContextError::MissingAuth),
        }
    }
}
#[tokio::test]
async fn protected_round_trip_and_refusals() {
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    let base = serve(Router::new().route(
        "/api",
        get(move |headers: HeaderMap| async move {
            count.fetch_add(1, Ordering::SeqCst);
            assert_eq!(headers["authorization"], "Bearer broker-secret");
            Json(json!({"value":42}))
        }),
    ))
    .await;
    let trigger = HttpTriggerNode::protected("web", "input", "reply", Arc::new(Extract), guard())
        .with_limits(64, Duration::from_secs(5));
    let graph = DataGraph::builder("test")
        .channels(&["input", "decision", "reply"])
        .node(trigger.clone())
        .node(guard())
        .node(protected(&base, "/api"))
        .edge(START, "web")
        .edge("web", "gate")
        .edge("gate", "fetch")
        .edge("fetch", END)
        .build()
        .unwrap();
    let endpoint = serve(trigger.router("/go", MethodFilter::POST, Arc::new(graph))).await;
    let client = reqwest::Client::new();
    let url = format!("{endpoint}/go");
    for (key, body, status) in [
        ("bad", "{}", 401),
        ("other", r#"{"subject":"alice"}"#, 403),
        ("inbound-secret", "{", 400),
        ("inbound-secret", &"a".repeat(65), 413),
    ] {
        assert_eq!(
            client
                .post(&url)
                .bearer_auth(key)
                .body(body.to_string())
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            status
        );
    }
    assert_eq!(client.get(&url).send().await.unwrap().status(), 405);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    let reply = client
        .post(&url)
        .bearer_auth("inbound-secret")
        .json(&json!({"reply":"forged"}))
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), 200);
    assert_eq!(reply.json::<Value>().await.unwrap(), json!({"status":200,"data":{"value":42}}));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn broker_rechecks_identity_destination_and_approved_call() {
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    let base = serve(
        Router::new()
            .route("/api/redirect", get(|| async { Redirect::temporary("/outside") }))
            .fallback(move || async move {
                count.fetch_add(1, Ordering::SeqCst);
                Json(json!(true))
            }),
    )
    .await;
    let ctx = |user: &str| {
        NodeContext::new(
            State::new(),
            with_identity(ExecutionConfig::new("thread"), &claims(user)),
            0,
        )
    };
    let node = protected(&base, "/api");
    assert!(node.execute(&ctx("bob")).await.is_err());
    assert!(protected(&base, "/outside").execute(&ctx("alice")).await.is_err());
    assert!(protected(&base, "/api/redirect").execute(&ctx("alice")).await.is_err());
    let mut args = node.call_args(&ctx("alice")).unwrap();
    assert!(!args.to_string().contains("broker-secret"));
    args["request"]["url"] = json!(format!("{base}/outside"));
    assert!(node.run_call(&ctx("alice"), args).await.is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    let args = node.call_args(&ctx("alice")).unwrap();
    let out = node.run_call(&ctx("alice"), args).await.unwrap();
    assert_eq!(out.updates["reply"]["data"], true);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn post_json_policy_timeout_and_cancel() {
    let base =
        serve(Router::new().route("/", post(|Json(v): Json<Value>| async move { Json(v) })).route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                "{}"
            }),
        ))
        .await;
    let mut config = HttpNode::config("send", HttpMethod::Post, &base, "reply");
    config.body = HttpBody::Json { data: json!({"hello":"world"}) };
    let mut ctx = NodeContext::new(State::new(), ExecutionConfig::new("post"), 0);
    assert!(HttpNode::new(config.clone()).execute(&ctx).await.is_err());
    let result = HttpNode::new(config).with_policy(local()).execute(&ctx).await.unwrap();
    assert_eq!(result.updates["reply"]["data"]["hello"], "world");
    let mut slow = HttpNode::config("wait", HttpMethod::Get, &format!("{base}/slow"), "reply");
    slow.standard.execution.timeout = 50;
    let node = HttpNode::new(slow).with_policy(local());
    assert!(node.execute(&ctx).await.err().unwrap().to_string().contains("timed out"));
    let token = tokio_util::sync::CancellationToken::new();
    token.cancel();
    ctx.config.cancellation_token = Some(token);
    assert!(matches!(node.execute(&ctx).await, Err(GraphError::Cancelled)));
}

#[tokio::test]
async fn inline_auth_is_redacted_and_sent() {
    let base = serve(Router::new().route(
        "/",
        get(|headers: HeaderMap| async move {
            let valid = headers
                .get("authorization")
                .is_some_and(|v| v == "Bearer token-secret" || v == "Basic dTpw")
                || headers.get("x-custom").is_some_and(|v| v == "api-secret");
            Json(json!(valid))
        }),
    ))
    .await;
    let ctx = NodeContext::new(State::new(), ExecutionConfig::new("headers"), 0);
    for auth in [
        HttpAuth::Bearer(BearerAuth { token: "token-secret".into() }),
        HttpAuth::Basic(BasicAuth { username: "u".into(), password: "p".into() }),
        HttpAuth::ApiKey(ApiKeyAuth { header: "x-custom".into(), value: "api-secret".into() }),
    ] {
        let mut config = HttpNode::config("get", HttpMethod::Get, &base, "reply");
        config.auth = auth;
        let node = HttpNode::new(config).with_policy(local());
        let args = node.call_args(&ctx).unwrap();
        assert!(!args.to_string().contains("secret"));
        assert!(!args.to_string().contains("dTpw"));
        assert_eq!(node.run_call(&ctx, args).await.unwrap().updates["reply"]["data"], true);
    }
}

#[tokio::test]
async fn public_route_times_out_and_rejects_direct_graph_input() {
    let trigger = HttpTriggerNode::public("web", "input", "reply")
        .with_limits(1024, Duration::from_millis(50));
    let graph = DataGraph::builder("timeout")
        .channels(&["input", "reply"])
        .node(trigger.clone())
        .node_fn("slow", |_| async { std::future::pending().await })
        .edge(START, "web")
        .edge("web", "slow")
        .edge("slow", END)
        .build()
        .unwrap();
    let forged = NodeContext::new(
        State::from([("input".into(), json!({}))]),
        ExecutionConfig::new("direct"),
        0,
    );
    assert!(trigger.execute(&forged).await.is_err());
    let base = serve(trigger.router("/", MethodFilter::GET, Arc::new(graph))).await;
    let response = reqwest::get(base).await.unwrap();
    assert_eq!(response.status(), 504);
}

#[tokio::test]
async fn custom_api_key_is_never_forwarded_on_redirect() {
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    let base = serve(
        Router::new().route("/start", get(|| async { Redirect::temporary("/other") })).route(
            "/other",
            get(move || async move {
                count.fetch_add(1, Ordering::SeqCst);
                Json(json!(true))
            }),
        ),
    )
    .await;
    let mut config = HttpNode::config("get", HttpMethod::Get, &format!("{base}/start"), "reply");
    config.auth =
        HttpAuth::ApiKey(ApiKeyAuth { header: "x-service".into(), value: "test-key".into() });
    let node = HttpNode::new(config).with_policy(local());
    let ctx = NodeContext::new(State::new(), ExecutionConfig::new("redirect"), 0);
    assert!(node.execute(&ctx).await.is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn streamed_responses_obey_the_decoded_byte_limit() {
    use axum::body::Body;
    let base = serve(Router::new().route(
        "/",
        get(|| async {
            Body::from_stream(tokio_stream::iter([Ok::<_, std::io::Error>("12"), Ok("34")]))
        }),
    ))
    .await;
    let ctx = NodeContext::new(State::new(), ExecutionConfig::new("chunks"), 0);
    for kind in ["json", "text"] {
        let mut config = HttpNode::config("read", HttpMethod::Get, &base, "reply");
        config.response.response_type = kind.into();
        let node = HttpNode::new(config.clone()).with_policy(local().max_response_bytes(3));
        let err = node.execute(&ctx).await.err().unwrap();
        assert!(err.to_string().contains("exceeds 3 bytes"), "{err}");
        let node = HttpNode::new(config).with_policy(local().max_response_bytes(4));
        let args = node.call_args(&ctx).unwrap();
        let out = node.run_call(&ctx, args).await.unwrap();
        assert_eq!(
            out.updates["reply"]["data"],
            if kind == "json" { json!(1234) } else { json!("1234") }
        );
    }
}

#[tokio::test]
async fn a_node_reuses_its_connection_and_limits_approved_calls_too() {
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;
    let router = Router::new().route(
        "/",
        get(|ConnectInfo(addr): ConnectInfo<SocketAddr>| async move { Json(addr.port()) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap()
    });
    let mut config = HttpNode::config("read", HttpMethod::Get, &base, "reply");
    config.rate_limit = Some(RateLimit { max_requests: 2, window_ms: 60_000 });
    config.standard.execution.timeout = 300;
    let ctx = NodeContext::new(State::new(), ExecutionConfig::new("pool"), 0);
    let node = HttpNode::new(config.clone()).with_policy(local());
    let first = node.execute(&ctx).await.unwrap();
    let second = node.execute(&ctx).await.unwrap();
    assert_eq!(first.updates["reply"], second.updates["reply"]);
    let args = node.call_args(&ctx).unwrap();
    let error = node.run_call(&ctx, args).await.err().unwrap();
    assert!(error.to_string().contains("timed out"));
    config.rate_limit.as_mut().unwrap().max_requests = 0;
    assert!(HttpNode::new(config).with_policy(local()).will_act(&ctx).is_err());
}

#[tokio::test]
async fn timeout_includes_authorization() {
    struct Waiting;
    #[async_trait::async_trait]
    impl ddk_auth::AuditSink for Waiting {
        async fn log(&self, _: ddk_auth::AuditEvent) -> Result<(), ddk_auth::AuthError> {
            std::future::pending().await
        }
    }
    let access = AccessControl::builder()
        .role(Role::new("reader").allow(Permission::tool("fetch")))
        .assign("alice", "reader")
        .audit_sink(Waiting)
        .build()
        .unwrap();
    let gate = AuthNode::new("guard", access, Permission::tool("fetch"), "decision");
    let mut config = HttpNode::config("fetch", HttpMethod::Get, "https://example.org", "reply");
    config.standard.execution.timeout = 25;
    let node = HttpNode::new(config).with_auth(gate);
    let ctx = NodeContext::new(
        State::new(),
        with_identity(ExecutionConfig::new("guard"), &claims("alice")),
        0,
    );
    let result = tokio::time::timeout(Duration::from_secs(2), node.execute(&ctx)).await.unwrap();
    assert!(matches!(result, Err(GraphError::NodeTimedOut { .. })));
}

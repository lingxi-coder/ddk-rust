//! Host-configured JSON services. Neither state nor a workflow can choose the origin.
#[cfg(any(feature = "action-db-firestore", feature = "action-db-supabase"))]
use super::rows::Rows;
use super::{
    DatabaseRegistry, DbResult,
    limits::{MAX_BYTES, MAX_ROWS, TOO_LARGE, checked},
};
use crate::state::State;
use data_graph_actions::ActionNodeConfig as Action;
use reqwest::{Client, Method, RequestBuilder, StatusCode, Url, redirect::Policy};
#[cfg(any(feature = "action-db-firestore", feature = "action-db-firebase"))]
use serde_json::Map;
use serde_json::{Value, json};
#[cfg(feature = "action-db-supabase")]
use std::sync::Arc;

#[cfg(feature = "action-db-firebase")]
mod firebase;
#[cfg(feature = "action-db-firestore")]
mod firestore;
#[cfg(feature = "action-db-firestore")]
mod listen;
#[cfg(feature = "action-db-supabase")]
mod realtime;
#[cfg(feature = "action-db-supabase")]
mod supabase;

const BAD: &str = "invalid database request";
const RESPONSE: &str = "invalid database response";
const CONNECTION: &str = "invalid database service endpoint";
const FAILED: &str = "database HTTP request failed";

pub(super) struct Endpoint {
    kind: &'static str,
    url: Url,
    client: Client,
    #[cfg(feature = "action-db-supabase")]
    realtime: Arc<realtime::Hub>,
    #[cfg(feature = "action-db-firestore")]
    channel: tokio::sync::OnceCell<tonic::transport::Channel>,
    key: Option<String>,
    token: Option<String>,
}

impl DatabaseRegistry {
    fn service(
        mut self,
        name: &str,
        kind: &'static str,
        url: &str,
        key: Option<&str>,
        token: Option<&str>,
    ) -> DbResult<Self> {
        let url = Url::parse(url).map_err(|_| CONNECTION)?;
        let local = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
        if name.trim().is_empty()
            || !(url.scheme() == "https" || local && url.scheme() == "http")
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.query_pairs().any(|(k, _)| kind != "firebase" || k != "ns")
            || key.is_some_and(str::is_empty)
            || token.is_some_and(str::is_empty)
        {
            return Err(CONNECTION);
        }
        let client = Client::builder()
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .build()
            .map_err(|_| CONNECTION)?;
        let ep = Endpoint {
            kind,
            url,
            client,
            #[cfg(feature = "action-db-supabase")]
            realtime: Default::default(),
            #[cfg(feature = "action-db-firestore")]
            channel: Default::default(),
            key: key.map(str::to_owned),
            token: token.map(str::to_owned),
        };
        self.clear_registration(name);
        self.resources = self.resources.insert(name, ep);
        Ok(self)
    }

    /// Firebase Realtime Database root, optionally with a Firebase ID token.
    #[cfg(feature = "action-db-firebase")]
    pub fn register_firebase(
        self,
        name: &str,
        url: &str,
        id_token: Option<&str>,
    ) -> DbResult<Self> {
        self.service(name, "firebase", url, None, id_token)
    }

    /// Firestore REST documents root and optional OAuth or Firebase bearer token.
    #[cfg(feature = "action-db-firestore")]
    pub fn register_firestore(
        self,
        name: &str,
        documents_url: &str,
        bearer: Option<&str>,
    ) -> DbResult<Self> {
        self.service(name, "firestore", documents_url, None, bearer)
    }

    /// Supabase Data API root (including /rest/v1), API key, and optional user JWT.
    #[cfg(feature = "action-db-supabase")]
    pub fn register_supabase(
        self,
        name: &str,
        url: &str,
        api_key: &str,
        jwt: Option<&str>,
    ) -> DbResult<Self> {
        self.service(name, "supabase", url, Some(api_key), jwt)
    }

    pub(super) fn endpoint_name<'a>(&self, action: &'a Action) -> DbResult<&'a str> {
        let name = match action {
            #[cfg(feature = "action-db-firebase")]
            Action::Firebase(c) => {
                firebase::validate(&c.request)?;
                &c.connection.credential_ref
            }
            #[cfg(feature = "action-db-firestore")]
            Action::Firestore(c) => {
                firestore::validate(&c.request)?;
                &c.connection.credential_ref
            }
            #[cfg(feature = "action-db-supabase")]
            Action::Supabase(c) => {
                supabase::validate(&c.request)?;
                &c.connection.credential_ref
            }
            _ => return Err(BAD),
        };
        self.resources
            .peek::<Endpoint>(name)
            .filter(|e| e.kind == action.node_type())
            .map(|_| name.as_str())
            .ok_or("database service not registered or driver disabled")
    }
}

#[cfg(any(feature = "action-db-firestore", feature = "action-db-supabase"))]
fn identifier(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn path(s: &str) -> DbResult<Vec<&str>> {
    let segments: Vec<_> = s.trim_matches('/').split('/').collect();
    if segments.iter().any(|s| {
        matches!(*s, "" | "." | "..") || s.contains("{{") || s.chars().any(char::is_control)
    }) {
        return Err("expected a fixed database path");
    }
    Ok(segments)
}

impl Endpoint {
    fn request(&self, method: Method, resource: &str) -> DbResult<RequestBuilder> {
        let mut url = self.url.clone();
        url.path_segments_mut().map_err(|_| CONNECTION)?.pop_if_empty().extend(path(resource)?);
        let mut request = self.client.request(method, url);
        if let Some(key) = &self.key {
            let mut header = reqwest::header::HeaderValue::from_str(key).map_err(|_| CONNECTION)?;
            header.set_sensitive(true);
            request = request.header("apikey", header);
        }
        if let Some(token) = &self.token {
            request = if self.kind == "firebase" {
                request.query(&[("auth", token)])
            } else {
                request.bearer_auth(token)
            };
        }
        Ok(request)
    }

    pub(super) async fn run(&self, action: &Action, state: &State) -> DbResult<Value> {
        match action {
            #[cfg(feature = "action-db-firebase")]
            Action::Firebase(c) => self.firebase(&c.request, state).await,
            #[cfg(feature = "action-db-firestore")]
            Action::Firestore(c) => self.firestore(&c.request, state).await,
            #[cfg(feature = "action-db-supabase")]
            Action::Supabase(c) => self.supabase(&c.request, state).await,
            _ => Err(BAD),
        }
    }
}

async fn send(request: RequestBuilder, allow_missing: bool) -> DbResult<Value> {
    read_response(request_response(request).await?, allow_missing).await
}

async fn request_response(request: RequestBuilder) -> DbResult<reqwest::Response> {
    request.send().await.map_err(|e| {
        if e.is_timeout() {
            "database HTTP timeout; check write outcome"
        } else if e.is_connect() {
            "database HTTP connection failed"
        } else {
            FAILED
        }
    })
}

async fn read_response(mut response: reqwest::Response, allow_missing: bool) -> DbResult<Value> {
    if allow_missing && response.status() == StatusCode::NOT_FOUND {
        return Ok(Value::Null);
    }
    match response.status() {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => return Err("database access denied"),
        StatusCode::TOO_MANY_REQUESTS => return Err("database HTTP 429 rate limited; back off"),
        StatusCode::CONFLICT => return Err("database HTTP 409 conflict"),
        status if status.is_client_error() => {
            return Err("database HTTP request rejected; check parameters");
        }
        status if status.is_server_error() => {
            return Err("database HTTP server failure; check write outcome before retry");
        }
        status if !status.is_success() => return Err(FAILED),
        _ => (),
    }
    let length = response
        .headers()
        .get(reqwest::header::CONTENT_LENGTH)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    if length > MAX_BYTES as u64 {
        return Err(TOO_LARGE);
    }
    let mut bytes = Vec::with_capacity((length as usize).min(64 * 1024));
    while let Some(chunk) = response.chunk().await.map_err(|_| FAILED)? {
        if bytes.len() + chunk.len() > MAX_BYTES {
            return Err(TOO_LARGE);
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&bytes).map_err(|_| RESPONSE)
}

#[cfg(any(feature = "action-db-firebase", feature = "action-db-firestore"))]
fn wrap(key: &str, value: Value) -> Value {
    Value::Object(Map::from_iter([(key.to_owned(), value)]))
}

#[cfg(all(
    test,
    feature = "action-db-supabase",
    feature = "action-db-firebase",
    feature = "action-db-firestore"
))]
#[tokio::test]
async fn requests_use_service_specific_credentials() {
    let db = DatabaseRegistry::new()
        .register_supabase("pg", "https://example.org/rest/v1", "api-key", Some("user-token"))
        .unwrap()
        .register_firebase("live", "https://example.org/?ns=demo", Some("id-token"))
        .unwrap()
        .register_firestore("docs", "https://example.org/documents", Some("access-token"))
        .unwrap();
    let request = |name: &str| {
        db.resources
            .get::<Endpoint>(name)
            .unwrap()
            .request(Method::GET, "items")
            .unwrap()
            .build()
            .unwrap()
    };
    let pg = request("pg");
    assert_eq!(pg.url().path(), "/rest/v1/items");
    assert_eq!(pg.headers()["apikey"], "api-key");
    assert!(pg.headers()["apikey"].is_sensitive());
    assert_eq!(pg.headers()["authorization"], "Bearer user-token");
    assert_eq!(request("live").url().query(), Some("ns=demo&auth=id-token"));
    assert_eq!(request("docs").headers()["authorization"], "Bearer access-token");
}

#[tokio::test]
async fn declared_oversize_response_fails_without_a_body_read() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut socket = server.accept().await.unwrap().0;
        let mut buf = [0; 1024];
        assert!(socket.read(&mut buf).await.unwrap() > 0);
        let headers = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", MAX_BYTES + 1);
        socket.write_all(headers.as_bytes()).await.unwrap();
        assert_eq!(socket.read(&mut buf).await.unwrap(), 0);
    });
    let req = Client::builder().no_proxy().build().unwrap().get(format!("http://{addr}/"));
    let out =
        tokio::time::timeout(std::time::Duration::from_secs(3), send(req, false)).await.unwrap();
    assert_eq!(out, Err(TOO_LARGE));
    task.await.unwrap();
}

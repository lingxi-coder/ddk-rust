//! Host-configured JSON services. Neither state nor a workflow can choose the origin.
use super::{
    DatabaseRegistry, DbResult, MAX_BYTES, TOO_LARGE,
    params::{MAX_ROWS, resolve},
    rows::Rows,
};
use crate::state::State;
use data_graph_actions::{
    ActionNodeConfig as Action, FirebaseConfig, FirestoreConfig, SupabaseConfig,
};
use reqwest::{Client, Method, RequestBuilder, StatusCode, Url, redirect::Policy};
use serde_json::{Map, Value, json};
#[cfg(any(feature = "action-db-firestore", feature = "action-db-supabase"))]
use std::sync::Arc;

#[cfg(feature = "action-db-firestore")]
mod listen;
#[cfg(feature = "action-db-supabase")]
mod realtime;

const BAD: &str = "invalid database request";
const RESPONSE: &str = "invalid database response";
const CONNECTION: &str = "invalid database service endpoint";
const FAILED: &str = "database HTTP request failed";

#[derive(Clone)]
pub(super) struct Endpoint {
    kind: &'static str,
    url: Url,
    client: Client,
    #[cfg(feature = "action-db-supabase")]
    realtime: Arc<realtime::Hub>,
    #[cfg(feature = "action-db-firestore")]
    channel: Arc<tokio::sync::OnceCell<tonic::transport::Channel>>,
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
        self.clear_url(name);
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
            Action::Firebase(c) => {
                let r = &c.request;
                path(&r.path)?;
                match r.operation.as_str() {
                    "get" | "delete" => (),
                    "set" | "push" | "update" if r.value.is_some() => (),
                    _ => return Err(BAD),
                }
                &c.connection.credential_ref
            }
            Action::Firestore(c) => {
                let r = &c.request;
                let n = path(&r.path)?.len();
                match r.operation.as_str() {
                    "list" if n % 2 == 1 => (),
                    "get" | "delete" if n % 2 == 0 => (),
                    "set" | "update" | "create" if n % 2 == 0 && r.document.is_some() => (),
                    _ => return Err("expected a Firestore document path or a collection for list"),
                }
                &c.connection.credential_ref
            }
            Action::Supabase(c) => {
                let r = &c.request;
                if !identifier(&r.table) || r.filter.as_ref().is_some_and(|v| !v.is_object()) {
                    return Err(BAD);
                }
                if (r.page_size.is_some() || r.offset.is_some() || r.order_by.is_some())
                    && (r.operation != "select"
                        || !r.order_by.as_deref().is_some_and(identifier)
                        || r.page_size.is_some_and(|n| !(1..=MAX_ROWS).contains(&n)))
                {
                    return Err(
                        "pagination requires select, a unique orderBy column and pageSize 1..1000",
                    );
                }
                let filtered =
                    r.filter.as_ref().and_then(Value::as_object).is_some_and(|o| !o.is_empty());
                match r.operation.as_str() {
                    "select" => (),
                    "insert" | "upsert" if r.data.is_some() && !filtered => (),
                    "update" if r.data.is_some() && filtered => (),
                    "delete" if filtered => (),
                    _ => {
                        return Err(
                            "invalid Supabase operation; update and delete require a filter",
                        );
                    }
                }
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
            Action::Firebase(c) => self.firebase(&c.request, state).await,
            Action::Firestore(c) => self.firestore(&c.request, state).await,
            Action::Supabase(c) => self.supabase(&c.request, state).await,
            _ => Err(BAD),
        }
    }

    async fn firebase(&self, c: &FirebaseConfig, state: &State) -> DbResult<Value> {
        let method = match c.operation.as_str() {
            "get" => Method::GET,
            "delete" => Method::DELETE,
            "push" => Method::POST,
            "set" => Method::PUT,
            "update" => Method::PATCH,
            _ => return Err(BAD),
        };
        let mut request =
            self.request(method, &format!("{}.json", c.path.trim_end_matches('/')))?;
        if matches!(c.operation.as_str(), "push" | "set" | "update") {
            let v = resolve(c.value.as_ref().ok_or(BAD)?, state)?;
            if v.is_null() || (c.operation == "update" && !v.is_object()) {
                return Err(BAD);
            }
            request = request.json(&v);
        }
        let value = send(request, false).await?;
        if c.operation == "push" {
            return Ok(json!({"insertId":value["name"].as_str().ok_or(RESPONSE)?}));
        }
        Ok(wrap("value", value))
    }

    async fn firestore(&self, c: &FirestoreConfig, state: &State) -> DbResult<Value> {
        let op = c.operation.as_str();
        let method = match op {
            "get" | "list" => Method::GET,
            "delete" => Method::DELETE,
            _ => Method::PATCH,
        };
        let mut request = self.request(method, &c.path)?;
        if op == "list" {
            request = request.query(&[("pageSize", MAX_ROWS)]);
            if let Some(t) = &c.page_token {
                let token = resolve(&json!(t), state)?;
                request = request.query(&[("pageToken", token.as_str().ok_or(BAD)?)]);
            }
            let result = send(request, false).await?;
            let mut rows = Rows::default();
            if let Some(docs) = result.get("documents") {
                for doc in docs.as_array().ok_or(RESPONSE)? {
                    rows.push(document(doc)?)?;
                }
            }
            return rows.finish(json!({"nextPageToken":result["nextPageToken"]}));
        }
        if matches!(op, "create" | "set" | "update") {
            let obj = resolve(c.document.as_ref().ok_or(BAD)?, state)?;
            let fields = obj.as_object().ok_or(BAD)?;
            if op == "update" {
                if fields.is_empty() {
                    return Err(BAD);
                }
                for field in fields.keys() {
                    let escaped = field.replace('\\', "\\\\").replace('`', "\\`");
                    request = request.query(&[("updateMask.fieldPaths", format!("`{escaped}`"))]);
                }
            }
            if op != "set" {
                request = request.query(&[("currentDocument.exists", op == "update")]);
            }
            request = request.json(&wrap("fields", encode_fields(fields)?));
        }
        let result = send(request, op == "get").await?;
        if op == "delete" {
            return Ok(json!({"acknowledged":true}));
        }
        if result.is_null() {
            return Ok(json!({"value":null}));
        }
        document(&result)
    }

    async fn supabase(&self, c: &SupabaseConfig, state: &State) -> DbResult<Value> {
        let method = match c.operation.as_str() {
            "select" => Method::GET,
            "insert" | "upsert" => Method::POST,
            "update" => Method::PATCH,
            "delete" => Method::DELETE,
            _ => return Err(BAD),
        };
        let mut req = self.request(method, &c.table)?;
        if let Some(filter) = &c.filter {
            for (key, v) in filter.as_object().ok_or(BAD)? {
                if !identifier(key)
                    || matches!(
                        key.as_str(),
                        "or" | "and"
                            | "select"
                            | "limit"
                            | "offset"
                            | "order"
                            | "on_conflict"
                            | "columns"
                    )
                {
                    return Err(BAD);
                }
                let val = match resolve(v, state)? {
                    Value::Null => "is.null".to_owned(),
                    Value::String(s) => format!("eq.{s}"),
                    v @ (Value::Bool(_) | Value::Number(_)) => format!("eq.{v}"),
                    _ => return Err(BAD),
                };
                req = req.query(&[(key, val)]);
            }
        }
        if matches!(c.operation.as_str(), "insert" | "upsert" | "update") {
            let data = resolve(c.data.as_ref().ok_or(BAD)?, state)?;
            let batch = c.operation != "update"
                && data.as_array().is_some_and(|a| !a.is_empty() && a.iter().all(Value::is_object));
            if !(data.is_object() || batch) {
                return Err(BAD);
            }
            req = req.json(&data);
        }
        if c.operation == "select" {
            let offset = match &c.offset {
                Some(v) => resolve(v, state)?.as_u64().ok_or(BAD)?,
                None => 0,
            };
            let limit = c.page_size.unwrap_or(MAX_ROWS);
            req = req.query(&[("limit", limit as u64), ("offset", offset)]);
            if let Some(key) = &c.order_by {
                req = req.query(&[("order", format!("{key}.asc"))]);
            }
            let response = request_response(req.header("Prefer", "count=exact")).await?;
            let range = response
                .headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let value = read_response(response, false).await?;
            return page(value, range.as_deref(), offset, c.order_by.is_some(), limit);
        }
        let prefer = if c.operation == "upsert" {
            "resolution=merge-duplicates,return=representation"
        } else {
            "return=representation"
        };
        let value = send(req.header("Prefer", prefer), false).await?;
        let Value::Array(values) = value else { return Err(RESPONSE) };
        let mut rows = Rows::default();
        for v in values {
            rows.push(v)?;
        }
        rows.finish(json!({}))
    }
}

async fn send(request: RequestBuilder, allow_missing: bool) -> DbResult<Value> {
    read_response(request_response(request).await?, allow_missing).await
}

fn page(
    value: Value,
    range: Option<&str>,
    offset: u64,
    ordered: bool,
    limit: usize,
) -> DbResult<Value> {
    let rows = value.as_array().ok_or(RESPONSE)?;
    let n = rows.len();
    if n > limit {
        return Err(TOO_LARGE);
    }
    let (span, count) =
        range.and_then(|r| r.split_once('/')).ok_or("missing Supabase Content-Range")?;
    let total = count.parse::<u64>().map_err(|_| "unknown Supabase total; exact count required")?;
    let next = offset.checked_add(n as u64).ok_or(RESPONSE)?;
    if next > total
        || (n == 0 && (span != "*" || offset < total))
        || (n != 0 && span != format!("{offset}-{}", next - 1))
    {
        return Err(RESPONSE);
    }
    if next < total && !ordered {
        return Err("Supabase result truncated; set orderBy and follow nextOffset");
    }
    let mut out = json!({"rowCount":n,"totalCount":total,"nextOffset":(next<total).then_some(next),"complete":next==total});
    out["rows"] = value;
    Ok(out)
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
    let mut bytes = Vec::new();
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

fn encode_fields(fields: &Map<String, Value>) -> DbResult<Value> {
    fields
        .iter()
        .map(|(k, v)| Ok((k.clone(), encode(v)?)))
        .collect::<DbResult<Map<_, _>>>()
        .map(Value::Object)
}
fn wrap(key: &str, value: Value) -> Value {
    Value::Object(Map::from_iter([(key.to_owned(), value)]))
}

fn encode(v: &Value) -> DbResult<Value> {
    Ok(match v {
        Value::Null => json!({"nullValue":null}),
        Value::Bool(b) => json!({"booleanValue":b}),
        Value::String(s) => json!({"stringValue":s}),
        Value::Number(n) if n.is_i64() => json!({"integerValue":n.to_string()}),
        Value::Number(n) if n.is_f64() => json!({"doubleValue":n}),
        Value::Array(a) => wrap(
            "arrayValue",
            wrap("values", Value::Array(a.iter().map(encode).collect::<DbResult<_>>()?)),
        ),
        Value::Object(o) => wrap("mapValue", wrap("fields", encode_fields(o)?)),
        _ => return Err(BAD),
    })
}
fn decode_fields(v: &Value) -> DbResult<Value> {
    let Some(fields) = v.get("fields") else {
        return Ok(json!({}));
    };
    fields
        .as_object()
        .ok_or(RESPONSE)?
        .iter()
        .map(|(k, v)| Ok((k.clone(), decode(v)?)))
        .collect::<DbResult<Map<_, _>>>()
        .map(Value::Object)
}
fn decode(v: &Value) -> DbResult<Value> {
    let (kind, x) = v.as_object().and_then(|o| o.iter().next()).ok_or(RESPONSE)?;
    match kind.as_str() {
        "nullValue" => Ok(Value::Null),
        "integerValue" => {
            Ok(json!(x.as_str().ok_or(RESPONSE)?.parse::<i64>().map_err(|_| RESPONSE)?))
        }
        "arrayValue" => match x.get("values") {
            None => Ok(json!([])),
            Some(a) => a.as_array().ok_or(RESPONSE)?.iter().map(decode).collect(),
        },
        "mapValue" => decode_fields(x),
        "stringValue" | "booleanValue" | "doubleValue" | "bytesValue" | "timestampValue"
        | "referenceValue" | "geoPointValue" => Ok(x.clone()),
        _ => Err(RESPONSE),
    }
}
fn document(v: &Value) -> DbResult<Value> {
    let name = v["name"].as_str().ok_or(RESPONSE)?;
    let mut doc = json!({"id":name.rsplit('/').next()});
    doc["value"] = decode_fields(v)?;
    Ok(doc)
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

#[test]
fn page_uses_actual_server_range_and_rejects_ambiguous_results() {
    let rows = json!([1, 2]);
    assert!(page(rows.clone(), Some("0-1/5"), 0, false, 100).is_err());
    for range in [None, Some("0-1/*"), Some("1-2/5"), Some("0-0/5")] {
        assert!(page(rows.clone(), range, 0, true, 100).is_err());
    }
    let first = page(rows, Some("0-1/5"), 0, true, 100).unwrap();
    assert_eq!(first["nextOffset"], 2);
    assert_eq!(first["complete"], false);
    let last = page(json!([5]), Some("4-4/5"), 4, true, 100).unwrap();
    assert!(last["nextOffset"].is_null());
    assert_eq!(last["complete"], true);
    assert!(page(json!([]), Some("*/0"), 0, false, 100).is_ok());
}

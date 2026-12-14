//! Each RTDB listener owns its HTTP response, decoder and filtered view.
//! Only the registered REST client (including its connection pool) is shared.
use super::{
    BAD, DatabaseRegistry, DbResult, Endpoint, MAX_BYTES, MAX_ROWS, Map, Method, RESPONSE, State,
    StatusCode, TOO_LARGE, Url, Value, checked, json, path, request_response, send, wrap,
};
use crate::action::database::{
    DatabaseStream,
    limits::encoded_size,
    params::{payload, resolve_watch_filter, watch_filter},
};
use data_graph_actions::{FirebaseConfig, FirebaseWatchConfig};
use futures::{StreamExt, TryStreamExt, stream};
use reqwest::{Response, header};
use std::{borrow::Cow, time::Duration};
use view::View;

mod view;

pub(super) fn validate(r: &FirebaseConfig) -> DbResult<()> {
    path(&r.path)?;
    match r.operation.as_str() {
        "get" | "delete" => (),
        "set" | "push" | "update" if r.value.is_some() => (),
        _ => return Err(BAD),
    }
    Ok(())
}

impl Endpoint {
    pub(super) async fn firebase(&self, c: &FirebaseConfig, state: &State) -> DbResult<Value> {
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
            let v = payload(c.value.as_ref().ok_or(BAD)?, state)?;
            if v.is_null() || (c.operation == "update" && !v.is_object()) {
                return Err(BAD);
            }
            request = request.json(&v);
        }
        let value = send(request, false).await?;
        if c.operation == "push" {
            return checked(json!({"insertId":value["name"].as_str().ok_or(RESPONSE)?}));
        }
        checked(wrap("value", value))
    }
}

const INVALID: &str = "invalid Firebase realtime event";
const CLOSED: &str = "Firebase stream interrupted; reopen with an initial snapshot";
const DENIED: &str = "Firebase subscription denied";
const REDIRECT: &str = "invalid Firebase subscription redirect";
const SSE: &str = "text/event-stream";
const IDLE: &str = "Firebase stream idle timeout; reopen with an initial snapshot";
const MAX_DEPTH: usize = 32;

// Incoming keys are literals. Template restrictions belong only to workflow configuration.
fn valid_path(s: &str, remaining: usize) -> bool {
    s.split('/').enumerate().all(|(i, key)| {
        i < remaining
            && !key.is_empty()
            && !key.contains(['.', '#', '$', '[', ']'])
            && !key.chars().any(char::is_control)
    })
}

fn fixed_path(s: &str) -> bool {
    !s.contains("{{") && valid_path(s, MAX_DEPTH)
}

fn field(s: &str) -> bool {
    matches!(s, "$key" | "$value") || fixed_path(s)
}

impl DatabaseRegistry {
    /// Limit the wait for the next RTDB chunk, including keep-alives (default 90s).
    /// Zero disables this limit. Clones can set different limits on the same client.
    #[must_use]
    pub fn with_firebase_idle_timeout(mut self, timeout: Duration) -> Self {
        self.firebase_idle_timeout = Some(timeout);
        self
    }

    pub(crate) fn validate_firebase_watch<'a>(
        &self,
        name: &str,
        c: &'a FirebaseWatchConfig,
    ) -> DbResult<Option<&'a Map<String, Value>>> {
        if self.resources.peek::<Endpoint>(name).is_none_or(|e| e.kind != "firebase") {
            return Err("unknown Firebase service");
        }
        if c.path != "/" && !fixed_path(c.path.trim_matches('/')) {
            return Err("expected a fixed Firebase path");
        }
        let fields = watch_filter(c.filter.as_ref(), field)?;
        if let Some(fields) = fields {
            if fields.len() != 1 {
                return Err("Firebase requires one equality filter");
            }
            if fields.get("$key").is_some_and(|v| !v.is_string()) {
                return Err("Firebase $key requires a string");
            }
        }
        Ok(fields)
    }

    /// Open an independent RTDB stream and synchronize its initial snapshot.
    /// Dropping the returned stream cancels only this listener.
    pub async fn watch_firebase(
        &self,
        name: &str,
        c: &FirebaseWatchConfig,
        state: &State,
    ) -> DbResult<DatabaseStream> {
        self.start_subscription(
            self.open_firebase(name, c, state),
            "Firebase subscription timed out",
        )
        .await
    }

    async fn open_firebase(
        &self,
        name: &str,
        c: &FirebaseWatchConfig,
        state: &State,
    ) -> DbResult<DatabaseStream> {
        let fields = self.validate_firebase_watch(name, c)?;
        let ep = self.resources.get::<Endpoint>(name).map_err(|_| DENIED)?;
        let mut request =
            ep.request(Method::GET, &format!("{}.json", c.path.trim_end_matches('/')))?;
        let filter = resolve_watch_filter(fields, state)?.pop();
        let mut view = if let Some((field, expected)) = filter {
            if field == "$key" && !expected.is_string() {
                return Err("Firebase $key requires a string");
            }
            request = request.query(&[
                ("orderBy", Value::String(field.clone()).to_string()),
                ("equalTo", expected.to_string()),
            ]);
            Some(View::new(field, expected))
        } else {
            None
        };
        let response = connect(&ep, request).await?;
        let idle = self.firebase_idle_timeout.unwrap_or(Duration::from_secs(90));
        let mut frames = frames(response, idle);
        // Consume exactly one root put under the setup deadline, even if hidden.
        let (op, update) = frames.try_next().await?.ok_or(CLOSED)?;
        if op != "put" || update.path != "/" {
            return Err(INVALID);
        }
        let first = event(&mut view, op, update, true, c.include_initial)?;
        // The step owns the response and view. Returning Err drops both before the
        // error is delivered, even if the consumer keeps the failed stream around.
        let changes = stream::try_unfold((frames, view), |(mut frames, mut view)| async move {
            loop {
                let (op, update) = frames.try_next().await?.ok_or(CLOSED)?;
                if let Some(value) = event(&mut view, op, update, false, true)? {
                    return Ok(Some((value, (frames, view))));
                }
            }
        });
        Ok(Box::pin(stream::iter(first.map(Ok)).chain(changes)))
    }
}

fn firebase_cloud(url: &Url) -> bool {
    url.scheme() == "https"
        && url.port().is_none()
        && url.host_str().is_some_and(|host| {
            host.ends_with(".firebaseio.com") || host.ends_with(".firebasedatabase.app")
        })
}

// RTDB can route a listen request to a shard with a 307. Never let it
// change the registered path, credentials or resolved query.
fn redirect(origin: &Url, location: &str) -> DbResult<Url> {
    let mut url = origin.join(location).map_err(|_| REDIRECT)?;
    if !(origin.origin() == url.origin() || firebase_cloud(origin) && firebase_cloud(&url))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.path() != origin.path()
    {
        return Err(REDIRECT);
    }
    // A shard may add routing parameters. Never take a replacement filter
    // or credentials from Location, even if the original listen had none.
    let routing = url
        .query_pairs()
        .into_owned()
        .filter(|(key, _)| matches!(key.as_str(), "ns" | "s"))
        .collect::<Vec<_>>();
    url.set_query(origin.query());
    for (key, value) in routing {
        if !url.query_pairs().any(|(k, _)| k == key) {
            url.query_pairs_mut().append_pair(&key, &value);
        }
    }
    Ok(url)
}

async fn connect(ep: &Endpoint, mut request: reqwest::RequestBuilder) -> DbResult<Response> {
    for _ in 0..5 {
        let response = request_response(request.header(header::ACCEPT, SSE)).await?;
        match response.status() {
            StatusCode::TEMPORARY_REDIRECT => {
                let location = response
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or(REDIRECT)?;
                request = ep.client.get(redirect(response.url(), location)?);
            }
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => return Err(DENIED),
            StatusCode::TOO_MANY_REQUESTS => {
                return Err("Firebase HTTP 429 rate limited; back off");
            }
            status if status.is_server_error() => return Err("Firebase HTTP 5xx server failure"),
            StatusCode::BAD_REQUEST => {
                return Err("Firebase query rejected; check filter and .indexOn");
            }
            StatusCode::OK => {
                let ty = response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|h| h.to_str().ok())
                    .and_then(|s| s.split(';').next());
                if !ty.is_some_and(|ty| ty.trim().eq_ignore_ascii_case(SSE)) {
                    return Err(INVALID);
                }
                return Ok(response);
            }
            _ => return Err("Firebase subscription failed"),
        }
    }
    Err(REDIRECT)
}

// Bound the frame while receiving it, including an unterminated data line.
// CRLF may straddle chunks, as may UTF-8 code points and the frame delimiter.
#[derive(Default)]
struct Decoder {
    frame: Vec<u8>,
    cr: bool,
    initialized: bool,
    small_frames: u8,
}

#[derive(serde::Deserialize)]
struct Update {
    path: String,
    data: Value,
}

impl Decoder {
    fn push(&mut self, byte: u8) -> DbResult<Option<Frame>> {
        let cr = std::mem::replace(&mut self.cr, byte == b'\r');
        if cr && byte == b'\n' {
            return Ok(None);
        }
        let byte = if self.cr { b'\n' } else { byte };
        if byte == b'\n' && (self.frame.is_empty() || self.frame.ends_with(b"\n")) {
            let event = decode(&self.frame)?;
            if !self.initialized && event.is_some() {
                self.initialized = true;
                if self.frame.capacity() > 64 * 1024 {
                    self.frame = Vec::new();
                }
            } else if self.frame.capacity() > 64 * 1024 && self.frame.len() <= 64 * 1024 {
                self.small_frames += 1;
                if self.small_frames == 4 {
                    self.frame = Vec::new();
                    self.small_frames = 0;
                }
            } else {
                self.small_frames = 0;
            }
            self.frame.clear();
            return Ok(event);
        }
        if self.frame.len() >= MAX_BYTES {
            return Err(TOO_LARGE);
        }
        self.frame.push(byte);
        Ok(None)
    }
}

type Frame = (&'static str, Update);

fn decode(frame: &[u8]) -> DbResult<Option<Frame>> {
    let text = std::str::from_utf8(frame).map_err(|_| INVALID)?;
    let mut event = "";
    let mut payload: Option<Cow<'_, str>> = None;
    for line in text.trim_start_matches('\u{feff}').lines() {
        let Some((field, value)) = line.split_once(':') else { continue };
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => event = value,
            "data" => match &mut payload {
                None => payload = Some(Cow::Borrowed(value)),
                Some(data) => {
                    let text = data.to_mut();
                    text.push('\n');
                    text.push_str(value);
                }
            },
            _ => (),
        }
    }
    let op = match event {
        "" if payload.is_none() => return Ok(None),
        "keep-alive" => return Ok(None),
        "cancel" => return Err(DENIED),
        "auth_revoked" => return Err("Firebase credentials revoked; refresh before reopening"),
        "put" => "put",
        "patch" => "patch",
        _ => return Err(INVALID),
    };
    let update: Update = serde_json::from_str(&payload.ok_or(INVALID)?).map_err(|_| INVALID)?;
    if update.path != "/"
        && !update.path.strip_prefix('/').is_some_and(|p| valid_path(p, MAX_DEPTH))
        || op == "patch" && !update.data.is_object()
    {
        return Err(INVALID);
    }
    Ok(Some((op, update)))
}

fn frames(mut response: Response, idle: Duration) -> stream::BoxStream<'static, DbResult<Frame>> {
    Box::pin(async_stream::try_stream! {
        let mut decoder = Decoder::default();
        const BYTE_BUDGET: usize = 64 * 1024;
        let mut budget = BYTE_BUDGET;
        loop {
            // Only time pending reads. A busy consumer need not poll during its work.
            let chunk = if idle.is_zero() {
                response.chunk().await
            } else {
                tokio::time::timeout(idle, response.chunk()).await.map_err(|_| IDLE)?
            }.map_err(|_| CLOSED)?.ok_or(CLOSED)?;
            for &byte in &chunk {
                if budget == 0 {
                    tokio::task::yield_now().await;
                    budget = BYTE_BUDGET;
                }
                budget -= 1;
                if let Some(frame) = decoder.push(byte)? {
                    // Include CPU work even for small frames suppressed by the filter.
                    budget = budget.saturating_sub(BYTE_BUDGET / 32);
                    yield frame;
                }
            }
        }
    })
}

// The filtered path already knows the exact payload size. Count the envelope
// once without walking the rows again or allocating a hidden initial event.
fn check_root_size(op: &str, initial: bool, bytes: usize) -> DbResult<()> {
    const OVERHEAD: usize =
        br#"{"operationType":"","path":"/","initial":true,"data":null}"#.len() - 4;
    if bytes + OVERHEAD + op.len() + usize::from(!initial) > MAX_BYTES {
        return Err(TOO_LARGE);
    }
    Ok(())
}

fn event(
    view: &mut Option<View>,
    op: &'static str,
    update: Update,
    initial: bool,
    emit: bool,
) -> DbResult<Option<Value>> {
    let (op, update) = if let Some(view) = view {
        let Some(change) = view.apply(op, update, initial, emit)? else { return Ok(None) };
        change
    } else {
        if !emit {
            check_root_size(op, initial, encoded_size(&update.data)?)?;
            return Ok(None);
        }
        (op, update)
    };
    let mut result = json!({"operationType":op, "path":update.path, "initial":initial});
    result["data"] = update.data;
    if view.is_none() {
        encoded_size(&result)?;
    }
    Ok(Some(result))
}

#[cfg(test)]
mod tests;

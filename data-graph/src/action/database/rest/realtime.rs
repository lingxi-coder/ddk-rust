//! Supabase Realtime, Phoenix JSON protocol v1.
use super::{DatabaseRegistry, DbResult, State, Value, identifier, json};
use crate::action::database::RealtimeStats;
use crate::action::database::{
    DatabaseStream,
    limits::{MAX_BYTES, QueuedEvent, encoded_size, queue_budget},
};
use data_graph_actions::SupabaseWatchConfig;
use futures::{SinkExt, StreamExt};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::sync::{Mutex, Semaphore, mpsc, oneshot};
use tokio_tungstenite::{
    Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

const FAILED: &str = "Supabase Realtime connection failed";
const CLOSED: &str = "Supabase Realtime subscription closed";
const REJECTED: &str = "Supabase Realtime subscription rejected";

fn tls_connector() -> DbResult<Connector> {
    use rustls::{ClientConfig, RootCertStore, crypto::CryptoProvider};
    let provider = CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| "invalid Supabase TLS configuration")?
        .with_root_certificates(RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ))
        .with_no_client_auth();
    Ok(Connector::Rustls(std::sync::Arc::new(config)))
}

// Resolve only the operand. A state value cannot change the column or operator.
fn resolved_filter(raw: &str, state: &State) -> DbResult<String> {
    const INVALID: &str = "invalid Supabase subscription filter";
    if raw.trim().is_empty() {
        return Err(INVALID);
    }
    // Leave static filters in the server's own dialect, including its type coercions.
    if !raw.contains("{{") {
        return Ok(raw.to_owned());
    }
    let (column, expr) = raw.split_once('=').ok_or(INVALID)?;
    let (op, operand) = expr.split_once('.').ok_or(INVALID)?;
    if !identifier(column) || !identifier(op) || operand.trim().is_empty() {
        return Err(INVALID);
    }
    let operand = Value::String(operand.to_owned());
    let value = match crate::action::database::params::parameter(&operand, state)? {
        Value::String(s) if !s.trim().is_empty() => s.as_str().into(),
        v @ (Value::Number(_) | Value::Bool(_)) => v.to_string(),
        _ => return Err(INVALID),
    };
    Ok(format!("{column}={op}.{value}"))
}

impl DatabaseRegistry {
    /// Register a standalone Realtime server using its HTTPS WebSocket upgrade URL.
    pub fn register_supabase_realtime(
        self,
        name: &str,
        url: &str,
        key: &str,
        jwt: Option<&str>,
    ) -> DbResult<Self> {
        self.service(name, "supabase_realtime", url, Some(key), jwt)
    }
    pub(crate) fn validate_supabase_watch(
        &self,
        name: &str,
        c: &SupabaseWatchConfig,
    ) -> DbResult<()> {
        if !self
            .resources
            .peek::<super::Endpoint>(name)
            .is_some_and(|e| matches!(e.kind, "supabase" | "supabase_realtime"))
        {
            return Err("unknown Supabase service");
        }
        if !identifier(&c.table)
            || !identifier(c.schema.as_deref().unwrap_or("public"))
            || !matches!(c.event.as_deref().unwrap_or("*"), "*" | "INSERT" | "UPDATE" | "DELETE")
        {
            return Err("invalid Supabase table, schema or event");
        }
        Ok(())
    }

    /// Create an independent Postgres Changes subscription. Only the transport
    /// is shared. Filter operands are resolved once from this call's state.
    /// Drop the returned stream to cancel it. There is no historical replay.
    pub async fn watch_supabase(
        &self,
        name: &str,
        c: &SupabaseWatchConfig,
        state: &State,
    ) -> DbResult<DatabaseStream> {
        self.start_subscription(
            self.open_supabase(name, c, state),
            "Supabase subscription timed out",
        )
        .await
    }

    async fn open_supabase(
        &self,
        name: &str,
        c: &SupabaseWatchConfig,
        state: &State,
    ) -> DbResult<DatabaseStream> {
        self.validate_supabase_watch(name, c)?;
        let config = SupabaseWatchConfig {
            filter: c.filter.as_deref().map(|v| resolved_filter(v, state)).transpose()?,
            ..c.clone()
        };
        let ep = self.resources.get::<super::Endpoint>(name).map_err(|_| FAILED)?;
        let topic = format!("realtime:ddk-{}", uuid::Uuid::new_v4());
        let schema = c.schema.as_deref().unwrap_or("public");
        let event = c.event.as_deref().unwrap_or("*");
        let mut binding = json!({"schema":schema,"table":c.table,"event":event});
        if let Some(filter) = &config.filter {
            binding["filter"] = json!(filter);
        }
        let mut payload = json!({"config":{"broadcast":{"self":false,"ack":false},"presence":{"key":""},"postgres_changes":[binding],"private":false}});
        if let Some(token) = &ep.token {
            payload["access_token"] = json!(token);
        }
        ep.realtime.subscribe(&ep, topic, payload, config).await
    }

    /// A snapshot of WebSocket usage without opening a connection.
    pub fn supabase_stats(&self, name: &str) -> Option<RealtimeStats> {
        let ep = self.resources.peek::<super::Endpoint>(name)?;
        if !matches!(ep.kind, "supabase" | "supabase_realtime") {
            return None;
        }
        let hub = &ep.realtime;
        Some(RealtimeStats {
            active_connections: hub.active.load(Relaxed),
            connections_opened: hub.opened.load(Relaxed),
            subscriptions: hub.subscriptions.load(Relaxed),
        })
    }
}

type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;
async fn connect(ep: &super::Endpoint) -> DbResult<Socket> {
    let key = ep.key.as_deref().ok_or(FAILED)?;
    let mut url = ep.url.clone();
    url.set_scheme(if url.scheme() == "https" { "wss" } else { "ws" }).map_err(|_| FAILED)?;
    if ep.kind == "supabase" {
        let base = url.path().trim_end_matches('/').trim_end_matches("/rest/v1");
        url.set_path(&format!("{base}/realtime/v1/websocket"));
    }
    url.query_pairs_mut().append_pair("apikey", key).append_pair("vsn", "1.0.0");
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_BYTES))
        .max_frame_size(Some(MAX_BYTES));
    let connector = if url.scheme() == "wss" {
        Some(ep.realtime.tls.get_or_init(tls_connector).clone()?)
    } else {
        None
    };
    let (socket, _) = connect_async_tls_with_config(url.as_str(), Some(config), true, connector)
        .await
        .map_err(|error| match error {
            tokio_tungstenite::tungstenite::Error::Http(response) => {
                match response.status().as_u16() {
                    401 | 403 => "Supabase Realtime access denied",
                    429 => "Supabase Realtime rate limited",
                    500..=599 => "Supabase Realtime server failure",
                    _ => FAILED,
                }
            }
            _ => FAILED,
        })?;
    Ok(socket)
}

// Only registrations for the same endpoint can share this actor. A new
// registration (including a token refresh) always gets a distinct hub.
#[derive(Default)]
pub(super) struct Hub {
    link: Mutex<Option<Link>>,
    tls: std::sync::OnceLock<DbResult<Connector>>,
    opened: AtomicUsize,
    active: AtomicUsize,
    subscriptions: AtomicUsize,
}

struct Link {
    joins: mpsc::Sender<Join>,
    leaves: mpsc::UnboundedSender<String>,
}

struct Join {
    topic: String,
    payload: Value,
    subscriber: Subscriber,
}

struct Subscriber {
    config: SupabaseWatchConfig,
    binding_id: Option<Value>,
    live: bool,
    join_ref: String,
    ready: Option<oneshot::Sender<DbResult<()>>>,
    terminal: oneshot::Sender<&'static str>,
    events: mpsc::Sender<QueuedEvent>,
    budget: Arc<Semaphore>,
}

struct Listener {
    events: mpsc::Receiver<QueuedEvent>,
    leaves: mpsc::UnboundedSender<String>,
    topic: String,
}

impl Drop for Listener {
    fn drop(&mut self) {
        // Subscription setup can also be cancelled before the join completes.
        self.events.close();
        // Only one cleanup notification per admitted join. A late drop cannot
        // affect a replacement listener, even for an identical filter.
        let _ = self.leaves.send(std::mem::take(&mut self.topic));
    }
}

impl Subscriber {
    fn fail(self, error: &'static str) {
        if let Some(ready) = self.ready {
            let _ = ready.send(Err(error));
        } else {
            let _ = self.terminal.send(error);
        }
    }

    fn dispatch(&mut self, msg: &mut Value) -> DbResult<()> {
        let payload = &msg["payload"];
        match msg["event"].as_str() {
            Some("phx_error" | "phx_close") => return Err(CLOSED),
            Some("phx_reply") if msg["ref"] != self.join_ref => return Ok(()),
            Some("phx_reply" | "system") if payload["status"] != "ok" => return Err(REJECTED),
            Some("phx_reply") => {
                let changes = payload["response"]["postgres_changes"].as_array().ok_or(REJECTED)?;
                let [binding] = changes.as_slice() else { return Err(REJECTED) };
                if binding["schema"] != self.config.schema.as_deref().unwrap_or("public")
                    || binding["table"] != self.config.table
                    || binding["event"] != self.config.event.as_deref().unwrap_or("*")
                    || binding["filter"].as_str() != self.config.filter.as_deref()
                    || !(binding["id"].is_number() || binding["id"].is_string())
                {
                    return Err(REJECTED);
                }
                if self.binding_id.as_ref().is_some_and(|id| id != &binding["id"]) {
                    return Err(REJECTED);
                }
                self.binding_id = Some(binding["id"].clone());
            }
            Some("system") if payload["extension"] == "postgres_changes" => self.live = true,
            Some("postgres_changes") => {
                // A topic or system notification alone does not confirm the filter.
                let id = self.binding_id.as_ref().ok_or(REJECTED)?;
                let ids = payload["ids"].as_array().ok_or(REJECTED)?;
                if !ids.contains(id) {
                    return Ok(());
                }
                let data =
                    msg.get_mut("payload").and_then(|p| p.get_mut("data")).ok_or(REJECTED)?.take();
                if !data.is_object() || data["errors"].as_array().is_some_and(|a| !a.is_empty()) {
                    return Err(REJECTED);
                }
                // Realtime can attach the right binding ID to all operations
                // on a table, even when the join asked for UPDATE only.
                let event = self.config.event.as_deref().unwrap_or("*");
                if data["schema"] != self.config.schema.as_deref().unwrap_or("public")
                    || data["table"] != self.config.table
                    || (event != "*" && data["type"] != event)
                {
                    return Ok(());
                }
                let permit = self
                    .budget
                    .clone()
                    .try_acquire_many_owned(encoded_size(&data)? as u32)
                    .map_err(|_| OVERFLOW)?;
                self.events.try_send((data, permit)).map_err(|_| OVERFLOW)?;
                self.live = true;
            }
            _ => return Ok(()),
        }
        if self.live
            && self.binding_id.is_some()
            && let Some(ready) = self.ready.take()
        {
            ready.send(Ok(())).map_err(|_| CLOSED)?;
        }
        Ok(())
    }
}

const OVERFLOW: &str = "Supabase realtime consumer fell behind";

/// Phoenix protocol state belongs to one socket generation.
struct Channels {
    subscribers: HashMap<String, Subscriber>,
    writes: mpsc::Sender<Message>,
    sequence: u64,
    pending_heartbeat: Option<String>,
}

impl Channels {
    fn send(&self, msg: Value) -> DbResult<()> {
        self.writes.try_send(Message::text(msg.to_string())).map_err(|_| CLOSED)
    }

    fn heartbeat(&mut self) -> DbResult<()> {
        if self.pending_heartbeat.is_some() {
            return Err(CLOSED);
        }
        self.sequence += 1;
        let id = self.sequence.to_string();
        self.send(json!({"topic":"phoenix","event":"heartbeat","payload":{},"ref":id}))?;
        self.pending_heartbeat = Some(id);
        Ok(())
    }

    fn join(&mut self, join: Join) -> DbResult<()> {
        let Join { topic, payload, mut subscriber } = join;
        if subscriber.events.is_closed() {
            return Ok(());
        }
        self.sequence += 1;
        subscriber.join_ref = self.sequence.to_string();
        self.send(json!({"event":"phx_join","topic":topic,"payload":payload,
            "ref":subscriber.join_ref,"join_ref":subscriber.join_ref}))?;
        self.subscribers.insert(topic, subscriber);
        Ok(())
    }

    fn leave(&mut self, topic: &str, reason: &'static str) -> DbResult<()> {
        let Some(subscriber) = self.subscribers.remove(topic) else { return Ok(()) };
        self.sequence += 1;
        let result = self.send(json!({"event":"phx_leave","topic":topic,"payload":{},
            "ref":self.sequence.to_string(),"join_ref":subscriber.join_ref}));
        subscriber.fail(reason);
        result
    }

    fn receive(&mut self, frame: Message) -> DbResult<()> {
        let text = match frame {
            Message::Text(text) => text,
            Message::Close(_) => return Err(CLOSED),
            _ => return Ok(()),
        };
        let mut msg: Value = serde_json::from_str(&text).map_err(|_| CLOSED)?;
        let Some(Value::String(topic)) = msg.get_mut("topic").map(Value::take) else {
            return Ok(());
        };
        if topic == "phoenix" {
            if self.pending_heartbeat.is_some()
                && self.pending_heartbeat.as_deref() == msg["ref"].as_str()
                && msg["payload"]["status"] == "ok"
            {
                self.pending_heartbeat = None;
            }
            return Ok(());
        }
        let Some(subscriber) = self.subscribers.get_mut(&topic) else { return Ok(()) };
        if msg["join_ref"].as_str().is_some_and(|r| r != subscriber.join_ref) {
            return Ok(());
        }
        if let Err(err) = subscriber.dispatch(&mut msg) {
            self.leave(&topic, err)?;
        }
        Ok(())
    }
}

fn heartbeat_interval() -> tokio::time::Interval {
    let mut interval = tokio::time::interval(Duration::from_secs(25));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval
}

impl Hub {
    async fn subscribe(
        self: &Arc<Self>,
        ep: &super::Endpoint,
        topic: String,
        payload: Value,
        config: SupabaseWatchConfig,
    ) -> DbResult<DatabaseStream> {
        let (events, rx) = mpsc::channel(16);
        let (terminal, reason) = oneshot::channel();
        let (ready, ack) = oneshot::channel();
        let subscriber = Subscriber {
            config,
            live: false,
            binding_id: None,
            join_ref: String::new(),
            ready: Some(ready),
            terminal,
            events,
            budget: queue_budget(),
        };
        let mut listener = {
            // Serialize only the upgrade and enqueue, never the join acknowledgement.
            // The actor checks for idle shutdown under this same lock.
            let mut current = self.link.lock().await;
            if current.as_ref().is_none_or(|link| link.joins.is_closed()) {
                let socket = connect(ep).await?;
                let (joins, requests) = mpsc::channel(64);
                // Drop cannot await a queue slot. Only admitted listeners own
                // a sender, and each sends at most one topic ID on destruction.
                let (leaves, cancelled) = mpsc::unbounded_channel();
                *current = Some(Link { joins, leaves });
                self.opened.fetch_add(1, Relaxed);
                self.active.store(1, Relaxed);
                tokio::spawn(self.clone().serve(socket, requests, cancelled));
            }
            let link = current.as_ref().unwrap();
            link.joins.try_send(Join { topic: topic.clone(), payload, subscriber }).map_err(
                |e| match e {
                    mpsc::error::TrySendError::Full(_) => "Supabase subscription queue full",
                    mpsc::error::TrySendError::Closed(_) => CLOSED,
                },
            )?;
            Listener { events: rx, leaves: link.leaves.clone(), topic }
        };
        ack.await.map_err(|_| CLOSED)??;
        Ok(Box::pin(async_stream::stream! {
            while let Some((item, permit)) = listener.events.recv().await {
                drop(permit);
                yield Ok(item);
            }
            yield Err(reason.await.unwrap_or(CLOSED));
        }))
    }

    async fn serve(
        self: Arc<Self>,
        socket: Socket,
        mut joins: mpsc::Receiver<Join>,
        mut cancelled: mpsc::UnboundedReceiver<String>,
    ) {
        let (mut sink, mut input) = socket.split();
        let (out, mut writes) = mpsc::channel::<Message>(128);
        // Keep reads, cancellations and heartbeat timeouts live during a stalled write.
        let writer = async {
            while let Some(frame) = writes.recv().await {
                tokio::time::timeout(Duration::from_secs(10), sink.send(frame))
                    .await
                    .map_err(|_| "Supabase websocket write timed out")?
                    .map_err(|_| CLOSED)?;
            }
            Err::<(), _>(CLOSED)
        };
        tokio::pin!(writer);
        let mut channels = Channels {
            subscribers: HashMap::new(),
            writes: out,
            sequence: 0,
            pending_heartbeat: None,
        };
        let mut heartbeat = heartbeat_interval();
        heartbeat.tick().await;
        let result: DbResult<()> = async {
            loop {
                if channels.subscribers.is_empty() {
                    let mut link = self.link.lock().await;
                    if joins.is_empty() {
                        // A concurrent subscriber either queued before this check
                        // or will create a fresh socket after it.
                        self.active.store(0, Relaxed);
                        self.subscriptions.store(0, Relaxed);
                        *link = None;
                        return Ok(());
                    }
                }
                // This loop is the sole producer. Each branch emits at most
                // one frame. Drain a full queue before processing more controls,
                // so a burst of leaves cannot terminate unrelated subscriptions.
                if channels.writes.capacity()==0 {
                    tokio::select! {
                        result = &mut writer => return result,
                        slot = channels.writes.reserve() => drop(slot.map_err(|_| CLOSED)?),
                    }
                }
                let before = channels.subscribers.len();
                tokio::select! {
                    result = &mut writer => return result,
                    _ = heartbeat.tick() => channels.heartbeat()?,
                    join = joins.recv() => channels.join(join.ok_or(CLOSED)?)?,
                    topic = cancelled.recv() => channels.leave(&topic.ok_or(CLOSED)?, CLOSED)?,
                    frame = input.next() => channels.receive(frame.ok_or(CLOSED)?.map_err(|_| CLOSED)?)?,
                }
                if before != channels.subscribers.len() {
                    self.subscriptions.store(channels.subscribers.len(), Relaxed);
                }
            }
        }.await;
        if let Err(error) = result {
            let mut link = self.link.lock().await;
            self.active.store(0, Relaxed);
            self.subscriptions.store(0, Relaxed);
            *link = None;
            joins.close();
            for subscriber in channels.subscribers.into_values() {
                subscriber.fail(error);
            }
        }
    }
}

#[cfg(test)]
mod tests;

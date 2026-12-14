//! Supabase Realtime, Phoenix JSON protocol v1.
use super::{DatabaseRegistry, DbResult, State, Value, identifier, json};
use crate::action::database::RealtimeStats;
use crate::action::database::{DatabaseStream, MAX_BYTES, QueuedEvent, encoded_size, queue_budget};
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
    let value = match super::resolve(&json!(operand), state)? {
        Value::String(s) if !s.trim().is_empty() => s,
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
    let connector = (url.scheme() == "wss").then(tls_connector).transpose()?;
    let (socket, _) = connect_async_tls_with_config(url.as_str(), Some(config), true, connector)
        .await
        .map_err(|_| FAILED)?;
    Ok(socket)
}

// Only registrations for the same endpoint can share this actor. A new
// registration (including a token refresh) always gets a distinct hub.
#[derive(Default)]
pub(super) struct Hub {
    link: Mutex<Option<Link>>,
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
        let mut heartbeat = tokio::time::interval(Duration::from_secs(25));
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
                tokio::select! {
                    result = &mut writer => return result,
                    _ = heartbeat.tick() => channels.heartbeat()?,
                    join = joins.recv() => channels.join(join.ok_or(CLOSED)?)?,
                    topic = cancelled.recv() => channels.leave(&topic.ok_or(CLOSED)?, CLOSED)?,
                    frame = input.next() => channels.receive(frame.ok_or(CLOSED)?.map_err(|_| CLOSED)?)?,
                }
                self.subscriptions.store(channels.subscribers.len(), Relaxed);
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

#[test]
fn tls_config_works_with_combined_features() {
    assert!(tls_connector().is_ok());
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn local() -> (TcpListener, DatabaseRegistry, SupabaseWatchConfig) {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let db = DatabaseRegistry::new()
            .register_supabase_realtime(
                "live",
                &format!("http://{}/socket/websocket", server.local_addr().unwrap()),
                "test",
                None,
            )
            .unwrap();
        (
            server,
            db,
            SupabaseWatchConfig { table: "items".into(), schema: None, event: None, filter: None },
        )
    }

    #[tokio::test]
    async fn deadline_includes_websocket_upgrade() {
        let (_server, db, c) = local().await;
        let db = db.with_subscription_timeout(Duration::from_millis(100));
        let result = db.watch_supabase("live", &c, &State::new()).await;
        assert_eq!(result.err(), Some("Supabase subscription timed out"));
    }

    #[tokio::test]
    async fn overflow_releases_socket_before_consumer_drains() {
        let (server, db, c) = local().await;
        let task = tokio::spawn(async move {
            let (socket, _) = server.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(socket).await.unwrap();
            let join = ws.next().await.unwrap().unwrap();
            let request: Value = serde_json::from_str(join.to_text().unwrap()).unwrap();
            acknowledge(&mut ws, &request).await;
            for i in 0..17 {
                emit(&mut ws, &request, i).await;
            }
            assert!(!matches!(ws.next().await, Some(Ok(Message::Text(_)))));
        });
        let mut stream = db.watch_supabase("live", &c, &State::new()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap();
        for i in 0..16 {
            assert_eq!(stream.next().await.unwrap().unwrap()["n"], i);
        }
        assert_eq!(stream.next().await.unwrap(), Err("Supabase realtime consumer fell behind"));
        assert!(stream.next().await.is_none());
    }

    type Peer = WebSocketStream<tokio::net::TcpStream>;

    async fn accept(server: &TcpListener) -> Peer {
        tokio_tungstenite::accept_async(server.accept().await.unwrap().0).await.unwrap()
    }

    async fn read(ws: &mut Peer) -> Value {
        let frame = ws.next().await.unwrap().unwrap();
        serde_json::from_str(frame.to_text().unwrap()).unwrap()
    }

    async fn acknowledge(ws: &mut Peer, join: &Value) {
        let mut binding = join["payload"]["config"]["postgres_changes"][0].clone();
        binding["id"] = join["ref"].clone();
        let reply = json!({"topic":join["topic"],"ref":join["ref"],"event":"phx_reply",
            "payload":{"status":"ok","response":{"postgres_changes":[binding]}}});
        ws.send(Message::text(reply.to_string())).await.unwrap();
    }

    async fn emit(ws: &mut Peer, join: &Value, n: usize) {
        let table = &join["payload"]["config"]["postgres_changes"][0]["table"];
        let event = json!({"event":"postgres_changes","topic":join["topic"],"join_ref":join["join_ref"],"payload":{"ids":[join["ref"]],"data":{"n":n,"schema":"public","table":table,"type":"UPDATE"}}});
        ws.send(Message::text(event.to_string())).await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_topics_share_socket_but_cancel_independently() {
        let (server, db, items) = local().await;
        let orders = SupabaseWatchConfig { table: "orders".into(), ..items.clone() };
        let other = DatabaseRegistry::from_resources(db.resources().clone());
        let state = State::new();
        let peer = tokio::spawn(async move {
            let mut ws = accept(&server).await;
            // Wait for both joins on one connection before acknowledging either.
            let mut first = read(&mut ws).await;
            let mut second = read(&mut ws).await;
            if first["payload"]["config"]["postgres_changes"][0]["table"] != "items" {
                std::mem::swap(&mut first, &mut second);
            }
            assert_ne!(first["topic"], second["topic"]);
            assert_ne!(first["ref"], second["ref"]);
            acknowledge(&mut ws, &first).await;
            acknowledge(&mut ws, &second).await;
            emit(&mut ws, &second, 2).await;
            emit(&mut ws, &first, 1).await;
            let leave = read(&mut ws).await;
            assert_eq!(leave["event"], "phx_leave");
            assert_eq!(leave["topic"], first["topic"]);
            emit(&mut ws, &first, 99).await;
            emit(&mut ws, &second, 3).await;
            assert!(!matches!(ws.next().await, Some(Ok(Message::Text(_)))));
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            let (a, b) = tokio::try_join!(
                db.watch_supabase("live", &items, &state),
                other.watch_supabase("live", &orders, &state)
            )
            .unwrap();
            let (mut a, mut b) = (a, b);
            assert_eq!(
                db.supabase_stats("live").unwrap(),
                RealtimeStats { connections_opened: 1, active_connections: 1, subscriptions: 2 }
            );
            assert_eq!(a.next().await.unwrap().unwrap()["n"], 1);
            drop(a);
            assert_eq!(b.next().await.unwrap().unwrap()["n"], 2);
            assert_eq!(b.next().await.unwrap().unwrap()["n"], 3);
            assert_eq!(other.supabase_stats("live").unwrap().subscriptions, 1);
            drop(b);
            peer.await.unwrap();
            assert_eq!(db.supabase_stats("live").unwrap().active_connections, 0);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn slow_topic_isolated_and_next_watch_reopens_after_disconnect() {
        let (server, db, items) = local().await;
        let peer = tokio::spawn(async move {
            let mut ws = accept(&server).await;
            let slow = read(&mut ws).await;
            acknowledge(&mut ws, &slow).await;
            emit(&mut ws, &slow, 0).await;
            let fast = read(&mut ws).await;
            acknowledge(&mut ws, &fast).await;
            for i in 1..17 {
                emit(&mut ws, &slow, i).await;
            }
            let leave = read(&mut ws).await;
            assert_eq!(leave["topic"], slow["topic"]);
            assert_eq!(leave["event"], "phx_leave");
            emit(&mut ws, &fast, 88).await;
            ws.close(None).await.unwrap();
            let mut ws = accept(&server).await;
            let fresh = read(&mut ws).await;
            acknowledge(&mut ws, &fresh).await;
            emit(&mut ws, &fresh, 99).await;
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut slow = db.watch_supabase("live", &items, &State::new()).await.unwrap();
            let mut fast = db.watch_supabase("live", &items, &State::new()).await.unwrap();
            assert_eq!(fast.next().await.unwrap().unwrap()["n"], 88);
            assert_eq!(fast.next().await.unwrap(), Err(CLOSED));
            for _ in 0..16 {
                slow.next().await.unwrap().unwrap();
            }
            assert_eq!(slow.next().await.unwrap(), Err(OVERFLOW));
            let mut fresh = db.watch_supabase("live", &items, &State::new()).await.unwrap();
            assert_eq!(fresh.next().await.unwrap().unwrap()["n"], 99);
            assert_eq!(db.supabase_stats("live").unwrap().connections_opened, 2);
            peer.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn abandoned_join_releases_connection() {
        let (server, db, c) = local().await;
        let peer = tokio::spawn(async move {
            let mut ws = accept(&server).await;
            let join = read(&mut ws).await;
            assert_eq!(join["event"], "phx_join");
            assert!(!matches!(ws.next().await, Some(Ok(Message::Text(_)))));
        });
        let db = db.with_subscription_timeout(Duration::from_millis(300));
        assert_eq!(
            db.watch_supabase("live", &c, &State::new()).await.err(),
            Some("Supabase subscription timed out")
        );
        tokio::time::timeout(Duration::from_secs(3), peer).await.unwrap().unwrap();
        assert_eq!(db.supabase_stats("live").unwrap().active_connections, 0);
    }

    #[tokio::test]
    async fn binding_id_does_not_replace_operation_or_table_checks() {
        let (server, db, mut c) = local().await;
        c.event = Some("UPDATE".into());
        let peer = tokio::spawn(async move {
            let mut ws = accept(&server).await;
            let join = read(&mut ws).await;
            let mut binding = join["payload"]["config"]["postgres_changes"][0].clone();
            binding["id"] = json!(42);
            let reply = json!({"topic":join["topic"],"ref":join["ref"],"event":"phx_reply",
                "payload":{"status":"ok","response":{"postgres_changes":[binding]}}});
            ws.send(Message::text(reply.to_string())).await.unwrap();
            for (id, table, op) in [
                (42, "items", "INSERT"),
                (41, "items", "UPDATE"),
                (42, "other", "UPDATE"),
                (42, "items", "UPDATE"),
            ] {
                let event = json!({"topic":join["topic"],"event":"postgres_changes","payload":{"ids":[id],
                    "data":{"schema":"public","table":table,"type":op,"seen":id}}});
                ws.send(Message::text(event.to_string())).await.unwrap();
            }
        });
        let mut stream = db.watch_supabase("live", &c, &State::new()).await.unwrap();
        assert_eq!(
            stream.next().await.unwrap().unwrap(),
            json!({"schema":"public","table":"items","type":"UPDATE","seen":42})
        );
        peer.await.unwrap();
    }

    #[test]
    fn filter_operand_is_per_invocation_and_cannot_disappear() {
        let filter = "owner_id=eq.{{user.id}}";
        assert_eq!(
            resolved_filter(filter, &State::from([("user".into(), json!({"id":7}))])).unwrap(),
            "owner_id=eq.7"
        );
        assert!(resolved_filter(filter, &State::new()).is_err());
        assert!(
            resolved_filter(filter, &State::from([("user".into(), json!({"id":null}))])).is_err()
        );
        assert!(resolved_filter("{{column}}=eq.1", &State::new()).is_err());
        assert!(resolved_filter("  ", &State::new()).is_err());
        assert_eq!(
            resolved_filter("status=in.(ready,open)", &State::new()).unwrap(),
            "status=in.(ready,open)"
        );
    }

    #[tokio::test]
    async fn unconfirmed_or_changed_filter_only_rejects_its_own_join() {
        let (server, db, mut config) = local().await;
        config.filter = Some("owner=eq.{{owner}}".into());
        let peer = tokio::spawn(async move {
            let mut ws = accept(&server).await;
            let valid = read(&mut ws).await;
            assert_eq!(valid["payload"]["config"]["postgres_changes"][0]["filter"], "owner=eq.a");
            acknowledge(&mut ws, &valid).await;
            emit(&mut ws, &valid, 1).await;
            for before_ack in [false, true] {
                let mut invalid = read(&mut ws).await;
                let binding = &mut invalid["payload"]["config"]["postgres_changes"][0];
                assert_eq!(binding["filter"], "owner=eq.b");
                binding["filter"] = json!("owner=eq.a");
                let early = json!({"topic":invalid["topic"],"event":"system","payload":{"status":"ok","extension":"postgres_changes"}});
                ws.send(Message::text(early.to_string())).await.unwrap();
                if before_ack {
                    emit(&mut ws, &invalid, 99).await;
                } else {
                    acknowledge(&mut ws, &invalid).await;
                }
                let leave = read(&mut ws).await;
                assert_eq!(leave["event"], "phx_leave");
                assert_eq!(leave["topic"], invalid["topic"]);
            }
            emit(&mut ws, &valid, 2).await;
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut stream = db
                .watch_supabase("live", &config, &State::from([("owner".into(), json!("a"))]))
                .await
                .unwrap();
            assert_eq!(stream.next().await.unwrap().unwrap()["n"], 1);
            for _ in 0..2 {
                let other = db
                    .watch_supabase("live", &config, &State::from([("owner".into(), json!("b"))]))
                    .await;
                assert_eq!(other.err(), Some(REJECTED));
            }
            assert_eq!(stream.next().await.unwrap().unwrap()["n"], 2);
            peer.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn burst_of_identical_unsubscribes_preserves_the_last_listener() {
        // More leaves than fit in a single outbound control queue.
        const COUNT: usize = 140;
        let (server, db, mut config) = local().await;
        config.filter = Some("status=eq.ready".into());
        let peer = tokio::spawn(async move {
            let mut ws = accept(&server).await;
            let survivor = read(&mut ws).await;
            acknowledge(&mut ws, &survivor).await;
            emit(&mut ws, &survivor, 1).await;
            let mut active = std::collections::HashSet::new();
            for _ in 0..COUNT {
                let join = read(&mut ws).await;
                assert!(active.insert(join["topic"].as_str().unwrap().to_owned()));
                acknowledge(&mut ws, &join).await;
                emit(&mut ws, &join, 0).await;
            }
            for _ in 0..COUNT {
                let leave = read(&mut ws).await;
                assert_eq!(leave["event"], "phx_leave");
                assert!(active.remove(leave["topic"].as_str().unwrap()));
            }
            emit(&mut ws, &survivor, 2).await;
        });
        tokio::time::timeout(Duration::from_secs(20), async {
            let mut survivor = db.watch_supabase("live", &config, &State::new()).await.unwrap();
            let mut streams = Vec::new();
            for _ in 0..COUNT {
                streams.push(db.watch_supabase("live", &config, &State::new()).await.unwrap());
            }
            assert_eq!(db.supabase_stats("live").unwrap().subscriptions, COUNT + 1);
            drop(streams);
            for n in [1, 2] {
                assert_eq!(survivor.next().await.unwrap().unwrap()["n"], n);
            }
            peer.await.unwrap();
            assert_eq!(db.supabase_stats("live").unwrap().connections_opened, 1);
        })
        .await
        .unwrap();
    }
}

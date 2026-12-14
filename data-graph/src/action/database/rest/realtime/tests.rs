use super::*;
use tokio::net::TcpListener;

#[test]
fn tls_config_works_with_combined_features() {
    assert!(tls_connector().is_ok());
}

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

#[tokio::test(start_paused = true)]
async fn missed_heartbeats_do_not_burst() {
    let mut ticks = heartbeat_interval();
    ticks.tick().await;
    tokio::time::advance(Duration::from_secs(80)).await;
    ticks.tick().await;
    assert!(tokio::time::timeout(Duration::from_secs(24), ticks.tick()).await.is_err());
}

#[tokio::test]
async fn upgrade_status_is_classified_without_echoing_credentials() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for (code, reason) in [(401, "access denied"), (429, "rate limited"), (503, "server failure")] {
        let (server, db, c) = local().await;
        let task = tokio::spawn(async move {
            let mut socket = server.accept().await.unwrap().0;
            let mut bytes = [0; 2048];
            assert!(socket.read(&mut bytes).await.unwrap() > 0);
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 {code} secret
Content-Length: 0

"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        });
        let error = db.watch_supabase("live", &c, &State::new()).await.err().unwrap();
        assert_eq!(error, format!("Supabase Realtime {reason}"));
        task.await.unwrap();
    }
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
    assert!(resolved_filter(filter, &State::from([("user".into(), json!({"id":null}))])).is_err());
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

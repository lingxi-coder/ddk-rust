use super::*;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

#[test]
fn bounded_decoder_accepts_split_lines_and_redacts_terminal_events() {
    let mut decoder = Decoder::default();
    let input = ": hello\r\n\r\nevent: keep-alive\ndata: null\n\nevent: put\r\ndata: {\"path\":\"/\",\r\ndata: \"data\":\"你好\"}\r\n\r\nevent:patch\rdata:{\"path\":\"/a\",\"data\":{\"n\":2}}\r\r";
    let mut events = input.bytes().filter_map(|b| decoder.push(b).unwrap());
    let (op, first) = events.next().unwrap();
    assert_eq!(op, "put");
    assert_eq!(first.data, "你好");
    let (op, next) = events.next().unwrap();
    assert_eq!(op, "patch");
    assert_eq!(next.path, "/a");
    assert_eq!(next.data["n"], 2);
    assert!(events.next().is_none());
    assert_eq!(decode(b"event: cancel\ndata: secret").err(), Some(DENIED));
    assert!(!decode(b"event: auth_revoked\ndata: secret").err().unwrap().contains("secret"));
    assert_eq!(decode(b"event: put\ndata: {\"path\":\"/\"}").err(), Some(INVALID));
    assert_eq!(decode(b"event: patch\ndata: {\"path\":\"/\",\"data\":null}").err(), Some(INVALID));
    decoder.frame.resize(MAX_BYTES, b'x');
    assert_eq!(decoder.push(b'y').err(), Some(TOO_LARGE));
}

#[test]
fn redirect_preserves_query_and_credentials_only_on_allowed_routes() {
    let origin = Url::parse(
        "https://demo.firebaseio.com/items.json?auth=token&orderBy=%22owner%22&equalTo=7",
    )
    .unwrap();
    let shard =
        redirect(&origin, "https://shard.firebaseio.com/items.json?ns=demo&equalTo=8").unwrap();
    assert_eq!(shard.query().unwrap(), "auth=token&orderBy=%22owner%22&equalTo=7&ns=demo");
    for bad in [
        "http://demo.firebaseio.com/items.json",
        "https://demo.firebaseio.com.evil.test/items.json",
        "https://user@demo.firebaseio.com/items.json",
        "/other.json",
    ] {
        assert_eq!(redirect(&origin, bad).err(), Some(REDIRECT));
    }
}

#[tokio::test]
async fn bad_filters_and_targets_fail_before_connecting() {
    let db = DatabaseRegistry::new().register_firebase("db", "https://example.org", None).unwrap();
    let state = State::from([("object".into(), json!({})), ("null".into(), Value::Null)]);
    let mut c = FirebaseWatchConfig { path: "items".into(), filter: None, include_initial: false };
    assert!(db.validate_firebase_watch("other", &c).is_err());
    for path in ["", "items//users", "items/../users", "{{path}}", "items.json"] {
        c.path = path.into();
        assert!(db.validate_firebase_watch("db", &c).is_err());
    }
    c.path = "items".into();
    for filter in [
        json!({}),
        json!({"a":true,"b":false}),
        json!({"a":null}),
        json!({"{{field}}":3}),
        json!({"$key":2}),
        json!({"$invalid":1}),
    ] {
        c.filter = Some(filter);
        assert!(db.validate_firebase_watch("db", &c).is_err());
    }
    for v in ["{{object}}", "{{null}}", "{{missing}}"] {
        c.filter = Some(json!({"owner":v}));
        assert!(db.watch_firebase("db", &c, &state).await.err().unwrap().contains("parameter"));
    }
}

#[test]
fn multi_location_writes_are_filtered_atomically() {
    let mut view = View::new("profile/id".into(), json!(1));
    let root = |data| Update { path: "/".into(), data };
    let snap = root(json!({"a":{"profile":{"id":1},"n":11},"b":{"profile":{"id":2},"n":21}}));
    let (_, visible) = view.apply("put", snap, true, true).unwrap().unwrap();
    assert_eq!(visible.data, json!({"a":{"profile":{"id":1},"n":11}}));
    let batch = root(json!({"a/profile/id":2, "a/n":"private", "b":{"profile":{"id":1},"n":22}}));
    let (_, delta) = view.apply("patch", batch, false, true).unwrap().unwrap();
    assert_eq!(delta.data, json!({"a":null,"b":{"profile":{"id":1},"n":22}}));
    let hidden = root(json!({"a/n":"hidden"}));
    assert!(view.apply("patch", hidden, false, true).unwrap().is_none());
    let remove = Update { path: "/b".into(), data: json!({"profile":null}) };
    let (_, delta) = view.apply("patch", remove, false, true).unwrap().unwrap();
    assert_eq!(delta.data, json!({"b":null}));
    assert!(view.apply("put", root(Value::Null), false, true).unwrap().is_none());
}

#[test]
fn value_filter_tracks_sparse_arrays_and_bounds_live_members() {
    let mut view = View::new("$value".into(), json!(1));
    let snap = Update { path: "/".into(), data: json!([1, 2, null, 1]) };
    let (_, visible) = view.apply("put", snap, true, true).unwrap().unwrap();
    assert_eq!(visible.data, json!({"0":1,"3":1}));
    let too_many = Update { path: "/".into(), data: json!(vec![1; MAX_ROWS + 1]) };
    assert_eq!(view.apply("put", too_many, false, true).err(), Some(TOO_LARGE));
}

async fn local() -> (TcpListener, DatabaseRegistry, FirebaseWatchConfig) {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let db = DatabaseRegistry::new()
        .register_firebase(
            "db",
            &format!("http://{}/?ns=demo", server.local_addr().unwrap()),
            Some("test-token"),
        )
        .unwrap();
    let config = FirebaseWatchConfig {
        path: "items".into(),
        filter: Some(json!({"owner":"{{user}}"})),
        include_initial: false,
    };
    (server, db, config)
}

async fn read_request(server: &TcpListener) -> TcpStream {
    let (mut peer, _) = server.accept().await.unwrap();
    let mut request = vec![];
    while !request.ends_with(b"\r\n\r\n") {
        request.push(peer.read_u8().await.unwrap());
    }
    let request = String::from_utf8(request).unwrap();
    assert!(request.to_ascii_lowercase().contains("accept: text/event-stream"));
    assert!(
        request
            .starts_with("GET /items.json?ns=demo&auth=test-token&orderBy=%22owner%22&equalTo=7 ")
    );
    peer
}

async fn accept(server: &TcpListener) -> TcpStream {
    let mut peer = read_request(server).await;
    peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nConnection: close\r\n\r\n").await.unwrap();
    peer
}

const SNAPSHOT: &[u8] =
    b"event: put\ndata: {\"path\":\"/\",\"data\":{\"a\":{\"owner\":7,\"n\":1}}}\n\n";

#[tokio::test]
async fn duplicate_streams_close_independently_and_reject_revoked_tokens() {
    let (server, db, config) = local().await;
    let state = State::from([("user".into(), json!(7))]);
    let subscribe = || db.watch_firebase("db", &config, &state);
    let handshake = || async {
        let mut peer = accept(&server).await;
        peer.write_all(SNAPSHOT).await.unwrap();
        peer
    };
    timeout(Duration::from_secs(5), async {
        let (first, mut socket) = tokio::join!(subscribe(),handshake());
        let (second, mut survivor) = tokio::join!(subscribe(),handshake());
        let mut stream = second.unwrap();
        drop(first.unwrap());
        assert_eq!(socket.read(&mut [0]).await.unwrap(),0);
        survivor.write_all(b"event: put\ndata: {\"path\":\"/a/n\",\"data\":2}\n\nevent: auth_revoked\ndata: \"secret\"\n\n").await.unwrap();
        let event = stream.try_next().await.unwrap().unwrap();
        assert_eq!(event,json!({"operationType":"patch","path":"/","initial":false,"data":{"a":{"owner":7,"n":2}}}));
        assert!(stream.try_next().await.unwrap_err().contains("revoked"));
        // The caller may keep a failed stream and never poll again.
        assert_eq!(survivor.read(&mut [0]).await.unwrap(), 0);
        assert!(stream.next().await.is_none());
    }).await.unwrap();
}

#[tokio::test]
async fn setup_timeout_includes_the_first_snapshot_and_releases_the_response() {
    let (server, db, config) = local().await;
    let db = db.with_subscription_timeout(Duration::from_millis(250));
    let state = State::from([("user".into(), json!(7))]);
    let (result, mut peer) = timeout(Duration::from_secs(5), async {
        tokio::join!(db.watch_firebase("db", &config, &state), accept(&server))
    })
    .await
    .unwrap();
    assert_eq!(result.err(), Some("Firebase subscription timed out"));
    assert_eq!(timeout(Duration::from_secs(2), peer.read(&mut [0])).await.unwrap().unwrap(), 0);
}

#[test]
fn literal_server_keys_are_distinct_from_workflow_templates() {
    assert!(!fixed_path("item{{id"));
    let (op, snap) = decode(
        br#"event: put
data: {"path":"/","data":{"item{{id":{"owner":1,"n":1}}}"#,
    )
    .unwrap()
    .unwrap();
    let mut view = Some(View::new("owner".into(), json!(1)));
    assert!(event(&mut view, op, snap, true, false).unwrap().is_none());
    let (op, next) = decode(
        br#"event: put
data: {"path":"/item{{id/n","data":2}"#,
    )
    .unwrap()
    .unwrap();
    let delta = event(&mut view, op, next, false, true).unwrap().unwrap();
    assert_eq!(delta["data"]["item{{id"], json!({"owner":1,"n":2}));
    for path in ["/a//b", "/a.b", "/a/", "/a#b", "/a/$b", "/a/\n"] {
        let raw = format!("event: put\ndata: {}", json!({"path":path,"data":null}));
        assert_eq!(decode(raw.as_bytes()).err(), Some(INVALID));
    }
}

#[test]
fn array_filters_only_accept_canonical_decimal_indices() {
    for key in ["1", "01", "+1", "-1"] {
        let mut view = View::new(format!("labels/{key}"), json!(7));
        let snap = Update {
            path: "/".into(),
            data: json!({
                "array":{"labels":[4,7]},
                "object":{"labels":{"0":4,"1":7}}
            }),
        };
        let (_, visible) = view.apply("put", snap, true, true).unwrap().unwrap();
        if key == "1" {
            assert_eq!(visible.data.as_object().unwrap().len(), 2);
        } else {
            assert_eq!(visible.data, Value::Null);
        }
    }
}

#[test]
fn hidden_snapshot_limits_and_atomic_replacement_at_capacity() {
    let root = |data| Update { path: "/".into(), data };
    let mut view = Some(View::new("$value".into(), json!(1)));
    let mut rows = vec![2; MAX_ROWS * 2];
    rows[MAX_ROWS..].fill(1);
    assert!(event(&mut view, "put", root(json!(rows)), true, false).unwrap().is_none());
    // The arriving member sorts before the departing one.
    let swap = root(json!({"0":1, "1000":2}));
    let out = event(&mut view, "patch", swap, false, true).unwrap().unwrap();
    assert_eq!(out["data"], json!({"0":1,"1000":null}));
    assert_eq!(
        event(&mut view, "put", root(json!(vec![1; MAX_ROWS + 1])), true, false).err(),
        Some(TOO_LARGE)
    );
}

#[test]
fn nested_patch_resolves_parent_once_and_applies_depth_limit() {
    let mut view = Some(View::new("parent/owner".into(), json!(1)));
    let snap = Update { path: "/".into(), data: json!({"a":{"parent":{"owner":1,"n":1}}}) };
    assert!(event(&mut view, "put", snap, true, false).unwrap().is_none());
    let patch = |data| Update { path: "/a/parent".into(), data };
    let next = patch(json!({"n":2,"child/name":"test"}));
    let out = event(&mut view, "patch", next, false, true).unwrap().unwrap();
    assert_eq!(out["data"]["a"]["parent"], json!({"owner":1,"n":2,"child":{"name":"test"}}));
    assert!(event(&mut view, "patch", patch(json!({"n":2})), false, true).unwrap().is_none());
    let last = patch(json!({"owner":2,"child/name":"private"}));
    assert_eq!(
        event(&mut view, "patch", last, false, true).unwrap().unwrap()["data"],
        json!({"a":null})
    );
    let long = "x/".repeat(MAX_DEPTH - 2) + "x";
    assert_eq!(event(&mut view, "patch", patch(json!({long:1})), false, true).err(), Some(INVALID));
}

#[test]
fn event_budget_includes_escaping_keys_and_envelope_even_if_hidden() {
    let key = "a\"\\好";
    for initial in [true, false] {
        let op = if initial { "put" } else { "patch" };
        let sample = json!({"operationType":op,"initial":initial,"path":"/","data":{key:{"owner":1,"text":"\n"}}});
        let padding = MAX_BYTES - encoded_size(&sample).unwrap();
        for extra in [0, 1] {
            let update = Update {
                path: "/".into(),
                data: json!({key:{"owner":1,"text":format!("\n{}", "x".repeat(padding+extra))}}),
            };
            let mut view = Some(View::new("owner".into(), json!(1)));
            let result = event(&mut view, op, update, initial, !initial);
            if extra == 1 {
                assert_eq!(result.err(), Some(TOO_LARGE));
            } else if initial {
                assert!(result.unwrap().is_none());
            } else {
                assert_eq!(encoded_size(&result.unwrap().unwrap()), Ok(MAX_BYTES));
            }
        }
    }
}

#[test]
fn oversized_frame_capacity_is_released_after_baseline_and_after_small_frames() {
    let mut decoder = Decoder::default();
    let big = format!("event: put\ndata: {}\n\n", json!({"path":"/","data":"x".repeat(128*1024)}));
    for b in big.bytes() {
        decoder.push(b).unwrap();
    }
    assert!(decoder.frame.capacity() <= 64 * 1024);
    for b in big.bytes() {
        decoder.push(b).unwrap();
    }
    assert!(decoder.frame.capacity() > 64 * 1024);
    for b in "event: keep-alive\ndata: null\n\n".repeat(4).bytes() {
        decoder.push(b).unwrap();
    }
    assert!(decoder.frame.capacity() <= 64 * 1024);
}

#[tokio::test]
async fn idle_timeout_is_per_response_and_keepalives_extend_it() {
    let (server, db, config) = local().await;
    let db = db.with_firebase_idle_timeout(Duration::from_millis(400));
    let state = State::from([("user".into(), json!(7))]);
    let handshake = || async {
        let mut peer = accept(&server).await;
        peer.write_all(SNAPSHOT).await.unwrap();
        peer
    };
    timeout(Duration::from_secs(5), async {
        let (one, mut silent) = tokio::join!(db.watch_firebase("db", &config, &state), handshake());
        let (two, mut healthy) =
            tokio::join!(db.watch_firebase("db", &config, &state), handshake());
        let mut one = one.unwrap();
        let mut two = two.unwrap();
        let produce = async {
            for _ in 0..5 {
                tokio::time::sleep(Duration::from_millis(110)).await;
                healthy.write_all(b"event: keep-alive\ndata: null\n\n").await.unwrap();
            }
            healthy
                .write_all(b"event: put\ndata: {\"path\":\"/a/n\",\"data\":3}\n\n")
                .await
                .unwrap();
        };
        let (expired, live, ()) = tokio::join!(one.try_next(), two.try_next(), produce);
        assert_eq!(expired.err(), Some(IDLE));
        assert_eq!(silent.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(live.unwrap().unwrap()["data"]["a"]["n"], 3);
        assert!(one.next().await.is_none());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn handshake_errors_are_classified_without_exposing_secrets() {
    let (server, db, config) = local().await;
    let state = State::from([("user".into(), json!(7))]);
    for (status, category) in [(429, "429"), (503, "5xx"), (418, "subscription failed")] {
        let serve = async {
            let mut socket = read_request(&server).await;
            let response = format!(
                "HTTP/1.1 {status} Failed\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecret"
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        };
        let (result, ()) = tokio::join!(db.watch_firebase("db", &config, &state), serve);
        let err = result.err().unwrap();
        assert!(err.contains(category));
        assert!(!err.contains("test-token") && !err.contains("secret"));
    }
}

#[test]
fn sparse_array_deletions_are_normalized_once_per_atomic_write() {
    for root in [true, false] {
        let mut view = View::new("$key".into(), json!("item"));
        let mut items = vec![Value::Null; 8192];
        items[4096..].fill(json!(1));
        let initial = Update { path: "/".into(), data: json!({"item":{"a":[{"b":items}],"n":1}}) };
        view.apply("put", initial, true, false).unwrap();
        let patch = |range: std::ops::Range<usize>| {
            let prefix = if root { "item/a/0/b/" } else { "" };
            let fields = range.map(|i| (format!("{prefix}{i}"), Value::Null)).collect();
            Update {
                path: if root { "/".into() } else { "/item/a/0/b".into() },
                data: Value::Object(fields),
            }
        };
        let (_, partial) = view.apply("patch", patch(4096..8191), false, true).unwrap().unwrap();
        assert_eq!(partial.data["item"]["a"][0]["b"][8191], 1);
        let (_, last) = view.apply("patch", patch(8191..8192), false, true).unwrap().unwrap();
        assert_eq!(last.data, json!({"item":{"n":1}}));
    }
}

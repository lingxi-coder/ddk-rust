#![cfg(feature = "action-db")]
use data_graph::{
    ExecutionConfig, NodeContext, State, action::database::*, actions::*, node::Node,
};
use serde_json::{Value, json};

fn ctx() -> NodeContext {
    NodeContext::new(
        State::from([(
            "user".into(),
            json!({"name":"O'Malley'); DROP TABLE users; --","id":7,"empty":null}),
        )]),
        ExecutionConfig::new("db"),
        0,
    )
}

async fn run(n: impl Node) -> Value {
    assert!(n.is_stateful());
    n.validate().unwrap();
    n.execute(&ctx()).await.unwrap().updates["out"].clone()
}

fn sql(op: &str, q: &str, params: Vec<Value>) -> SqlConfig {
    SqlConfig { operation: op.into(), query: q.into(), params }
}

#[tokio::test]
async fn unavailable_or_mismatched_database_fails_before_execution() {
    let registry = DatabaseRegistry::new().register("db", DatabaseType::Mysql, "mysql://secret");
    let n = SqliteNode::new("test", &registry, "db", sql("query", "select 1", vec![]), "out");
    assert!(n.validate().is_err());
    assert!(!n.execute(&ctx()).await.err().unwrap().to_string().contains("secret"));
}

#[cfg(feature = "action-db-sqlite")]
fn memory() -> DatabaseRegistry {
    DatabaseRegistry::new().register("db", DatabaseType::Sqlite, "sqlite::memory:")
}

#[cfg(feature = "action-db-sqlite")]
#[tokio::test]
async fn sqlite_crud_binds_state_and_enforces_limits() {
    let registry = memory();
    let node = |op, q, p| SqliteNode::new("test", &registry, "db", sql(op, q, p), "out");
    run(node("execute", "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)", vec![])).await;
    let insert = run(node(
        "execute",
        "INSERT INTO users VALUES (?,?)",
        vec![json!("{{user.id}}"), json!("{{user.name}}")],
    ))
    .await;
    assert_eq!(insert, json!({"affectedRows":1,"insertId":7}));
    let rows = run(node(
        "query",
        "SELECT id,name,? AS missing,1.5 AS ratio FROM users",
        vec![json!("{{user.empty}}")],
    ))
    .await;
    assert_eq!(
        rows,
        json!({"rowCount":1,"rows":[{"id":7,"name":ctx().state["user"]["name"],"missing":null,"ratio":1.5}]})
    );
    assert_eq!(
        run(node("execute", "UPDATE users SET name='a'", vec![])).await,
        json!({"affectedRows":1})
    );
    assert_eq!(run(node("execute", "DELETE FROM users", vec![])).await, json!({"affectedRows":1}));
    assert_eq!(
        run(node("query", "SELECT * FROM users", vec![])).await,
        json!({"rows":[],"rowCount":0})
    );
    assert!(node("query", "SELECT {{user.id}}", vec![]).validate().is_err());
    assert!(node("query", "SELECT ?", vec![json!("{{bad}}")]).execute(&ctx()).await.is_err());
    assert_eq!(
        run(node("query", "SELECT X'000AFF' AS bin", vec![])).await["rows"][0]["bin"],
        json!([0, 10, 255])
    );
    for q in [
        "SELECT zeroblob(4194304) AS bin",
        "WITH RECURSIVE seq(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM seq WHERE x<1001) SELECT x FROM seq",
        "SELECT printf('%4194305s','') AS v",
    ] {
        assert!(
            node("query", q, vec![])
                .execute(&ctx())
                .await
                .err()
                .unwrap()
                .to_string()
                .contains("exceeds")
        );
    }
    // The result wrapper, column and row separators count toward the same limit.
    let overhead = json!({"rows":[{"v":""}],"rowCount":1}).to_string().len();
    for extra in [0, 1] {
        let size = 4 * 1024 * 1024 - overhead + extra;
        let row = node("query", "SELECT printf('%*s', ?, '') AS v", vec![json!(size)]);
        assert_eq!(row.execute(&ctx()).await.is_ok(), extra == 0);
    }
    let slow=node("query","WITH RECURSIVE seq(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM seq WHERE x<1000000) SELECT sum(x) FROM seq",vec![]).with_timeout_ms(2);
    assert!(slow.execute(&ctx()).await.err().unwrap().to_string().contains("timed out"));
}

#[cfg(feature = "action-db-sqlite")]
#[tokio::test]
async fn sqlite_reuses_the_registration_with_fresh_bindings() {
    let db = memory();
    let query = sql("query", "SELECT ? AS value", vec![json!("{{input}}")]);
    let first = SqliteNode::new("one", &db, "db", query.clone(), "out");
    let other = SqliteNode::new("two", &db.clone(), "db", query, "out");
    for v in [json!(1), json!("two"), Value::Null, json!(3.5)] {
        let mut cx = ctx();
        cx.state.insert("input".into(), v.clone());
        let (a, b) = tokio::try_join!(first.execute(&cx), other.execute(&cx)).unwrap();
        for output in [a, b] {
            assert_eq!(output.updates["out"]["rows"][0]["value"], v);
        }
    }
    assert_eq!(db.resources().stats("db").unwrap().initializations, 1);
    assert_eq!(db.pool_stats("db").unwrap().connections, 1);
    for invalid in [json!([1, 2]), json!({"x":1})] {
        let mut cx = ctx();
        cx.state.insert("input".into(), invalid);
        assert!(first.execute(&cx).await.is_err());
    }
}

#[cfg(all(feature = "action-db-sqlite", feature = "cancellation"))]
#[tokio::test]
async fn cancelled_writes_do_not_start() {
    let token = tokio_util::sync::CancellationToken::new();
    token.cancel();
    let mut context = ctx();
    context.config = context.config.with_cancellation_token(token);
    let n = SqliteNode::new(
        "test",
        &memory(),
        "db",
        sql("execute", "CREATE TABLE t(x)", vec![]),
        "out",
    );
    assert!(matches!(n.execute(&context).await, Err(data_graph::GraphError::Cancelled)));
    run(n).await;
}

#[cfg(all(feature = "action-db-sqlite", feature = "yaml"))]
#[tokio::test]
async fn workflow_alias_and_legacy_share_connection() {
    use data_graph::definition::{WorkflowDefinition, WorkflowRegistry};
    let w=WorkflowDefinition::from_yaml_str(r#"
version: 1
name: db
nodes:
  setup:
    action:
      type: sqlite
      connection: {credentialRef: db}
      sql: {operation: execute, query: "create table t as select ? as id", params: ["{{user.id}}"]}
  read:
    output_key: result
    action:
      type: database
      connection: {databaseType: sqlite, credentialRef: db}
      sql: {query: "select id from t"}
  summary:
    action: {type: transform, transformType: template, template: "rows={{result.rowCount}}"}
  route:
    action:
      type: switch
      evaluationMode: first_match
      conditions:
        - {id: a, name: found, outputPort: found, expression: {field: summary, operator: eq, value: "rows=1"}}
      defaultBranch: missing
edges:
  - [START, setup, read, summary, route, END]
"#).unwrap();
    let w = WorkflowDefinition::from_json_str(&serde_json::to_string(&w).unwrap()).unwrap();
    assert!(w.build(&WorkflowRegistry::new()).await.is_err());
    let graph = w.build(&WorkflowRegistry::new().with_databases(memory())).await.unwrap();
    let state = graph.invoke(ctx().state, ExecutionConfig::new("test")).await.unwrap();
    assert_eq!(state["result"]["rows"][0]["id"], 7);
    assert_eq!(state["route"], "found");
}

#[cfg(any(feature = "action-db-postgres", feature = "action-db-mysql"))]
macro_rules! sql_service {
    ($test:ident,$ty:ident,$node:ident,$env:literal,$params:literal)=>{
        #[tokio::test]
        #[ignore = "requires a dedicated database"]
        async fn $test() {
            let registry = DatabaseRegistry::new().register(
                "db",
                DatabaseType::$ty,
                std::env::var($env).unwrap(),
            );
            let table = format!("ddk_{}", uuid::Uuid::new_v4().simple());
            let node =
                |op, q: String, p| $node::new("test", &registry, "db", sql(op, &q, p), "out");
            run(node(
                "execute",
                format!("CREATE TABLE {table} (id INT PRIMARY KEY, name TEXT, optional INT)"),
                vec![],
            ))
            .await;
            let ins = run(node(
                "execute",
                format!("INSERT INTO {table} VALUES ({})", $params),
                vec![json!("{{user.id}}"), json!("{{user.name}}"), Value::Null],
            ))
            .await;
            assert_eq!(ins["affectedRows"], 1);
            let result = run(node(
                "query",
                format!("SELECT id,name,optional AS absent FROM {table}"),
                vec![],
            ))
            .await;
            run(node("execute", format!("DROP TABLE {table}"), vec![])).await;
            assert_eq!(
                result["rows"][0],
                json!({"id":7,"name":ctx().state["user"]["name"],"absent":null})
            );
        }
    }
}
#[cfg(feature = "action-db-postgres")]
sql_service!(postgres, Postgresql, PostgresNode, "DDK_POSTGRES_URL", "$1,$2,$3");
#[cfg(feature = "action-db-mysql")]
sql_service!(mysql, Mysql, MysqlNode, "DDK_MYSQL_URL", "?,?,?");

#[cfg(feature = "action-db-mongodb")]
#[tokio::test]
#[ignore = "requires a dedicated MongoDB database"]
async fn mongodb() {
    let registry = DatabaseRegistry::new().register(
        "db",
        DatabaseType::Mongodb,
        std::env::var("DDK_MONGODB_URL").unwrap(),
    );
    let id = uuid::Uuid::new_v4().to_string();
    let node = |op: &str| {
        MongoDbNode::new(
            "test",
            &registry,
            "db",
            MongoConfig {
                projection: (op == "find").then(|| Box::new(json!({"_id":0,"id":1}))),
                delta_only: false,
                operation: op.into(),
                collection: "ddk_test".into(),
                filter: Some(json!({"_id":id})),
                document: Some(json!({"_id":id,"name":"{{user.name}}"})),
                update: Some(json!({"$set":{"id":"{{user.id}}"}})),
            },
            "out",
        )
    };
    assert_eq!(run(node("insertOne")).await["insertId"], id);
    assert_eq!(run(node("count")).await["value"], 1);
    assert_eq!(run(node("findOne")).await["rows"][0]["name"], ctx().state["user"]["name"]);
    assert_eq!(run(node("updateOne")).await["affectedRows"], 1);
    assert_eq!(run(node("find")).await["rows"][0], json!({"id":7}));
    assert_eq!(run(node("deleteOne")).await["affectedRows"], 1);
}

#[cfg(feature = "action-db-redis")]
#[tokio::test]
#[ignore = "requires a dedicated Redis instance"]
async fn redis() {
    let registry = DatabaseRegistry::new().register(
        "db",
        DatabaseType::Redis,
        std::env::var("DDK_REDIS_URL").unwrap(),
    );
    let key = uuid::Uuid::new_v4().to_string();
    let node = |cmd: &str| {
        RedisNode::new(
            "test",
            &registry,
            "db",
            RedisConfig {
                command: cmd.into(),
                key: key.clone(),
                field: Some("test".into()),
                value: Some(json!("{{user.id}}")),
                ttl: matches!(cmd, "SET" | "EXPIRE").then_some(30),
            },
            "out",
        )
    };
    for (cmd, expected) in [
        ("GET", Value::Null),
        ("SET", json!(true)),
        ("EXISTS", json!(true)),
        ("GET", json!("7")),
        ("INCR", json!(8)),
        ("EXPIRE", json!(true)),
        ("DEL", json!(1)),
        ("HSET", json!(1)),
        ("HGET", json!("7")),
        ("HGETALL", json!({"test":"7"})),
        ("HDEL", json!(1)),
        ("HGETALL", json!({})),
    ] {
        assert_eq!(run(node(cmd)).await["value"], expected, "{cmd}");
    }
}

#[cfg(all(feature = "yaml", feature = "action-db-sqlite"))]
#[tokio::test]
async fn inline_connections_require_an_exact_host_grant() {
    use data_graph::definition::{WorkflowDefinition, WorkflowRegistry};
    let workflow = |url: &str| {
        WorkflowDefinition::from_json_str(
            &json!({
                "version":1,"name":"db",
                "nodes":{"n":{"action":{"type":"sqlite","connection":{"connectionString":url},
                    "sql":{"query":"SELECT 1 AS x"}}}},
                "edges":[["START","n","END"]]
            })
            .to_string(),
        )
        .unwrap()
    };
    let db = memory();
    let w = workflow("sqlite::memory:");
    assert!(w.build(&WorkflowRegistry::new().with_databases(db.clone())).await.is_err());
    let db = db.allow_registered_urls();
    let registry = WorkflowRegistry::new().with_databases(db.clone());
    assert!(workflow("sqlite://unregistered.db").build(&registry).await.is_err());
    let graph = w.build(&registry).await.unwrap();
    let replaced = db.register("db", DatabaseType::Sqlite, "sqlite://replacement");
    assert!(w.build(&WorkflowRegistry::new().with_databases(replaced)).await.is_err());
    assert_eq!(
        graph.invoke(State::new(), ExecutionConfig::new("test")).await.unwrap()["n"]["rows"][0]["x"],
        1
    );
}

#[test]
fn connection_debug_hides_secrets() {
    let connection = DatabaseConnection {
        database_type: DatabaseType::Mysql,
        connection_string: Some("mysql://user:secret@localhost/test".into()),
        credential_ref: None,
    };
    assert!(!format!("{connection:?}").contains("secret"));
}

#[cfg(feature = "action-db-mongodb")]
#[tokio::test]
#[ignore = "requires MongoDB replica set"]
async fn service_mongo_change_stream() {
    use futures::TryStreamExt;
    let registry = DatabaseRegistry::new().register(
        "db",
        DatabaseType::Mongodb,
        std::env::var("DDK_MONGODB_URL").unwrap(),
    );
    let id = uuid::Uuid::new_v4().to_string();
    let request = MongoWatchConfig {
        delta_only: false,
        collection: "ddk_test".into(),
        filter: Some(json!({"documentKey._id":id})),
        resume_after: None,
    };
    let mut stream = registry.watch_mongodb("db", &request, &ctx().state).await.unwrap();
    let write = |op: &str| {
        MongoDbNode::new(
            "write",
            &registry,
            "db",
            MongoConfig {
                projection: None,
                delta_only: false,
                operation: op.into(),
                collection: "ddk_test".into(),
                filter: Some(json!({"_id":id})),
                document: Some(json!({"_id":id,"title":"before"})),
                update: Some(json!({"$set":{"title":"after"}})),
            },
            "out",
        )
    };
    run(write("insertOne")).await;
    let event = tokio::time::timeout(std::time::Duration::from_secs(8), stream.try_next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(event["operationType"], "insert");
    assert_eq!(event["fullDocument"]["title"], "before");
    run(write("updateOne")).await;
    let updated = tokio::time::timeout(std::time::Duration::from_secs(8), stream.try_next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(updated["fullDocument"]["title"], "after");
    drop(stream);
    run(write("deleteOne")).await;
    let watch = MongoWatchNode::new(
        "watch",
        &registry,
        "db",
        MongoWatchConfig {
            delta_only: true,
            resume_after: Some(json!("{{last.resumeToken}}")),
            ..request
        },
        "out",
    )
    .with_timeout_ms(8000);
    let mut context = ctx();
    context.state.insert("last".into(), event);
    let replay = watch.execute(&context).await.unwrap().updates["out"].clone();
    assert_eq!(replay["resumeToken"], updated["resumeToken"]);
    assert!(replay["fullDocument"].is_null());
    assert_eq!(replay["updateDescription"]["updatedFields"]["title"], "after");
    context.state.insert("last".into(), replay);
    let deleted = watch.execute(&context).await.unwrap().updates["out"].clone();
    assert_eq!(deleted["operationType"], "delete");
    assert_eq!(deleted["documentKey"]["_id"], id);
}

#[cfg(feature = "action-db-firebase")]
#[tokio::test]
#[ignore = "requires a dedicated Firebase RTDB emulator"]
async fn service_firebase() {
    let db = DatabaseRegistry::new()
        .register_firebase("db", &std::env::var("DDK_FIREBASE_URL").unwrap(), None)
        .unwrap();
    let path = format!("ddk/{}", uuid::Uuid::new_v4());
    let node = |op: &str, value| {
        FirebaseNode::new(
            "rtdb",
            &db,
            "db",
            FirebaseConfig { operation: op.into(), path: path.clone(), value },
            "out",
        )
    };
    run(node("set", Some(json!({"name":"{{user.name}}"})))).await;
    run(node("update", Some(json!({"id":"{{user.id}}"})))).await;
    let pushed = run(node("push", Some(json!("item")))).await;
    let result = run(node("get", None)).await;
    assert_eq!(result["value"]["id"], 7);
    assert_eq!(result["value"]["name"], ctx().state["user"]["name"]);
    assert_eq!(result["value"][pushed["insertId"].as_str().unwrap()], "item");
    run(node("delete", None)).await;
    assert_eq!(run(node("get", None)).await, json!({"value":null}));
}

#[cfg(feature = "action-db-firestore")]
#[tokio::test]
#[ignore = "requires a dedicated Firestore emulator"]
async fn service_firestore() {
    let db = DatabaseRegistry::new()
        .register_firestore("db", &std::env::var("DDK_FIRESTORE_URL").unwrap(), None)
        .unwrap();
    let collection = format!("ddk_{}", uuid::Uuid::new_v4().simple());
    let node = |op: &str, document| {
        FirestoreNode::new(
            "fs",
            &db,
            "db",
            FirestoreConfig {
                operation: op.into(),
                path: if op == "list" { collection.clone() } else { format!("{collection}/test") },
                document,
                page_token: None,
            },
            "out",
        )
    };
    let data = json!({"name":"{{user.name}}","nested":{"a":[null,true,1.5,42]}});
    run(node("create", Some(data.clone()))).await;
    assert!(node("create", Some(data.clone())).execute(&ctx()).await.is_err());
    run(node("update", Some(json!({"id":"{{user.id}}"})))).await;
    let doc = run(node("get", None)).await;
    assert_eq!(doc["value"]["id"], 7);
    assert_eq!(doc["value"]["nested"], data["nested"]);
    assert_eq!(run(node("list", None)).await["rows"][0], doc);
    run(node("set", Some(json!({"b":2})))).await;
    assert_eq!(run(node("get", None)).await["value"], json!({"b":2}));
    run(node("delete", None)).await;
    assert_eq!(run(node("get", None)).await, json!({"value":null}));
}

#[cfg(feature = "action-db-supabase")]
#[tokio::test]
#[ignore = "requires PostgREST with items(id text primary key, title text)"]
async fn service_supabase() {
    let db = DatabaseRegistry::new()
        .register_supabase("db", &std::env::var("DDK_SUPABASE_URL").unwrap(), "local-only", None)
        .unwrap();
    let id = uuid::Uuid::new_v4().to_string();
    let node = |op: &str, filter, data| {
        SupabaseNode::new(
            "api",
            &db,
            "db",
            SupabaseConfig {
                order_by: None,
                page_size: None,
                offset: None,
                operation: op.into(),
                table: "items".into(),
                filter,
                data,
            },
            "out",
        )
    };
    let filter = Some(json!({"id":id}));
    run(node("insert", None, Some(json!({"id":id,"title":"a"})))).await;
    run(node("upsert", None, Some(json!({"id":id,"title":"b"})))).await;
    assert_eq!(run(node("select", filter.clone(), None)).await["rows"][0]["title"], "b");
    run(node("update", filter.clone(), Some(json!({"title":"{{user.name}}"})))).await;
    assert_eq!(
        run(node("delete", filter, None)).await["rows"][0]["title"],
        ctx().state["user"]["name"]
    );
}

#[cfg(feature = "action-db-scylla")]
async fn scylla_session() -> scylla::client::session::Session {
    use scylla::policies::address_translator::{AddressTranslator, UntranslatedPeer};
    use std::net::SocketAddr;
    // The single-node container advertises its internal address to the driver.
    struct TestEndpoint(SocketAddr);
    #[async_trait::async_trait]
    impl AddressTranslator for TestEndpoint {
        async fn translate_address(
            &self,
            _: &UntranslatedPeer,
        ) -> Result<SocketAddr, scylla::errors::TranslationError> {
            Ok(self.0)
        }
    }
    let addr: SocketAddr = std::env::var("DDK_SCYLLA_ADDR").unwrap().parse().unwrap();
    scylla::client::session_builder::SessionBuilder::new()
        .known_node(addr.to_string())
        .address_translator(std::sync::Arc::new(TestEndpoint(addr)))
        .disallow_shard_aware_port(true)
        .build()
        .await
        .unwrap()
}

#[cfg(feature = "action-db-scylla")]
#[tokio::test]
#[ignore = "requires a Scylla server and ddk keyspace"]
async fn service_scylla() {
    let session = scylla_session().await;
    let table = format!("ddk.t{}", uuid::Uuid::new_v4().simple());
    session
        .query_unpaged(
            format!("CREATE TABLE {table} (id int PRIMARY KEY,title text, flag boolean)"),
            (),
        )
        .await
        .unwrap();
    let db = DatabaseRegistry::new().register_scylla("db", std::sync::Arc::new(session));
    let node = |op, q: String, p| ScyllaNode::new("cql", &db, "db", sql(op, &q, p), "out");
    run(node(
        "execute",
        format!("INSERT INTO {table} (id,title,flag) VALUES (?,?,?)"),
        vec![json!("{{user.id}}"), json!("{{user.name}}"), json!(true)],
    ))
    .await;
    let read = || node("query", format!("SELECT * FROM {table} WHERE id=?"), vec![json!(7)]);
    assert_eq!(
        run(read()).await["rows"][0],
        json!({"id":7,"title":ctx().state["user"]["name"],"flag":true})
    );
    run(node(
        "execute",
        format!("UPDATE {table} SET title=? WHERE id=?"),
        vec![Value::Null, json!(7)],
    ))
    .await;
    assert_eq!(run(read()).await["rows"][0]["title"], Value::Null);
    run(node("execute", format!("DELETE FROM {table} WHERE id=?"), vec![json!(7)])).await;
    assert_eq!(run(read()).await["rowCount"], 0);
    run(node("execute", format!("DROP TABLE {table}"), vec![])).await;
}

#[cfg(feature = "yaml")]
#[test]
fn service_workflow_roundtrip() {
    use data_graph::definition::WorkflowDefinition;
    let parsed =
        WorkflowDefinition::from_yaml_str(include_str!("../examples/database_services.yaml"))
            .unwrap();
    let json = serde_json::to_string(&parsed).unwrap();
    assert_eq!(WorkflowDefinition::from_json_str(&json).unwrap(), parsed);
}

#[cfg(feature = "action-db-supabase")]
#[test]
fn service_rejects_unfiltered_writes_and_invalid_origins() {
    assert!(
        DatabaseRegistry::new()
            .register_supabase("db", "http://example.org", "fake", None)
            .is_err()
    );
    let db = DatabaseRegistry::new()
        .register_supabase("db", "https://example.org/rest/v1", "fake", None)
        .unwrap();
    for operation in ["delete", "update"] {
        let c = SupabaseConfig {
            order_by: None,
            page_size: None,
            offset: None,
            operation: operation.into(),
            table: "items".into(),
            filter: Some(json!({})),
            data: Some(json!({"x":1})),
        };
        assert!(SupabaseNode::new("write", &db, "db", c, "out").validate().is_err());
    }
}

#[cfg(feature = "action-db-firestore")]
#[test]
fn service_rejects_path_traversal_and_wrong_driver() {
    let registry = DatabaseRegistry::new()
        .register_firestore("db", "https://example.org/documents", None)
        .unwrap();
    for path in ["a/../b/c", "{{path}}/id", "collection"] {
        let config = FirestoreConfig {
            operation: "get".into(),
            path: path.into(),
            document: None,
            page_token: None,
        };
        assert!(FirestoreNode::new("read", &registry, "db", config, "out").validate().is_err());
    }
    let cfg = FirebaseConfig { operation: "get".into(), path: "a".into(), value: None };
    assert!(FirebaseNode::new("other", &registry, "db", cfg, "out").validate().is_err());
}

#[cfg(any(
    feature = "action-db-mongodb",
    feature = "action-db-firebase",
    feature = "action-db-firestore",
    feature = "action-db-scylla",
    feature = "action-db-supabase"
))]
async fn read_change(stream: &mut DatabaseStream) -> Value {
    use futures::TryStreamExt;
    tokio::time::timeout(std::time::Duration::from_secs(14), stream.try_next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
}

#[cfg(feature = "action-db-firestore")]
#[tokio::test]
#[ignore = "requires the Firestore emulator"]
async fn realtime_firestore() {
    let db = DatabaseRegistry::new()
        .register_firestore("db", &std::env::var("DDK_FIRESTORE_URL").unwrap(), None)
        .unwrap();
    let collection = format!("events_{}", uuid::Uuid::new_v4().simple());
    let path = format!("{collection}/one");
    let write = |op: &str, document| {
        FirestoreNode::new(
            "write",
            &db,
            "db",
            FirestoreConfig {
                operation: op.into(),
                path: path.clone(),
                document,
                page_token: None,
            },
            "out",
        )
    };
    run(write("set", Some(json!({"n":1})))).await;
    let config = FirestoreWatchConfig {
        filter: None,
        path: collection.clone(),
        include_initial: true,
        resume_after: None,
    };
    let mut stream = db.watch_firestore("db", &config, &ctx().state).await.unwrap();
    let snapshot = read_change(&mut stream).await;
    assert_eq!(snapshot["changes"][0]["value"]["n"], 1);
    assert!(snapshot["resumeToken"].as_str().is_some_and(|s| !s.is_empty()));
    run(write("update", Some(json!({"n":2})))).await;
    let update = read_change(&mut stream).await;
    assert_eq!(update["changes"][0]["value"]["n"], 2);
    drop(stream);
    let resume = FirestoreWatchConfig {
        resume_after: Some(snapshot["resumeToken"].clone()),
        include_initial: false,
        ..config
    };
    let mut resumed = db.watch_firestore("db", &resume, &ctx().state).await.unwrap();
    assert_eq!(read_change(&mut resumed).await["changes"][0]["value"]["n"], 2);
    drop(resumed);
    let listen = FirestoreWatchNode::new(
        "watch",
        &db,
        "db",
        FirestoreWatchConfig {
            filter: None,
            path: path.clone(),
            include_initial: false,
            resume_after: None,
        },
        "out",
    )
    .with_timeout_ms(8000);
    let waiter = tokio::spawn(async move { run(listen).await });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    run(write("delete", None)).await;
    let result = waiter.await.unwrap();
    assert_eq!(result["changes"][0]["operationType"], "delete");
}

#[cfg(feature = "action-db-scylla")]
#[tokio::test]
#[ignore = "requires Scylla with CDC support"]
async fn realtime_scylla() {
    let session = std::sync::Arc::new(scylla_session().await);
    let table = format!("stream_{}", uuid::Uuid::new_v4().simple());
    session.query_unpaged(format!("CREATE TABLE ddk.{table} (id int PRIMARY KEY, title text) WITH cdc = {{'enabled':'true'}}"),()).await.unwrap();
    let db = DatabaseRegistry::new().register_scylla("db", session.clone());
    let c = ScyllaWatchConfig {
        filter: None,
        keyspace: "ddk".into(),
        table: table.clone(),
        start_time_ms: None,
    };
    let mut stream = db.watch_scylla("db", &c, &ctx().state).await.unwrap();
    session
        .query_unpaged(format!("INSERT INTO ddk.{table} (id,title) VALUES (7,'first')"), ())
        .await
        .unwrap();
    session
        .query_unpaged(format!("UPDATE ddk.{table} SET title='second' WHERE id=7"), ())
        .await
        .unwrap();
    session.query_unpaged(format!("DELETE FROM ddk.{table} WHERE id=7"), ()).await.unwrap();
    let first = read_change(&mut stream).await;
    assert_eq!(first["values"]["title"], "first");
    assert_eq!(first["operationType"], "RowInsert");
    assert_eq!(read_change(&mut stream).await["values"]["title"], "second");
    let last = read_change(&mut stream).await;
    assert!(matches!(last["operationType"].as_str(), Some("PartitionDelete" | "RowDelete")));
    drop(stream);
    let replay = ScyllaWatchNode::new(
        "watch",
        &db,
        "db",
        ScyllaWatchConfig {
            start_time_ms: Some(json!(first["timeMs"].as_u64().unwrap() - 1)),
            ..c
        },
        "out",
    );
    assert_eq!(run(replay).await["timeUuid"], first["timeUuid"]);
    session.query_unpaged(format!("DROP TABLE ddk.{table}"), ()).await.unwrap();
}

#[cfg(all(feature = "action-db-supabase", feature = "action-db-postgres"))]
#[tokio::test]
#[ignore = "requires a standalone Supabase Realtime server and its database"]
async fn realtime_supabase() {
    let pg = sqlx::PgPool::connect(&std::env::var("DDK_REALTIME_PG_URL").unwrap()).await.unwrap();
    let db = DatabaseRegistry::new()
        .register_supabase_realtime(
            "db",
            &std::env::var("DDK_REALTIME_URL").unwrap(),
            &std::env::var("DDK_REALTIME_KEY").unwrap(),
            None,
        )
        .unwrap();
    let config =
        SupabaseWatchConfig { schema: None, table: "items".into(), event: None, filter: None };
    let mut stream = db.watch_supabase("db", &config, &ctx().state).await.unwrap();
    let update_config = SupabaseWatchConfig { event: Some("UPDATE".into()), ..config.clone() };
    let mut updates = db.watch_supabase("db", &update_config, &ctx().state).await.unwrap();
    assert_eq!(
        db.supabase_stats("db").unwrap(),
        RealtimeStats { connections_opened: 1, active_connections: 1, subscriptions: 2 }
    );
    let id = uuid::Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO items(id,title) VALUES($1,'first')")
        .bind(&id)
        .execute(&pg)
        .await
        .unwrap();
    let insert = read_change(&mut stream).await;
    assert_eq!(insert["type"], "INSERT");
    assert_eq!(insert["record"]["id"], id);
    sqlx::query("UPDATE items SET title='second' WHERE id=$1")
        .bind(&id)
        .execute(&pg)
        .await
        .unwrap();
    assert_eq!(read_change(&mut stream).await["record"]["title"], "second");
    let event = read_change(&mut updates).await;
    assert_eq!(event["type"], "UPDATE");
    assert_eq!(event["record"]["id"], id);
    drop(updates);
    sqlx::query("DELETE FROM items WHERE id=$1").bind(&id).execute(&pg).await.unwrap();
    assert_eq!(read_change(&mut stream).await["type"], "DELETE");
}

#[cfg(feature = "yaml")]
#[test]
fn realtime_config_roundtrip() {
    use data_graph::definition::WorkflowDefinition;
    let yaml = include_str!("../examples/database_realtime.yaml");
    let graph = WorkflowDefinition::from_yaml_str(yaml).unwrap();
    let data = serde_json::to_string(&graph).unwrap();
    assert_eq!(WorkflowDefinition::from_json_str(&data).unwrap(), graph);
    assert!(data.contains("tenantId"));
    let bad = yaml.replace("event: UPDATE", "resumeAfter: not_supported");
    assert!(WorkflowDefinition::from_yaml_str(&bad).is_err());
    assert!(data.contains("firebase_watch"));
    let bad = yaml.replace("path: presence", "path: presence\n      resumeAfter: invalid");
    assert!(WorkflowDefinition::from_yaml_str(&bad).is_err());
}

#[cfg(all(feature = "action-db-supabase", feature = "action-db-firestore"))]
#[tokio::test]
async fn realtime_rejects_invalid_grants_and_cursors() {
    let db = DatabaseRegistry::new()
        .register_supabase("api", "https://example.org/rest/v1", "fake", None)
        .unwrap()
        .register_firestore(
            "docs",
            "https://example.org/v1/projects/demo/databases/(default)/documents",
            None,
        )
        .unwrap();
    let mut config = SupabaseWatchConfig {
        schema: None,
        table: "items".into(),
        event: Some("DROP".into()),
        filter: None,
    };
    assert!(SupabaseWatchNode::new("n", &db, "api", config.clone(), "out").validate().is_err());
    config.event = None;
    assert!(SupabaseWatchNode::new("n", &db, "docs", config, "out").validate().is_err());
    let fs = FirestoreWatchConfig {
        filter: None,
        path: "users".into(),
        include_initial: false,
        resume_after: Some(json!("!!bad")),
    };
    assert!(db.watch_firestore("docs", &fs, &ctx().state).await.is_err());
}

#[cfg(feature = "action-db-supabase")]
#[tokio::test]
#[ignore = "requires dedicated PostgREST items table"]
async fn service_supabase_pages() {
    let db = DatabaseRegistry::new()
        .register_supabase("db", &std::env::var("DDK_SUPABASE_URL").unwrap(), "local-only", None)
        .unwrap();
    let title = uuid::Uuid::new_v4().to_string();
    let rows: Vec<_> =
        (0..251).map(|i| json!({"id":format!("{title}-{i:03}"),"title":title})).collect();
    let node = |op: &str, data, offset| {
        SupabaseNode::new(
            "api",
            &db,
            "db",
            SupabaseConfig {
                operation: op.into(),
                table: "items".into(),
                filter: (op != "insert").then(|| json!({"title":title})),
                data,
                order_by: (op == "select").then(|| "id".into()),
                page_size: (op == "select").then_some(150),
                offset,
            },
            "out",
        )
    };
    for chunk in rows.chunks(50) {
        run(node("insert", Some(json!(chunk)), None)).await;
    }
    let mut result = Vec::new();
    let mut offset = None;
    loop {
        let page = run(node("select", None, offset)).await;
        assert_eq!(page["totalCount"], 251);
        result.extend_from_slice(page["rows"].as_array().unwrap());
        if page["complete"] == true {
            break;
        }
        assert_eq!(page["nextOffset"], result.len());
        offset = Some(page["nextOffset"].clone());
    }
    run(node("delete", None, None)).await;
    assert_eq!(result, rows);
}

#[cfg(all(feature = "action-db-supabase", feature = "action-db-postgres"))]
#[tokio::test]
#[ignore = "requires a standalone Supabase Realtime server and its database"]
async fn realtime_supabase_filter_lifetimes() {
    let pg = sqlx::PgPool::connect(&std::env::var("DDK_REALTIME_PG_URL").unwrap()).await.unwrap();
    let db = DatabaseRegistry::new()
        .register_supabase_realtime(
            "db",
            &std::env::var("DDK_REALTIME_URL").unwrap(),
            &std::env::var("DDK_REALTIME_KEY").unwrap(),
            None,
        )
        .unwrap();
    let config = SupabaseWatchConfig {
        table: "items".into(),
        schema: None,
        event: Some("UPDATE".into()),
        filter: Some("id=eq.{{item}}".into()),
    };
    let a = uuid::Uuid::new_v4().to_string();
    let b = uuid::Uuid::new_v4().to_string();
    let state_a = State::from([("item".into(), json!(a))]);
    let state_b = State::from([("item".into(), json!(b))]);
    sqlx::query("INSERT INTO items(id,title) VALUES($1,'initial'),($2,'initial')")
        .bind(&a)
        .bind(&b)
        .execute(&pg)
        .await
        .unwrap();
    let (mut first, mut second, mut duplicate) = tokio::try_join!(
        db.watch_supabase("db", &config, &state_a),
        db.watch_supabase("db", &config, &state_b),
        db.watch_supabase("db", &config, &state_a),
    )
    .unwrap();
    assert_eq!(
        db.supabase_stats("db").unwrap(),
        RealtimeStats { connections_opened: 1, active_connections: 1, subscriptions: 3 }
    );
    for (id, title) in [(&a, "a1"), (&b, "b1")] {
        sqlx::query("UPDATE items SET title=$1 WHERE id=$2")
            .bind(title)
            .bind(id)
            .execute(&pg)
            .await
            .unwrap();
    }
    assert_eq!(read_change(&mut first).await["record"]["title"], "a1");
    assert_eq!(read_change(&mut duplicate).await["record"]["title"], "a1");
    assert_eq!(read_change(&mut second).await["record"]["title"], "b1");
    drop(first);
    sqlx::query("UPDATE items SET title='a2' WHERE id=$1").bind(&a).execute(&pg).await.unwrap();
    assert_eq!(read_change(&mut duplicate).await["record"]["title"], "a2");
    drop(duplicate);
    sqlx::query("UPDATE items SET title='b2' WHERE id=$1").bind(&b).execute(&pg).await.unwrap();
    assert_eq!(read_change(&mut second).await["record"]["title"], "b2");
    drop(second);
    sqlx::query("DELETE FROM items WHERE id IN ($1,$2)")
        .bind(&a)
        .bind(&b)
        .execute(&pg)
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while db.supabase_stats("db").unwrap().active_connections != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(db.supabase_stats("db").unwrap().connections_opened, 1);
}

#[cfg(any(
    feature = "action-db-mongodb",
    feature = "action-db-firebase",
    feature = "action-db-firestore",
    feature = "action-db-scylla"
))]
fn tenant(id: i64) -> State {
    State::from([("tenant".into(), json!(id))])
}

#[cfg(feature = "action-db-mongodb")]
#[tokio::test]
#[ignore = "requires MongoDB replica set"]
async fn realtime_mongo_filter_lifetimes() {
    let db = DatabaseRegistry::new().register(
        "db",
        DatabaseType::Mongodb,
        std::env::var("DDK_MONGODB_URL").unwrap(),
    );
    let collection = format!("watch_{}", uuid::Uuid::new_v4().simple());
    let watch = MongoWatchConfig {
        collection: collection.clone(),
        filter: Some(json!({"fullDocument.owner":"{{tenant}}"})),
        resume_after: None,
        delta_only: false,
    };
    let a = tenant(1);
    let b = tenant(2);
    let (mut first, mut second, mut duplicate) = tokio::try_join!(
        db.watch_mongodb("db", &watch, &a),
        db.watch_mongodb("db", &watch, &b),
        db.watch_mongodb("db", &watch, &a)
    )
    .unwrap();
    assert_eq!(db.resources().stats("db").unwrap().initializations, 1);
    let insert = |owner, n| {
        MongoDbNode::new(
            "write",
            &db,
            "db",
            MongoConfig {
                operation: "insertOne".into(),
                collection: collection.clone(),
                document: Some(json!({"owner":owner,"n":n})),
                update: None,
                filter: None,
                projection: None,
                delta_only: false,
            },
            "out",
        )
    };
    run(insert(1, 11)).await;
    run(insert(2, 21)).await;
    let first_event = read_change(&mut first).await;
    assert_eq!(first_event["fullDocument"]["n"], 11);
    assert_eq!(read_change(&mut duplicate).await["resumeToken"], first_event["resumeToken"]);
    assert_eq!(read_change(&mut second).await["fullDocument"]["n"], 21);
    drop(first);
    run(insert(1, 12)).await;
    assert_eq!(read_change(&mut duplicate).await["fullDocument"]["n"], 12);
    drop(duplicate);
    run(insert(2, 22)).await;
    assert_eq!(read_change(&mut second).await["fullDocument"]["n"], 22);
    drop(second);
    db.resources()
        .get::<mongodb::Database>("db")
        .unwrap()
        .collection::<mongodb::bson::Document>(&collection)
        .drop()
        .await
        .unwrap();
}

#[cfg(feature = "action-db-firestore")]
#[tokio::test]
#[ignore = "requires Firestore emulator"]
async fn realtime_firestore_filter_lifetimes() {
    let db = DatabaseRegistry::new()
        .register_firestore("db", &std::env::var("DDK_FIRESTORE_URL").unwrap(), None)
        .unwrap();
    let collection = format!("watch_{}", uuid::Uuid::new_v4().simple());
    let write = |id: &str, owner: i64, n: i64, active: bool| {
        FirestoreNode::new(
            "write",
            &db,
            "db",
            FirestoreConfig {
                operation: "set".into(),
                path: format!("{collection}/{id}"),
                document: Some(json!({"owner":owner,"n":n,"active":active})),
                page_token: None,
            },
            "out",
        )
    };
    run(write("a", 1, 11, true)).await;
    run(write("b", 2, 21, true)).await;
    run(write("hidden", 1, 0, false)).await;
    let watch = FirestoreWatchConfig {
        path: collection.clone(),
        filter: Some(json!({"owner":"{{tenant}}","active":true})),
        include_initial: true,
        resume_after: None,
    };
    let a = tenant(1);
    let b = tenant(2);
    let (mut first, mut second, mut duplicate) = tokio::try_join!(
        db.watch_firestore("db", &watch, &a),
        db.watch_firestore("db", &watch, &b),
        db.watch_firestore("db", &watch, &a)
    )
    .unwrap();
    for (stream, n) in [(&mut first, 11), (&mut second, 21), (&mut duplicate, 11)] {
        let batch = read_change(stream).await;
        assert_eq!(batch["changes"].as_array().unwrap().len(), 1);
        assert_eq!(batch["changes"][0]["value"]["n"], n);
    }
    drop(first);
    run(write("a", 1, 12, true)).await;
    assert_eq!(read_change(&mut duplicate).await["changes"][0]["value"]["n"], 12);
    run(write("a", 2, 22, true)).await;
    let removed = read_change(&mut duplicate).await;
    assert_eq!(removed["changes"][0]["operationType"], "remove");
    assert!(removed["changes"][0]["value"].is_null());
    drop(duplicate);
    assert_eq!(read_change(&mut second).await["changes"][0]["value"]["n"], 22);
    run(write("b", 2, 23, true)).await;
    assert_eq!(read_change(&mut second).await["changes"][0]["value"]["n"], 23);
    drop(second);
    for id in ["a", "b", "hidden"] {
        run(FirestoreNode::new(
            "cleanup",
            &db,
            "db",
            FirestoreConfig {
                operation: "delete".into(),
                path: format!("{collection}/{id}"),
                document: None,
                page_token: None,
            },
            "out",
        ))
        .await;
    }
}

#[cfg(feature = "action-db-scylla")]
#[tokio::test]
#[ignore = "requires Scylla with CDC support"]
async fn realtime_scylla_filter_lifetimes() {
    let session = std::sync::Arc::new(scylla_session().await);
    let table = format!("watch_{}", uuid::Uuid::new_v4().simple());
    session.query_unpaged(format!("CREATE TABLE ddk.{table} (id int PRIMARY KEY, n int) WITH cdc = {{'enabled':'true'}}"),()).await.unwrap();
    let db = DatabaseRegistry::new().register_scylla("db", session.clone());
    let config = ScyllaWatchConfig {
        keyspace: "ddk".into(),
        table: table.clone(),
        filter: Some(json!({"id":"{{tenant}}"})),
        start_time_ms: None,
    };
    let a = tenant(1);
    let b = tenant(2);
    let (mut first, mut second, mut duplicate) = tokio::try_join!(
        db.watch_scylla("db", &config, &a),
        db.watch_scylla("db", &config, &b),
        db.watch_scylla("db", &config, &a)
    )
    .unwrap();
    let query = format!("INSERT INTO ddk.{table} (id,n) VALUES (?,?)");
    for values in [(1, 11), (2, 21)] {
        session.query_unpaged(query.as_str(), values).await.unwrap();
    }
    let event = read_change(&mut first).await;
    assert_eq!(event["values"]["n"], 11);
    assert_eq!(read_change(&mut duplicate).await["timeUuid"], event["timeUuid"]);
    assert_eq!(read_change(&mut second).await["values"]["n"], 21);
    drop(first);
    session.query_unpaged(query.as_str(), (1, 12)).await.unwrap();
    assert_eq!(read_change(&mut duplicate).await["values"]["n"], 12);
    drop(duplicate);
    session.query_unpaged(query.as_str(), (2, 22)).await.unwrap();
    assert_eq!(read_change(&mut second).await["values"]["n"], 22);
    drop(second);
    session.query_unpaged(format!("DROP TABLE ddk.{table}"), ()).await.unwrap();
}

#[cfg(feature = "action-db-mongodb")]
#[tokio::test]
async fn mongo_watch_deadline_is_per_subscription() {
    let resources = data_graph::ResourceRegistry::new()
        .insert_lazy("db", std::future::pending::<Result<mongodb::Database, ()>>);
    let db = DatabaseRegistry::from_resources(resources.clone())
        .with_subscription_timeout(std::time::Duration::from_millis(10));
    let config = MongoWatchConfig {
        collection: "items".into(),
        filter: Some(json!({"fullDocument.owner":"{{tenant}}"})),
        resume_after: None,
        delta_only: false,
    };
    assert!(db.watch_mongodb("db", &config, &State::new()).await.is_err());
    assert_eq!(resources.stats("db").unwrap().initializations, 0);
    for attempt in 1..=2 {
        assert_eq!(
            db.watch_mongodb("db", &config, &tenant(attempt)).await.err(),
            Some("MongoDB subscription timed out")
        );
        assert_eq!(resources.stats("db").unwrap().initializations, attempt as u64);
    }
}

#[cfg(feature = "action-db-scylla")]
#[tokio::test]
async fn scylla_invalid_filter_fails_before_session_initialization() {
    let resources = data_graph::ResourceRegistry::new()
        .insert_lazy("db", std::future::pending::<Result<scylla::client::session::Session, ()>>);
    let db = DatabaseRegistry::from_resources(resources.clone())
        .with_subscription_timeout(std::time::Duration::from_millis(10));
    let mut c = ScyllaWatchConfig {
        keyspace: "ddk".into(),
        table: "items".into(),
        filter: None,
        start_time_ms: None,
    };
    for filter in [json!({}), json!({"id":"{{tenant}}"}), json!({"id":[7]}), json!({"bad.key":1})] {
        c.filter = Some(filter);
        assert!(db.watch_scylla("db", &c, &State::new()).await.is_err());
    }
    assert_eq!(resources.stats("db").unwrap().initializations, 0);
    c.filter = Some(json!({"id":"{{tenant}}"}));
    assert_eq!(
        db.watch_scylla("db", &c, &tenant(1)).await.err(),
        Some("Scylla subscription timed out")
    );
}

#[cfg(feature = "action-db-firebase")]
#[tokio::test]
#[ignore = "requires a dedicated Firebase RTDB emulator"]
async fn realtime_firebase() {
    let db = DatabaseRegistry::new()
        .register_firebase("db", &std::env::var("DDK_FIREBASE_URL").unwrap(), None)
        .unwrap();
    let path = format!("ddk/{}", uuid::Uuid::new_v4());
    let write = |op: &str, value| {
        FirebaseNode::new(
            "write",
            &db,
            "db",
            FirebaseConfig { operation: op.into(), path: path.clone(), value },
            "out",
        )
    };
    let watch = FirebaseWatchConfig { path: path.clone(), include_initial: true, filter: None };
    let node = |request| FirebaseWatchNode::new("watch", &db, "db", request, "out");
    let first = run(node(watch.clone())).await;
    assert_eq!(first, json!({"operationType":"put","initial":true,"path":"/","data":null}));
    run(write("set", Some(json!({"a":1,"b":2})))).await;
    let mut stream = db.watch_firebase("db", &watch, &ctx().state).await.unwrap();
    assert_eq!(read_change(&mut stream).await["data"], json!({"a":1,"b":2}));
    let filter = Some(json!({"$key":"a"}));
    let snapshot = run(node(FirebaseWatchConfig { filter, ..watch.clone() })).await;
    assert_eq!(snapshot["data"], json!({"a":1}));
    let changes = FirebaseWatchConfig { include_initial: false, ..watch };
    // A node timeout cancels only its own listen request.
    assert!(node(changes.clone()).with_timeout_ms(150).execute(&ctx()).await.is_err());
    let mut updates = db.watch_firebase("db", &changes, &ctx().state).await.unwrap();
    run(write("update", Some(json!({"b":3})))).await;
    let patch = read_change(&mut stream).await;
    assert_eq!(patch, json!({"operationType":"patch","initial":false,"path":"/","data":{"b":3}}));
    assert_eq!(read_change(&mut updates).await, patch);
    drop(updates);
    run(write("delete", None)).await;
    assert_eq!(
        read_change(&mut stream).await,
        json!({"operationType":"put","initial":false,"path":"/","data":null})
    );
}

#[cfg(feature = "action-db-firebase")]
#[tokio::test]
#[ignore = "requires a dedicated RTDB emulator with owner indexed under /ddk/$id"]
async fn realtime_firebase_filter_lifetimes() {
    let db = DatabaseRegistry::new()
        .register_firebase("db", &std::env::var("DDK_FIREBASE_URL").unwrap(), None)
        .unwrap();
    let path = format!("ddk/{}", uuid::Uuid::new_v4());
    let write = |child: &str, operation: &str, value| {
        FirebaseNode::new(
            "write",
            &db,
            "db",
            FirebaseConfig { operation: operation.into(), path: format!("{path}{child}"), value },
            "out",
        )
    };
    run(write("", "set", Some(json!({"a":{"owner":1,"n":11},"b":{"owner":2,"n":21}})))).await;
    let watch = FirebaseWatchConfig {
        path: path.clone(),
        filter: Some(json!({"owner":"{{tenant}}"})),
        include_initial: true,
    };
    let a = tenant(1);
    let b = tenant(2);
    let other = DatabaseRegistry::from_resources(db.resources().clone());
    let (mut first, mut second, mut duplicate) = tokio::try_join!(
        db.watch_firebase("db", &watch, &a),
        other.watch_firebase("db", &watch, &b),
        db.watch_firebase("db", &watch, &a)
    )
    .unwrap();
    assert_eq!(db.resources().stats("db").unwrap().reuses, 4);
    for stream in [&mut first, &mut duplicate] {
        assert_eq!(read_change(stream).await["data"], json!({"a":{"owner":1,"n":11}}));
    }
    assert_eq!(read_change(&mut second).await["data"], json!({"b":{"owner":2,"n":21}}));
    run(write("/a/n", "set", Some(json!(12)))).await;
    let update = read_change(&mut first).await;
    assert_eq!(update["data"], json!({"a":{"owner":1,"n":12}}));
    drop(first);
    assert_eq!(read_change(&mut duplicate).await, update);
    run(write("/a", "set", Some(json!({"owner":2,"n":22})))).await;
    assert_eq!(read_change(&mut duplicate).await["data"], json!({"a":null}));
    assert_eq!(read_change(&mut second).await["data"], json!({"a":{"owner":2,"n":22}}));
    run(write("", "update", Some(json!({"a":{"owner":1,"n":13},"b":{"owner":2,"n":23}})))).await;
    assert_eq!(read_change(&mut duplicate).await["data"], json!({"a":{"owner":1,"n":13}}));
    assert_eq!(read_change(&mut second).await["data"], json!({"a":null,"b":{"owner":2,"n":23}}));
    drop(duplicate);
    run(write("/b/n", "set", Some(json!(24)))).await;
    assert_eq!(read_change(&mut second).await["data"], json!({"b":{"owner":2,"n":24}}));
    drop(second);
    run(write("", "delete", None)).await;
}

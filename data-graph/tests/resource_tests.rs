use data_graph::{
    DataGraph, END, ExecutionConfig, NodeOutput, ResourceRegistry, START, State, StateGraph,
};
use serde_json::json;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering::SeqCst},
};

#[tokio::test]
async fn shared_across_graphs_runs_and_dynamic_children() {
    let app = ResourceRegistry::new().insert_lazy("counter", || async {
        tokio::task::yield_now().await;
        Ok::<_, ()>(AtomicUsize::new(0))
    });
    let g = DataGraph::builder("outer")
        .with_resources(app.clone().insert("private", 17usize))
        .node_fn("increment", |ctx| async move {
            let c = ctx.resources.resolve::<AtomicUsize>("counter").await?;
            c.fetch_add(1, SeqCst);
            assert_eq!(*ctx.resources.get::<usize>("private")?, 17);
            Ok(NodeOutput::new())
        })
        .edge(START, "increment")
        .edge("increment", END)
        .build()
        .unwrap();
    let g2 = StateGraph::with_channels(&["answer"])
        .add_node_fn("parent", |ctx| async move {
            let result = ctx.run_node("child", json!({})).await?;
            Ok(NodeOutput::new().with_update("answer", result))
        })
        .add_node_fn("child", |ctx| async move {
            assert!(!ctx.resources.contains::<usize>("private"));
            ctx.resources.resolve::<AtomicUsize>("counter").await?.fetch_add(1, SeqCst);
            Ok(NodeOutput::new().with_update("value", true))
        })
        .add_edge(START, "parent")
        .add_edge("parent", END)
        .compile()
        .unwrap()
        .with_resources(app.clone());
    let (a, b, c) = tokio::join!(
        g.invoke(State::new(), ExecutionConfig::new("first")),
        g.invoke(State::new(), ExecutionConfig::new("second")),
        g2.invoke(State::new(), ExecutionConfig::new("third"))
    );
    assert!(a.unwrap().is_empty());
    assert!(b.unwrap().is_empty());
    assert!(!c.unwrap().contains_key("counter"));
    let stats = app.stats("counter").unwrap();
    assert_eq!((stats.acquisitions, stats.initializations, stats.reuses), (3, 1, 2));
    assert_eq!(app.get::<AtomicUsize>("counter").unwrap().load(SeqCst), 3);
    assert!(Arc::ptr_eq(
        &app.get::<AtomicUsize>("counter").unwrap(),
        &g.graph().resources().get::<AtomicUsize>("counter").unwrap()
    ));
}

#[cfg(all(feature = "action-db-sqlite", feature = "yaml"))]
#[tokio::test]
async fn workflow_and_function_use_host_pool() {
    use data_graph::{
        action::database::DatabaseRegistry,
        definition::{WorkflowDefinition, WorkflowRegistry},
    };
    let pool = Arc::new(
        sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap(),
    );
    let resources = ResourceRegistry::new().insert_arc("main", pool.clone());
    let db = DatabaseRegistry::from_resources(resources.clone());
    let workflow = WorkflowDefinition::from_yaml_str(
        r#"
version: 1
name: shared
nodes:
  init:
    function: init
  query:
    action:
      type: sqlite
      connection: {credentialRef: main}
      sql: {query: "SELECT id FROM users"}
edges:
  - [START, init, query, END]
"#,
    )
    .unwrap();
    let registry =
        WorkflowRegistry::new().with_resources(resources.clone()).function("init", move |ctx| {
            let expected = pool.clone();
            async move {
                let actual = ctx.resources.get::<sqlx::SqlitePool>("main")?;
                assert!(Arc::ptr_eq(&actual, &expected));
                sqlx::query("CREATE TABLE users AS SELECT 42 AS id")
                    .execute(actual.as_ref())
                    .await
                    .unwrap();
                Ok(NodeOutput::new())
            }
        });
    let graph = workflow.build(&registry).await.unwrap();
    assert_eq!(resources.stats("main").unwrap().acquisitions, 0);
    let result = graph.invoke(State::new(), ExecutionConfig::default()).await.unwrap();
    assert_eq!(result["query"]["rows"][0]["id"], 42);
    assert_eq!(resources.stats("main").unwrap().acquisitions, 2);
    assert_eq!(db.pool_stats("main").unwrap().connections, 1);
}

#[cfg(feature = "action-db-sqlite")]
#[tokio::test]
async fn dsn_and_direct_resolution_share_the_same_cold_slot() {
    use data_graph::{
        action::database::{DatabaseRegistry, SqliteNode},
        actions::{DatabaseType, SqlConfig},
    };
    let db = DatabaseRegistry::new().register("main", DatabaseType::Sqlite, "sqlite::memory:");
    let graph = DataGraph::builder("shared")
        .with_resources(db.resources().clone())
        .channels(&["result"])
        .node(SqliteNode::new(
            "query",
            &db,
            "main",
            SqlConfig { operation: "query".into(), query: "SELECT 1".into(), params: vec![] },
            "result",
        ))
        .node_fn("client", |ctx| async move {
            ctx.resources.resolve::<sqlx::SqlitePool>("main").await?;
            Ok(NodeOutput::new())
        })
        .edge(START, "client")
        .edge(START, "query")
        .edge("query", END)
        .edge("client", END)
        .build()
        .unwrap();
    assert!(db.pool_stats("main").is_none());
    graph.invoke(State::new(), ExecutionConfig::default()).await.unwrap();
    let stats = db.resources().stats("main").unwrap();
    assert_eq!((stats.initializations, stats.acquisitions, stats.reuses), (1, 2, 1));
    assert_eq!(db.pool_stats("main").unwrap().connections, 1);
}

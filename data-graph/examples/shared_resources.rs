//! Run with cargo run --features action-db-sqlite --example shared_resources
use data_graph::{
    DataGraph, END, ExecutionConfig, NodeOutput, ResourceRegistry, START, State,
    action::database::{DatabaseRegistry, SqliteNode},
    actions::SqlConfig,
};
use sqlx::{SqlitePool, sqlite::SqlitePoolOptions};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Use .insert("main", pool) instead if the host has already opened it.
    let app = ResourceRegistry::new().insert_lazy("main", || async {
        SqlitePoolOptions::new().max_connections(1).connect("sqlite::memory:").await
    });
    let scope = app.clone().insert("label", String::from("inventory"));
    let db = DatabaseRegistry::from_resources(scope.clone());
    let query = SqlConfig {
        operation: "query".into(),
        query: "SELECT count(*) AS total FROM items".into(),
        params: vec![],
    };
    let graph = DataGraph::builder("inventory")
        .with_resources(scope)
        .channels(&["label", "counts"])
        .node_fn("prepare", |ctx| async move {
            let pool = ctx.resources.resolve::<SqlitePool>("main").await?;
            sqlx::query("CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY)")
                .execute(pool.as_ref())
                .await
                .map_err(|e| data_graph::GraphError::NodeExecutionFailed {
                    node: "prepare".into(),
                    message: e.to_string(),
                })?;
            let label = ctx.resources.get::<String>("label")?;
            Ok(NodeOutput::new().with_update("label", label.as_str()))
        })
        .node(SqliteNode::new("count", &db, "main", query, "counts"))
        .edge(START, "prepare")
        .edge("prepare", "count")
        .edge("count", END)
        .build()?;
    for run in ["first", "second"] {
        let state = graph.invoke(State::new(), ExecutionConfig::new(run)).await?;
        assert_eq!(state["counts"]["rows"][0]["total"], 0);
    }
    let stats = app.stats("main").unwrap();
    assert_eq!((stats.initializations, stats.acquisitions, stats.reuses), (1, 4, 3));
    println!("{stats:?} {:?}", db.pool_stats("main").unwrap());
    Ok(())
}

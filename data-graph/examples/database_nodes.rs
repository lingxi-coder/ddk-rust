//! Run the same read-only workflow with Rust nodes and a YAML definition.
use data_graph::{
    DataGraph, END, ExecutionConfig, START, State,
    action::database::{
        DatabaseRegistry, MongoDbNode, MysqlNode, PostgresNode, RedisNode, SqliteNode,
    },
    actions::{DatabaseType, MongoConfig, RedisConfig, SqlConfig},
    definition::{WorkflowDefinition, WorkflowRegistry},
};
use serde_json::json;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let db = DatabaseRegistry::new()
        .register("local", DatabaseType::Sqlite, "sqlite::memory:")
        .register("pg", DatabaseType::Postgresql, std::env::var("DDK_POSTGRES_URL")?)
        .register("my", DatabaseType::Mysql, std::env::var("DDK_MYSQL_URL")?)
        .register("docs", DatabaseType::Mongodb, std::env::var("DDK_MONGODB_URL")?)
        .register("cache", DatabaseType::Redis, std::env::var("DDK_REDIS_URL")?);
    let query = |sql: &str| SqlConfig {
        query: sql.into(),
        operation: "query".into(),
        params: vec![json!("{{user.id}}")],
    };
    let find = MongoConfig {
        projection: None,
        delta_only: false,
        collection: "users".into(),
        operation: "findOne".into(),
        filter: Some(json!({"id":"{{user.id}}"})),
        document: None,
        update: None,
    };
    let get = RedisConfig {
        command: "GET".into(),
        key: "ddk:example".into(),
        value: None,
        field: None,
        ttl: None,
    };
    let graph = DataGraph::builder("database_nodes")
        .channels(&["user", "local", "pg", "my", "docs", "cache"])
        .node(SqliteNode::new("local", &db, "local", query("SELECT ? AS id"), "local"))
        .node(PostgresNode::new("pg", &db, "pg", query("SELECT $1::bigint AS id"), "pg"))
        .node(MysqlNode::new("my", &db, "my", query("SELECT ? AS id"), "my"))
        .node(MongoDbNode::new("docs", &db, "docs", find, "docs"))
        .node(RedisNode::new("cache", &db, "cache", get, "cache"))
        .edge(START, "local")
        .edge("local", "pg")
        .edge("pg", "my")
        .edge("my", "docs")
        .edge("docs", "cache")
        .edge("cache", END)
        .build()?;
    let input = State::from([("user".into(), json!({"id":7}))]);
    let rust = graph.invoke(input.clone(), ExecutionConfig::new("rust")).await?;
    let workflow = WorkflowDefinition::from_yaml_str(include_str!("database_nodes.yaml"))?
        .build(&WorkflowRegistry::new().with_databases(db))
        .await?;
    let yaml = workflow.invoke(input, ExecutionConfig::new("yaml")).await?;
    for key in ["local", "pg", "my"] {
        assert_eq!(rust[key]["rows"][0]["id"], 7);
        assert_eq!(rust[key], yaml[key]);
    }
    println!("Both workflows completed with all five database nodes.");
    Ok(())
}

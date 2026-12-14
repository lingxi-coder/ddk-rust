use super::DatabaseRegistry;
use crate::{
    action::ActionNodeExecutor,
    error::Result,
    node::{Node, NodeContext, NodeOutput},
    shape::NodeKind,
};
use data_graph_actions::*;

fn standard(id: &str, output: &str) -> StandardProperties {
    StandardProperties {
        id: id.into(),
        name: id.into(),
        description: None,
        position: None,
        error_handling: ErrorHandling {
            mode: ErrorMode::Stop,
            retry_count: None,
            retry_delay: None,
            fallback_value: None,
        },
        tracing: Tracing { enabled: false, log_level: LogLevel::None },
        callbacks: Callbacks::default(),
        execution: ExecutionControl { timeout: 30000, condition: None },
        mapping: InputOutputMapping { input_mapping: None, output_key: output.into() },
    }
}

macro_rules! make_action {
    (Database,$standard:expr,$credential:ident,$operation:ident,$kind:ident,$field:ident) => {{
        let mut config = DatabaseNodeConfig {
            standard: $standard,
            connection: DatabaseConnection {
                database_type: DatabaseType::$kind,
                credential_ref: Some($credential.into()),
                connection_string: None,
            },
            sql: None,
            mongo: None,
            redis: None,
        };
        config.$field = Some($operation);

        ActionNodeConfig::Database(config)
    }};
    ($variant:ident,$standard:expr,$credential:ident,$operation:ident,_,_) => {
        ActionNodeConfig::$variant(ServiceNodeConfig {
            standard: $standard,
            connection: ServiceConnection { credential_ref: $credential.into() },
            request: $operation,
        })
    };
}

macro_rules! node {
    ($name:ident,$variant:ident,$kind:tt,$field:tt,$config:ty) => {
        pub struct $name(ActionNodeExecutor);
        impl $name {
            /// Create a stateful node backed by a named host connection.
            pub fn new(
                id: &str,
                registry: &DatabaseRegistry,
                credential: &str,
                operation: $config,
                output: &str,
            ) -> Self {
                let config = make_action!(
                    $variant,
                    standard(id, output),
                    credential,
                    operation,
                    $kind,
                    $field
                );
                Self(ActionNodeExecutor::new(config).with_databases(registry.clone()))
            }

            #[must_use]
            pub fn with_timeout_ms(mut self, ms: u64) -> Self {
                if let ActionNodeConfig::$variant(c) = &mut self.0.config {
                    c.standard.execution.timeout = ms;
                }
                self
            }
        }
        #[async_trait::async_trait]
        impl Node for $name {
            fn name(&self) -> &str {
                self.0.name()
            }
            fn kind(&self) -> NodeKind {
                self.0.kind()
            }
            fn is_stateful(&self) -> bool {
                true
            }
            fn validate(&self) -> Result<()> {
                self.0.validate()
            }
            async fn execute(&self, ctx: &NodeContext) -> Result<NodeOutput> {
                self.0.execute(ctx).await
            }
        }
    };
}
node!(SqliteNode, Database, Sqlite, sql, SqlConfig);
node!(PostgresNode, Database, Postgresql, sql, SqlConfig);
node!(MysqlNode, Database, Mysql, sql, SqlConfig);
node!(MongoDbNode, Database, Mongodb, mongo, MongoConfig);
node!(RedisNode, Database, Redis, redis, RedisConfig);
node!(FirebaseNode, Firebase, _, _, FirebaseConfig);
node!(FirestoreNode, Firestore, _, _, FirestoreConfig);
node!(SupabaseNode, Supabase, _, _, SupabaseConfig);
node!(ScyllaNode, Scylla, _, _, SqlConfig);
node!(MongoWatchNode, MongoWatch, _, _, MongoWatchConfig);
node!(FirebaseWatchNode, FirebaseWatch, _, _, FirebaseWatchConfig);
node!(FirestoreWatchNode, FirestoreWatch, _, _, FirestoreWatchConfig);
node!(SupabaseWatchNode, SupabaseWatch, _, _, SupabaseWatchConfig);
node!(ScyllaWatchNode, ScyllaWatch, _, _, ScyllaWatchConfig);

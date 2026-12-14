//! Database actions. A registry grants the workflow access to specific host connections.
//! Only give trusted workflows SQL access, using a least-privilege database account.

use data_graph_actions::{ActionNodeConfig, DatabaseNodeConfig};

use crate::{
    error::{GraphError, Result},
    node::{NodeContext, NodeOutput},
};

#[cfg(feature = "action-db-scylla")]
mod cdc;
#[cfg(feature = "action-db-scylla")]
mod cql;
#[cfg(any(
    feature = "action-db-mongodb",
    feature = "action-db-firebase",
    feature = "action-db-firestore",
    feature = "action-db-supabase",
    feature = "action-db-scylla"
))]
pub type DatabaseStream = futures::stream::BoxStream<'static, DbResult<serde_json::Value>>;

#[cfg(any(
    feature = "action-db-mongodb",
    feature = "action-db-firebase",
    feature = "action-db-firestore",
    feature = "action-db-supabase",
    feature = "action-db-scylla"
))]
async fn next_event(stream: DbResult<DatabaseStream>) -> DbResult<serde_json::Value> {
    use futures::TryStreamExt;
    stream?.try_next().await?.ok_or("database subscription ended")
}

mod native;
mod nodes;
mod registry;

#[cfg(feature = "action-db-supabase")]
pub use registry::RealtimeStats;
pub use registry::{DatabaseRegistry, PoolStats};
#[cfg(any(
    feature = "action-db-firebase",
    feature = "action-db-firestore",
    feature = "action-db-supabase"
))]
mod rest;
pub use nodes::*;
#[cfg(feature = "action-db-mongodb")]
mod mongo;
#[cfg(feature = "action-db-redis")]
mod redis;
#[cfg(any(
    feature = "action-db-sqlite",
    feature = "action-db-postgres",
    feature = "action-db-mysql"
))]
mod sql;

type DbResult<T> = std::result::Result<T, &'static str>;

const DISABLED: &str = "enable the corresponding action-db driver feature";

#[cfg(any(
    feature = "action-db-scylla",
    feature = "action-db-firebase",
    feature = "action-db-firestore",
    feature = "action-db-supabase",
    feature = "action-db-sqlite",
    feature = "action-db-postgres",
    feature = "action-db-mysql",
    feature = "action-db-mongodb",
    feature = "action-db-redis"
))]
mod limits;
#[cfg(any(
    feature = "action-db-scylla",
    feature = "action-db-firebase",
    feature = "action-db-firestore",
    feature = "action-db-supabase",
    feature = "action-db-sqlite",
    feature = "action-db-postgres",
    feature = "action-db-mysql",
    feature = "action-db-mongodb",
    feature = "action-db-redis"
))]
mod params;
#[cfg(any(
    feature = "action-db-scylla",
    feature = "action-db-firestore",
    feature = "action-db-supabase",
    feature = "action-db-sqlite",
    feature = "action-db-postgres",
    feature = "action-db-mysql",
    feature = "action-db-mongodb"
))]
mod rows;

impl DatabaseRegistry {
    pub(super) fn validate_action(&self, action: &ActionNodeConfig) -> DbResult<()> {
        use ActionNodeConfig::*;
        match action {
            Database(c) => self.validated_entry(c).map(|_| ()),
            #[cfg(feature = "action-db-mongodb")]
            MongoWatch(c) => self.validate_watch(&c.connection.credential_ref, &c.request),
            #[cfg(feature = "action-db-scylla")]
            ScyllaWatch(c) => {
                self.validate_scylla_watch(&c.connection.credential_ref, &c.request).map(|_| ())
            }
            #[cfg(feature = "action-db-supabase")]
            SupabaseWatch(c) => {
                self.validate_supabase_watch(&c.connection.credential_ref, &c.request)
            }
            #[cfg(feature = "action-db-firebase")]
            FirebaseWatch(c) => {
                self.validate_firebase_watch(&c.connection.credential_ref, &c.request).map(|_| ())
            }
            #[cfg(feature = "action-db-firestore")]
            FirestoreWatch(c) => {
                self.validate_firestore_watch(&c.connection.credential_ref, &c.request).map(|_| ())
            }
            #[cfg(feature = "action-db-scylla")]
            Scylla(c) => self.validate_cql(c),
            #[cfg(any(
                feature = "action-db-firebase",
                feature = "action-db-firestore",
                feature = "action-db-supabase"
            ))]
            Firebase(_) | Firestore(_) | Supabase(_) => self.endpoint_name(action).map(|_| ()),
            _ => Err(DISABLED),
        }
    }

    pub(super) async fn execute_action(
        &self,
        action: &ActionNodeConfig,
        ctx: &NodeContext,
    ) -> Result<NodeOutput> {
        use ActionNodeConfig::*;
        let std = action.standard();
        let fail = |message: &str| GraphError::NodeExecutionFailed {
            node: std.id.clone(),
            message: message.into(),
        };
        // Each driver bounds its output when constructing it. Row batches and
        // watch events have already counted their members and envelope.
        let value = match action {
            Database(c) => self.run(c, ctx).await,
            #[cfg(feature = "action-db-mongodb")]
            MongoWatch(c) => {
                next_event(
                    self.watch_mongodb(&c.connection.credential_ref, &c.request, &ctx.state).await,
                )
                .await
            }
            #[cfg(feature = "action-db-scylla")]
            Scylla(c) => self.run_cql(c, &ctx.state).await,
            #[cfg(feature = "action-db-scylla")]
            ScyllaWatch(c) => {
                next_event(
                    self.watch_scylla(&c.connection.credential_ref, &c.request, &ctx.state).await,
                )
                .await
            }
            #[cfg(feature = "action-db-supabase")]
            SupabaseWatch(c) => {
                next_event(
                    self.watch_supabase(&c.connection.credential_ref, &c.request, &ctx.state).await,
                )
                .await
            }
            #[cfg(feature = "action-db-firebase")]
            FirebaseWatch(c) => {
                next_event(
                    self.watch_firebase(&c.connection.credential_ref, &c.request, &ctx.state).await,
                )
                .await
            }
            #[cfg(feature = "action-db-firestore")]
            FirestoreWatch(c) => {
                next_event(
                    self.watch_firestore(&c.connection.credential_ref, &c.request, &ctx.state)
                        .await,
                )
                .await
            }
            #[cfg(any(
                feature = "action-db-firebase",
                feature = "action-db-firestore",
                feature = "action-db-supabase"
            ))]
            Firebase(_) | Firestore(_) | Supabase(_) => {
                let name = self.endpoint_name(action).map_err(fail)?;
                self.resources
                    .get::<rest::Endpoint>(name)
                    .map_err(|_| fail("database service not registered"))?
                    .run(action, &ctx.state)
                    .await
            }
            _ => Err(DISABLED),
        }
        .map_err(fail)?;
        Ok(NodeOutput::new().with_update(&std.mapping.output_key, value))
    }
}

/// Compatibility entry point with no host grants. Use ActionNodeExecutor::with_databases for real calls.
pub async fn execute_database(c: &DatabaseNodeConfig, ctx: &NodeContext) -> Result<NodeOutput> {
    let value = DatabaseRegistry::new().run(c, ctx).await.map_err(|message| {
        GraphError::NodeExecutionFailed { node: c.standard.id.clone(), message: message.into() }
    })?;
    Ok(NodeOutput::new().with_update(&c.standard.mapping.output_key, value))
}

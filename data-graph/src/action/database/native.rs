//! Validate and execute the original credentialRef / connectionString actions.
use super::{DISABLED, DatabaseRegistry, DbResult};
use crate::node::NodeContext;
use data_graph_actions::DatabaseNodeConfig;
use serde_json::Value;

impl DatabaseRegistry {
    pub(super) fn validated_entry<'a>(&'a self, c: &'a DatabaseNodeConfig) -> DbResult<&'a str> {
        if !matches!(
            (&c.sql, &c.mongo, &c.redis),
            (Some(_), None, None) | (None, Some(_), None) | (None, None, Some(_))
        ) {
            return Err("expected exactly one sql, mongo or redis block");
        }
        #[allow(unreachable_patterns)]
        match c.connection.database_type {
            #[cfg(feature = "action-db-sqlite")]
            data_graph_actions::DatabaseType::Sqlite => {
                super::sql::validate(c.sql.as_ref().ok_or("missing sql")?)
            }
            #[cfg(feature = "action-db-postgres")]
            data_graph_actions::DatabaseType::Postgresql => {
                super::sql::validate(c.sql.as_ref().ok_or("missing sql")?)
            }
            #[cfg(feature = "action-db-mysql")]
            data_graph_actions::DatabaseType::Mysql => {
                super::sql::validate(c.sql.as_ref().ok_or("missing sql")?)
            }
            #[cfg(feature = "action-db-mongodb")]
            data_graph_actions::DatabaseType::Mongodb => {
                super::mongo::validate(c.mongo.as_ref().ok_or("missing mongo")?)
            }
            #[cfg(feature = "action-db-redis")]
            data_graph_actions::DatabaseType::Redis => {
                super::redis::validate(c.redis.as_ref().ok_or("missing redis")?)
            }
            _ => Err(DISABLED),
        }?;
        self.entry(c)
    }

    pub(super) async fn run(&self, c: &DatabaseNodeConfig, _ctx: &NodeContext) -> DbResult<Value> {
        let _name = self.validated_entry(c)?;
        #[allow(unused_macros)]
        macro_rules! client {
            ($ty:ty) => {
                self.resources
                    .resolve::<$ty>(_name)
                    .await
                    .map_err(|_| "database connection failed")?
                    .as_ref()
            };
        }
        #[allow(unreachable_patterns)]
        match c.connection.database_type {
            #[cfg(feature = "action-db-sqlite")]
            data_graph_actions::DatabaseType::Sqlite => {
                super::sql::sqlite(client!(sqlx::SqlitePool), c.sql.as_ref().unwrap(), &_ctx.state)
                    .await
            }
            #[cfg(feature = "action-db-postgres")]
            data_graph_actions::DatabaseType::Postgresql => {
                super::sql::postgres(client!(sqlx::PgPool), c.sql.as_ref().unwrap(), &_ctx.state)
                    .await
            }
            #[cfg(feature = "action-db-mysql")]
            data_graph_actions::DatabaseType::Mysql => {
                super::sql::mysql(client!(sqlx::MySqlPool), c.sql.as_ref().unwrap(), &_ctx.state)
                    .await
            }
            #[cfg(feature = "action-db-mongodb")]
            data_graph_actions::DatabaseType::Mongodb => {
                let request = c.mongo.as_ref().unwrap();
                if request.operation == "watch" {
                    let stream = self.watch_mongo_action(_name, request, &_ctx.state).await;
                    return super::next_event(stream).await;
                }
                super::mongo::run(client!(mongodb::Database), request, &_ctx.state).await
            }
            #[cfg(feature = "action-db-redis")]
            data_graph_actions::DatabaseType::Redis => {
                super::redis::run(
                    client!(fred::clients::Client),
                    c.redis.as_ref().unwrap(),
                    &_ctx.state,
                )
                .await
            }
            _ => Err(DISABLED),
        }
    }
}

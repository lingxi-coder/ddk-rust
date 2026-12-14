//! Database actions. A registry grants the workflow access to specific host connections.
//! Only give trusted workflows SQL access, using a least-privilege database account.
use std::{collections::HashMap, sync::Arc};

use data_graph_actions::{ActionNodeConfig, DatabaseNodeConfig, DatabaseType};
use serde_json::Value;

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
    feature = "action-db-firestore",
    feature = "action-db-supabase",
    feature = "action-db-scylla"
))]
pub type DatabaseStream = futures::stream::BoxStream<'static, DbResult<Value>>;

#[cfg(any(
    feature = "action-db-mongodb",
    feature = "action-db-firestore",
    feature = "action-db-supabase",
    feature = "action-db-scylla"
))]
async fn next_event(stream: DbResult<DatabaseStream>) -> DbResult<Value> {
    use futures::TryStreamExt;
    stream?.try_next().await?.ok_or("database subscription ended")
}

mod nodes;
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

const MAX_BYTES: usize = 4 * 1024 * 1024;
const TOO_LARGE: &str = "database result exceeds 1000 rows or 4 MiB";
const DISABLED: &str = "enable the corresponding action-db driver feature";

// Count encoded bytes without allocating a second copy of a result.
fn encoded_size(value: &Value) -> DbResult<usize> {
    struct Counter(usize);
    impl std::io::Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            if self.0 > MAX_BYTES {
                return Err(std::io::ErrorKind::FileTooLarge.into());
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter(0);
    serde_json::to_writer(&mut counter, value).map_err(|_| TOO_LARGE)?;
    Ok(counter.0)
}

#[cfg(any(
    feature = "action-db-sqlite",
    feature = "action-db-postgres",
    feature = "action-db-mysql",
    feature = "action-db-scylla"
))]
fn blob(bytes: &[u8], remaining: &mut usize) -> DbResult<Value> {
    if bytes.len() > remaining.saturating_sub(1) / 2 {
        return Err(TOO_LARGE);
    }
    let mut size = if bytes.is_empty() { 2 } else { 1 };
    for &byte in bytes {
        size += 2 + usize::from(byte >= 10) + usize::from(byte >= 100);
        if size > *remaining {
            return Err(TOO_LARGE);
        }
    }
    *remaining = remaining.checked_sub(size).ok_or(TOO_LARGE)?;
    Ok(Value::Array(bytes.iter().copied().map(Value::from).collect()))
}

#[cfg(any(feature = "action-db-scylla", feature = "action-db-supabase"))]
type QueuedEvent = (Value, tokio::sync::OwnedSemaphorePermit);
#[cfg(any(feature = "action-db-scylla", feature = "action-db-supabase"))]
fn queue_budget() -> Arc<tokio::sync::Semaphore> {
    Arc::new(tokio::sync::Semaphore::new(2 * MAX_BYTES))
}

type UrlIndex = HashMap<DatabaseType, HashMap<Arc<str>, String>>;

/// Transport counters scoped to one Supabase endpoint and its credentials.
#[cfg(feature = "action-db-supabase")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RealtimeStats {
    /// Successful WebSocket upgrades, including replacements after a disconnect.
    pub connections_opened: usize,
    /// Live transports for this registration (zero or one).
    pub active_connections: usize,
    /// Phoenix channels joining or listening on the transport.
    pub subscriptions: usize,
}

/// Numbers reported by the underlying SQLx pool, sampled independently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolStats {
    pub connections: u32,
    pub idle: usize,
}

/// Database view of one host resource scope. DSNs are retained only for
/// validating explicitly enabled inline URLs, never exposed as resource keys.
#[derive(Clone, Default)]
pub struct DatabaseRegistry {
    resources: crate::ResourceRegistry,
    urls: Arc<HashMap<String, (DatabaseType, Arc<str>)>>,
    inline: bool,
    url_index: Arc<std::sync::OnceLock<UrlIndex>>,
    #[cfg(any(
        feature = "action-db-firestore",
        feature = "action-db-supabase",
        feature = "action-db-mongodb",
        feature = "action-db-scylla"
    ))]
    subscribe_timeout: Option<std::time::Duration>,
    #[cfg(feature = "action-db-scylla")]
    statements: Arc<cql::StatementCaches>,
}

impl DatabaseRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Expose host-supplied native pools and clients by their registered names.
    /// Literal DSNs remain disabled when importing a generic resource scope.
    pub fn from_resources(resources: crate::ResourceRegistry) -> Self {
        Self { resources, ..Default::default() }
    }

    /// The same client slots used by database actions, for custom nodes or other graphs.
    pub fn resources(&self) -> &crate::ResourceRegistry {
        &self.resources
    }

    /// Inspect a ready SQL pool without opening it or counting an acquisition.
    pub fn pool_stats(&self, _name: &str) -> Option<PoolStats> {
        #[cfg(feature = "action-db-sqlite")]
        if let Some(pool) = self.resources.peek::<sqlx::SqlitePool>(_name) {
            return Some(PoolStats { connections: pool.size(), idle: pool.num_idle() });
        }
        #[cfg(feature = "action-db-postgres")]
        if let Some(pool) = self.resources.peek::<sqlx::PgPool>(_name) {
            return Some(PoolStats { connections: pool.size(), idle: pool.num_idle() });
        }
        #[cfg(feature = "action-db-mysql")]
        if let Some(pool) = self.resources.peek::<sqlx::MySqlPool>(_name) {
            return Some(PoolStats { connections: pool.size(), idle: pool.num_idle() });
        }
        None
    }

    #[cfg(any(
        feature = "action-db-scylla",
        feature = "action-db-firestore",
        feature = "action-db-firebase",
        feature = "action-db-supabase"
    ))]
    fn clear_url(&mut self, name: &str) {
        if self.urls.contains_key(name) {
            Arc::make_mut(&mut self.urls).remove(name);
            self.url_index = Default::default();
        }
    }

    /// Bound connection, authentication and initial synchronization, not stream lifetime.
    #[cfg(any(
        feature = "action-db-firestore",
        feature = "action-db-supabase",
        feature = "action-db-mongodb",
        feature = "action-db-scylla"
    ))]
    #[must_use]
    pub fn with_subscription_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.subscribe_timeout = Some(timeout);
        self
    }

    #[cfg(any(
        feature = "action-db-firestore",
        feature = "action-db-supabase",
        feature = "action-db-mongodb",
        feature = "action-db-scylla"
    ))]
    async fn start_subscription(
        &self,
        open: impl std::future::Future<Output = DbResult<DatabaseStream>>,
        timeout_error: &'static str,
    ) -> DbResult<DatabaseStream> {
        let timeout = self.subscribe_timeout.unwrap_or(std::time::Duration::from_secs(20));
        tokio::time::timeout(timeout, open).await.map_err(|_| timeout_error)?
    }

    /// Register a host-owned DSN under a workflow credential reference.
    #[must_use]
    pub fn register(
        mut self,
        name: impl Into<String>,
        kind: DatabaseType,
        url: impl Into<String>,
    ) -> Self {
        #[cfg(any(
            feature = "action-db-postgres",
            feature = "action-db-sqlite",
            feature = "action-db-mysql"
        ))]
        use sqlx::ConnectOptions;
        let name = name.into();
        let url: Arc<str> = Arc::from(url.into());
        self.url_index = Default::default();
        Arc::make_mut(&mut self.urls).insert(name.clone(), (kind.clone(), url.clone()));
        // Store the concrete driver type so a function node and a database
        // action resolve exactly the same object, including on first use.
        #[allow(unreachable_patterns)]
        let resources = match kind {
            #[cfg(feature = "action-db-sqlite")]
            DatabaseType::Sqlite => self.resources.insert_lazy(name, move || {
                let url = url.clone();
                async move {
                    let opts = url
                        .parse::<sqlx::sqlite::SqliteConnectOptions>()?
                        .create_if_missing(true)
                        .disable_statement_logging();
                    sqlx::sqlite::SqlitePoolOptions::new()
                        .max_connections(1)
                        .idle_timeout(None)
                        .max_lifetime(None)
                        .connect_with(opts)
                        .await
                }
            }),
            #[cfg(feature = "action-db-postgres")]
            DatabaseType::Postgresql => self.resources.insert_lazy(name, move || {
                let url = url.clone();
                async move {
                    let opts = url
                        .parse::<sqlx::postgres::PgConnectOptions>()?
                        .disable_statement_logging();
                    sqlx::PgPool::connect_with(opts).await
                }
            }),
            #[cfg(feature = "action-db-mysql")]
            DatabaseType::Mysql => self.resources.insert_lazy(name, move || {
                let url = url.clone();
                async move {
                    let opts = url
                        .parse::<sqlx::mysql::MySqlConnectOptions>()?
                        .disable_statement_logging();
                    sqlx::MySqlPool::connect_with(opts).await
                }
            }),
            #[cfg(feature = "action-db-mongodb")]
            DatabaseType::Mongodb => self.resources.insert_lazy(name, move || {
                let url = url.clone();
                async move {
                    let client =
                        mongodb::Client::with_uri_str(url.as_ref()).await.map_err(|_| ())?;
                    client.default_database().ok_or(())
                }
            }),
            #[cfg(feature = "action-db-redis")]
            DatabaseType::Redis => self.resources.insert_lazy(name, move || {
                let url = url.clone();
                async move {
                    use fred::prelude::*;
                    let client = Client::new(Config::from_url(&url)?, None, None, None);
                    client.init().await?;
                    Ok::<_, fred::error::Error>(client)
                }
            }),
            _ => self.resources.without(&name),
        };
        self.resources = resources;
        self
    }

    /// Permit literal URLs only when they exactly match a registered connection.
    #[must_use]
    pub fn allow_registered_urls(mut self) -> Self {
        self.inline = true;
        self
    }

    fn matches_driver(&self, name: &str, kind: &DatabaseType) -> bool {
        if name.trim().is_empty()
            || self.urls.get(name).is_some_and(|(_, url)| url.trim().is_empty())
        {
            return false;
        }
        #[allow(unreachable_patterns)]
        match kind {
            #[cfg(feature = "action-db-sqlite")]
            DatabaseType::Sqlite => self.resources.contains::<sqlx::SqlitePool>(name),
            #[cfg(feature = "action-db-postgres")]
            DatabaseType::Postgresql => self.resources.contains::<sqlx::PgPool>(name),
            #[cfg(feature = "action-db-mysql")]
            DatabaseType::Mysql => self.resources.contains::<sqlx::MySqlPool>(name),
            #[cfg(feature = "action-db-mongodb")]
            DatabaseType::Mongodb => self.resources.contains::<mongodb::Database>(name),
            #[cfg(feature = "action-db-redis")]
            DatabaseType::Redis => self.resources.contains::<fred::clients::Client>(name),
            _ => false,
        }
    }

    fn entry<'a>(&'a self, c: &'a DatabaseNodeConfig) -> DbResult<&'a str> {
        let conn = &c.connection;
        let name = match (&conn.credential_ref, &conn.connection_string) {
            (Some(name), None) => name,
            (None, Some(url)) if self.inline => self
                .url_index
                .get_or_init(|| {
                    let mut index = UrlIndex::new();
                    for (name, (kind, url)) in self.urls.iter() {
                        index
                            .entry(kind.clone())
                            .or_default()
                            .entry(url.clone())
                            .or_insert_with(|| name.clone());
                    }
                    index
                })
                .get(&conn.database_type)
                .and_then(|urls| urls.get(url.as_str()))
                .ok_or("database connection is not registered")?,
            _ => return Err("expected a single credentialRef; inline connections are restricted"),
        };
        if !self.matches_driver(name, &conn.database_type) {
            return Err("invalid database connection or driver mismatch");
        }
        Ok(name)
    }

    pub(super) fn validate_action(&self, action: &ActionNodeConfig) -> DbResult<()> {
        use ActionNodeConfig::*;
        match action {
            Database(c) => self.validated_entry(c).map(|_| ()),
            #[cfg(feature = "action-db-mongodb")]
            MongoWatch(c) => self.validate_watch(&c.connection.credential_ref, &c.request),
            #[cfg(feature = "action-db-scylla")]
            ScyllaWatch(c) => self.validate_scylla_watch(&c.connection.credential_ref, &c.request),
            #[cfg(feature = "action-db-supabase")]
            SupabaseWatch(c) => {
                self.validate_supabase_watch(&c.connection.credential_ref, &c.request)
            }
            #[cfg(feature = "action-db-firestore")]
            FirestoreWatch(c) => {
                self.validate_firestore_watch(&c.connection.credential_ref, &c.request)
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

    fn validated_entry<'a>(&'a self, c: &'a DatabaseNodeConfig) -> DbResult<&'a str> {
        use DatabaseType::*;
        let enabled = match c.connection.database_type {
            Sqlite => cfg!(feature = "action-db-sqlite"),
            Postgresql => cfg!(feature = "action-db-postgres"),
            Mysql => cfg!(feature = "action-db-mysql"),
            Mongodb => cfg!(feature = "action-db-mongodb"),
            Redis => cfg!(feature = "action-db-redis"),
        };
        if !enabled {
            return Err(DISABLED);
        }
        let entry = self.entry(c)?;
        if [c.sql.is_some(), c.mongo.is_some(), c.redis.is_some()]
            .into_iter()
            .filter(|v| *v)
            .count()
            != 1
        {
            return Err("expected exactly one sql, mongo or redis block");
        }
        match c.connection.database_type {
            Sqlite | Postgresql | Mysql => {
                let s = c.sql.as_ref().ok_or("missing sql")?;
                if !matches!(s.operation.as_str(), "query" | "execute")
                    || s.query.trim().is_empty()
                    || s.query.contains("{{")
                {
                    return Err("expected query or execute with static SQL; use params for state");
                }
            }
            Mongodb => {
                let m = c.mongo.as_ref().ok_or("missing mongo")?;
                if m.collection.trim().is_empty() || m.collection.contains("{{") {
                    return Err("expected a fixed collection");
                }
                if m.delta_only && m.operation != "watch"
                    || m.projection.as_ref().is_some_and(|v| {
                        !v.is_object() || !matches!(m.operation.as_str(), "find" | "findOne")
                    })
                {
                    return Err("invalid MongoDB projection or deltaOnly operation");
                }
                let update = m.update.as_ref().is_some_and(Value::is_object);
                match m.operation.as_str() {
                    "find" | "findOne" | "count" | "watch" => (),
                    "insertOne" if m.document.as_ref().is_some_and(Value::is_object) => (),
                    "updateOne" if update && m.filter.is_some() => (),
                    "deleteOne" if m.filter.is_some() => (),
                    _ => {
                        return Err(
                            "invalid MongoDB operation or missing document, filter or update",
                        );
                    }
                }
                if m.filter.as_ref().is_some_and(|v| !v.is_object()) {
                    return Err("expected a filter object");
                }
            }
            Redis => {
                let r = c.redis.as_ref().ok_or("missing redis")?;
                let cmd = r.command.to_ascii_uppercase();
                if r.key.is_empty()
                    || r.ttl.is_some_and(|n| {
                        n == 0 || n > i64::MAX as u64 || !matches!(cmd.as_str(), "SET" | "EXPIRE")
                    })
                {
                    return Err("invalid Redis key or TTL");
                }
                let field = r.field.as_ref().is_some_and(|s| !s.is_empty());
                match cmd.as_str() {
                    "GET" | "DEL" | "EXISTS" | "INCR" | "HGETALL" => (),
                    "SET" if r.value.is_some() => (),
                    "EXPIRE" if r.ttl.is_some() => (),
                    "HGET" | "HDEL" if field => (),
                    "HSET" if field && r.value.is_some() => (),
                    _ => return Err("invalid Redis command or missing value, field or TTL"),
                }
            }
        }
        Ok(entry)
    }

    async fn run(&self, c: &DatabaseNodeConfig, _ctx: &NodeContext) -> DbResult<Value> {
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
            DatabaseType::Sqlite => {
                sql::sqlite(client!(sqlx::SqlitePool), c.sql.as_ref().unwrap(), &_ctx.state).await
            }
            #[cfg(feature = "action-db-postgres")]
            DatabaseType::Postgresql => {
                sql::postgres(client!(sqlx::PgPool), c.sql.as_ref().unwrap(), &_ctx.state).await
            }
            #[cfg(feature = "action-db-mysql")]
            DatabaseType::Mysql => {
                sql::mysql(client!(sqlx::MySqlPool), c.sql.as_ref().unwrap(), &_ctx.state).await
            }
            #[cfg(feature = "action-db-mongodb")]
            DatabaseType::Mongodb => {
                let request = c.mongo.as_ref().unwrap();
                if request.operation == "watch" {
                    let watch = data_graph_actions::MongoWatchConfig {
                        collection: request.collection.clone(),
                        filter: request.filter.clone(),
                        resume_after: None,
                        delta_only: request.delta_only,
                    };
                    return next_event(self.watch_mongodb(_name, &watch, &_ctx.state).await).await;
                }
                mongo::run(client!(mongodb::Database), request, &_ctx.state).await
            }
            #[cfg(feature = "action-db-redis")]
            DatabaseType::Redis => {
                redis::run(client!(fred::clients::Client), c.redis.as_ref().unwrap(), &_ctx.state)
                    .await
            }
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
        // Rows::finish accounts for the envelope and each row once. Streams
        // validate whole events before exposing them to either Rust or a node.
        let checked = match action {
            MongoWatch(_) | FirestoreWatch(_) | SupabaseWatch(_) | ScyllaWatch(_) | Scylla(_) => {
                true
            }
            Database(c) => {
                c.sql.as_ref().is_some_and(|q| q.operation == "query")
                    || c.mongo.as_ref().is_some_and(|m| {
                        matches!(m.operation.as_str(), "find" | "findOne" | "watch")
                    })
            }
            Firestore(c) => c.request.operation == "list",
            Supabase(c) => c.request.operation != "select",
            _ => false,
        };
        if !checked {
            encoded_size(&value).map_err(fail)?;
        }
        Ok(NodeOutput::new().with_update(&std.mapping.output_key, value))
    }
}

/// Compatibility entry point with no host grants. Use ActionNodeExecutor::with_databases for real calls.
pub async fn execute_database(c: &DatabaseNodeConfig, ctx: &NodeContext) -> Result<NodeOutput> {
    DatabaseRegistry::new().execute_action(&ActionNodeConfig::Database(c.clone()), ctx).await
}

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
mod params {
    use super::*;
    use crate::state::State;
    use data_graph_actions::get_nested_value;
    pub(super) const MAX_ROWS: usize = 1000;
    #[cfg(any(
        feature = "action-db-scylla",
        feature = "action-db-firebase",
        feature = "action-db-firestore",
        feature = "action-db-supabase",
        feature = "action-db-sqlite",
        feature = "action-db-postgres",
        feature = "action-db-mysql",
        feature = "action-db-redis"
    ))]
    pub(super) fn resolve(value: &Value, state: &State) -> DbResult<Value> {
        substitute(value, state, |_| true)
    }

    /// Filters are conjunctions of fixed field names and non-null scalar operands.
    /// Reject invalid operands instead of accidentally opening a wider subscription.
    #[cfg(any(feature = "action-db-firestore", feature = "action-db-scylla"))]
    pub(super) fn watch_filter(
        filter: Option<&Value>,
        valid_key: fn(&str) -> bool,
    ) -> DbResult<Option<&serde_json::Map<String, Value>>> {
        let Some(filter) = filter else { return Ok(None) };
        let fields = filter
            .as_object()
            .filter(|o| !o.is_empty())
            .ok_or("expected a nonempty subscription filter object")?;
        if fields.iter().any(|(key, v)| {
            !valid_key(key) || !matches!(v, Value::String(_) | Value::Bool(_) | Value::Number(_))
        }) {
            return Err("expected fixed filter fields with scalar operands");
        }
        Ok(Some(fields))
    }

    #[cfg(any(feature = "action-db-firestore", feature = "action-db-scylla"))]
    pub(super) fn resolve_watch_filter(
        filter: Option<&Value>,
        valid_key: fn(&str) -> bool,
        state: &State,
    ) -> DbResult<Vec<(String, Value)>> {
        watch_filter(filter, valid_key)?
            .into_iter()
            .flatten()
            .map(|(key, value)| {
                let value = substitute(value, state, |v| {
                    matches!(v, Value::String(_) | Value::Number(_) | Value::Bool(_))
                })?;
                Ok((key.clone(), value))
            })
            .collect()
    }

    pub(super) fn substitute(
        value: &Value,
        state: &State,
        allowed: fn(&Value) -> bool,
    ) -> DbResult<Value> {
        match value {
            Value::String(s) if s.contains("{{") => {
                let path = s
                    .strip_prefix("{{")
                    .and_then(|s| s.strip_suffix("}}"))
                    .ok_or("expected a whole state reference")?;
                let value = get_nested_value(state, path).ok_or("missing database parameter")?;
                if !allowed(value) {
                    return Err("invalid database parameter");
                }
                Ok(value.clone())
            }
            Value::Array(a) => a.iter().map(|v| substitute(v, state, allowed)).collect(),
            Value::Object(o) => o
                .iter()
                .map(|(k, v)| Ok((k.clone(), substitute(v, state, allowed)?)))
                .collect::<DbResult<serde_json::Map<_, _>>>()
                .map(Value::Object),
            _ => Ok(value.clone()),
        }
    }
}

#[cfg(any(
    feature = "action-db-scylla",
    feature = "action-db-firebase",
    feature = "action-db-firestore",
    feature = "action-db-supabase",
    feature = "action-db-sqlite",
    feature = "action-db-postgres",
    feature = "action-db-mysql",
    feature = "action-db-mongodb"
))]
mod rows {
    use super::*;
    use params::MAX_ROWS;
    #[derive(Default)]
    pub(super) struct Rows {
        values: Vec<Value>,
        bytes: usize,
    }
    impl Rows {
        #[cfg(any(
            feature = "action-db-sqlite",
            feature = "action-db-postgres",
            feature = "action-db-mysql",
            feature = "action-db-scylla"
        ))]
        pub(super) fn remaining(&self) -> usize {
            MAX_BYTES - self.bytes
        }
        pub(super) fn push(&mut self, row: Value) -> DbResult<()> {
            self.bytes += encoded_size(&row)? + usize::from(!self.values.is_empty());
            if self.values.len() >= MAX_ROWS || self.bytes > MAX_BYTES {
                return Err(TOO_LARGE);
            }
            self.values.push(row);
            Ok(())
        }
        pub(super) fn finish(self, mut metadata: Value) -> DbResult<Value> {
            metadata["rowCount"] = self.values.len().into();
            metadata["rows"] = Value::Array(Vec::new());
            if encoded_size(&metadata)? + self.bytes > MAX_BYTES {
                return Err(TOO_LARGE);
            }
            metadata["rows"] = Value::Array(self.values);
            Ok(metadata)
        }
    }
}

#[cfg(all(test, feature = "action-db-sqlite"))]
#[test]
fn binary_budget_accounts_for_digits_and_separators() {
    let mut remaining = 12;
    assert_eq!(blob(&[0, 10, 255], &mut remaining).unwrap(), serde_json::json!([0, 10, 255]));
    assert_eq!(remaining, 2);
    assert_eq!(blob(&[0], &mut remaining), Err(TOO_LARGE));
    assert!(blob(&[], &mut remaining).is_ok());
    assert_eq!(remaining, 0);
    assert_eq!(encoded_size(&Value::String("x".repeat(MAX_BYTES - 2))), Ok(MAX_BYTES));
    assert_eq!(encoded_size(&Value::String("x".repeat(MAX_BYTES - 1))), Err(TOO_LARGE));
}

//! Host connection grants, pool registration and shared transport settings.
use super::DbResult;
#[cfg(feature = "action-db-scylla")]
use super::cql;
use data_graph_actions::{DatabaseNodeConfig, DatabaseType};
use std::{collections::HashMap, sync::Arc};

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
    pub(super) resources: crate::ResourceRegistry,
    urls: Arc<HashMap<String, (DatabaseType, Arc<str>)>>,
    inline: bool,
    url_index: Arc<std::sync::OnceLock<UrlIndex>>,
    #[cfg(any(
        feature = "action-db-firebase",
        feature = "action-db-firestore",
        feature = "action-db-supabase",
        feature = "action-db-mongodb",
        feature = "action-db-scylla"
    ))]
    subscribe_timeout: Option<std::time::Duration>,
    #[cfg(feature = "action-db-firebase")]
    pub(super) firebase_idle_timeout: Option<std::time::Duration>,
    #[cfg(feature = "action-db-scylla")]
    pub(super) statements: Arc<cql::StatementCaches>,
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

    // The same name can change driver or credentials in any child scope.
    pub(super) fn clear_registration(&mut self, name: &str) {
        #[cfg(feature = "action-db-scylla")]
        cql::StatementCaches::invalidate(&mut self.statements, name);
        if self.urls.contains_key(name) {
            Arc::make_mut(&mut self.urls).remove(name);
            self.url_index = Default::default();
        }
    }

    /// Bound connection, authentication and initial synchronization, not stream lifetime.
    #[cfg(any(
        feature = "action-db-firebase",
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
        feature = "action-db-firebase",
        feature = "action-db-firestore",
        feature = "action-db-supabase",
        feature = "action-db-mongodb",
        feature = "action-db-scylla"
    ))]
    pub(super) async fn start_subscription(
        &self,
        open: impl std::future::Future<Output = DbResult<super::DatabaseStream>>,
        timeout_error: &'static str,
    ) -> DbResult<super::DatabaseStream> {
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
        self.clear_registration(&name);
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
            DatabaseType::Redis => super::redis::register(self.resources, name, url),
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

    pub(super) fn matches_driver(&self, name: &str, kind: &DatabaseType) -> bool {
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

    pub(super) fn entry<'a>(&'a self, c: &'a DatabaseNodeConfig) -> DbResult<&'a str> {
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
}

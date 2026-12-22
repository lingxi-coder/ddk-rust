//! What outlives a turn.

use std::sync::Arc;

use data_graph::{Checkpointer, MemoryCheckpointer};
use ddk_core::{ActionLedger, ApprovalStore, InMemoryActionLedger, InMemoryApprovalStore};
use ddk_session::{InMemorySessionService, SessionService};

/// What an [`Orchestrator`](crate::Orchestrator) and its graphs remember: the conversations,
/// the calls that wait for a person, a record of every tool call, and the checkpoints graphs
/// resume from.
///
/// Build graphs with this store's [`checkpointer`](Self::checkpointer), so a graph that waits
/// for a person lasts as long as the conversation it waits in.
#[derive(Clone)]
pub struct Store {
    pub(crate) sessions: Arc<dyn SessionService>,
    pub(crate) actions: Arc<dyn ActionLedger>,
    pub(crate) approvals: Arc<dyn ApprovalStore>,
    checkpoints: Arc<dyn Checkpointer>,
}

impl Store {
    /// Keeps everything in memory, for as long as the process runs.
    pub fn in_memory() -> Self {
        Self {
            sessions: Arc::new(InMemorySessionService::new()),
            actions: Arc::new(InMemoryActionLedger::new()),
            approvals: Arc::new(InMemoryApprovalStore::new()),
            checkpoints: Arc::new(MemoryCheckpointer::new()),
        }
    }

    /// Keeps everything in the SQLite file at `path`, which is created when it does not exist.
    ///
    /// Every write is synced to disk before it counts. One process at a time may run
    /// conversations from the file.
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be opened, or was written by a newer version.
    #[cfg(feature = "sqlite")]
    pub async fn open(path: impl AsRef<std::path::Path>) -> ddk_core::Result<Self> {
        use data_graph::checkpoint::SqliteCheckpointer;
        use ddk_core::AdkError;
        use ddk_session::{SqliteActionLedger, SqliteApprovalStore, SqliteSessionService};
        use sqlx::sqlite::{
            SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqliteSynchronous,
        };

        let path = path.as_ref();
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .foreign_keys(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .busy_timeout(std::time::Duration::from_secs(30));
        let cannot_open =
            |error: String| AdkError::session(format!("cannot open {}: {error}", path.display()));
        let pool =
            SqlitePool::connect_with(options).await.map_err(|e| cannot_open(e.to_string()))?;

        let sessions = SqliteSessionService::from_pool(pool.clone());
        sessions.migrate().await?;
        let actions = SqliteActionLedger::from_pool(pool.clone());
        actions.migrate().await?;
        let approvals = SqliteApprovalStore::from_pool(pool.clone());
        approvals.migrate().await?;
        let checkpoints =
            SqliteCheckpointer::from_pool(pool).await.map_err(|e| cannot_open(e.to_string()))?;
        Ok(Self {
            sessions: Arc::new(sessions),
            actions: Arc::new(actions),
            approvals: Arc::new(approvals),
            checkpoints: Arc::new(checkpoints),
        })
    }

    /// Where graphs keep their checkpoints, for
    /// [`DataGraphBuilder::checkpointer_arc`](data_graph::DataGraphBuilder::checkpointer_arc).
    pub fn checkpointer(&self) -> Arc<dyn Checkpointer> {
        Arc::clone(&self.checkpoints)
    }

    /// The conversations, to list, search, archive or delete them.
    pub fn sessions(&self) -> &Arc<dyn SessionService> {
        &self.sessions
    }
}

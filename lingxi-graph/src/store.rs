//! What outlives a turn.

use std::fs::File;
use std::sync::Arc;

use data_graph::{Checkpointer, MemoryCheckpointer};
use ddk_core::{
    ActionLedger, AdkError, ApprovalScope, ApprovalStore, InMemoryActionLedger,
    InMemoryApprovalStore, Result, session_ledger_prefix,
};
use ddk_session::{DeleteRequest, InMemorySessionService, SessionService};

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
    /// Keeps other stores away from the file.
    pub(crate) lock: Option<Arc<File>>,
    /// The connections to the file, for whoever needs all of them at once.
    #[cfg(feature = "sqlite")]
    connections: Option<Arc<tokio::sync::Mutex<sqlx::SqlitePool>>>,
}

/// The error code of [`Store::open`] while another store uses the file.
pub const STORE_IN_USE_CODE: &str = "store.in_use";

impl Store {
    /// Keeps everything in memory, for as long as the process runs.
    pub fn in_memory() -> Self {
        Self {
            sessions: Arc::new(InMemorySessionService::new()),
            actions: Arc::new(InMemoryActionLedger::new()),
            approvals: Arc::new(InMemoryApprovalStore::new()),
            checkpoints: Arc::new(MemoryCheckpointer::new()),
            lock: None,
            #[cfg(feature = "sqlite")]
            connections: None,
        }
    }

    /// Keeps everything in the SQLite file at `path`, which is created when it does not exist.
    ///
    /// Every write is synced to disk before it counts.
    ///
    /// The file belongs to one store at a time, as another one would take the calls that run
    /// for those of a killed process. A lock on a second file, named like the first with
    /// `-lock` at its end, sees to that until the store and its clones are gone and every
    /// orchestrator that uses it has [shut down](crate::Orchestrator::shutdown), or is gone with
    /// its sessions.
    ///
    /// # Errors
    ///
    /// Returns an error with the code [`STORE_IN_USE_CODE`] while another store uses the file,
    /// here or in another process. Also when the file cannot be opened, or was written by a
    /// newer version.
    #[cfg(feature = "sqlite")]
    pub async fn open(path: impl AsRef<std::path::Path>) -> Result<Self> {
        use data_graph::checkpoint::SqliteCheckpointer;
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
        let lock = lock(path)?;
        let pool =
            SqlitePool::connect_with(options).await.map_err(|e| cannot_open(e.to_string()))?;

        let sessions = SqliteSessionService::from_pool(pool.clone());
        sessions.migrate().await?;
        let actions = SqliteActionLedger::from_pool(pool.clone());
        actions.migrate().await?;
        let approvals = SqliteApprovalStore::from_pool(pool.clone());
        approvals.migrate().await?;
        let checkpoints = SqliteCheckpointer::from_pool(pool.clone());
        let checkpoints = checkpoints.await.map_err(|e| cannot_open(e.to_string()))?;
        Ok(Self {
            sessions: Arc::new(sessions),
            actions: Arc::new(actions),
            approvals: Arc::new(approvals),
            checkpoints: Arc::new(checkpoints),
            lock: Some(Arc::new(lock)),
            connections: Some(Arc::new(tokio::sync::Mutex::new(pool))),
        })
    }

    /// Where graphs keep their checkpoints, for
    /// [`DataGraphBuilder::checkpointer_arc`](data_graph::DataGraphBuilder::checkpointer_arc).
    pub fn checkpointer(&self) -> Arc<dyn Checkpointer> {
        Arc::clone(&self.checkpoints)
    }

    /// The conversations, to list, archive or export them with the requests in
    /// [`sessions`](crate::sessions).
    ///
    /// [`Orchestrator::delete`](crate::Orchestrator::delete) deletes one. The service itself
    /// would leave its approvals, tool-call records and checkpoints behind, for the next
    /// conversation of the same name to find.
    pub fn sessions(&self) -> &Arc<dyn SessionService> {
        &self.sessions
    }

    /// Deletes a conversation, in which no turn may run, and everything that belongs to it.
    pub(crate) async fn delete(&self, app: &str, user: &str, id: &str) -> Result<()> {
        let conversation = DeleteRequest {
            app_name: app.to_string(),
            user_id: user.to_string(),
            session_id: id.to_string(),
        };
        conversation.try_identity()?;
        self.finish_writes().await?;
        self.approvals.clear(&ApprovalScope::new(app, user, id)).await?;
        let calls = session_ledger_prefix(app, user, id);
        self.actions.delete_prefix(&calls).await?;
        // The threads of a graph are named after the call that runs it.
        self.checkpoints.delete_tree(calls.trim_end_matches('/')).await.map_err(|error| {
            AdkError::session(format!("cannot delete the checkpoints of a conversation: {error}"))
        })?;
        // Last, so that a deletion that fails before leaves a conversation to delete again.
        self.sessions.delete(conversation).await
    }

    /// Waits for the writes that stopped turns have given up on, which take place all the same.
    async fn finish_writes(&self) -> Result<()> {
        // A connection is free only once its last statement is done.
        #[cfg(feature = "sqlite")]
        if let Some(connections) = &self.connections {
            let connections = connections.lock().await;
            let all = 0..connections.options().get_max_connections();
            let all = futures::future::try_join_all(all.map(|_| connections.acquire())).await;
            all.map_err(|error| AdkError::session(format!("the store is not available: {error}")))?;
        }
        Ok(())
    }
}

/// Locks the store in the file at `path` for as long as the returned file is open.
#[cfg(feature = "sqlite")]
fn lock(path: &std::path::Path) -> Result<File> {
    use ddk_core::{ErrorCategory, ErrorComponent};
    use std::fs::TryLockError;

    // Not the database itself: SQLite would lose its own locks when that is closed.
    let mut name = path.canonicalize().unwrap_or_else(|_| path.to_path_buf()).into_os_string();
    name.push("-lock");
    let cannot_lock = |error: std::io::Error| {
        AdkError::session(format!("cannot lock {}: {error}", name.display()))
    };
    let file = File::options().write(true).create(true).truncate(false).open(&name);
    let file = file.map_err(cannot_lock)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(AdkError::new(
            ErrorComponent::Session,
            ErrorCategory::Unavailable,
            STORE_IN_USE_CODE,
            format!("another process, or another store in this one, uses {}", path.display()),
        )),
        Err(TryLockError::Error(error)) => Err(cannot_lock(error)),
    }
}

// Modified for Data Graph from ADK-Rust fa30cd6e. See README.md for attribution.
//! The in-process checkpointers pass the shared conformance suite.

use std::sync::Arc;

use data_graph::checkpoint::{Checkpointer, MemoryCheckpointer};
use data_graph::conformance::CheckpointerHarness;
use data_graph::state::{Checkpoint, State};

#[derive(Default)]
struct InMemory(Arc<MemoryCheckpointer>);

#[async_trait::async_trait]
impl CheckpointerHarness for InMemory {
    async fn open(&self) -> Arc<dyn Checkpointer> {
        self.0.clone()
    }
}

mod memory {
    data_graph::checkpointer_conformance_tests!(harness = super::InMemory::default());

    #[tokio::test]
    async fn deleting_a_tree_leaves_its_neighbours() {
        super::deleting_a_tree_leaves_its_neighbours(&super::InMemory::default()).await;
    }
}

/// Wherever a thread's subgraphs are kept with it, they go with it.
async fn deleting_a_tree_leaves_its_neighbours(harness: &dyn CheckpointerHarness) {
    let store = harness.open().await;
    let gone = ["ana/1", "ana/1/inner@2", "ana/1/inner@2/deep@0"];
    let kept = ["ana/10", "ana/1x/inner@2", "ana/1%", "ANA/1/inner@2", "ana", "ana/1.5/inner@0"];
    for thread in gone.iter().chain(&kept) {
        for version in 1..=2 {
            let checkpoint = Checkpoint::new(thread, State::new(), 0, vec![]).with_version(version);
            store.save(&checkpoint).await.unwrap();
        }
    }

    store.delete_tree("ana/1").await.unwrap();

    let store = harness.open().await;
    for thread in gone {
        assert!(store.list(thread).await.unwrap().is_empty(), "{thread} is gone");
    }
    for thread in kept {
        assert_eq!(store.list(thread).await.unwrap().len(), 2, "{thread} stays");
    }
    // The thread starts afresh, and nothing under it is no error.
    store.save(&Checkpoint::new("ana/1", State::new(), 0, vec![])).await.unwrap();
    store.delete_tree("nobody").await.unwrap();
}

/// Each `open` is a new pool over one database file, as a restarted process would open.
#[cfg(feature = "sqlite")]
struct Sqlite(std::path::PathBuf);

#[cfg(feature = "sqlite")]
impl Sqlite {
    fn new() -> Self {
        Self(
            std::env::temp_dir()
                .join(format!("data-graph-conformance-{}.db", uuid::Uuid::new_v4())),
        )
    }
}

#[cfg(feature = "sqlite")]
impl Drop for Sqlite {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", self.0.display()));
        }
    }
}

#[cfg(feature = "sqlite")]
#[async_trait::async_trait]
impl CheckpointerHarness for Sqlite {
    async fn open(&self) -> Arc<dyn Checkpointer> {
        let options = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&self.0)
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .busy_timeout(std::time::Duration::from_secs(30));
        let pool = sqlx::SqlitePool::connect_with(options).await.expect("open sqlite");
        Arc::new(
            data_graph::checkpoint::SqliteCheckpointer::from_pool(pool)
                .await
                .expect("apply checkpoint schema"),
        )
    }
}

#[cfg(feature = "sqlite")]
mod sqlite {
    data_graph::checkpointer_conformance_tests!(harness = super::Sqlite::new());

    #[tokio::test]
    async fn deleting_a_tree_leaves_its_neighbours() {
        super::deleting_a_tree_leaves_its_neighbours(&super::Sqlite::new()).await;
    }
}

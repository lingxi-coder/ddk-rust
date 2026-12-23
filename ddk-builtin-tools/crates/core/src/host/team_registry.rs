// Reduced from LingXi `harness-runtime/crates/core/src/host/team_registry.rs`: only what the tools here use.
//! `TeamRegistryHandle` — narrow trait giving the bridge / TUI PULL path a way
//! to read coordinator workers WITHOUT depending on the concrete
//! `coordinator` crate.
//!
//! Mirrors the [`crate::host::task_registry::TaskRegistryHandle`] decoupling pattern:
//! the abstract read seam lives here in `traits`; the concrete impl lives in
//! `coordinator` (lowering `WorkerAgent` → [`WorkerInfo`]). Tests inject an
//! in-memory mock.
//!
//! [`WorkerInfo`] is a plain-old-data projection of the coordinator's
//! `WorkerAgent`, field-shaped to lower 1:1 onto the TUI `WorkerRow` and the
//! `client-protocol` roster DTO (added in T18). `status` is a simplified
//! wire/label string (the same convention as [`crate::host::task_registry::TaskRecord`]
//! `status`) so this crate need not import the concrete `WorkerStatus` enum.

use async_trait::async_trait;
use std::sync::RwLock;

/// Host-owned team-file activity writer. Query handlers report actual query
/// entry and stop/failure boundaries; enqueueing a mailbox message alone does
/// not imply a teammate is active.
#[async_trait]
pub trait TeamMemberActivityHandle: Send + Sync {
    async fn set_active(
        &self,
        team_name: &str,
        member_name: &str,
        active: bool,
    ) -> Result<(), String>;
}

/// Session-owned leader names for task-list resolution. The upstream store is
/// host-scoped (`ds().taskList`); desktop hosts must not share one mutable name.
static LEADER_TEAM_NAMES: RwLock<std::collections::BTreeMap<String, String>> =
    RwLock::new(std::collections::BTreeMap::new());

/// Register the implicit team's task-list identity, or remove it on teardown.
pub fn set_leader_team_name_for_session(session_id: &str, team_name: Option<&str>) {
    let mut names = LEADER_TEAM_NAMES
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(name) = team_name {
        names.insert(session_id.to_owned(), name.to_owned());
    } else {
        names.remove(session_id);
    }
}

/// Read only the calling session's implicit team identity.
#[must_use]
pub fn leader_team_name_for_session(session_id: &str) -> Option<String> {
    LEADER_TEAM_NAMES
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(session_id)
        .cloned()
}

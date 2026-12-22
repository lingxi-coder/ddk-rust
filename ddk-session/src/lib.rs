// Modified for DDK from ADK-Rust 77ec8a22 (crate name).
//! # ddk-session
//!
//! Session management and state persistence for DDK agents.
//!
//! ## Overview
//!
//! This crate provides session and state management:
//!
//! - [`InMemorySessionService`] - Simple in-memory session storage
//! - `SqliteSessionService` and `PostgresSessionService` - database backends, each behind its
//!   feature
//! - Durable stores for every backend: spend ledgers, action ledgers, approval stores, audit log
//!   stores, the lease, run, schedule, and governance state stores of the durable runtime, and
//!   the subject registries and consent stores of [`ddk_core::subject`]
//! - [`SessionSubjectData`] - A subject's sessions, exported and erased through any backend
//! - [`archive`] - Archive, unarchive and export sessions on every backend
//! - [`Session`] - Conversation session with state and events
//! - [`State`] - Key-value state with typed prefixes
//! - [`SessionService`] - Trait for custom session backends
//!
//! ## Quick Start
//!
//! ```rust
//! use ddk_session::{CreateRequest, InMemorySessionService, SessionService};
//!
//! # #[tokio::main(flavor = "current_thread")]
//! # async fn main() -> ddk_core::Result<()> {
//! let service = InMemorySessionService::new();
//!
//! // Create the session before a Runner runs against it.
//! let session = service
//!     .create(CreateRequest {
//!         app_name: "my_app".into(),
//!         user_id: "user".into(),
//!         session_id: Some("session".into()),
//!         state: Default::default(),
//!     })
//!     .await?;
//! assert_eq!(session.id(), "session");
//! # Ok(())
//! # }
//! ```
//!
//! ## State Prefixes
//!
//! ADK uses prefixes to organize state:
//!
//! | Prefix | Constant | Purpose |
//! |--------|----------|---------|
//! | `user:` | [`KEY_PREFIX_USER`] | Shared by every session of the user |
//! | `app:` | [`KEY_PREFIX_APP`] | Shared by every session of the app |
//! | `temp:` | [`KEY_PREFIX_TEMP`] | Not persisted |
//!
//! ## Feature flags
//!
//! No feature is on by default; [`InMemorySessionService`] needs none.
//!
//! | Feature | Enables |
//! |---------|---------|
//! | `sqlite` | `SqliteSessionService` |
//! | `database` | Alias for `sqlite` |
//! | `postgres` | `PostgresSessionService`, with TLS |
#![allow(clippy::result_large_err)]
#![deny(missing_docs)]

#[cfg(any(feature = "sqlite", feature = "postgres"))]
/// SQL-backed approval stores for calls held for confirmation.
pub mod approval;
pub mod archive;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
/// SQL-backed audit log stores for signed, Merkle-hashed audit logs.
pub mod audit_log;
/// A session service that writes nothing lasting for a subject without its consent.
pub mod consent_gate;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
mod durable_sql;
/// Event types and the [`Events`] trait for accessing session event history.
pub mod event;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
/// SQL-backed governance state stores for a kill switch shared by every replica.
pub mod governance_state;
pub mod history;
/// In-memory session backend for testing and lightweight use cases.
pub mod inmemory;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
/// SQL-backed lease stores with fencing epochs.
pub mod lease;
/// Schema migration utilities for database-backed session stores.
pub mod migration;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
/// SQL-backed durable run queues.
pub mod run_store;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
/// SQL-backed schedule stores.
pub mod schedule;
/// Session service trait and request/response types.
pub mod service;
/// The [`Session`] trait and state key prefix constants.
pub mod session;
/// State access traits ([`State`] and [`ReadonlyState`]).
pub mod state;
/// Shared utilities for extracting and merging state deltas across backends.
pub mod state_utils;
pub mod subject;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
/// SQL-backed subject registries and consent stores.
pub mod subject_sql;

#[cfg(feature = "postgres")]
/// PostgreSQL session backend.
pub mod postgres;
#[cfg(feature = "postgres")]
/// PostgreSQL-backed action ledger for non-idempotent tool calls.
pub mod postgres_action_ledger;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
/// SQL-backed spend ledgers shared by model calls and payments.
pub mod spend;
#[cfg(feature = "sqlite")]
/// SQLite session backend.
pub mod sqlite;
#[cfg(feature = "sqlite")]
/// SQLite-backed action ledger for non-idempotent tool calls.
pub mod sqlite_action_ledger;

pub use archive::{
    ARCHIVE_AUTHOR, ARCHIVE_KEY, ArchiveMark, SESSION_BUNDLE_FORMAT, SessionBundle, ensure_writable,
};
pub use consent_gate::ConsentGatedSessionService;
pub use event::{Event, EventActions, Events};
pub use history::{
    FORK_ORIGIN_KEY, ForkOrigin, ForkRequest, HistoryChange, HistoryEdit, HistoryOperation,
    HistoryOutcome, HistoryRewrite, ImportSessionRequest, RewriteHistoryRequest, RewrittenHistory,
    SessionHistory,
};
pub use inmemory::InMemorySessionService;
pub use service::{
    AppendEventRequest, CreateRequest, DeleteRequest, GetRequest, ListRequest, SessionService,
};
pub use session::{KEY_PREFIX_APP, KEY_PREFIX_TEMP, KEY_PREFIX_USER, Session};
pub use state::{ReadonlyState, State};
pub use state_utils::{extract_state_deltas, merge_states};
pub use subject::SessionSubjectData;
#[cfg(feature = "postgres")]
pub use subject_sql::{PostgresConsentStore, PostgresSubjectRegistry};
#[cfg(feature = "sqlite")]
pub use subject_sql::{SqliteConsentStore, SqliteSubjectRegistry};

#[cfg(feature = "postgres")]
pub use approval::PostgresApprovalStore;
#[cfg(feature = "sqlite")]
pub use approval::SqliteApprovalStore;
#[cfg(feature = "postgres")]
pub use audit_log::PostgresAuditLogStore;
#[cfg(feature = "sqlite")]
pub use audit_log::SqliteAuditLogStore;
#[cfg(feature = "postgres")]
pub use governance_state::PostgresGovernanceStateStore;
#[cfg(feature = "sqlite")]
pub use governance_state::SqliteGovernanceStateStore;
#[cfg(feature = "postgres")]
pub use lease::PostgresLeaseStore;
#[cfg(feature = "sqlite")]
pub use lease::SqliteLeaseStore;
#[cfg(feature = "postgres")]
pub use postgres_action_ledger::PostgresActionLedger;
#[cfg(feature = "postgres")]
pub use run_store::PostgresRunStore;
#[cfg(feature = "sqlite")]
pub use run_store::SqliteRunStore;
#[cfg(feature = "postgres")]
pub use schedule::PostgresScheduleStore;
#[cfg(feature = "sqlite")]
pub use schedule::SqliteScheduleStore;
#[cfg(feature = "postgres")]
pub use spend::PostgresSpendLedger;
#[cfg(feature = "sqlite")]
pub use spend::SqliteSpendLedger;
#[cfg(feature = "sqlite")]
pub use sqlite::SqliteSessionService;
#[cfg(feature = "sqlite")]
pub use sqlite_action_ledger::SqliteActionLedger;

#[cfg(feature = "postgres")]
pub use postgres::PostgresSessionService;

/// The README, whose examples are compiled with the documentation tests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme {}

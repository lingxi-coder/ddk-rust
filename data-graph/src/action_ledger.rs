// Modified for Data Graph from ADK-Rust fa30cd6e. See README.md for attribution.
//! Storage for node executions that must be deduplicated.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use thiserror::Error;

/// Returns a stable digest of `value` in canonical JSON form, as `fnv1a128:<hex>`.
///
/// Object keys are sorted at every level, so structurally equal values produce
/// the same digest, in every process and release. The ledger stores digests
/// rather than arguments or results, so it never holds payment details or other
/// node payloads. The digest identifies a payload; it is not a cryptographic
/// hash and does not prove that a payload was not altered.
///
/// # Example
///
/// ```rust
/// use data_graph::action_ledger::json_digest;
/// use serde_json::json;
///
/// let a = json_digest(&json!({ "amount": 50, "currency": "USD" }));
/// let b = json_digest(&json!({ "currency": "USD", "amount": 50 }));
/// assert_eq!(a, b);
/// assert!(a.starts_with("fnv1a128:"));
/// ```
pub fn json_digest(value: &Value) -> String {
    const OFFSET_BASIS: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;

    let mut canonical = String::new();
    write_canonical(value, &mut canonical);
    let hash = canonical
        .bytes()
        .fold(OFFSET_BASIS, |hash, byte| (hash ^ u128::from(byte)).wrapping_mul(PRIME));
    format!("fnv1a128:{hash:032x}")
}

/// The result of a ledgered call, recorded by [`ActionLedger::complete`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
#[non_exhaustive]
pub enum ActionOutcome {
    /// The node returned a value.
    #[serde(rename_all = "camelCase")]
    Succeeded {
        /// [`json_digest`] of the value the node returned.
        result_digest: String,
    },
    /// The node failed or declined before performing the call.
    #[serde(rename_all = "camelCase")]
    Failed {
        /// The error or refusal message.
        error: String,
    },
}

/// One node call recorded in the ledger.
///
/// # Example
///
/// ```rust
/// use data_graph::action_ledger::{ActionRecord, NodeEffect};
/// use serde_json::json;
///
/// let record = ActionRecord::new(
///     "app/user/session/inv-1/call-1",
///     "payments_checkout_complete",
///     &json!({ "transactionId": "tx-1" }),
///     NodeEffect::NonIdempotent,
/// );
/// assert!(!record.is_completed());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionRecord {
    /// The call's idempotency key.
    pub key: String,
    /// The name of the node that was called.
    pub node_name: String,
    /// [`json_digest`] of the call arguments.
    pub args_digest: String,
    /// The effect the node declared when the call began.
    pub effect: NodeEffect,
    /// When the call began.
    pub started_at: DateTime<Utc>,
    /// The recorded outcome, or `None` while the call is in flight or after it
    /// ended without one (crash, timeout, cancellation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<ActionOutcome>,
    /// When the outcome was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<DateTime<Utc>>,
}

impl ActionRecord {
    /// Creates a record for a call that begins now.
    pub fn new(
        key: impl Into<String>,
        node_name: impl Into<String>,
        args: &Value,
        effect: NodeEffect,
    ) -> Self {
        Self {
            key: key.into(),
            node_name: node_name.into(),
            args_digest: json_digest(args),
            effect,
            started_at: Utc::now(),
            outcome: None,
            completed_at: None,
        }
    }

    /// Returns `true` once an outcome has been recorded.
    pub fn is_completed(&self) -> bool {
        self.outcome.is_some()
    }
}
/// Writes `value` as canonical JSON, with object keys sorted at every level.
pub(crate) fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String((*key).clone()).to_string());
                out.push(':');
                write_canonical(&map[*key], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum NodeEffect {
    /// Reads without changing anything.
    ReadOnly,
    /// Changes state, but repeating a call with the same arguments leaves the
    /// same state as making it once.
    Idempotent,
    /// Changes state, and repeating a call repeats the change — a payment, an
    /// email, an order.
    NonIdempotent,
}

impl NodeEffect {
    /// Returns `true` when repeating a call cannot repeat a side effect.
    pub fn is_retry_safe(self) -> bool {
        match self {
            Self::ReadOnly | Self::Idempotent => true,
            Self::NonIdempotent => false,
        }
    }
}

/// Errors from an action ledger.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ActionLedgerError {
    /// An execution already claimed this key.
    #[error("action ledger already holds a record for key '{0}'")]
    DuplicateKey(String),
    /// No execution has claimed this key.
    #[error("action ledger has no record for key '{0}'")]
    MissingKey(String),
    /// The outcome was already recorded.
    #[error("action ledger record '{0}' already has an outcome")]
    AlreadyCompleted(String),
    /// The ledger could not be read or written.
    #[error("action ledger storage failed: {0}")]
    Storage(String),
}

type Result<T> = std::result::Result<T, ActionLedgerError>;

pub(crate) const NOT_RUN_PREFIX: &str = "not run: ";

pub(crate) fn not_run_text(reason: &str) -> String {
    format!("{NOT_RUN_PREFIX}{reason}")
}

pub(crate) fn is_not_run(text: &str) -> bool {
    text.starts_with(NOT_RUN_PREFIX)
}

/// Store for calls that must be claimed once and replayed by their outcome.
#[async_trait]
pub trait ActionLedger: std::fmt::Debug + Send + Sync {
    /// Records that a call is about to execute.
    ///
    /// # Errors
    ///
    /// Returns an error when a record already exists under `record.key`, or when
    /// the record cannot be stored. Either way the call must not execute.
    async fn begin(&self, record: &ActionRecord) -> Result<()>;

    /// Records the outcome of a call that [`begin`](Self::begin) recorded.
    ///
    /// # Errors
    ///
    /// Returns an error when no record exists under `key`, when one already has
    /// an outcome, or when the outcome cannot be stored.
    async fn complete(&self, key: &str, outcome: ActionOutcome) -> Result<()>;

    /// Returns the record stored under `key`, if any.
    ///
    /// # Errors
    ///
    /// Returns an error when the ledger cannot be read.
    async fn get(&self, key: &str) -> Result<Option<ActionRecord>>;
}

/// Process-local action ledger.
#[derive(Debug, Default)]
pub struct InMemoryActionLedger {
    records: tokio::sync::RwLock<HashMap<String, ActionRecord>>,
}

impl InMemoryActionLedger {
    /// Creates an empty ledger.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl ActionLedger for InMemoryActionLedger {
    async fn begin(&self, record: &ActionRecord) -> Result<()> {
        let mut records = self.records.write().await;
        if records.contains_key(&record.key) {
            return Err(ActionLedgerError::DuplicateKey(record.key.clone()));
        }
        records.insert(record.key.clone(), record.clone());
        Ok(())
    }

    async fn complete(&self, key: &str, outcome: ActionOutcome) -> Result<()> {
        let mut records = self.records.write().await;
        let record =
            records.get_mut(key).ok_or_else(|| ActionLedgerError::MissingKey(key.to_string()))?;
        if record.outcome.is_some() {
            return Err(ActionLedgerError::AlreadyCompleted(key.to_string()));
        }
        record.outcome = Some(outcome);
        record.completed_at = Some(Utc::now());
        Ok(())
    }

    async fn get(&self, key: &str) -> Result<Option<ActionRecord>> {
        Ok(self.records.read().await.get(key).cloned())
    }
}

#[cfg(feature = "sqlite")]
mod sqlite;
#[cfg(feature = "sqlite")]
pub use sqlite::SqliteActionLedger;

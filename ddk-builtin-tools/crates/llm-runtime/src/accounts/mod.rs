// Reduced from LingXi `harness-runtime/crates/llm-runtime/src/accounts/mod.rs`: only what the tools here use.
//! Host-owned account health and bounded selection. No credential material is
//! retained here. Stores execute each operation atomically; network I/O never
//! runs under a store lock.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureScope {
    Account,
    Model(String),
    Endpoint(String),
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountUnavailable {
    pub account_id: String,
    pub reason: String,
    pub scope: FailureScope,
    pub retryable: bool,
    pub recovery_at_ms: Option<u64>,
}

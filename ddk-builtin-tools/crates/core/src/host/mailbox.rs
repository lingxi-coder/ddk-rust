// Reduced from LingXi `harness-runtime/crates/core/src/host/mailbox.rs`: only what the tools here use.
//! `MailboxRouterHandle` — narrow trait abstracting
//! `coordinator::MailboxRouter::route` so `SendMessageTool` in `lingxi-tools`
//! can dispatch without taking a cyclic dep on `lingxi-coordinator`.
//!
//! Concrete impl lives in `lingxi-coordinator`. Tests inject a recording mock.

use crate::types::utf16_json::Utf16JsonProjection;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::time::SystemTime;
use thiserror::Error;

/// One message routed across teammates.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MailboxMessage {
    /// Caller-assigned message id for idempotency.
    pub message_id: String,
    /// Plain-text message body, preserving the original UTF-16 source units.
    #[serde(with = "crate::types::utf16_json::raw_json_serde")]
    pub content: Utf16JsonProjection,
    /// Optional model-visible summary, preserving source units and the current
    /// JSON contract (`null` when absent; missing input defaults to `None`).
    #[serde(
        default,
        serialize_with = "crate::types::utf16_json::raw_json_serde::serialize_option",
        deserialize_with = "crate::types::utf16_json::raw_json_serde::deserialize_option"
    )]
    pub summary: Option<Utf16JsonProjection>,
    /// Wall-clock send time.
    pub timestamp: SystemTime,
    /// Sender's assigned teammate color, if any (claude-code `getTeammateColor()`,
    /// `TaskUpdateTool.ts:279,294`). UI-only metadata carried on the mailbox
    /// message so the recipient can colorize the sender. `None` when the sender
    /// has no assigned color (e.g. the main-thread leader / `'team-lead'`), in
    /// which case the field is omitted from the serialized message — byte-faithful
    /// with claude-code's `color: undefined` (the key is dropped by JSON).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
}

/// Ack returned by [`MailboxRouterHandle::route`].
///
/// `claim_window_secs` is byte-locked to `30` — the spec §7 line 498
/// teammate-claim window.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteAck {
    /// Wall-clock time the recipient mailbox accepted the message.
    pub claimed_at: SystemTime,
    /// Window during which the recipient must acknowledge. Locked to 30s.
    pub claim_window_secs: u64,
}

/// Failure modes for [`MailboxRouterHandle::route`].
#[derive(Debug, Error)]
pub enum MailboxError {
    /// The recipient is not registered with the router.
    #[error("Mailbox: recipient not found: {0}")]
    NotFound(String),
    /// The recipient's inbox is full.
    #[error("Mailbox: inbox full")]
    Full,
    /// The recipient's inbox is closed.
    #[error("Mailbox: closed")]
    Closed,
    /// Any other internal failure.
    #[error("Mailbox: internal error: {0}")]
    Internal(String),
}

/// Route-a-message seam used by `SendMessageTool`.
#[async_trait]
pub trait MailboxRouterHandle: Send + Sync {
    /// Assigned team palette color for a currently registered identity.
    async fn teammate_color(&self, _name: &str) -> Option<String> {
        None
    }

    /// Route `message` from `from_agent` to `to_agent`.
    async fn route(
        &self,
        from_agent: &str,
        to_agent: &str,
        message: MailboxMessage,
    ) -> Result<RouteAck, MailboxError>;
}

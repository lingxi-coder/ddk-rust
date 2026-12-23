// Reduced from LingXi `harness-runtime/crates/core/src/host/handback.rs`: only what the tools here use.
//! Ordinary subagent reporting contracts. A receipt means recipient-owned
//! queue admission; history consumption is a separate acknowledgment.
//!
//! Persisted metadata cannot mint [`HandbackRunToken`]. The lifecycle owner
//! publishes a new token before starting each run and checks its registration
//! identity together with the run key. Birth ancestry stays outside this module:
//! the reporting recipient may change without changing the creator.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::types::{utf16_json::Utf16JsonProjection, AgentId, MessageId, SessionId};
pub const HANDBACK_ENFORCEMENT_LIMIT: u8 = 3;
pub const HANDBACK_DELIVERED: &str = "Report delivered to your caller.";
pub const HANDBACK_INACTIVE: &str = "Nothing was sent: SubagentHandback is not active for this agent. Write your report as plain text instead.";
pub const HANDBACK_DUPLICATE: &str = "Nothing was sent: your report was already delivered (SubagentHandback delivers one report). Use SendMessage for anything further, then stop.";
pub const HANDBACK_MAIN_REJECTED: &str =
    "Nothing was sent: the main conversation did not accept the message.";
pub const HANDBACK_CALLER_GONE: &str =
    "Nothing was sent: the agent that spawned you is no longer running.";

/// Pins a recipient to one activation of one conversation, including clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HandbackSessionScope {
    pub session_id: SessionId,
    pub activation_epoch: u64,
}

/// Persistable run identity; this metadata alone is never dispatch authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HandbackRunKey {
    pub scope: HandbackSessionScope,
    pub agent_id: AgentId,
    pub run_epoch: u64,
}

/// Host-minted, process-local capability. It deliberately implements no serde.
#[derive(Clone, PartialEq, Eq)]
pub struct HandbackRunToken {
    registration_id: MessageId,
    run: HandbackRunKey,
}

impl std::fmt::Debug for HandbackRunToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandbackRunToken")
            .field("run", &self.run)
            .finish_non_exhaustive()
    }
}

impl HandbackRunToken {
    /// Mint only during the lifecycle owner's registered startup transaction.
    /// The owner must retain and compare this exact token, not merely its key.
    #[must_use]
    pub fn mint(run: HandbackRunKey) -> Self {
        Self {
            registration_id: MessageId::new(),
            run,
        }
    }

    #[must_use]
    pub fn run(&self) -> HandbackRunKey {
        self.run
    }

    /// For trusted registration lookup, never for prompts or request JSON.
    #[must_use]
    pub fn registration_id(&self) -> MessageId {
        self.registration_id
    }
}

/// Mutable reporting owner, independent of immutable creator ancestry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HandbackRecipient {
    Main {
        scope: HandbackSessionScope,
    },
    Agent {
        scope: HandbackSessionScope,
        agent_id: AgentId,
    },
}

impl HandbackRecipient {
    #[must_use]
    pub fn scope(self) -> HandbackSessionScope {
        match self {
            Self::Main { scope } | Self::Agent { scope, .. } => scope,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandbackDisposition {
    Send,
    Flagged,
    Withheld,
}

/// The full sanitized report, even when the inbox carries a persisted pointer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandbackReport {
    /// Sanitized report string, retained as raw JSON so JavaScript UTF-16
    /// strings survive state persistence without replacement.
    #[serde(with = "crate::types::utf16_json::raw_json_serde")]
    pub text: Utf16JsonProjection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Stable proposed identity becomes an admission receipt only after queue commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandbackReceipt {
    pub run: HandbackRunKey,
    pub recipient: HandbackRecipient,
    pub message_id: MessageId,
}

/// Dynamic state saved with a retained agent, separately from its launch recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandbackState {
    pub active: bool,
    pub run: HandbackRunKey,
    pub recipient: HandbackRecipient,
    pub fallback_main: HandbackSessionScope,
    #[serde(default)]
    pub bounce_count: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<HandbackReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<HandbackReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<HandbackDisposition>,
}

impl HandbackState {
    /// Native enforcement does not bounce auxiliary queries or resting owners
    /// waiting on their own background work. No admission means no allowance
    /// was consumed; at most three enforcement reminders are emitted per run.
    pub fn next_bounce(&mut self, auxiliary: bool, waiting_on_owned_work: bool) -> Option<u8> {
        if !self.active
            || self.receipt.is_some()
            || auxiliary
            || waiting_on_owned_work
            || self.bounce_count >= HANDBACK_ENFORCEMENT_LIMIT
        {
            return None;
        }
        self.bounce_count += 1;
        Some(self.bounce_count)
    }
}

/// Trusted lifecycle input. None of these fields are model tool parameters.
#[derive(Debug, Clone)]
pub struct BeginHandbackRun {
    pub agent_id: AgentId,
    pub scope: HandbackSessionScope,
    pub active: bool,
    pub caller: Option<HandbackRecipient>,
    pub resumer: HandbackRecipient,
    pub restored_state: Option<HandbackState>,
    pub restored_history: Vec<HandbackState>,
}

/// Invocation-local classifier result, never inferred from report prose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReportReview {
    Passed,
    Blocked {
        reason: String,
    },
    Refused,
    Unavailable {
        model: String,
        http_status: Option<u16>,
        error_kind: Option<String>,
        failure_kind: Option<String>,
    },
}

impl ReportReview {
    #[must_use]
    pub fn flagged(&self) -> bool {
        matches!(self, Self::Blocked { .. } | Self::Refused)
    }
}

/// The sender is always a peer. The serde tag prevents a persisted human origin
/// from being reconstructed as a Handback message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename = "peer")]
pub struct HandbackPeerOrigin {
    pub scope: HandbackSessionScope,
    pub sender_agent_id: AgentId,
    pub sender_task_id: String,
    pub from: String,
    pub name: Option<String>,
    pub flagged: bool,
}

impl<'de> Deserialize<'de> for HandbackPeerOrigin {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // serde's internally tagged *struct* serializer writes the tag, but
        // its derived struct deserializer does not validate that tag. Require
        // it explicitly at this persisted trust boundary.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            kind: String,
            scope: HandbackSessionScope,
            sender_agent_id: AgentId,
            sender_task_id: String,
            from: String,
            name: Option<String>,
            flagged: bool,
        }
        let wire = Wire::deserialize(deserializer)?;
        if wire.kind != "peer" {
            return Err(serde::de::Error::custom("handback origin must be peer"));
        }
        Ok(Self {
            scope: wire.scope,
            sender_agent_id: wire.sender_agent_id,
            sender_task_id: wire.sender_task_id,
            from: wire.from,
            name: wire.name,
            flagged: wire.flagged,
        })
    }
}

/// Typed peer delivery. Processing flags are fixed by this message kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandbackEnvelope {
    pub receipt: HandbackReceipt,
    pub origin: HandbackPeerOrigin,
    /// Exact native preview/framing string, preserved as a raw JSON root string.
    #[serde(with = "crate::types::utf16_json::raw_json_serde")]
    pub body: Utf16JsonProjection,
}

impl HandbackEnvelope {
    /// Check the immutable scope and sender claims before admitting anything.
    #[must_use]
    pub fn validate(&self) -> bool {
        self.receipt.run.scope == self.origin.scope
            && self.receipt.run.agent_id == self.origin.sender_agent_id
            && self.origin.sender_task_id == self.receipt.run.agent_id.to_string()
            && self.receipt.recipient.scope() == self.origin.scope
            && self.body.string_at("").is_some()
    }

    #[must_use]
    pub fn is_meta(&self) -> bool {
        true
    }
}

struct RestoreBatchState {
    remaining: std::sync::atomic::AtomicUsize,
    ready: tokio::sync::Notify,
}

struct RestoreParticipantInner {
    state: std::sync::Arc<RestoreBatchState>,
    arrived: std::sync::atomic::AtomicBool,
}

impl RestoreParticipantInner {
    fn arrive(&self) {
        use std::sync::atomic::Ordering;
        if !self.arrived.swap(true, Ordering::AcqRel)
            && self.state.remaining.fetch_sub(1, Ordering::AcqRel) == 1
        {
            self.state.ready.notify_waiters();
        }
    }
}

impl Drop for RestoreParticipantInner {
    fn drop(&mut self) {
        self.arrive();
    }
}

/// Non-serialized startup barrier; cloning preserves one arrival per actor.
#[derive(Clone)]
pub struct HandbackRestoreParticipant(std::sync::Arc<RestoreParticipantInner>);

impl PartialEq for HandbackRestoreParticipant {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for HandbackRestoreParticipant {}

impl std::fmt::Debug for HandbackRestoreParticipant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HandbackRestoreParticipant(<host startup gate>)")
    }
}

/// Prepared outside task locks. Sanitization and real persistence are performed
/// by the tool/host; framing alone is not the native security neutralizer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedHandbackReport {
    pub message_id: MessageId,
    pub report: HandbackReport,
    /// Exact framed report body, preserved as a raw JSON root string.
    pub body: Utf16JsonProjection,
    pub sender_name: String,
    /// Registered sender name, or its real persistent AgentId. The display
    /// name above may instead be an anonymous agent's resolved type.
    pub sender_id: String,
    pub sender_task_id: String,
    pub agent_type: String,
    pub flagged: bool,
}

impl PreparedHandbackReport {
    #[must_use]
    pub fn envelope(&self, run: HandbackRunKey, recipient: HandbackRecipient) -> HandbackEnvelope {
        HandbackEnvelope {
            receipt: HandbackReceipt {
                run,
                recipient,
                message_id: self.message_id,
            },
            origin: HandbackPeerOrigin {
                scope: run.scope,
                sender_agent_id: run.agent_id,
                sender_task_id: run.agent_id.to_string(),
                from: self.sender_id.clone(),
                name: (!self.sender_name.is_empty()).then(|| self.sender_name.clone()),
                flagged: self.flagged,
            },
            body: self.body.clone(),
        }
    }
}

/// Task-owned result after validating the token, caller and admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandbackAdmissionOutcome {
    Admitted(HandbackReceipt),
    Duplicate,
    Inactive,
    CallerGone,
    Rejected,
    StaleRun,
}

impl HandbackAdmissionOutcome {
    #[must_use]
    pub fn message(&self) -> &'static str {
        match self {
            Self::Admitted(_) => HANDBACK_DELIVERED,
            Self::Duplicate => HANDBACK_DUPLICATE,
            Self::Inactive | Self::StaleRun => HANDBACK_INACTIVE,
            Self::CallerGone => HANDBACK_CALLER_GONE,
            Self::Rejected => HANDBACK_MAIN_REJECTED,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HandbackAdmissionError {
    #[error("reporting admission is unavailable")]
    Unavailable,
    #[error("reporting conversation activation is stale")]
    StaleScope,
    #[error("reporting admission rejected: {reason}")]
    Rejected { reason: String },
}

/// Main conversation queue admission. Implementations must commit queue
/// acceptance independently of the parent's turn gate, and settle an accepted
/// transaction even if the reporting tool's future is dropped.
#[async_trait]
pub trait ReportingAdmission: Send + Sync {
    async fn main_scope(&self) -> Option<HandbackSessionScope>;
    async fn admit(&self, envelope: HandbackEnvelope) -> Result<(), HandbackAdmissionError>;
}

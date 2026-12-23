// Reduced from LingXi `harness-runtime/crates/core/src/host/observer_pairing.rs`: only what the tools here use.
//! Observer pairings — the runtime state behind observer agents, ported from
//! claude-code 2.1.270 (`session.observers`).
//!
//! A pairing binds an OBSERVED agent to the OBSERVER agent watching it. It is
//! keyed by the observed agent (the main session uses the literal key
//! [`MAIN_PAIRING_KEY`], oracle `jW`), and it is the thing `ObserverReport`
//! resolves its destination from — an observer never names a recipient.
//!
//! This is runtime state, not session state: it holds an undelivered digest
//! buffer and the context a delivery runs under, so it is attached to the
//! session with `#[serde(skip)]` rather than persisted. The oracle does the
//! same — what survives a restart is a POINTER (`observerTaskId` +
//! `armingPermissionMode`) written next to the observed task, which the resume
//! path re-arms from.

use crate::host::subagent_spawn::ObserverSpec;
use crate::types::AgentId;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Where a pairing is in its life. The oracle keeps a terminal pairing in the
/// map rather than deleting it, so a later report is refused with a reason
/// instead of looking like a pairing that never existed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingState {
    /// Delivering, and accepting reports.
    Armed,
    /// Permission refused the observer at arm time. Terminal.
    Denied,
    /// The observer was stopped by the user. Terminal.
    Stopped,
    /// The observed agent finished, so the pairing was swept. Terminal.
    Retired,
}

impl PairingState {
    /// Only an armed pairing delivers or accepts a report.
    #[must_use]
    pub const fn is_armed(self) -> bool {
        matches!(self, Self::Armed)
    }
}

/// One queued digest awaiting delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedDigest {
    /// The rendered digest.
    pub digest: String,
    /// The user message that triggered this batch, when there was one.
    pub trigger: Option<String>,
}

/// A live observed↔observer binding.
#[derive(Debug, Clone)]
pub struct ObserverPairing {
    /// The observer agent's own task id — what `ObserverReport` is matched on.
    pub observer_task_id: AgentId,
    /// The observer's agent type.
    pub observer_agent_type: String,
    /// The observed agent's task id. `None` for the main session.
    pub observed_task_id: Option<AgentId>,
    /// Slugged display name of the observed agent, used in the digest envelope.
    pub observed_envelope_name: String,
    /// Where a report is delivered. `None` means the main session.
    pub report_target_task_id: Option<AgentId>,
    /// Display name of the report target, for the brief and the refusal text.
    pub report_target_name: String,
    /// Set when the observed agent is a coordinator's WORKER: the report goes
    /// to the coordinator, so the brief tells the observer to name the worker.
    pub via_worker_name: Option<String>,
    /// The declaration's own instruction, appended after the digest postamble.
    pub observer_message: Option<String>,
    /// Whether the declaration propagates to the observed agent's own spawns.
    pub fanout_to_subagents: bool,
    /// How deep observer-only fanout has gone.
    pub fanout_depth: u32,
    /// Lifecycle.
    pub state: PairingState,
    /// Digests queued but not yet delivered.
    pub buffer: Vec<QueuedDigest>,
    /// Whether a delivery loop is already draining [`Self::buffer`].
    pub delivering: bool,
    /// Whether the observer's first run has been spawned.
    pub first_run_done: bool,
}

impl ObserverPairing {
    /// A fresh armed pairing.
    #[must_use]
    pub fn armed(
        observer_task_id: AgentId,
        spec: &ObserverSpec,
        observed_envelope_name: String,
        report_target_name: String,
    ) -> Self {
        Self {
            observer_task_id,
            observer_agent_type: spec.agent.clone(),
            observed_task_id: None,
            observed_envelope_name,
            report_target_task_id: None,
            report_target_name,
            via_worker_name: None,
            observer_message: spec.message.clone(),
            fanout_to_subagents: spec.observe_subagents,
            fanout_depth: 0,
            state: PairingState::Armed,
            buffer: Vec::new(),
            delivering: false,
            first_run_done: false,
        }
    }
}

/// What a pairing needs about the OBSERVED agent, captured while its spawn
/// request is still intact.
///
/// The observer is spawned from a REWRITTEN copy of that request — its
/// `observer` declaration and `name` are cleared and its `description` is
/// rewritten to `"<observer>@<observed>"` — so nothing about the observed
/// agent can be recovered from it afterwards. Reading the observed identity
/// off that copy names the wrong agent and arms nothing; this type exists so
/// that is not possible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObserverPairingSeed {
    /// The declaration, which the observer's own request no longer carries.
    pub spec: ObserverSpec,
    /// The OBSERVED agent's display name, before slugging.
    pub observed_name: String,
    /// The coordinator that spawned the observed agent, when it is a worker.
    pub observed_creator: Option<AgentId>,
    /// That coordinator's DISPLAY name. The brief says "it delivers to X" and
    /// the refusal names X, so an agent id here would put a uuid in front of a
    /// model. `None` falls back to the id.
    pub observed_creator_name: Option<String>,
}

/// The session's pairing table (oracle `session.observers`).
#[derive(Debug, Default)]
pub struct ObserverPairings {
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    pairings: HashMap<String, ObserverPairing>,
    /// Oracle `mainSlotBlocked`: once the main pairing is stopped, the slot
    /// stays blocked so it is not silently re-armed for the same session.
    main_slot_blocked: bool,
}

impl ObserverPairings {
    /// Empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Oracle `KJe`: the pairing filed under `key`, whatever its state.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<ObserverPairing> {
        self.lock().pairings.get(key).cloned()
    }

    /// File a pairing under `key`, replacing any previous one.
    pub fn insert(&self, key: impl Into<String>, pairing: ObserverPairing) {
        self.lock().pairings.insert(key.into(), pairing);
    }

    /// Oracle `qAt`: is `agent` the observer of ANY pairing, armed or not?
    ///
    /// Deliberately broader than [`Self::armed_for_observer`]: it gates
    /// `SendMessage`, and an observer whose pairing has gone terminal must
    /// still be told to use `ObserverReport` rather than handed a messaging
    /// path it never had.
    #[must_use]
    pub fn is_observer(&self, agent: &AgentId) -> bool {
        self.lock()
            .pairings
            .values()
            .any(|p| &p.observer_task_id == agent)
    }

    /// Whether the main pairing slot has been blocked by a stop.
    #[must_use]
    pub fn main_slot_blocked(&self) -> bool {
        self.lock().main_slot_blocked
    }

    /// Queue a digest for delivery. Returns false when the pairing is missing
    /// or terminal, which is the oracle's early `return` in `cBn`.
    pub fn enqueue(&self, key: &str, digest: QueuedDigest) -> bool {
        let mut inner = self.lock();
        let Some(p) = inner.pairings.get_mut(key) else {
            return false;
        };
        if !p.state.is_armed() {
            return false;
        }
        p.buffer.push(digest);
        true
    }
}

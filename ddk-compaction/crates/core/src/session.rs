// Reduced from LingXi `harness-runtime/crates/core/src/session.rs`: only the active goal.
//! The goal a session works on.

use crate::types::utf16_json::Utf16JsonProjection;
use serde::{Deserialize, Serialize};
use std::time::SystemTime;

/// How a goal came to be active — the `origin` field of every `tengu_goal_*`
/// analytics event.
///
/// Upstream 2.1.267 resolves it in `y(e,t)` (`src_161508826.js`), which reads a
/// `queuedGoalOrigin` staged by `ProposeGoal` and otherwise returns the literal
/// `"user"`, so the value is never absent. Model proposals stage their origin
/// with the queued kickoff; activation still follows the ordinary `/goal` path.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GoalOrigin {
    /// `y()`'s fallback: the user set this goal in this session.
    #[default]
    User,
    /// `mon` (`src_182607998.js`) — the goal came back with a resumed session.
    Restored,
    /// The model directly queued a condition explicitly requested by the user.
    ProposalDirect,
    /// The user approved a model-proposed condition.
    ProposalApproved,
}

impl GoalOrigin {
    /// The analytics spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Restored => "restored",
            Self::ProposalDirect => "proposal_direct",
            Self::ProposalApproved => "proposal_approved",
        }
    }
}

/// Active session-scoped `/goal` state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActiveGoalState {
    /// Model pause reason, scoped to the live session until a human submits input.
    #[serde(skip)]
    pub paused_reason: Option<String>,
    /// User-supplied goal condition.
    #[serde(with = "crate::types::utf16_json::raw_json_serde")]
    pub condition: Utf16JsonProjection,
    /// When the goal became active.
    pub set_at: SystemTime,
    /// Most recent stop-time evaluation reason, when available.
    #[serde(
        default,
        serialize_with = "crate::types::utf16_json::raw_json_serde::serialize_option",
        deserialize_with = "crate::types::utf16_json::raw_json_serde::deserialize_option"
    )]
    pub last_reason: Option<Utf16JsonProjection>,
    /// Number of completed Stop evaluations for this goal.
    #[serde(default)]
    pub iterations: u64,
    /// Cumulative session output tokens when the goal was set.
    #[serde(default)]
    pub tokens_at_start: u64,
    /// How the goal became active. Upstream keeps `origin` on the in-memory
    /// app-state object only — the persisted `goal_status` schema is
    /// `{condition, iterations, set_at, tokens_at_start, last_reason}` — so this
    /// is `skip`ped rather than added to a pinned wire shape. It survives a
    /// compact boundary through
    /// [`CompactActiveGoalState`](../../protocol/messages/struct.CompactActiveGoalState.html),
    /// which mirrors upstream's raw dump of the same object, and the resume fold
    /// re-derives it as [`GoalOrigin::Restored`] regardless of what was stored.
    #[serde(skip)]
    pub origin: GoalOrigin,
}

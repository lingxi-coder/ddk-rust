// Reduced from LingXi `harness-runtime/crates/llm-runtime/src/execution_context.rs`: only what the tools here use.
//! Host authority and recovery state for one logical model call.
//!
//! Kept outside model input so serialized requests cannot manufacture admission
//! authority or carry account identity across sessions. This context is never
//! forwarded to a provider; selected account scopes are passed as SDK options.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

/// Native's optional operation-scoped `apiAttemptsLeft` counter.
///
/// Clones share one count so compaction prefix retries, summary fallback, and
/// the SDK dispatches they issue all spend from the same operation. `None` at
/// the request boundary means unlimited; a budget constructed with zero
/// rejects before the first physical dispatch.
#[derive(Clone)]
pub struct ApiAttemptsLeft {
    remaining: Arc<AtomicU32>,
    parent: Option<Arc<ApiAttemptsLeft>>,
}

impl ApiAttemptsLeft {
    /// Create a finite operation budget.
    #[must_use]
    pub fn new(count: u32) -> Self {
        Self {
            remaining: Arc::new(AtomicU32::new(count)),
            parent: None,
        }
    }

    /// Number of physical dispatches still available to the operation.
    #[must_use]
    pub fn remaining(&self) -> u32 {
        let remaining = self.remaining.load(Ordering::Acquire);
        self.parent
            .as_ref()
            .map_or(remaining, |parent| remaining.min(parent.remaining()))
    }

    /// Limit one sub-operation while spending from this same operation budget.
    /// A pre-dispatch rejection refunds both counters; a physical dispatch
    /// commits both, so a one-shot fallback cannot add a sixth attempt to five.
    #[must_use]
    pub fn capped(&self, count: u32) -> Self {
        Self {
            remaining: Arc::new(AtomicU32::new(count.min(self.remaining()))),
            parent: Some(Arc::new(self.clone())),
        }
    }

    fn operation_counter(&self) -> &Arc<AtomicU32> {
        self.parent
            .as_ref()
            .map_or(&self.remaining, |parent| parent.operation_counter())
    }

    /// Whether `other` belongs to the same logical operation budget.
    #[must_use]
    pub fn shares_scope_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(self.operation_counter(), other.operation_counter())
    }

    pub(crate) fn reserve(&self) -> Option<ApiAttemptReservation> {
        self.remaining
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |remaining| {
                if remaining == 0 {
                    None
                } else {
                    Some(remaining - 1)
                }
            })
            .ok()?;
        let parent = if let Some(parent) = &self.parent {
            match parent.reserve() {
                Some(reservation) => Some(Box::new(reservation)),
                None => {
                    self.remaining.fetch_add(1, Ordering::AcqRel);
                    return None;
                }
            }
        } else {
            None
        };
        Some(ApiAttemptReservation {
            remaining: Arc::clone(&self.remaining),
            committed: false,
            parent,
        })
    }
}

impl std::fmt::Debug for ApiAttemptsLeft {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ApiAttemptsLeft")
            .field("remaining", &self.remaining())
            .finish()
    }
}

impl PartialEq for ApiAttemptsLeft {
    fn eq(&self, other: &Self) -> bool {
        self.shares_scope_with(other)
    }
}

impl Eq for ApiAttemptsLeft {}

pub(crate) struct ApiAttemptReservation {
    remaining: Arc<AtomicU32>,
    committed: bool,
    parent: Option<Box<ApiAttemptReservation>>,
}

impl ApiAttemptReservation {
    pub(crate) fn commit(mut self) {
        if let Some(parent) = self.parent.take() {
            parent.commit();
        }
        self.committed = true;
    }
}

impl Drop for ApiAttemptReservation {
    fn drop(&mut self) {
        if !self.committed {
            self.remaining.fetch_add(1, Ordering::AcqRel);
        }
    }
}

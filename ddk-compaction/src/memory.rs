//! What is known of a conversation from one compaction to the next.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use compaction::AutoCompactTrackingState;
use ddk_core::history::begins_with;
use ddk_core::{Content, InvocationContext};

use crate::job::Running;

/// How long a conversation is remembered that does not go on.
const REMEMBERED_FOR: Duration = Duration::from_secs(60 * 60);

/// Remembers, for each conversation, how its last compactions went, and keeps a summary that is
/// written while the agent goes on.
///
/// A host that runs an agent again and again keeps one, so that the next run knows of a summary
/// that did not help and takes the one that the last run began. A conversation that rests for an
/// hour is forgotten.
#[derive(Debug, Default)]
pub struct CompactionMemory(Mutex<HashMap<Conversation, Remembered>>);

/// Whose conversation it is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Conversation {
    app: String,
    user: String,
    session: String,
    agent: String,
    branch: String,
    id: Option<String>,
}

#[derive(Debug)]
struct Remembered {
    tracking: AutoCompactTrackingState,
    begun: Option<Begun>,
    at: Instant,
}

/// A summary that is being written while the agent goes on.
#[derive(Debug)]
pub(crate) struct Begun {
    /// The entries that the engine was given.
    pub(crate) of: Vec<Content>,
    pub(crate) job: Running,
}

impl Begun {
    /// Whether the summary still fits: `history` begins with what it was written of.
    pub(crate) fn fits(&self, history: &[Content]) -> bool {
        begins_with(history, &self.of)
    }
}

impl Conversation {
    pub(crate) fn of(ctx: &dyn InvocationContext) -> Self {
        Self {
            app: ctx.app_name().to_owned(),
            user: ctx.user_id().to_owned(),
            session: ctx.session_id().to_owned(),
            agent: ctx.agent_name().to_owned(),
            branch: ctx.branch().to_owned(),
            id: ctx.conversation_id().map(str::to_owned),
        }
    }
}

impl CompactionMemory {
    /// How the last compactions went, counting the model call that follows.
    pub(crate) fn before_call(&self, conversation: &Conversation) -> AutoCompactTrackingState {
        self.lock().get_mut(conversation).map_or_else(Default::default, |known| {
            known.at = Instant::now();
            if known.tracking.compacted {
                known.tracking.turn_counter = known.tracking.turn_counter.saturating_add(1);
            }
            known.tracking.clone()
        })
    }

    /// How the last compactions went.
    pub(crate) fn tracking(&self, conversation: &Conversation) -> AutoCompactTrackingState {
        self.lock().get(conversation).map(|known| known.tracking.clone()).unwrap_or_default()
    }

    pub(crate) fn track(&self, conversation: &Conversation, tracking: AutoCompactTrackingState) {
        self.entry(conversation, |known| known.tracking = tracking);
    }

    pub(crate) fn begin(&self, conversation: &Conversation, begun: Begun) {
        self.entry(conversation, |known| known.begun = Some(begun));
    }

    pub(crate) fn has_begun(&self, conversation: &Conversation) -> bool {
        self.lock().get(conversation).is_some_and(|known| known.begun.is_some())
    }

    /// Takes the summary that was begun, if it is written or the agent has to wait for it.
    pub(crate) fn take(&self, conversation: &Conversation, wait: bool) -> Option<Begun> {
        self.lock().get_mut(conversation)?.begun.take_if(|begun| wait || begun.job.is_finished())
    }

    fn entry(&self, conversation: &Conversation, change: impl FnOnce(&mut Remembered)) {
        let mut conversations = self.lock();
        conversations.retain(|_, known| known.at.elapsed() < REMEMBERED_FOR);
        let known = conversations.entry(conversation.clone()).or_insert_with(|| Remembered {
            tracking: AutoCompactTrackingState::default(),
            begun: None,
            at: Instant::now(),
        });
        known.at = Instant::now();
        change(known);
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Conversation, Remembered>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

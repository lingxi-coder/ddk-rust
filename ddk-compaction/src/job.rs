//! One summary, written by the engine.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use compaction::autocompact::ReactiveCompactOptions;
use compaction::prompt::get_compact_prompt_source;
use compaction::{
    AutoCompactTrackingState, Autocompactor, CompactionError, CompactionOrchestrator,
    RAPID_REFILL_THRASHING_MESSAGE,
};
use ddk_core::intra_compaction::{compaction_not_possible, is_context_limit_error};
use ddk_core::{AdkError, Content, ErrorCategory, ErrorComponent, ModelCallScope};
use lingxi_core::types::utf16_json::Utf16JsonProjection as Json;
use llm_runtime::ApiAttemptsLeft;
use sidequery::{CacheSafeParams, CacheSafeParamsSlot, ForkedAgentRunner};
use tokio::task::JoinHandle;
use tool_api::context::ToolUseOptions;
use tracing::Instrument;

use crate::client::ModelClient;
use crate::convert::{History, text_of, tokens_of_text};

/// How often the engine may call the model for one summary.
const MOST_CALLS: u32 = 5;

/// What the engine is asked for.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Way {
    /// A summary of all of the conversation, which has so many tokens with the instructions and
    /// the tools and may have so many.
    All { tokens: u64, threshold: u64 },
    /// A summary of all but the last rounds. More of them stay when the provider told by how many
    /// tokens the conversation is too long.
    ButLastRounds { too_long_by: Option<u64>, options: ReactiveCompactOptions },
    /// The summary that a person asked for.
    Requested,
}

/// A summary to be written, which does not need the agent that waits for it.
pub(crate) struct Job {
    pub(crate) way: Way,
    pub(crate) model: String,
    pub(crate) client: Arc<ModelClient>,
    pub(crate) history: Arc<History>,
    pub(crate) instructions: Option<Json>,
    pub(crate) tracking: AutoCompactTrackingState,
}

/// A [`Job`] at work. Dropping it breaks the work off.
#[derive(Debug)]
pub(crate) struct Running {
    task: JoinHandle<Finished>,
    tracking: AutoCompactTrackingState,
}

/// What became of a [`Job`].
#[derive(Debug)]
pub(crate) struct Finished {
    /// Nothing when the engine saw no need.
    pub(crate) summary: Result<Option<Written>, Failure>,
    pub(crate) tracking: AutoCompactTrackingState,
}

/// A summary, and what stays beside it.
#[derive(Debug)]
pub(crate) struct Written {
    /// The entry that takes the place of the others.
    pub(crate) content: Content,
    /// The summary as the model wrote it.
    pub(crate) raw: String,
    /// The first entry that stays.
    pub(crate) kept_from: usize,
    pub(crate) took: Duration,
}

/// Why there is no summary.
#[derive(Debug)]
pub(crate) enum Failure {
    /// The conversation was at its limit again right after each of the last summaries.
    Thrashing,
    /// The model could not be asked.
    Model(AdkError),
    Engine(CompactionError),
}

impl Job {
    /// Begins to write the summary, on a task of its own: on top of the agent's calls, those of
    /// the engine would not fit on the 2 MiB stack that a thread of tokio has in a debug build.
    /// The calls of the model count for the run of `scope`.
    pub(crate) fn start(self, scope: ModelCallScope) -> Running {
        let tracking = self.tracking.clone();
        let task = tokio::spawn(scope.within(self.write()).in_current_span());
        Running { task, tracking }
    }

    async fn write(mut self) -> Finished {
        let started = Instant::now();
        let messages = self.history.messages().to_vec();
        let instructions = self.instructions.as_ref();
        let calls = Some(ApiAttemptsLeft::new(MOST_CALLS));
        let tracking = &mut self.tracking;
        let threshold = if let Way::All { threshold, .. } = self.way { threshold } else { 0 };
        let engine = engine(Arc::clone(&self.client), &self.model, threshold).await;
        let result = match self.way {
            Way::All { tokens, .. } => {
                let now = SystemTime::now();
                engine
                    .process_iteration_tracked_with_context_tokens(
                        messages,
                        0,
                        tracking,
                        instructions,
                        None,
                        now,
                        calls,
                        Some(tokens),
                    )
                    .await
            }
            Way::ButLastRounds { too_long_by, options } => {
                engine
                    .process_reactive_tracked_with_options(
                        messages,
                        tracking,
                        instructions,
                        too_long_by,
                        calls,
                        options,
                    )
                    .await
            }
            Way::Requested => {
                engine.process_forced_for_command(messages, instructions, calls, true).await
            }
        };
        let summary = match result {
            Ok(result) if result.rapid_refill_breaker_tripped => Err(Failure::Thrashing),
            Ok(result) if !result.was_compacted => Ok(None),
            Ok(result) => {
                let kept = result.messages_to_preserve.first();
                let text: Vec<_> = result.messages.iter().map(text_of).collect();
                Ok(Some(Written {
                    content: Content::new("user").with_text(text.join("\n\n")),
                    raw: text_of_json(&result.raw_summary_text),
                    kept_from: kept
                        .and_then(|first| self.history.place(first))
                        .unwrap_or(self.history.messages().len()),
                    took: started.elapsed(),
                }))
            }
            Err(error) => Err(match (error, self.client.failure()) {
                (CompactionError::Api(_), Some(error)) => Failure::Model(error),
                (error, _) => Failure::Engine(error),
            }),
        };
        Finished { summary, tracking: self.tracking }
    }
}

impl Running {
    pub(crate) fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    /// Waits for the summary. A task that broke down has failed, as any other.
    pub(crate) async fn finish(mut self) -> Finished {
        (&mut self.task).await.unwrap_or_else(|error| {
            let mut tracking = std::mem::take(&mut self.tracking);
            tracking.consecutive_failures = tracking.consecutive_failures.saturating_add(1);
            let failure = CompactionError::Internal(error.to_string());
            Finished { summary: Err(Failure::Engine(failure)), tracking }
        })
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Failure {
    /// Whether the engine cannot shorten the conversation: there is only one round besides a
    /// summary, or one does not fit into the model.
    pub(crate) fn needs_parts(&self) -> bool {
        match self {
            Self::Thrashing => false,
            Self::Model(error) => is_context_limit_error(error),
            Self::Engine(error) => matches!(
                error,
                CompactionError::MaxRetriesExceeded | CompactionError::NotEnoughMessages
            ),
        }
    }

    /// The failure as a person who asked for a summary is told of it.
    pub(crate) fn into_error(self) -> AdkError {
        let message = match &self {
            Self::Engine(CompactionError::MaxRetriesExceeded) => {
                "Compaction failed · conversation could not be reduced below the context limit"
                    .to_owned()
            }
            Self::Engine(CompactionError::MediaUnstrippable) => {
                "Compaction failed · attached media exceeds size limits".to_owned()
            }
            Self::Engine(CompactionError::NotEnoughMessages) => {
                return compaction_not_possible(CompactionError::NotEnoughMessages.to_string());
            }
            other => format!("Error during compaction: {}", other.detail()),
        };
        match self {
            Self::Model(mut error) => {
                error.message = message;
                error
            }
            _ => AdkError::new(
                ErrorComponent::Agent,
                ErrorCategory::Internal,
                "agent.compaction.failed",
                message,
            ),
        }
    }

    /// What went wrong, as the engine or the provider says it.
    pub(crate) fn detail(&self) -> String {
        match self {
            Self::Thrashing => RAPID_REFILL_THRASHING_MESSAGE.to_owned(),
            Self::Model(error) => error.message.clone(),
            Self::Engine(error) => error.to_string(),
        }
    }
}

impl std::fmt::Display for Failure {
    /// For the log: a provider's error can hold what it was sent.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Model(error) => error.diagnostics().fmt(f),
            _ => f.write_str(&self.detail()),
        }
    }
}

/// LingXi's engine, which asks `client`.
async fn engine(client: Arc<ModelClient>, model: &str, threshold: u64) -> CompactionOrchestrator {
    let runner = ForkedAgentRunner::new().with_side_query_client(client, model.to_owned());
    // The client knows the instructions, the tools and the settings of the agent.
    let params = CacheSafeParamsSlot::new();
    params
        .save(CacheSafeParams {
            system_prompt: Arc::new(Json::from("")),
            system_prompt_input: None,
            user_context: HashMap::new(),
            system_context: HashMap::new(),
            user_context_message: None,
            tool_use_options: ToolUseOptions {
                read_context_room: None,
                session_interactive: None,
                prompt_policy: None,
                debug: false,
                verbose: false,
                main_loop_model: model.to_owned(),
                model_profile: None,
                output_style_is_default: None,
                max_budget_nano_usd: None,
                mcp_clients: Vec::new(),
                is_non_interactive_session: false,
                custom_system_prompt: None,
                append_system_prompt: None,
            },
            model_source: None,
            tools: Vec::new(),
            effort: None,
            fork_context_messages: Vec::new(),
            typed_attachment_ids: HashSet::new(),
            task_deliveries: HashMap::new(),
            transcript_path: None,
            generation: 0,
        })
        .await;
    let summarizer = Autocompactor::with_forked_runner(Arc::new(runner), Arc::new(params));
    CompactionOrchestrator::with_autocompactor(summarizer, threshold)
}

/// The tokens that a request for a summary has besides the conversation.
pub(crate) fn tokens_of_prompt(instructions: Option<&Json>) -> u64 {
    tokens_of_text(&text_of_json(&get_compact_prompt_source(instructions)))
}

fn text_of_json(text: &Json) -> String {
    text.string_units("").map(|units| String::from_utf16_lossy(&units)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::task::Poll;

    use super::*;

    #[tokio::test]
    async fn a_task_that_breaks_down_is_a_failed_summary() {
        let task = tokio::spawn(std::future::poll_fn(|_| -> Poll<Finished> { panic!("a bug") }));
        let tracking = AutoCompactTrackingState {
            consecutive_failures: 1,
            ..AutoCompactTrackingState::default()
        };
        let finished = Running { task, tracking }.finish().await;
        assert_eq!(finished.tracking.consecutive_failures, 2);
        let failure = finished.summary.unwrap_err().detail();
        assert!(failure.contains("panicked"), "{failure}");
    }

    #[tokio::test]
    async fn a_summary_that_nobody_waits_for_is_broken_off() {
        let (held, mut dropped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _held = held;
            std::future::pending::<Finished>().await
        });
        tokio::task::yield_now().await;
        let running = Running { task, tracking: AutoCompactTrackingState::default() };
        assert!(dropped.try_recv().is_err_and(|error| error.to_string().contains("empty")));
        drop(running);
        tokio::time::timeout(Duration::from_secs(10), dropped).await.unwrap().unwrap_err();
    }
}

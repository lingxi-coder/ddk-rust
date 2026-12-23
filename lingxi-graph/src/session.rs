//! One conversation, turn by turn.

use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};

use ddk_core::{
    AdkError, ApprovalScope, Content, ErrorCategory, ErrorComponent, Event, Part, PendingApproval,
    Result, SessionId, ToolApproval, ToolConfirmationRequest, UserId,
};
use ddk_session::GetRequest;
use futures::{Stream, StreamExt};
use tokio::sync::mpsc;
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::orchestrator::App;

/// How many turns wait behind the running one before [`Session::send`] refuses another.
const QUEUED_TURNS: usize = 8;

/// The error code of a turn a conversation has no room for.
pub const SESSION_BUSY_CODE: &str = "session.busy";

/// The error code of a turn, or a conversation, asked for after
/// [`shutdown`](crate::Orchestrator::shutdown), and of a turn in a conversation that was
/// [deleted](crate::Orchestrator::delete).
pub const SESSION_CLOSED_CODE: &str = "session.closed";

fn error(category: ErrorCategory, code: &'static str, message: impl Into<String>) -> AdkError {
    AdkError::new(ErrorComponent::Session, category, code, message)
}

pub(crate) fn shut_down() -> AdkError {
    error(ErrorCategory::Unavailable, SESSION_CLOSED_CODE, "the orchestrator has shut down")
}

/// One conversation with an [`Orchestrator`](crate::Orchestrator).
///
/// Its turns run one after the other, in the order they were asked for. Clones are the same
/// conversation.
#[derive(Clone)]
pub struct Session(pub(crate) Arc<Conversation>);

pub(crate) struct Conversation {
    app: Arc<App>,
    user: String,
    id: String,
    turns: mpsc::Sender<Job>,
    /// Stops the turn that runs.
    running: Mutex<Option<CancellationToken>>,
    /// Stops every turn, for good.
    deleted: CancellationToken,
    /// Cancelled once no turn runs, nor any that was asked for will.
    over: CancellationToken,
}

/// One turn that was asked for.
struct Job {
    /// Keeps the conversation open until the turn is over.
    conversation: Arc<Conversation>,
    message: Content,
    events: mpsc::UnboundedSender<Result<Step>>,
    stop: CancellationToken,
}

/// What a turn reports to whoever asked for it.
enum Step {
    Event(Box<Event>),
    Done(Outcome),
}

/// What a turn came to.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Outcome {
    /// What the orchestrator answered, or `None` when the turn ended without an answer: it
    /// was stopped, or it waits for a person.
    pub reply: Option<String>,
    /// The tool calls and questions that wait for a person's
    /// [decision](Session::decide), oldest first.
    pub waiting: Vec<PendingApproval>,
    /// Whether the turn was stopped before it was over.
    pub stopped: bool,
}

/// One turn of a conversation, as a stream of its events.
///
/// The turn runs on its own, however slowly the stream is read. Dropping it stops the turn.
///
/// The events are those of the orchestrator and, on a [branch](Event::branch), those of the
/// agents inside its graphs. While a model answers, each piece of its answer is an event with
/// `llm_response.partial` set, and the whole answer follows as one event.
pub struct Turn {
    events: mpsc::UnboundedReceiver<Result<Step>>,
    outcome: Option<Outcome>,
    _stop: DropGuard,
}

impl Session {
    /// Whose conversation it is.
    pub fn user(&self) -> &str {
        &self.0.user
    }

    /// The conversation's name, unique for its user.
    pub fn id(&self) -> &str {
        &self.0.id
    }

    /// Says `text` to the orchestrator. The turn starts when those before it are over.
    ///
    /// # Errors
    ///
    /// As [`send_content`](Self::send_content).
    pub fn send(&self, text: impl Into<String>) -> Result<Turn> {
        self.send_content(Content::new("user").with_text(text))
    }

    /// Sends a message that may also hold images and files.
    ///
    /// # Errors
    ///
    /// Returns an error when the message is empty, with the code [`SESSION_BUSY_CODE`] when
    /// eight turns already wait, or with [`SESSION_CLOSED_CODE`] after a shutdown or when the
    /// conversation was deleted.
    pub fn send_content(&self, message: Content) -> Result<Turn> {
        if !message.carries_user_input() {
            return Err(error(
                ErrorCategory::InvalidInput,
                "session.empty_message",
                "the message is empty",
            ));
        }
        Ok(self.start(self.reserve()?, message))
    }

    /// The tool calls and questions of the conversation that wait for a person, oldest first.
    ///
    /// They keep waiting while the conversation goes on, also across restarts.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub async fn waiting(&self) -> Result<Vec<PendingApproval>> {
        self.0.waiting().await
    }

    /// Decides what waits, and lets the orchestrator go on.
    ///
    /// Each decision names a [`waiting`](Self::waiting) request by its fingerprint and counts
    /// once. [Approving](ToolApproval::approve) a call runs that call, with other arguments
    /// when the approval [has some](ToolApproval::with_edited_args). A graph's question is
    /// answered with [`answer`](crate::answer). A graph that waits continues where it stopped.
    ///
    /// A call without a decision keeps waiting, and the orchestrator is told so. Decide
    /// everything at once when it should not go on before that.
    ///
    /// # Errors
    ///
    /// Returns an error when a request does not wait, and nothing is decided then. Also as
    /// [`send_content`](Self::send_content), and when the store fails.
    pub async fn decide(
        &self,
        decisions: impl IntoIterator<Item = (String, ToolApproval)>,
    ) -> Result<Turn> {
        let decisions: Vec<_> = decisions.into_iter().collect();
        let waiting = self.waiting().await?;
        let known = |fingerprint: &str| waiting.iter().any(|call| call.fingerprint == fingerprint);
        if decisions.is_empty() || !decisions.iter().all(|(fingerprint, _)| known(fingerprint)) {
            return Err(error(
                ErrorCategory::NotFound,
                "session.not_waiting",
                "nothing in the conversation waits for this decision",
            ));
        }
        let place = self.reserve()?;
        let scope = self.0.scope();
        for (fingerprint, approval) in decisions {
            self.0.app.store.approvals.decide(&scope, &fingerprint, approval).await?;
        }
        Ok(self.start(place, Content::new("user")))
    }

    /// Stops the turn that runs, and returns whether one did. Turns behind it still run.
    ///
    /// A tool that was running may have taken effect, and the orchestrator is told so.
    pub fn stop(&self) -> bool {
        let running = self.0.running.lock().unwrap_or_else(PoisonError::into_inner);
        running.as_ref().inspect(|turn| turn.cancel()).is_some()
    }

    /// Everything said and done in the conversation, oldest first.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub async fn events(&self) -> Result<Vec<Event>> {
        self.0.events().await
    }

    fn reserve(&self) -> Result<mpsc::Permit<'_, Job>> {
        if self.0.app.closing.is_cancelled() || self.0.is_deleted() {
            return Err(self.0.closed());
        }
        self.0.turns.try_reserve().map_err(|full| match full {
            mpsc::error::TrySendError::Full(()) => error(
                ErrorCategory::Unavailable,
                SESSION_BUSY_CODE,
                format!("{QUEUED_TURNS} turns already wait in this conversation"),
            ),
            mpsc::error::TrySendError::Closed(()) => self.0.closed(),
        })
    }

    fn start(&self, place: mpsc::Permit<'_, Job>, message: Content) -> Turn {
        let (events, received) = mpsc::unbounded_channel();
        let stop = self.0.deleted.child_token();
        place.send(Job { conversation: Arc::clone(&self.0), message, events, stop: stop.clone() });
        Turn { events: received, outcome: None, _stop: stop.drop_guard() }
    }
}

impl Conversation {
    /// The conversation, and the task that runs its turns.
    pub(crate) fn new(
        app: Arc<App>,
        user: &str,
        id: &str,
    ) -> (Arc<Self>, impl Future<Output = ()> + Send + use<>) {
        let (turns, queue) = mpsc::channel(QUEUED_TURNS);
        let closing = app.closing.clone();
        let (deleted, over) = (CancellationToken::new(), CancellationToken::new());
        let runs = run_turns(queue, closing, deleted.clone(), over.clone().drop_guard());
        let conversation = Self {
            app,
            user: user.to_string(),
            id: id.to_string(),
            turns,
            running: Mutex::default(),
            deleted,
            over,
        };
        (Arc::new(conversation), runs)
    }

    /// Stops every turn, takes no more, and waits until none is left that could still write.
    pub(crate) async fn close(&self) {
        self.deleted.cancel();
        self.over.cancelled().await;
    }

    pub(crate) fn is_deleted(&self) -> bool {
        self.deleted.is_cancelled()
    }

    /// Why it takes no more turns.
    fn closed(&self) -> AdkError {
        if self.is_deleted() {
            error(ErrorCategory::Unavailable, SESSION_CLOSED_CODE, "the conversation was deleted")
        } else {
            shut_down()
        }
    }

    fn scope(&self) -> ApprovalScope {
        ApprovalScope::new(&self.app.name, &self.user, &self.id)
    }

    async fn events(&self) -> Result<Vec<Event>> {
        let session = self
            .app
            .store
            .sessions
            .get(GetRequest {
                app_name: self.app.name.clone(),
                user_id: self.user.clone(),
                session_id: self.id.clone(),
                num_recent_events: None,
                after: None,
            })
            .await?;
        Ok(session.events().all())
    }

    async fn waiting(&self) -> Result<Vec<PendingApproval>> {
        let mut waiting = self.app.store.approvals.pending(&self.scope()).await?;
        if waiting.is_empty() {
            return Ok(waiting);
        }
        // A graph that failed or was declined leaves behind what its nodes asked for.
        let holds = holds(&self.events().await?);
        waiting.retain(|call| {
            holds.iter().flatten().any(|request| request.fingerprint() == call.fingerprint)
        });
        Ok(waiting)
    }

    /// Closes what a killed process or a panic left open, so the conversation can go on.
    pub(crate) async fn recover(&self) -> Result<()> {
        self.app.runner.recover_unanswered_calls(&self.user, &self.id).await?;
        self.settle().await
    }

    /// Makes a held call wait again that was taken up on a decision and then broken off, by a
    /// stop or with its process. The decision is used up, so nothing else would bring the
    /// call to an end. A tool that ran by then does not run again: its call is on record.
    async fn settle(&self) -> Result<()> {
        let (approvals, scope) = (&self.app.store.approvals, self.scope());
        let pending = approvals.pending(&scope).await?;
        for hold in holds(&self.events().await?) {
            let mut open = false;
            for request in &hold {
                let fingerprint = request.fingerprint();
                open |= pending.iter().any(|call| call.fingerprint == fingerprint)
                    || approvals.has_decision(&scope, &fingerprint).await?;
            }
            if !open {
                for request in &hold {
                    approvals.record_pending(&scope, request).await?;
                }
            }
        }
        Ok(())
    }

    fn set_running(&self, turn: Option<CancellationToken>) {
        *self.running.lock().unwrap_or_else(PoisonError::into_inner) = turn;
    }
}

/// The calls of the conversation that are held, each as the requests it was last held for.
fn holds(events: &[Event]) -> Vec<Vec<ToolConfirmationRequest>> {
    struct Hold<'a> {
        call: (&'a str, &'a str, Option<&'a str>),
        turn: &'a str,
        requests: Vec<ToolConfirmationRequest>,
    }
    let mut holds = Vec::<Hold>::new();
    for event in events {
        let Some(request) = &event.actions.tool_confirmation else { continue };
        let call = (&*event.author, &*event.branch, request.function_call_id.as_deref());
        let turn = &*event.invocation_id;
        match holds.iter_mut().find(|hold| hold.call == call) {
            Some(hold) if hold.turn == turn => hold.requests.push(request.clone()),
            Some(hold) => *hold = Hold { call, turn, requests: vec![request.clone()] },
            None => holds.push(Hold { call, turn, requests: vec![request.clone()] }),
        }
    }
    holds.retain(|Hold { call: (agent, branch, id), .. }| {
        ddk_core::held_tool_calls(events, agent, branch)
            .iter()
            .any(|held| held.request.function_call_id.as_deref() == *id)
    });
    holds.into_iter().map(|hold| hold.requests).collect()
}

/// Runs a conversation's turns in order, until its last handle is gone or it is `closing` or
/// `deleted`. Drops `_over` once no turn is left.
async fn run_turns(
    mut queue: mpsc::Receiver<Job>,
    closing: CancellationToken,
    deleted: CancellationToken,
    _over: DropGuard,
) {
    loop {
        let job = tokio::select! {
            biased;
            () = closing.cancelled() => break,
            () = deleted.cancelled() => break,
            job = queue.recv() => job,
        };
        let Some(job) = job else { return };
        let conversation = Arc::downgrade(&job.conversation);
        // On its own task, so a panic ends one turn and not the conversation.
        if tokio::spawn(job.run()).await.is_err()
            && let Some(conversation) = conversation.upgrade()
        {
            conversation.set_running(None);
            let _ = conversation.recover().await;
        }
    }
    queue.close();
    // Also waits for whoever has reserved a place and writes decisions before taking it.
    while let Some(job) = queue.recv().await {
        let _ = job.events.send(Err(job.conversation.closed()));
    }
}

impl Job {
    async fn run(self) {
        // Dropped while it waited, so nobody reads this, or its conversation is deleted.
        if self.stop.is_cancelled() {
            let _ = self.events.send(Err(self.conversation.closed()));
            return;
        }
        self.conversation.set_running(Some(self.stop.clone()));
        let outcome = self.follow().await;
        self.conversation.set_running(None);
        let outcome = match self.conversation.settle().await {
            Ok(()) => outcome,
            Err(error) => outcome.and(Err(error)),
        };
        let waiting = self.conversation.waiting().await;
        let outcome = outcome.and_then(|outcome| Ok(Outcome { waiting: waiting?, ..outcome }));
        let Self { conversation, events, .. } = self;
        // Whoever reads the end may close everything and open the store again.
        drop(conversation);
        let _ = events.send(outcome.map(Step::Done));
    }

    async fn follow(&self) -> Result<Outcome> {
        let Conversation { app, user, id, .. } = self.conversation.as_ref();
        let mut run =
            app.runner.run(UserId::new(user)?, SessionId::new(id)?, self.message.clone()).await?;
        let mut outcome = Outcome::default();
        loop {
            let event = tokio::select! {
                biased;
                () = self.stop.cancelled(), if !outcome.stopped => {
                    outcome.stopped = true;
                    // The runner closes what was going on, so the next turn finds a
                    // conversation it can continue.
                    app.runner.interrupt_identity(&app.name, user, id);
                    continue;
                }
                event = run.next() => event,
            };
            let Some(event) = event.transpose()? else { break };
            if let Some(answer) = answer(&event) {
                outcome.reply = Some(answer);
            }
            let _ = self.events.send(Ok(Step::Event(Box::new(event))));
        }
        Ok(outcome)
    }
}

/// What the orchestrator says to the person with `event`, when it ends an answer.
fn answer(event: &Event) -> Option<String> {
    if event.author == "user"
        || !event.branch.is_empty()
        || event.actions.tool_confirmation.is_some()
        || !event.is_final_response()
    {
        return None;
    }
    let text: String = event
        .content()?
        .parts
        .iter()
        .filter_map(|part| match part {
            // A model may leave a blank line between its thoughts.
            Part::Text { text } if !text.trim().is_empty() => Some(text.as_str()),
            _ => None,
        })
        .collect();
    Some(text).filter(|text| !text.is_empty())
}

impl Turn {
    /// Waits for the turn to end, and returns what it came to.
    ///
    /// # Errors
    ///
    /// Returns the error that ended the turn. The conversation can go on after it.
    pub async fn finish(mut self) -> Result<Outcome> {
        while let Some(event) = self.next().await {
            event?;
        }
        self.outcome.take().ok_or_else(|| {
            error(ErrorCategory::Internal, "session.turn_lost", "the turn ended without a result")
        })
    }
}

impl Stream for Turn {
    type Item = Result<Event>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(match ready!(self.events.poll_recv(cx)) {
            Some(Ok(Step::Event(event))) => Some(Ok(*event)),
            Some(Ok(Step::Done(outcome))) => {
                self.outcome = Some(outcome);
                None
            }
            Some(Err(error)) => Some(Err(error)),
            None => None,
        })
    }
}

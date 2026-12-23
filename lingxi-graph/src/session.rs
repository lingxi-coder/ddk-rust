//! One conversation, turn by turn.

use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};

use ddk_core::{
    AdkError, AdkIdentity, ApprovalScope, CompactRequest, Content, ErrorCategory, ErrorComponent,
    Event, MessagePriority, PendingApproval, Result, ToolApproval, ToolConfirmationRequest,
};
use ddk_session::GetRequest;
use futures::{Stream, StreamExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::orchestrator::App;
use crate::turns::{Asked, Job, Step, run_turns};

/// How many of one urgency wait behind the running turn before another is refused.
const PLACES: usize = 8;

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
/// Its turns run one after the other. What is said while one runs waits for the next one
/// ([`send`](Self::send)), or reaches the one that runs ([`send_with`](Self::send_with)).
/// Clones are the same conversation.
#[derive(Clone)]
pub struct Session(pub(crate) Arc<Conversation>);

pub(crate) struct Conversation {
    pub(crate) app: Arc<App>,
    pub(crate) identity: AdkIdentity,
    turns: mpsc::Sender<Job>,
    /// The free places of each [urgency](Asked::urgency).
    places: [Arc<Semaphore>; Asked::LEVELS],
    /// Stops the turn that runs.
    running: Mutex<Option<CancellationToken>>,
    /// Stops every turn, for good.
    deleted: CancellationToken,
    /// Cancelled once no turn runs, nor any that was asked for will.
    over: CancellationToken,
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
    /// Whether the turn was stopped before it was over, or broken off for an urgent message.
    pub stopped: bool,
    /// Whether the message became part of another turn: the one that ran, or one that began
    /// with several messages. What came of it is told there, and nothing else is set here.
    pub joined: bool,
}

/// One turn of a conversation, as a stream of its events.
///
/// The turn runs on its own, however slowly the stream is read. Dropping it stops the turn, or
/// takes back a message that nobody has read.
///
/// The events are those of the orchestrator and, on a [branch](Event::branch), those of the
/// agents inside its graphs. While a model answers, each piece of its answer is an event with
/// `llm_response.partial` set, and the whole answer follows as one event. A message that
/// reaches the turn while it runs is an event of the user's, where it was read. A message that
/// [joined](Outcome::joined) another turn has no events of its own.
#[must_use = "dropping a turn stops it"]
pub struct Turn {
    events: mpsc::UnboundedReceiver<Result<Step>>,
    outcome: Option<Outcome>,
    _stop: DropGuard,
}

impl Session {
    /// Whose conversation it is.
    pub fn user(&self) -> &str {
        self.0.identity.user_id.as_ref()
    }

    /// The conversation's name, unique for its user.
    pub fn id(&self) -> &str {
        self.0.identity.session_id.as_ref()
    }

    /// The names of the application, the user and the conversation, by which tools know what
    /// they keep for a conversation.
    pub fn identity(&self) -> &AdkIdentity {
        &self.0.identity
    }

    /// Says `text` to the orchestrator, in a turn of its own. It starts when the running turn,
    /// and what is more urgent or was asked for before, is over.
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
    /// eight that are as urgent already wait, or with [`SESSION_CLOSED_CODE`] after a shutdown
    /// or when the conversation was deleted.
    pub fn send_content(&self, message: Content) -> Result<Turn> {
        not_empty(&message)?;
        self.ask(Asked::Answer(message))
    }

    /// Sends a message to whoever is at work, to be read when `priority` says.
    ///
    /// | [`MessagePriority`] | While a turn runs |
    /// |---|---|
    /// | `Now` | What is being done is broken off. An agent of a graph that [takes messages](crate::graph::AgentNode::with_messages) goes on with this one. Otherwise the turn ends, and the message begins the next one. |
    /// | `Next` | The agent at work reads the message before its next request to the model, or after its answer. |
    /// | `Later` | The message begins the next turn, unless a graph [asks the user](crate::graph::UserNode) for one first. |
    ///
    /// A message that nobody has read when the turn ends begins the next one, together with
    /// those that are as urgent: first `Now`, then what was [decided](Self::decide), then
    /// `Next`, then `Later` and what was [sent](Self::send). So does a message that is sent
    /// while no turn runs.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use lingxi_graph::MessagePriority::{Next, Now};
    /// use lingxi_graph::core::Content;
    ///
    /// # async fn run(session: lingxi_graph::Session) -> lingxi_graph::core::Result<()> {
    /// let say = |text: &str| Content::new("user").with_text(text);
    /// let report = session.send("Write the report.")?;
    /// // The agent that writes it goes on, and keeps this in mind.
    /// let hint = session.send_with(say("In English, please."), Next)?;
    /// assert!(hint.finish().await?.joined);
    /// // The report is not finished.
    /// let answer = session.send_with(say("Stop. What does the first page say?"), Now)?;
    /// assert!(report.finish().await?.stopped);
    /// println!("{}", answer.finish().await?.reply.unwrap_or_default());
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// As [`send_content`](Self::send_content), and when the message holds something else than
    /// a user's text, images and files.
    pub fn send_with(&self, message: Content, priority: MessagePriority) -> Result<Turn> {
        not_empty(&message)?;
        ddk_core::validate_steering_message(&message)?;
        self.ask(Asked::Read(message, priority))
    }

    /// Has the orchestrator's model write a summary of the conversation, from which the
    /// orchestrator goes on. This is LingXi's `/compact`.
    ///
    /// It happens by itself when the conversation becomes too long. Asked for, it happens in a
    /// turn of its own, which waits as after [`send`](Self::send). `instructions` say what the
    /// summary has to pay attention to. The last answer stays as it is, and so does a call that
    /// waits. [`events`](Self::events) still has everything.
    ///
    /// The turn has no reply. The summary is in the event that has a
    /// [compaction](ddk_core::EventActions::compaction).
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn run(session: lingxi_graph::Session) -> lingxi_graph::core::Result<()> {
    /// session.compact(Some("Keep the names of the files.".into()))?.finish().await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// As [`send_content`](Self::send_content). The turn ends with an error when there is no
    /// summary, for example because the conversation is too short.
    pub fn compact(&self, instructions: Option<String>) -> Result<Turn> {
        self.ask(Asked::Summary(CompactRequest { instructions }))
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

    /// Decides what waits, and lets the orchestrator go on, before it turns to messages that
    /// wait for their own turn.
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
        let asked = Asked::GoOn(decisions.iter().map(|(call, _)| call.clone()).collect());
        let place = self.reserve(&asked)?;
        let scope = self.0.scope();
        for (fingerprint, approval) in decisions {
            self.0.app.store.approvals.decide(&scope, &fingerprint, approval).await?;
        }
        Ok(self.start(place, asked))
    }

    /// Stops the turn that runs, and returns whether one did. What waits behind it still gets
    /// its turn, also the messages that the turn has not read.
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

    fn ask(&self, asked: Asked) -> Result<Turn> {
        Ok(self.start(self.reserve(&asked)?, asked))
    }

    fn reserve(&self, asked: &Asked) -> Result<Place<'_>> {
        if self.0.app.closing.is_cancelled() || self.0.is_deleted() {
            return Err(self.0.closed());
        }
        let busy = || {
            let message = format!("{PLACES} that are as urgent already wait in this conversation");
            error(ErrorCategory::Unavailable, SESSION_BUSY_CODE, message)
        };
        let place = Arc::clone(&self.0.places[asked.urgency()]);
        let place = place.try_acquire_owned().map_err(|_| busy())?;
        let turn = self.0.turns.try_reserve().map_err(|full| match full {
            mpsc::error::TrySendError::Full(()) => busy(),
            mpsc::error::TrySendError::Closed(()) => self.0.closed(),
        })?;
        Ok((place, turn))
    }

    fn start(&self, (place, turn): Place<'_>, asked: Asked) -> Turn {
        let (reader, events) = mpsc::unbounded_channel();
        let stop = self.0.deleted.child_token();
        let conversation = Arc::clone(&self.0);
        turn.send(Job { conversation, asked, reader, stop: stop.clone(), place });
        Turn { events, outcome: None, _stop: stop.drop_guard() }
    }
}

/// A place among those that wait, and one on the way there.
type Place<'a> = (OwnedSemaphorePermit, mpsc::Permit<'a, Job>);

fn not_empty(message: &Content) -> Result<()> {
    if message.carries_user_input() {
        return Ok(());
    }
    Err(error(ErrorCategory::InvalidInput, "session.empty_message", "the message is empty"))
}

impl Conversation {
    /// The conversation, and the task that runs its turns.
    pub(crate) fn new(
        app: Arc<App>,
        identity: AdkIdentity,
    ) -> (Arc<Self>, impl Future<Output = ()> + Send + use<>) {
        let (turns, queue) = mpsc::channel(PLACES * Asked::LEVELS);
        let closing = app.closing.clone();
        let (deleted, over) = (CancellationToken::new(), CancellationToken::new());
        let runs = run_turns(queue, closing, deleted.clone(), over.clone().drop_guard());
        let conversation = Self {
            app,
            identity,
            turns,
            places: std::array::from_fn(|_| Arc::new(Semaphore::new(PLACES))),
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
    pub(crate) fn closed(&self) -> AdkError {
        if self.is_deleted() {
            error(ErrorCategory::Unavailable, SESSION_CLOSED_CODE, "the conversation was deleted")
        } else {
            shut_down()
        }
    }

    fn scope(&self) -> ApprovalScope {
        let AdkIdentity { app_name, user_id, session_id } = &self.identity;
        ApprovalScope::new(app_name.as_ref(), user_id.as_ref(), session_id.as_ref())
    }

    /// Whether one of these decisions has not been taken yet. A store that cannot tell fails
    /// the turn that needs it.
    pub(crate) async fn is_decided(&self, calls: &[String]) -> bool {
        let scope = self.scope();
        for call in calls {
            if self.app.store.approvals.has_decision(&scope, call).await.unwrap_or(true) {
                return true;
            }
        }
        false
    }

    async fn events(&self) -> Result<Vec<Event>> {
        let session = self
            .app
            .store
            .sessions
            .get(GetRequest {
                app_name: self.identity.app_name.to_string(),
                user_id: self.identity.user_id.to_string(),
                session_id: self.identity.session_id.to_string(),
                num_recent_events: None,
                after: None,
            })
            .await?;
        Ok(session.events().all())
    }

    pub(crate) async fn waiting(&self) -> Result<Vec<PendingApproval>> {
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
        let AdkIdentity { user_id, session_id, .. } = &self.identity;
        self.app.runner.recover_unanswered_calls(user_id.as_ref(), session_id.as_ref()).await?;
        self.settle().await
    }

    /// Makes a held call wait again that was taken up on a decision and then broken off, by a
    /// stop or with its process. The decision is used up, so nothing else would bring the
    /// call to an end. A tool that ran by then does not run again: its call is on record.
    pub(crate) async fn settle(&self) -> Result<()> {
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

    pub(crate) fn set_running(&self, turn: Option<CancellationToken>) {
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

//! The turns of a conversation, one after the other, and the messages that reach them.

use std::sync::Arc;

use ddk_core::{
    CompactRequest, Content, Event, MessagePriority, Part, Result, RunConfig,
    STEER_NO_ACTIVE_RUN_CODE, SteerOutcome,
};
use futures::StreamExt;
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot};
use tokio::task::{JoinError, JoinSet};
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::session::{Conversation, Outcome};

/// What someone asked for.
pub(crate) enum Asked {
    /// An answer, in a turn of its own.
    Answer(Content),
    /// A summary of the conversation, in a turn of its own.
    Summary(CompactRequest),
    /// That whoever is at work reads a message.
    Read(Content, MessagePriority),
    /// That the calls go on which decisions were made for, by their fingerprints.
    GoOn(Vec<String>),
}

impl Asked {
    /// How many levels of [`urgency`](Self::urgency) there are.
    pub(crate) const LEVELS: usize = 4;

    /// What is more urgent gets its turn first.
    pub(crate) fn urgency(&self) -> usize {
        match self {
            Self::Answer(_) | Self::Summary(_) | Self::Read(_, MessagePriority::Later) => 0,
            Self::Read(_, MessagePriority::Next) => 1,
            Self::GoOn(_) => 2,
            Self::Read(_, MessagePriority::Now) => 3,
        }
    }

    /// What a turn that begins with it says to the orchestrator.
    fn message(&self) -> Content {
        match self {
            Self::Answer(message) | Self::Read(message, _) => message.clone(),
            // The orchestrator looks for decided calls by itself.
            Self::GoOn(_) | Self::Summary(_) => Content::new("user"),
        }
    }

    /// Whether its turn begins with nothing else.
    fn is_alone(&self) -> bool {
        matches!(self, Self::Answer(_) | Self::Summary(_))
    }
}

/// One thing that was asked for.
pub(crate) struct Job {
    /// Keeps the conversation open until the job is done.
    pub(crate) conversation: Arc<Conversation>,
    pub(crate) asked: Asked,
    pub(crate) reader: mpsc::UnboundedSender<Result<Step>>,
    /// Cancelled when nobody wants it any more.
    pub(crate) stop: CancellationToken,
    /// Its place among those that wait.
    pub(crate) place: OwnedSemaphorePermit,
}

/// What a turn reports to whoever asked for it.
pub(crate) enum Step {
    Event(Box<Event>),
    Done(Outcome),
}

impl Job {
    fn end(self, outcome: Result<Outcome>) {
        let Self { conversation, reader, .. } = self;
        // Whoever reads the end may close everything and open the store again.
        drop(conversation);
        let _ = reader.send(outcome.map(Step::Done));
    }

    /// Ends it as a part of another turn.
    fn join(self) {
        self.end(Ok(Outcome { joined: true, ..Outcome::default() }));
    }

    fn refuse(self) {
        let closed = self.conversation.closed();
        self.end(Err(closed));
    }

    /// Whether it still needs a turn. One that went ahead of a decision takes the decided
    /// calls along.
    async fn is_open(&self) -> bool {
        match &self.asked {
            Asked::GoOn(decisions) => self.conversation.is_decided(decisions).await,
            _ => true,
        }
    }

    /// Offers the message to the run of a turn, once that has `begun` and the message `before`
    /// this one is on its way, and waits for what becomes of it there.
    async fn offer(
        &self,
        begun: CancellationToken,
        before: oneshot::Receiver<()>,
        sent: oneshot::Sender<()>,
    ) -> Result<SteerOutcome> {
        let Asked::Read(message, priority) = &self.asked else {
            return Ok(SteerOutcome::Returned(self.asked.message()));
        };
        begun.cancelled().await;
        if *priority != MessagePriority::Now {
            let _ = before.await;
        }
        if self.stop.is_cancelled() {
            return Ok(SteerOutcome::Returned(message.clone()));
        }
        let Conversation { app, identity, .. } = self.conversation.as_ref();
        let mut receipt = app.runner.steer_with(identity, message.clone(), *priority).await?;
        drop(sent);
        tokio::select! {
            outcome = &mut receipt => outcome,
            () = self.stop.cancelled() => {
                receipt.withdraw();
                receipt.await
            }
        }
    }
}

/// What waits for a turn, each with its number in the order of all that was asked for.
#[derive(Default)]
struct Waiting {
    jobs: Vec<(u64, Job)>,
    asked: u64,
}

impl Waiting {
    fn add(&mut self, job: Job) {
        self.asked += 1;
        self.jobs.push((self.asked, job));
    }

    /// Takes what the next turn begins with: the most urgent that waits, and whatever is as
    /// urgent and does not ask for an answer of its own.
    fn next_turn(&mut self) -> Vec<Job> {
        let unwanted = |(_, job): &mut (u64, Job)| job.stop.is_cancelled();
        self.jobs.extract_if(.., unwanted).for_each(|(_, job)| job.refuse());
        let most_urgent = self.jobs.iter().map(|(_, job)| job.asked.urgency()).max();
        let mut turn = Vec::<Job>::new();
        while let Some(next) =
            self.jobs.iter().position(|(_, job)| Some(job.asked.urgency()) == most_urgent)
            && turn
                .first()
                .is_none_or(|first| !first.asked.is_alone() && !self.jobs[next].1.asked.is_alone())
        {
            turn.push(self.jobs.remove(next).1);
        }
        turn
    }

    /// Takes the messages that a run can be offered.
    fn messages(&mut self) -> Vec<(u64, Job)> {
        self.jobs.extract_if(.., |(_, job)| matches!(job.asked, Asked::Read(..))).collect()
    }

    /// Ends a message that was read by the run it was offered to, and lets any other wait
    /// where it did.
    fn take_back(&mut self, offered: std::result::Result<Offered, JoinError>) {
        // A panic of what screens a message loses that message only.
        let Ok((order, job, outcome)) = offered else { return };
        match outcome {
            Ok(SteerOutcome::Delivered { .. }) => job.join(),
            Err(error) if error.code != STEER_NO_ACTIVE_RUN_CODE => job.end(Err(error)),
            _ if job.stop.is_cancelled() => job.refuse(),
            _ => {
                let place = self.jobs.partition_point(|(other, _)| *other < order);
                self.jobs.insert(place, (order, job));
            }
        }
    }
}

/// A message with its number, and what became of it in a run.
type Offered = (u64, Job, Result<SteerOutcome>);

/// The messages offered to the run of a turn.
struct Offers {
    begun: CancellationToken,
    tasks: JoinSet<Offered>,
    /// Completes when the last message is on its way.
    before: oneshot::Receiver<()>,
}

impl Offers {
    fn add(&mut self, messages: Vec<(u64, Job)>) {
        for (order, job) in messages {
            let (sent, next) = oneshot::channel();
            let before = std::mem::replace(&mut self.before, next);
            let begun = self.begun.clone();
            self.tasks.spawn(async move {
                let outcome = job.offer(begun, before, sent).await;
                (order, job, outcome)
            });
        }
    }
}

/// Runs a conversation's turns in order, until its last handle is gone or it is `closing` or
/// `deleted`. Drops `_over` once no turn is left.
pub(crate) async fn run_turns(
    mut asked: mpsc::Receiver<Job>,
    closing: CancellationToken,
    deleted: CancellationToken,
    _over: DropGuard,
) {
    let mut waiting = Waiting::default();
    loop {
        // What comes first begins a turn at once, and what follows it reaches that turn.
        if waiting.jobs.is_empty() {
            tokio::select! {
                biased;
                () = closing.cancelled() => {}
                () = deleted.cancelled() => {}
                job = asked.recv() => match job {
                    Some(job) => waiting.add(job),
                    None => return,
                },
            }
        }
        if closing.is_cancelled() || deleted.is_cancelled() {
            break;
        }
        let mut turn = Vec::new();
        for job in waiting.next_turn() {
            if job.is_open().await {
                turn.push(job);
            } else {
                job.join();
            }
        }
        if !turn.is_empty() {
            run_turn(turn, &mut waiting, &mut asked).await;
        }
        while let Ok(job) = asked.try_recv() {
            waiting.add(job);
        }
    }
    asked.close();
    waiting.jobs.into_iter().for_each(|(_, job)| job.refuse());
    // Also waits for whoever has reserved a place and writes decisions before taking it.
    while let Some(job) = asked.recv().await {
        job.refuse();
    }
}

/// Runs the turn that begins with `jobs`, and offers it the messages that wait and those that
/// arrive meanwhile.
async fn run_turn(mut jobs: Vec<Job>, waiting: &mut Waiting, asked: &mut mpsc::Receiver<Job>) {
    let mut message = Content::new("user");
    message.parts = jobs.iter().flat_map(|job| job.asked.message().parts).collect();
    jobs.drain(1..).for_each(Job::join);
    let Some(Job { conversation, asked: first, reader, stop, place }) = jobs.pop() else { return };
    drop(place);
    let rules = match first {
        Asked::Summary(asked) => {
            let rules = conversation.app.runner.run_config().clone();
            Some(RunConfig { compact: Some(asked), ..rules })
        }
        _ => None,
    };

    let begun = CancellationToken::new();
    conversation.set_running(Some(stop.clone()));
    // On its own task, so a panic ends one turn and not the conversation.
    let mut run = tokio::spawn(follow(
        Arc::clone(&conversation),
        message,
        rules,
        reader.clone(),
        stop,
        begun.clone(),
    ));
    let before = oneshot::channel().1;
    let mut offers = Offers { begun: begun.clone(), tasks: JoinSet::new(), before };
    offers.add(waiting.messages());
    let ended = loop {
        tokio::select! {
            biased;
            ended = &mut run => break ended,
            Some(offered) = offers.tasks.join_next() => waiting.take_back(offered),
            Some(job) = asked.recv() => {
                waiting.add(job);
                offers.add(waiting.messages());
            }
        }
    };
    conversation.set_running(None);
    // The run is over, so every offer comes to its end, also if the run never began.
    begun.cancel();
    while let Some(offered) = offers.tasks.join_next().await {
        waiting.take_back(offered);
    }

    let Ok(outcome) = ended else {
        let _ = conversation.recover().await;
        // Its reader finds the turn lost.
        drop(conversation);
        return;
    };
    let outcome = match conversation.settle().await {
        Ok(()) => outcome,
        Err(error) => outcome.and(Err(error)),
    };
    let waits = conversation.waiting().await;
    let outcome = outcome.and_then(|outcome| Ok(Outcome { waiting: waits?, ..outcome }));
    // Whoever reads the end may close everything and open the store again.
    drop(conversation);
    let _ = reader.send(outcome.map(Step::Done));
}

/// Runs a turn to its end, by `rules` when it has its own, and passes its events on. Tells once
/// it has `begun` that it can be offered messages.
async fn follow(
    conversation: Arc<Conversation>,
    message: Content,
    rules: Option<RunConfig>,
    reader: mpsc::UnboundedSender<Result<Step>>,
    stop: CancellationToken,
    begun: CancellationToken,
) -> Result<Outcome> {
    let Conversation { app, identity, .. } = conversation.as_ref();
    let (user, session) = (identity.user_id.clone(), identity.session_id.clone());
    let run = app.runner.start_with_config(user, session, message, rules).await?;
    let interrupt = run.cancellation_token();
    let mut events = run.into_events();
    begun.cancel();
    let mut reply = None;
    loop {
        let event = tokio::select! {
            biased;
            () = stop.cancelled(), if !interrupt.is_cancelled() => {
                // The runner closes what was going on, so the next turn finds a conversation
                // it can continue.
                interrupt.cancel();
                continue;
            }
            event = events.next() => event,
        };
        let Some(event) = event.transpose()? else { break };
        reply = answer(&event).or(reply);
        let _ = reader.send(Ok(Step::Event(Box::new(event))));
    }
    Ok(Outcome { reply, stopped: interrupt.is_cancelled(), ..Outcome::default() })
}

/// What the orchestrator says to the person with `event`, when it ends an answer.
fn answer(event: &Event) -> Option<String> {
    if event.author == "user"
        || !event.branch.is_empty()
        || event.actions.tool_confirmation.is_some()
        // As far as it came when the turn was stopped.
        || event.llm_response.interrupted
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

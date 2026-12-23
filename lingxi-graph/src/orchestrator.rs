//! The agent people talk to, and the conversations it holds.

use std::collections::HashMap;
use std::fs::File;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use ddk_core::{AdkIdentity, Agent, AppName, ErrorCategory, Result, RunConfig, SessionId, UserId};
use ddk_runner::Runner;
use ddk_session::CreateRequest;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::session::{Conversation, Session, shut_down};
use crate::store::Store;

/// Runs conversations with one agent, the orchestrator, which calls graphs, and any other tool
/// it has, to do the work.
///
/// Each [`session`](Self::session) is a conversation of its own, with its own history.
///
/// # Rules for every agent
///
/// The [`RunConfig`] holds what applies to the orchestrator and to every agent inside its
/// graphs alike: hooks, the tool policy, who approves calls, and the budget of a turn. What
/// belongs to one agent, such as its tools, skills and MCP servers, is set on that agent.
///
/// # Example
///
/// ```no_run
/// use data_graph::{DataGraph, END, START};
/// use ddk_agent::{AgentNode, GraphTool, LlmAgentBuilder};
/// use ddk_core::{Agent, DeclarativePolicy, Llm, RunConfig};
/// use lingxi_graph::{Orchestrator, Store};
/// use serde_json::json;
/// use std::sync::Arc;
///
/// # #[cfg(feature = "sqlite")]
/// # async fn run(model: Arc<dyn Llm>, writer: Arc<dyn Agent>, editor: Arc<dyn Agent>)
/// #     -> Result<(), Box<dyn std::error::Error>> {
/// let store = Store::open("conversations.db").await?;
///
/// let article = DataGraph::builder("write_article")
///     .description("Researches a topic and writes an article about it.")
///     .channels(&["topic", "draft", "article"])
///     .node(AgentNode::new("write", writer, "topic", "draft"))
///     .node(AgentNode::new("edit", editor, "draft", "article"))
///     .edge(START, "write")
///     .edge("write", "edit")
///     .edge("edit", END)
///     .checkpointer_arc(store.checkpointer())
///     .build()?;
/// let topic = json!({
///     "type": "object",
///     "properties": { "topic": { "type": "string" } },
///     "required": ["topic"]
/// });
/// let agent = LlmAgentBuilder::new("assistant")
///     .model(model)
///     .instruction("Help the person with their articles.")
///     .tool(Arc::new(GraphTool::new(article, topic)?.with_output(["article"])?))
///     .build()?;
///
/// // Every shell command waits for a person, whichever agent runs it.
/// let policy = DeclarativePolicy::builder()
///     .require_approval("shell", "runs a command")
///     .allow("*")
///     .build();
/// let rules = RunConfig::builder().tool_policy(Arc::new(policy)).build();
///
/// let orchestrator = Orchestrator::new("articles", Arc::new(agent), store, rules)?;
/// let session = orchestrator.session("ana", "monday").await?;
/// let outcome = session.send("Write about tea.")?.finish().await?;
/// println!("{}", outcome.reply.unwrap_or_default());
/// # Ok(())
/// # }
/// ```
pub struct Orchestrator {
    app: Arc<App>,
    /// The conversations in use, by user and ID.
    open: Mutex<HashMap<(String, String), Arc<Slot>>>,
    /// What still writes to the store.
    work: TaskTracker,
}

/// Where a conversation in use is found. The lock is held while it is opened or deleted, which
/// holds up no other conversation.
type Slot = tokio::sync::Mutex<Weak<Conversation>>;

/// What every conversation of an orchestrator shares.
pub(crate) struct App {
    pub(crate) name: String,
    pub(crate) runner: Runner,
    pub(crate) store: Store,
    /// The lock of the store's file, held until the orchestrator has shut down.
    lock: Mutex<Option<Arc<File>>>,
    /// Cancelled once no more turns are taken.
    pub(crate) closing: CancellationToken,
}

impl Orchestrator {
    /// An orchestrator for `agent`, whose conversations `store` keeps under the application
    /// name `app`. `rules` applies to `agent` and to every agent of its graphs.
    ///
    /// # Errors
    ///
    /// Returns an error when `app` is empty, or `rules` cannot be used as they are.
    pub fn new(
        app: impl Into<String>,
        agent: Arc<dyn Agent>,
        mut store: Store,
        rules: RunConfig,
    ) -> Result<Self> {
        let name = app.into();
        let runner = Runner::builder()
            .app_name(&name)
            .agent(agent)
            .session_service(Arc::clone(&store.sessions))
            .action_ledger(Arc::clone(&store.actions))
            .approval_store(Arc::clone(&store.approvals))
            .run_config(rules)
            .build()?;
        let lock = Mutex::new(store.lock.take());
        let app = App { name, runner, store, lock, closing: CancellationToken::new() };
        Ok(Self { app: Arc::new(app), open: Mutex::default(), work: TaskTracker::new() })
    }

    /// The conversation `id` of `user`, which starts empty when it does not exist yet.
    ///
    /// Two handles of one conversation share its queue. A tool call that a stopped process
    /// left without a result is not repeated: the orchestrator is told that its outcome is
    /// unknown, or what it was, when it was recorded.
    ///
    /// # Errors
    ///
    /// Returns an error when `user` or `id` is empty, when the store fails, or after
    /// [`shutdown`](Self::shutdown).
    pub async fn session(&self, user: &str, id: &str) -> Result<Session> {
        let _work = self.work.token();
        let app = AppName::new(&*self.app.name)?;
        let identity = AdkIdentity::new(app, UserId::new(user)?, SessionId::new(id)?);
        let slot = self.slot(user, id);
        let mut slot = slot.lock().await;
        if self.app.closing.is_cancelled() {
            return Err(shut_down());
        }
        if let Some(conversation) = slot.upgrade() {
            if !conversation.is_deleted() {
                return Ok(Session(conversation));
            }
            // A deletion that was broken off may have left it stopping.
            conversation.close().await;
        }
        let created = self
            .app
            .store
            .sessions
            .create(CreateRequest {
                app_name: self.app.name.clone(),
                user_id: user.to_string(),
                session_id: Some(id.to_string()),
                state: HashMap::new(),
            })
            .await;
        let (conversation, turns) = Conversation::new(Arc::clone(&self.app), identity);
        match created {
            Ok(_) => {}
            Err(error) if error.category == ErrorCategory::Conflict => {
                conversation.recover().await?;
            }
            Err(error) => return Err(error),
        }
        self.work.spawn(turns);
        *slot = Arc::downgrade(&conversation);
        Ok(Session(conversation))
    }

    fn slot(&self, user: &str, id: &str) -> Arc<Slot> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (user.to_string(), id.to_string());
        if let Some(slot) = open.get(&key) {
            return Arc::clone(slot);
        }
        // A slot that someone else holds is about to be used.
        open.retain(|_, slot| {
            Arc::get_mut(slot).is_none_or(|slot| slot.get_mut().strong_count() > 0)
        });
        Arc::clone(open.entry(key).or_default())
    }

    /// Deletes the conversation `id` of `user` and everything that belongs to it: what was
    /// said and done, the calls that wait for a person and the decisions about them, the
    /// record of its tool calls, and what its graphs saved in the store's checkpointer.
    ///
    /// Its turns are stopped first, and its handles are of no use afterwards.
    /// [`session`](Self::session) starts it anew. A conversation that does not exist is
    /// deleted already.
    ///
    /// # Errors
    ///
    /// Returns an error when `user` or `id` is empty, after [`shutdown`](Self::shutdown), or
    /// when the store fails. The conversation is then not deleted, or in part, until this is
    /// called again.
    pub async fn delete(&self, user: &str, id: &str) -> Result<()> {
        let _work = self.work.token();
        let slot = self.slot(user, id);
        let slot = slot.lock().await;
        if self.app.closing.is_cancelled() {
            return Err(shut_down());
        }
        if let Some(conversation) = slot.upgrade() {
            conversation.close().await;
        }
        self.app.store.delete(&self.app.name, user, id).await
    }

    /// Takes no more turns, waits for the ones that run, and closes the agent's tools. Its
    /// store's file can be [opened](Store::open) again then, unless a clone of the store is
    /// left.
    ///
    /// Turns that have not started end with an error. [Stop](Session::stop) a conversation
    /// first to end its running turn early.
    pub async fn shutdown(&self) {
        self.app.closing.cancel();
        self.work.close();
        self.work.wait().await;
        self.app.runner.close().await;
        *self.app.lock.lock().unwrap_or_else(PoisonError::into_inner) = None;
    }
}

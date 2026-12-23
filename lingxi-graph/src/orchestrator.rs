//! The agent people talk to, and the conversations it holds.

use std::collections::HashMap;
use std::sync::{Arc, Weak};

use ddk_core::{Agent, ErrorCategory, Result, RunConfig};
use ddk_runner::Runner;
use ddk_session::CreateRequest;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::session::{Conversation, Session, closed};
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
    open: Mutex<HashMap<(String, String), Weak<Conversation>>>,
    turns: TaskTracker,
}

/// What every conversation of an orchestrator shares.
pub(crate) struct App {
    pub(crate) name: String,
    pub(crate) runner: Runner,
    pub(crate) store: Store,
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
        store: Store,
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
        let app = App { name, runner, store, closing: CancellationToken::new() };
        Ok(Self { app: Arc::new(app), open: Mutex::default(), turns: TaskTracker::new() })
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
        let mut open = self.open.lock().await;
        if self.app.closing.is_cancelled() {
            return Err(closed());
        }
        let key = (user.to_string(), id.to_string());
        if let Some(conversation) = open.get(&key).and_then(Weak::upgrade) {
            return Ok(Session(conversation));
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
        let (conversation, turns) = Conversation::new(Arc::clone(&self.app), user, id);
        match created {
            Ok(_) => {}
            Err(error) if error.category == ErrorCategory::Conflict => {
                conversation.recover().await?;
            }
            Err(error) => return Err(error),
        }
        self.turns.spawn(turns);
        open.retain(|_, conversation| conversation.strong_count() > 0);
        open.insert(key, Arc::downgrade(&conversation));
        Ok(Session(conversation))
    }

    /// Takes no more turns, waits for the ones that run, and closes the agent's tools.
    ///
    /// Turns that have not started end with an error. [Stop](Session::stop) a conversation
    /// first to end its running turn early.
    pub async fn shutdown(&self) {
        self.app.closing.cancel();
        self.turns.close();
        self.turns.wait().await;
        self.app.runner.close().await;
    }
}

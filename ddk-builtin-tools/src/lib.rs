//! LingXi's tools for files, shells, the web and task lists, as tools of DDK agents.
//!
//! [`BuiltinTools`] is a [`Toolset`]: give it to an agent, and the agent reads, searches and
//! edits files, runs commands, also in the background, and fetches web pages. The tools, their
//! descriptions and their permission rules are LingXi's own code, copied into this crate; the
//! README says from where and what was changed.
//!
//! ```no_run
//! use std::sync::Arc;
//! use ddk_builtin_tools::BuiltinTools;
//!
//! # fn main() -> ddk_core::Result<()> {
//! let tools = BuiltinTools::builder("/home/ana/project")
//!     .allow("Bash(cargo test *)")
//!     .deny("Read(./secrets/**)")
//!     .build()?;
//! // LlmAgentBuilder::new("coder").toolset(Arc::new(tools))
//! # let _: Arc<dyn ddk_core::Toolset> = Arc::new(tools);
//! # Ok(())
//! # }
//! ```
//!
//! Calls that change something ask a person first, through DDK's tool confirmation, unless a
//! rule or the [`PermissionMode`] decides them. Commands run unconfined unless
//! [`BuiltinToolsBuilder::sandbox`] sets up a sandbox.
//!
//! macOS and Linux only.
#![deny(missing_docs)]

mod builder;
mod environment;
mod json;
mod permission;
mod places;
mod recall;
mod restore;
mod result;
mod sandbox;
mod session;
mod tool;
mod web;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use ddk_core::{
    AdkIdentity, Content, InvocationContext, LlmRequest, ReadonlyContext, Result, Tool, Toolset,
};
use serde_json::json;
use tool_api::PromptOptions;
use tool_api::wire::tools_to_wire;

pub use builder::{BuiltinToolsBuilder, PermissionMode, TOOL_NAMES};
pub use web::{WebPage, WebSearch, WebSearchAnswer, WebSearchFinding, WebSearchQuery};

use crate::recall::Who;
use crate::session::{Engine, Session};
use crate::tool::{BuiltinTool, Run};

/// LingXi's tools for files, shells, the web and task lists.
///
/// All agents of an application can share one of these. Background commands and the task list
/// belong to a session. Each agent has a shell with a working folder of its own, and an agent
/// that others call has one for each call.
///
/// The agent hears about a background command that ended before its next model call. When no run
/// is active, the application can wait with [`next_news`](Self::next_news) and start one.
///
/// After a [summary](ddk_core::HistoryCompactor) of its conversation, an agent is shown the files
/// again that it had read last.
#[derive(Clone)]
pub struct BuiltinTools(Arc<Shared>);

struct Shared {
    engine: Arc<Engine>,
    sessions: Mutex<HashMap<String, Arc<Session>>>,
}

impl BuiltinTools {
    /// Sets up the tools for the folder `root`, where the shell starts and whose files the
    /// permission rules are about.
    pub fn builder(root: impl Into<PathBuf>) -> BuiltinToolsBuilder {
        BuiltinToolsBuilder::new(root.into())
    }

    fn new(engine: Engine) -> Result<Self> {
        let engine = Arc::new(engine);
        if let Some(names) = &engine.only {
            let listed = Session::new(engine.clone(), "").listed();
            for name in names {
                if listed.usable(&engine, name).is_none() {
                    return Err(builder::invalid(format!("the tool '{name}' cannot be used here")));
                }
            }
        }
        Ok(Self(Arc::new(Shared { engine, sessions: Mutex::default() })))
    }

    fn sessions(&self) -> MutexGuard<'_, HashMap<String, Arc<Session>>> {
        self.0.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn known(&self, app: &str, user: &str, session: &str) -> Option<Arc<Session>> {
        self.sessions().get(&key(app, user, session)).cloned()
    }

    async fn session(&self, app: &str, user: &str, session: &str) -> Arc<Session> {
        if let Some(known) = self.known(app, user, session) {
            return known;
        }
        self.forget_old().await;
        let key = key(app, user, session);
        let mut sessions = self.sessions();
        let new = || Arc::new(Session::new(self.0.engine.clone(), &key));
        sessions.entry(key.clone()).or_insert_with(new).clone()
    }

    async fn forget_old(&self) {
        let all: Vec<_> = self.sessions().iter().map(|(k, s)| (k.clone(), s.clone())).collect();
        for (key, session) in all {
            // This list and the map hold it; anyone else is about to use it.
            if session.is_over().await {
                let mut sessions = self.sessions();
                if Arc::strong_count(&session) == 2 {
                    sessions.remove(&key);
                }
            }
        }
    }

    fn model(&self) -> Option<String> {
        self.0.engine.model.clone()
    }

    fn checks_domains(&self) -> bool {
        self.0.engine.check_domains
    }

    fn config_home(&self) -> PathBuf {
        self.0.engine.places.config_home.clone()
    }

    async fn list(&self, session: &Session) -> Vec<Arc<dyn Tool>> {
        let options = PromptOptions {
            include_examples: true,
            output_style_is_default: Some(true),
            session_id: Some(session.id),
            model: self.model(),
            ..Default::default()
        };
        let listed = session.listed();
        let definitions = tools_to_wire(&listed.offered(&self.0.engine), &options).await;
        let run = Run::new(listed);
        definitions
            .into_iter()
            .map(|definition| {
                let tool = BuiltinTool::new(self.clone(), run.clone(), definition);
                Arc::new(tool) as Arc<dyn Tool>
            })
            .collect()
    }

    /// Waits until a background command of `session` has ended or has something to say, and
    /// returns what an agent should know about it.
    ///
    /// Agents get this by themselves while they run. This is for the time between runs: send the
    /// texts as a message, and the agent goes on where it had to wait. It never returns while
    /// nothing runs in the background.
    pub async fn next_news(&self, session: &AdkIdentity) -> Vec<String> {
        let AdkIdentity { app_name, user_id, session_id } = session;
        self.session(app_name.as_ref(), user_id.as_ref(), session_id.as_ref())
            .await
            .next_news()
            .await
    }

    /// Stops the background commands of `session` and forgets what its agents have read. For a
    /// session that is deleted.
    ///
    /// # Errors
    ///
    /// Fails when a command could not be stopped.
    pub async fn close_session(&self, session: &AdkIdentity) -> Result<()> {
        let AdkIdentity { app_name, user_id, session_id } = session;
        let key = key(app_name.as_ref(), user_id.as_ref(), session_id.as_ref());
        let known = self.sessions().remove(&key);
        match known {
            Some(session) => session.close().await,
            None => Ok(()),
        }
    }
}

fn key(app: &str, user: &str, session: &str) -> String {
    json!([app, user, session]).to_string()
}

#[async_trait]
impl Toolset for BuiltinTools {
    fn name(&self) -> &str {
        "builtin_tools"
    }

    async fn tools(&self, ctx: Arc<dyn ReadonlyContext>) -> Result<Vec<Arc<dyn Tool>>> {
        let session = self.session(ctx.app_name(), ctx.user_id(), ctx.session_id()).await;
        Ok(self.list(&session).await)
    }

    /// Tells the model where it works: the folder of the tools, the shell and the system.
    async fn process_llm_request(
        &self,
        _ctx: Arc<dyn ReadonlyContext>,
        request: &mut LlmRequest,
    ) -> Result<()> {
        let contents = &mut request.contents;
        let instructions = contents.iter().rposition(|content| content.role == "system");
        let at = instructions.map_or(0, |last| last + 1);
        let environment = self.0.engine.environment.clone();
        contents.insert(at, Content::new("system").with_text(environment));
        Ok(())
    }

    async fn notices(&self, ctx: &dyn InvocationContext) -> Result<Vec<String>> {
        match self.known(ctx.app_name(), ctx.user_id(), ctx.session_id()) {
            Some(session) => Ok(session.news_for(ctx).await),
            None => Ok(Vec::new()),
        }
    }

    /// Shows the agent the files again that it had read last, as they are now.
    async fn after_compaction(
        &self,
        ctx: &dyn InvocationContext,
        kept: &[Content],
    ) -> Result<Vec<Content>> {
        let session = self.session(ctx.app_name(), ctx.user_id(), ctx.session_id()).await;
        let tools = session.agent(&Who::runs(ctx));
        Ok(restore::files(&self.0.engine, &tools, kept).await)
    }

    /// Stops all background commands.
    async fn close(&self) {
        let sessions = std::mem::take(&mut *self.sessions());
        for session in sessions.into_values() {
            if let Err(error) = session.close().await {
                tracing::error!(%error, "background commands go on");
            }
        }
    }
}

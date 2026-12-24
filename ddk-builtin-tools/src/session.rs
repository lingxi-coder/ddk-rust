//! What the calls of one session share: its rules, its sandbox and its background commands.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use ddk_core::{InvocationContext, Result};
use lingxi_core::host::task_delivery::TaskDeliveryPolicy;
use lingxi_core::host::task_notification::render_reminders_in_turn;
use lingxi_core::host::task_registry::TaskNotification;
use lingxi_core::host::{FileSystem, HttpTransport, ProcessRunner, Sandbox};
use lingxi_core::types::SessionId;
use permission::{
    AdditionalWorkingDirs, FsRoots, PermissionMode, PermissionPolicy, PermissionRule,
    PermissionRuleSource, PolicyPermissionGate, SandboxAutoAllowConfig, SessionReadAllowance,
};
use platform_common::clock::SystemClock;
use platform_common::runtime::TokioRuntime;
use platform_posix::fs::PosixFileSystem;
use platform_posix::process::PosixProcess;
use platform_posix::sandbox::PosixSandbox;
use sandbox::runtime_config::SandboxRuntimeConfig;
use sidequery::SideQueryClient;
use tasks::TaskType;
use tasks::handlers::local_bash::LocalBashHandler;
use tasks::handlers::monitor::MonitorHandler;
use tasks::output_manager::TaskOutputManager;
use tasks::registry::TaskRegistry;
use tasks::registry_status_sink::RegistryStatusSink;
use telemetry::AnalyticsBus;
use tool_api::read_file_state::{ReadFileStateMap, new_read_file_state_map};
use tool_api::session_cwd::SessionCwd;
use tool_api::{
    BuiltinToolContext, HostedWebSearchClient, RegistryToolInvoker, SandboxRunner, ToolRegistry,
    ToolStaticContext,
};
use uuid::Uuid;

use crate::json::text;
use crate::permission::AskThroughDdk;
use crate::places::Places;
use crate::recall::{self, Who};
use crate::sandbox::Sandboxing;

/// How long things are kept that nobody uses.
const IDLE: Duration = Duration::from_secs(60 * 60);
/// The same for what would be missed: news that nobody was told, a call that waits for a person,
/// or a shell that is not where a new one starts.
const MISSED: Duration = Duration::from_secs(24 * 60 * 60);

/// What the application decided, for all sessions.
pub(crate) struct Engine {
    pub(crate) places: Places,
    /// What agents are told about the computer.
    pub(crate) environment: String,
    pub(crate) mode: PermissionMode,
    pub(crate) rules: Vec<PermissionRule>,
    pub(crate) sandbox: Sandboxing,
    pub(crate) model: Option<String>,
    pub(crate) http: Arc<dyn HttpTransport>,
    pub(crate) small_model: Option<Arc<dyn SideQueryClient>>,
    pub(crate) search: Option<Arc<dyn HostedWebSearchClient>>,
    pub(crate) check_domains: bool,
    pub(crate) only: Option<Vec<String>>,
    pub(crate) without: Vec<String>,
}

impl Engine {
    fn policy(
        &self,
        sandbox: &SandboxRuntimeConfig,
        kept: [(PathBuf, &'static str); 2],
    ) -> PermissionPolicy {
        let places = &self.places;
        let mut dirs = AdditionalWorkingDirs::new();
        dirs.extend_from_source(places.dirs.iter().cloned(), PermissionRuleSource::CliArg);
        let bypass = self.mode == PermissionMode::BypassPermissions;
        let mut policy = PermissionPolicy::from_rules(PermissionMode::Default, self.rules.clone())
            .with_roots(FsRoots {
                cwd: places.root.clone(),
                home: places.home.clone(),
                lingxi_home: places.config_home.clone(),
            })
            .with_working_dirs(dirs)
            .with_sandbox_runtime(SandboxAutoAllowConfig::new(
                self.sandbox.available && sandbox.enabled,
                sandbox.auto_allow_bash_if_sandboxed,
                sandbox.excluded_commands.clone(),
            ))
            .with_bypass_available(bypass)
            .with_pwsh_parser(Arc::new(permission::powershell_parse::SystemPwshParser))
            .with_session_read_allowances(
                kept.map(|(dir, reason)| SessionReadAllowance::directory(dir, reason)),
            )
            .with_interactive_session(true);
        policy.set_mode(self.mode);
        policy
    }
}

pub(crate) struct Session {
    engine: Arc<Engine>,
    pub(crate) id: SessionId,
    /// Where results go that are too large for the model.
    pub(crate) results: PathBuf,
    /// Where background commands write.
    outputs: PathBuf,
    created: OnceLock<()>,
    tasks: Arc<TaskRegistry>,
    sandbox: SandboxRuntimeConfig,
    runner: Arc<dyn SandboxRunner>,
    policy: Arc<PermissionPolicy>,
    /// For the descriptions of the tools, which are the same for every agent.
    listed: OnceLock<Arc<AgentTools>>,
    state: Mutex<State>,
}

struct State {
    used: Instant,
    /// By the agent's name, and by its conversation when that is not the session's own.
    agents: HashMap<(String, Option<String>), Kept>,
    /// Who started what runs in the background, by the call.
    starters: HashMap<String, Starter>,
    /// What ended in the background and nobody was told.
    news: Vec<TaskNotification>,
}

struct Starter {
    agent: String,
    nested: bool,
}

struct Kept {
    tools: Arc<AgentTools>,
    used: Instant,
    /// The conversation is over with its run, unless a call in it waits.
    passing: bool,
    /// A call waits for a person, and with it the conversation.
    waits: bool,
}

impl Kept {
    fn is_needed(&self) -> bool {
        // The tools that its run was given hold it too.
        Arc::strong_count(&self.tools) > 1
            || self.used.elapsed() < if self.is_missed() { MISSED } else { IDLE }
                && (self.waits || !self.passing)
    }

    fn is_missed(&self) -> bool {
        self.waits || !self.passing && self.tools.is_away()
    }
}

/// The tools of one agent in one conversation, with what they remember: the files it has read,
/// and the folder of its shell.
pub(crate) struct AgentTools {
    pub(crate) registry: Arc<ToolRegistry>,
    pub(crate) invoker: RegistryToolInvoker,
    pub(crate) reads: ReadFileStateMap,
    pub(crate) root: PathBuf,
    folder: Arc<Mutex<PathBuf>>,
    /// The folder that the session's state has.
    noted: Mutex<PathBuf>,
}

impl Session {
    /// The state of the session that is called `name`, which is empty for a new one.
    pub(crate) fn new(engine: Arc<Engine>, name: &str) -> Self {
        // The names of LingXi's folders and tasks have a UUID.
        let uuid = Uuid::new_v5(&Uuid::NAMESPACE_OID, name.as_bytes());
        let places = &engine.places;
        let outputs = places.outputs(&uuid.to_string());
        let results = places.results(&uuid.to_string());

        let fs: Arc<dyn FileSystem> = Arc::new(PosixFileSystem::new(places.root.clone()));
        let written = Arc::new(TaskOutputManager::new(outputs.clone(), fs.clone()));
        let process: Arc<dyn ProcessRunner> =
            Arc::new(PosixProcess::with_task_output_dir(outputs.clone()));
        let confined: Arc<dyn Sandbox> = Arc::new(PosixSandbox::new());
        let sink = Arc::new(RegistryStatusSink::new());
        let mut tasks = TaskRegistry::new(Arc::new(TokioRuntime::new()), fs, written.clone());
        let shell = LocalBashHandler::new(process.clone(), confined.clone(), written.clone());
        tasks.register_handler(TaskType::LocalBash, Arc::new(shell.with_status_sink(sink.clone())));
        let monitor = MonitorHandler::new(process, confined, written);
        tasks.register_handler(TaskType::Monitor, Arc::new(monitor.with_status_sink(sink.clone())));
        let tasks = Arc::new(tasks);
        sink.bind(tasks.clone());

        let sandbox = engine.sandbox.config(places, &outputs);
        let policy = Arc::new(engine.policy(
            &sandbox,
            [
                (results.clone(), permission::TOOL_RESULT_READ_ALLOW_REASON),
                (outputs.clone(), permission::PROJECT_TEMP_READ_ALLOW_REASON),
            ],
        ));
        let gate = Arc::new(PolicyPermissionGate::new(policy.clone(), Arc::new(AskThroughDdk)));
        let runner = runtime::desktop::new_live_sandbox_runner_with_permission_gate(gate);
        Self {
            engine,
            id: SessionId::from_uuid(uuid),
            results,
            outputs,
            created: OnceLock::new(),
            tasks,
            sandbox,
            runner,
            policy,
            listed: OnceLock::new(),
            state: Mutex::new(State {
                used: Instant::now(),
                agents: HashMap::new(),
                starters: HashMap::new(),
                news: Vec::new(),
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes the folder for what background commands write.
    pub(crate) fn create_folder(&self) -> Result<()> {
        if self.created.get().is_none() {
            self.engine.places.create(&self.outputs)?;
            let _ = self.created.set(());
        }
        Ok(())
    }

    /// The tools to describe to an agent.
    pub(crate) fn listed(&self) -> Arc<AgentTools> {
        let new = || Arc::new(self.tools(new_read_file_state_map(), None));
        self.listed.get_or_init(new).clone()
    }

    /// The tools of an agent. A conversation that begins has its own, so its shell starts in the
    /// folder of the tools.
    pub(crate) fn agent(&self, who: &Who<'_>) -> Arc<AgentTools> {
        let mut state = self.state();
        state.used = Instant::now();
        if let Some(kept) = state.agents.get_mut(&who.key()) {
            kept.used = Instant::now();
            kept.waits &= !who.makes_a_call;
            return kept.tools.clone();
        }
        state.agents.retain(|_, kept| kept.is_needed());
        let reads = recall::files(who, &self.engine.places.root);
        let tools = Arc::new(self.tools(reads, recall::folder(who)));
        let kept =
            Kept { tools: tools.clone(), used: Instant::now(), passing: who.passes, waits: false };
        state.agents.insert(who.key(), kept);
        tools
    }

    /// Notes that the call of an agent waits for a person.
    pub(crate) fn waits(&self, who: &Who<'_>) {
        if let Some(kept) = self.state().agents.get_mut(&who.key()) {
            kept.waits = true;
        }
    }

    fn tools(&self, reads: ReadFileStateMap, folder: Option<PathBuf>) -> AgentTools {
        let engine = &self.engine;
        let root = engine.places.root.clone();
        let trusted: Vec<_> =
            std::iter::once(root.clone()).chain(engine.places.dirs.iter().cloned()).collect();
        let folder = folder.filter(|folder| trusted.iter().any(|dir| folder.starts_with(dir)));
        let folder = folder.unwrap_or_else(|| root.clone());
        let cwd = SessionCwd::new(root.clone(), trusted);
        let live = Arc::new(Mutex::new(folder.clone()));
        cwd.link_live_cwd(live.clone());
        let gate = PolicyPermissionGate::new(self.policy.clone(), Arc::new(AskThroughDdk));
        let _ = gate.shell_cwd_handle().set(live.clone());
        let gate = Arc::new(gate);
        let ctx = BuiltinToolContext {
            tool_execution_policy: Default::default(),
            side_chat: false,
            side_chat_cleanup_failed: None,
            fs: Arc::new(PosixFileSystem::new(root.clone())),
            bus: Arc::new(AnalyticsBus::disabled()),
            process: Arc::new(PosixProcess::with_task_output_dir(self.outputs.clone())),
            sandbox: Arc::new(PosixSandbox::new()),
            clock: Arc::new(SystemClock),
            sandbox_runtime: self.sandbox.clone(),
            sandbox_runner: self.runner.clone(),
            permission_mode: engine.mode,
            permission_policy: self.policy.clone(),
            sandbox_available: engine.sandbox.available,
            session_cwd: cwd,
            session_id: Some(self.id),
            platform: engine.sandbox.platform,
            http: engine.http.clone(),
            hosted_search: engine.search.clone(),
            default_model: engine.model.clone().unwrap_or_default(),
            agent_name_registry: None,
            task_registry: Some(self.tasks.clone()),
            mailbox_router: None,
            permission_gate: Some(gate.clone()),
            bash_edit_diff: None,
            read_file_state: reads.clone(),
            read_deny_exclude_globs: permission::read_deny_exclude_globs(&self.policy, &root),
            skill_read_roots: None,
            task_lifecycle_hooks: None,
            sandbox_enabled_override: None,
            isolated_shell: None,
            skip_web_fetch_preflight: !engine.check_domains,
        };
        let mut registry = ToolRegistry::new();
        registry.set_main_loop_model(engine.model.clone());
        tool_file::register_all_with_live_cwd(&mut registry, ctx.clone(), Some(live.clone()));
        let shell = Some(live.clone());
        tool_shell::register_all_with_cwd_firer(&mut registry, ctx.clone(), None, shell);
        // LingXi knows this one only when its environment says so.
        let repl = Arc::new(tool_shell::REPLTool::new(ctx.clone()));
        let named = engine.only.iter().flatten().any(|name| name == tool_api::Tool::name(&*repl));
        if named && registry.find_registered("REPL").is_none() {
            registry.register_builtin(repl);
        }
        tool_web::register_all(&mut registry, ctx.clone(), engine.small_model.clone());
        tool_task::register_all(&mut registry, ctx);
        let registry = Arc::new(registry);
        let invoker = RegistryToolInvoker::new(registry.clone())
            .with_gate(gate)
            .with_read_file_state(reads.clone());
        AgentTools { registry, invoker, reads, root, folder: live, noted: Mutex::new(folder) }
    }

    /// Notes who made a call that may leave something running.
    pub(crate) fn starts(&self, call: &str, agent: &str, nested: bool) {
        let starter = Starter { agent: agent.to_owned(), nested };
        self.state().starters.insert(call.to_owned(), starter);
    }

    /// The call left nothing running.
    pub(crate) fn started_nothing(&self, call: &str) {
        self.state().starters.remove(call);
    }

    async fn collect(&self) {
        let policy = TaskDeliveryPolicy::default();
        let news = self.tasks.take_pending_task_notifications_for(None, policy).await;
        self.state().news.extend(news);
    }

    /// What the agent of `ctx` should know about commands in the background.
    pub(crate) async fn news_for(&self, ctx: &dyn InvocationContext) -> Vec<String> {
        self.collect().await;
        let mut state = self.state();
        let State { news, starters, .. } = &mut *state;
        let nested = ctx.delegation_depth() > 0;
        let own = |news: &mut TaskNotification| {
            let call = news.tool_use_id.as_deref();
            let starter = call.and_then(|call| starters.get(call));
            // An agent that another one called may be done, and then the news is for the caller.
            starter.is_none_or(|starter| starter.nested || starter.agent == ctx.agent_name())
                && !nested
                || call.is_some_and(|call| ctx.session().has_tool_call(call))
        };
        let taken: Vec<_> = news.extract_if(.., own).collect();
        for news in taken.iter().filter(|news| news.status != "running") {
            starters.remove(news.tool_use_id.as_deref().unwrap_or_default());
        }
        render(&taken)
    }

    /// Waits until there is news of a command in the background, and takes it.
    pub(crate) async fn next_news(&self) -> Vec<String> {
        let mut changed = self.tasks.subscribe_task_notifications();
        loop {
            changed.borrow_and_update();
            self.collect().await;
            let news = std::mem::take(&mut self.state().news);
            if !news.is_empty() {
                return render(&news);
            }
            if changed.changed().await.is_err() {
                return Vec::new();
            }
        }
    }

    /// Whether the session can be forgotten: nobody has used it for a while, nothing runs in the
    /// background, and what ended there was told.
    pub(crate) async fn is_over(&self) -> bool {
        let idle = self.state().used.elapsed();
        if idle < IDLE {
            return false;
        }
        self.collect().await;
        let tasks = self.tasks.list().await;
        let state = self.state();
        let missed = !state.news.is_empty() || state.agents.values().any(Kept::is_missed);
        tasks.iter().all(|task| task.base().status.is_terminal()) && (!missed || idle > MISSED)
    }

    /// Stops what runs in the background.
    pub(crate) async fn close(&self) -> Result<()> {
        self.tasks.shutdown_background_tasks().await.map_err(|error| {
            ddk_core::AdkError::tool(format!("a background command could not be stopped: {error}"))
        })
    }
}

fn render(news: &[TaskNotification]) -> Vec<String> {
    render_reminders_in_turn(news, true).iter().map(text).collect()
}

impl AgentTools {
    fn folder(&self) -> PathBuf {
        self.folder.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Whether the shell is not where a new one starts.
    fn is_away(&self) -> bool {
        self.folder() != self.root
    }

    /// The folder of the shell, when it is another one than at the last time.
    pub(crate) fn moved(&self) -> Option<PathBuf> {
        let folder = self.folder();
        let mut noted = self.noted.lock().unwrap_or_else(PoisonError::into_inner);
        (*noted != folder).then(|| noted.clone_from(&folder)).map(|()| folder)
    }

    /// The tools to offer, in LingXi's order.
    pub(crate) fn offered(&self, engine: &Engine) -> Vec<Arc<dyn tool_api::Tool>> {
        let mut tools = match &engine.only {
            Some(names) => names.iter().filter_map(|name| self.usable(engine, name)).collect(),
            None => {
                let mut tools = self.registry.available_tools(&ToolStaticContext::default());
                tools.retain(|tool| self.usable(engine, tool.name()).is_some());
                tools
            }
        };
        tools.retain(|tool| !engine.without.iter().any(|name| name == tool.name()));
        tools
    }

    /// The tool `name`, when it has here what it needs.
    pub(crate) fn usable(&self, engine: &Engine, name: &str) -> Option<Arc<dyn tool_api::Tool>> {
        let tool = self.registry.find_registered(name)?;
        let usable = match name {
            "WebSearch" => engine.search.is_some(),
            "PowerShell" => {
                let path = std::env::var_os("PATH").unwrap_or_default();
                std::env::split_paths(&path).any(|dir| dir.join("pwsh").is_file())
            }
            _ => true,
        };
        usable.then_some(tool)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BuiltinTools, TOOL_NAMES};

    #[test]
    fn every_tool_of_lingxi_has_its_name_in_the_list() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = BuiltinTools::builder(dir.path()).engine().unwrap();
        engine.only = Some(TOOL_NAMES.map(str::to_owned).to_vec());
        let mut names = Session::new(Arc::new(engine), "").listed().registry.all_names();
        names.sort();
        let mut listed = TOOL_NAMES;
        listed.sort();
        assert_eq!(names, listed);
    }

    #[test]
    fn a_call_waits_until_its_agent_makes_the_next_one() {
        let dir = tempfile::tempdir().unwrap();
        let engine = BuiltinTools::builder(dir.path()).engine().unwrap();
        let session = Session::new(Arc::new(engine), "");
        let who = |makes_a_call| Who {
            agent: "coder",
            conversation: None,
            branch: "",
            session: None,
            passes: false,
            makes_a_call,
        };
        let waits = || session.state().agents[&who(true).key()].waits;
        session.agent(&who(true));
        session.waits(&who(true));
        session.agent(&who(false));
        assert!(waits());
        session.agent(&who(true));
        assert!(!waits());
    }
}

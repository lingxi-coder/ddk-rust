//! What an application decides about the tools.

use std::fmt::Display;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ddk_core::{AdkError, ErrorCategory, ErrorComponent, Llm, Result};
use http_client::reqwest_http::ReqwestHttp;
use permission::{PermissionBehavior, PermissionRule, PermissionRuleSource, PermissionRuleValue};
use serde_json::Value;

use crate::places::Places;
use crate::sandbox::Sandboxing;
use crate::session::Engine;
use crate::web::{SmallModel, WebSearch, WebSearchQuery, WebSearchService};
use crate::{BuiltinTools, environment};

/// The names of all tools, as the model calls them.
///
/// Which of them an agent gets without [`BuiltinToolsBuilder::tools`] is up to LingXi's rules:
/// the task list comes either as the four `Task…` tools or as `TodoWrite`, `Monitor` and `REPL`
/// are off, `PowerShell` needs PowerShell, and `WebSearch` needs
/// [`BuiltinToolsBuilder::web_search`].
pub const TOOL_NAMES: [&str; 19] = [
    "Read",
    "Write",
    "Edit",
    "NotebookEdit",
    "Glob",
    "Grep",
    "Bash",
    "PowerShell",
    "REPL",
    "WebFetch",
    "WebSearch",
    "TaskCreate",
    "TaskGet",
    "TaskList",
    "TaskUpdate",
    "TaskStop",
    "TaskOutput",
    "Monitor",
    "TodoWrite",
];

/// What happens to a call that no rule decides.
///
/// Reading inside the folder of the tools is always allowed, and so are commands that only read.
/// In every mode a `deny` rule wins.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum PermissionMode {
    /// A person is asked, through DDK's tool confirmation.
    #[default]
    Default,
    /// Files inside the folder may be changed; a person is asked about everything else.
    AcceptEdits,
    /// Nobody is asked, and the call is refused.
    DontAsk,
    /// The call runs. Only for an environment that has nothing to lose, such as a container.
    BypassPermissions,
}

impl From<PermissionMode> for permission::PermissionMode {
    fn from(mode: PermissionMode) -> Self {
        match mode {
            PermissionMode::Default => Self::Default,
            PermissionMode::AcceptEdits => Self::AcceptEdits,
            PermissionMode::DontAsk => Self::DontAsk,
            PermissionMode::BypassPermissions => Self::BypassPermissions,
        }
    }
}

/// Sets up [`BuiltinTools`].
#[must_use]
pub struct BuiltinToolsBuilder {
    root: PathBuf,
    mode: PermissionMode,
    rules: Vec<(PermissionBehavior, String)>,
    dirs: Vec<PathBuf>,
    sandbox: Option<Value>,
    model: Option<String>,
    small_model: Option<Arc<dyn Llm>>,
    web_search: Option<Arc<dyn WebSearch>>,
    check_domains: bool,
    tools: Option<Vec<String>>,
    without: Vec<String>,
}

impl BuiltinToolsBuilder {
    pub(crate) fn new(root: PathBuf) -> Self {
        Self {
            root,
            mode: PermissionMode::default(),
            rules: Vec::new(),
            dirs: Vec::new(),
            sandbox: None,
            model: None,
            small_model: None,
            web_search: None,
            check_domains: false,
            tools: None,
            without: Vec::new(),
        }
    }

    /// Sets what happens to a call that no rule decides.
    pub fn permission_mode(mut self, mode: PermissionMode) -> Self {
        self.mode = mode;
        self
    }

    /// Lets calls run that `rule` matches, such as `Bash(npm run test *)`, `Edit(src/**)`,
    /// `WebFetch(domain:docs.rs)` or `WebSearch`. Rules are written as in LingXi's settings.
    pub fn allow(self, rule: impl Into<String>) -> Self {
        self.rule(PermissionBehavior::Allow, rule)
    }

    /// Refuses calls that `rule` matches, such as `Read(./secrets/**)`. It wins over the other
    /// rules and over the mode.
    pub fn deny(self, rule: impl Into<String>) -> Self {
        self.rule(PermissionBehavior::Deny, rule)
    }

    /// Has a person asked about calls that `rule` matches, also when another rule allows them.
    pub fn ask(self, rule: impl Into<String>) -> Self {
        self.rule(PermissionBehavior::Ask, rule)
    }

    fn rule(mut self, behavior: PermissionBehavior, rule: impl Into<String>) -> Self {
        self.rules.push((behavior, rule.into()));
        self
    }

    /// Adds a folder besides the one of the tools. Its files count like those inside.
    pub fn add_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.dirs.push(dir.into());
        self
    }

    /// Runs shell commands in a sandbox. `settings` is what LingXi's settings have under
    /// `sandbox`, for example `{"enabled": true, "network": {"allowedDomains": ["crates.io"]}}`.
    /// With `"autoAllowBashIfSandboxed": true` nobody is asked about a confined command.
    ///
    /// Without it, or without `"enabled": true` in it, commands run unconfined, and only the
    /// permission rules stand between the model and the computer.
    pub fn sandbox(mut self, settings: Value) -> Self {
        self.sandbox = Some(settings);
        self
    }

    /// Names the model that uses the tools. LingXi describes some tools more briefly to newer
    /// Claude models and leaves out the task list for them. Without a name every model gets the
    /// long descriptions and the task list.
    pub fn model(mut self, name: impl Into<String>) -> Self {
        self.model = Some(name.into());
        self
    }

    /// Lets `WebFetch` have `model` read each page and answer the question about it, as LingXi
    /// does with a small and fast one. Without it the agent gets the page itself.
    pub fn small_model(mut self, model: Arc<dyn Llm>) -> Self {
        self.small_model = Some(model);
        self
    }

    /// Offers `WebSearch`, answered by `service`. An
    /// [`LlmClientModel`](ddk_model::LlmClientModel) is one when its provider searches the web.
    pub fn web_search(mut self, service: Arc<dyn WebSearch>) -> Self {
        self.web_search = Some(service);
        self
    }

    /// Has `WebFetch` ask Anthropic whether a site may be fetched before it opens the site, as
    /// LingXi does. This tells Anthropic the name of each site, and nothing can be fetched while
    /// that service cannot be reached, so it is off unless this is called.
    pub fn check_domains(mut self) -> Self {
        self.check_domains = true;
        self
    }

    /// Offers only the tools with these [names](TOOL_NAMES), also those that are otherwise off.
    pub fn tools<S: Into<String>>(mut self, names: impl IntoIterator<Item = S>) -> Self {
        self.tools = Some(names.into_iter().map(Into::into).collect());
        self
    }

    /// Leaves out the tools with these [names](TOOL_NAMES).
    pub fn without<S: Into<String>>(mut self, names: impl IntoIterator<Item = S>) -> Self {
        self.without.extend(names.into_iter().map(Into::into));
        self
    }

    /// Puts the tools together.
    ///
    /// # Errors
    ///
    /// Fails when the folder or an added one does not exist, when a rule or a list names a tool
    /// that does not exist, when a listed tool cannot work here, when the sandbox settings are
    /// wrong or ask to fail where there is no sandbox, and when `web_search` cannot search.
    pub fn build(self) -> Result<BuiltinTools> {
        BuiltinTools::new(self.engine()?)
    }

    pub(crate) fn engine(self) -> Result<Engine> {
        let root = folder(&self.root)?;
        let dirs = self.dirs.iter().map(|dir| folder(dir)).collect::<Result<Vec<_>>>()?;
        let listed = self.tools.iter().flatten().chain(&self.without);
        for name in listed {
            known(name, "")?;
        }
        let mut rules = Vec::new();
        for (behavior, text) in &self.rules {
            let value = PermissionRuleValue::from_rule_string(text);
            known(&value.tool_name, &format!(" in the rule '{text}'"))?;
            rules.push(PermissionRule {
                value,
                behavior: *behavior,
                source: PermissionRuleSource::CliArg,
            });
        }
        let search = self.web_search;
        if search.is_none() && self.tools.iter().flatten().any(|name| name == "WebSearch") {
            return Err(invalid("WebSearch needs a service: call `web_search` too"));
        }
        if search.as_ref().is_some_and(|search| !search.supports(&WebSearchQuery::new("web"))) {
            return Err(invalid("the service given to `web_search` cannot search the web"));
        }
        let places = Places::new(root, dirs)?;
        let sandbox = Sandboxing::new(self.sandbox.as_ref(), &self.rules)?;
        Ok(Engine {
            environment: environment::describe(&places),
            places,
            mode: self.mode.into(),
            rules,
            sandbox,
            model: self.model,
            http: Arc::new(ReqwestHttp::new()),
            small_model: self.small_model.map(|model| Arc::new(SmallModel(model)) as _),
            search: search.map(|search| Arc::new(WebSearchService(search)) as _),
            check_domains: self.check_domains,
            only: self.tools,
            without: self.without,
        })
    }
}

fn known(name: &str, place: &str) -> Result<()> {
    if TOOL_NAMES.contains(&name) {
        return Ok(());
    }
    Err(invalid(format!("there is no tool '{name}'{place}; there are {}", TOOL_NAMES.join(", "))))
}

fn folder(path: &Path) -> Result<PathBuf> {
    let unusable = |why: &dyn Display| {
        invalid(format!("the folder '{}' cannot be used: {why}", path.display()))
    };
    let path_is = std::fs::canonicalize(path).map_err(|error| unusable(&error))?;
    if !path_is.is_dir() {
        return Err(unusable(&"it is not a folder"));
    }
    Ok(path_is)
}

pub(crate) fn invalid(message: impl Into<String>) -> AdkError {
    AdkError::new(
        ErrorComponent::Tool,
        ErrorCategory::InvalidInput,
        "tool.builtin.configuration",
        message,
    )
}

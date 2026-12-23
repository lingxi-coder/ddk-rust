// Reduced from LingXi `harness-runtime/crates/tool-api/src/registry.rs`: only what the tools here use.
//! `ToolRegistry` — partitioned, dynamic registry of `Tool` implementations.
//!
//! The registry holds builtin tools (statically registered at startup) plus
//! four dynamic partitions:
//!
//! - **MCP**: tools sourced from MCP server connections, keyed by
//!   [`McpConnectionId`] so a disconnect can drop them en masse.
//! - **LSP**: tools sourced from Language-Server-Protocol bridges.
//! - **Plugin**: tools sourced from host plugins, keyed by [`PluginId`]
//!   so an unloaded plugin can drop its tools.
//! - **Mod**: runtime-registered tools owned by a session plugin, kept apart
//!   from MCP catalog snapshots so reconnects cannot erase them.
//!
//! Each lookup checks all partitions. The wire / prompt order is parity-fixed
//! by [`available_tools`](ToolRegistry::available_tools): builtins sorted by
//! `locale_cmp` as a contiguous prefix, then the MCP / LSP / plugin partitions
//! sorted by `locale_cmp` — mirroring claude-code's `assembleToolPool` /
//! `mergeAndFilterTools` (`tools.ts:345-367`, `utils/toolPool.ts:65-70`). The
//! MCP / plugin partitions are stored insertion-ordered (`Vec` of keyed
//! entries, not `HashMap`) so that order is deterministic before the sort.

use crate::defer::DeferralState;
use crate::tool_search_view::SharedToolSearchView;
use crate::tool_trait::{BashPrecommitSkills, Tool, ToolStaticContext};
use crate::wire::locale_cmp;
use lingxi_core::types::{McpConnectionId, PluginId};
use std::sync::{Arc, RwLock};

/// Built-in tools that can execute commands/code, plus WebFetch's explicitly
/// restricted network surface. Dynamic MCP/LSP/plugin tools are intentionally
/// left alone; they have their own policy/provenance controls.
pub const RESTRICTED_DEFAULT_BUILTIN_DENY: &[&str] = &[
    "Agent",
    "Bash",
    "CronCreate",
    "PowerShell",
    "REPL",
    "RemoteTrigger",
    "WebFetch",
    "Workflow",
];

/// Registry of all [`Tool`] instances available to the dispatcher.
///
/// Cloning is not supported; share via `Arc<ToolRegistry>` instead.
///
/// The MCP, Mod, and plugin partitions are insertion-ordered `Vec`s of `(key, tools)`
/// entries (rather than a `HashMap`) so iteration order is deterministic; the
/// dedup/sort that produces the wire order is applied in [`Self::available_tools`].
pub struct ToolRegistry {
    builtin: Vec<Arc<dyn Tool>>,
    // MCP servers may send `notifications/tools/list_changed` after startup.
    // Keep only this dynamic partition behind an interior lock so the shared
    // `Arc<ToolRegistry>` can replace one server's tools without rebuilding the
    // immutable builtin/LSP/plugin partitions.
    mcp_tools: RwLock<Vec<(McpConnectionId, Vec<Arc<dyn Tool>>)>>,
    // Runtime Mod tools are session-owned. MCP catalog rebuilds must not erase
    // them while a registered Mod is still loaded.
    mod_tools: RwLock<Vec<(String, Vec<Arc<dyn Tool>>)>>,
    lsp_tools: Vec<Arc<dyn Tool>>,
    plugin_tools: Vec<(PluginId, Vec<Arc<dyn Tool>>)>,
    /// Shared Tool Search deferral state (mode + loaded-set). Disabled by
    /// default; wired to the env-derived mode by `tool_meta::register_all`.
    /// Shared with the `ToolSearchTool` and read by the orchestrator's wire
    /// assembly ([`crate::wire::apply_defer_loading`]) so both ends agree.
    deferral: Arc<DeferralState>,
    /// Live searchable view of the DEFERRED tool set, fed to `ToolSearchTool` at
    /// registration and refreshed by [`Self::refresh_tool_search_view`] once the
    /// registry (including MCP tools) is fully assembled.
    tool_search_view: Arc<SharedToolSearchView>,
    /// Optional session-scoped built-in filter. `None` preserves historical
    /// behavior; restricted sessions install this before sharing the registry.
    builtin_filter: Option<BuiltinToolFilter>,
    native_headless_defaults: bool,
    /// Builtins needed to fulfill explicit execution configuration. These
    /// bypass selection and composition filters, but still obey the complete
    /// session capability allowlist.
    required_builtins: std::collections::HashSet<String>,
    /// Composition-level builtin catalog, independent of user selection and
    /// dynamic MCP tools. Required execution tools are added after this catalog.
    builtin_catalog: Option<std::collections::HashSet<String>>,
    /// Optional complete session capability allowlist. Unlike
    /// `builtin_filter`, this applies to every registry partition so a dynamic
    /// MCP/LSP/plugin refresh cannot re-introduce a tool hidden by the session
    /// profile.
    session_allowlist: Option<std::collections::HashSet<String>>,
    session_tool_lease: Option<crate::SessionToolGrantLease>,
    /// The session's canonical main-loop model id (claude-code `J$e()`).
    /// Behind a lock because `/model` moves it mid-session while the registry
    /// is already shared as an `Arc`, and because the Tool Search refreshers
    /// take `&self`.
    main_loop_model: RwLock<Option<String>>,
    /// The owning session's live skill catalog projection, also used by child tools.
    bash_precommit_skills_provider: RwLock<Option<BashPrecommitSkillsProvider>>,
    bash_precommit_session_generation: std::sync::atomic::AtomicU64,
}

type BashPrecommitSkillsProvider = Arc<
    dyn Fn() -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<BashPrecommitSkills, lingxi_core::settings::SettingsError>,
                    > + Send,
            >,
        > + Send
        + Sync,
>;

#[derive(Clone, Debug)]
struct BuiltinToolFilter {
    /// `Some` is the complete explicit `--tools` allowlist. `None` uses the
    /// restricted default deny set above.
    explicit_allowlist: Option<std::collections::HashSet<String>>,
}

impl BuiltinToolFilter {
    fn allows(&self, name: &str) -> bool {
        match &self.explicit_allowlist {
            Some(allowed) => allowed.contains(name),
            None => !RESTRICTED_DEFAULT_BUILTIN_DENY.contains(&name),
        }
    }
}

impl ToolRegistry {
    /// Construct an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            builtin: Vec::new(),
            mcp_tools: RwLock::new(Vec::new()),
            mod_tools: RwLock::new(Vec::new()),
            lsp_tools: Vec::new(),
            plugin_tools: Vec::new(),
            deferral: Arc::new(DeferralState::disabled()),
            tool_search_view: Arc::new(SharedToolSearchView::new()),
            builtin_filter: None,
            native_headless_defaults: false,
            required_builtins: std::collections::HashSet::new(),
            builtin_catalog: None,
            session_allowlist: None,
            session_tool_lease: None,
            main_loop_model: RwLock::new(None),
            bash_precommit_skills_provider: RwLock::new(None),
            bash_precommit_session_generation: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Read the session's skill suggestions without holding a registry lock across await.
    pub async fn bash_precommit_skills(
        &self,
    ) -> Result<BashPrecommitSkills, lingxi_core::settings::SettingsError> {
        let provider = self
            .bash_precommit_skills_provider
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        match provider {
            Some(provider) => provider().await,
            None => Ok(BashPrecommitSkills::default()),
        }
    }

    /// Identify the current conversation activation for memoized Bash guidance.
    pub fn bash_precommit_session_generation(&self) -> u64 {
        self.bash_precommit_session_generation
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Recheck captured handles after an asynchronous approval and immediately
    /// before execution. A same-named replacement or unregistered supplied tool
    /// cannot inherit a registered tool's authority.
    pub fn check_session_tool_access(&self, tool: &dyn Tool) -> Result<(), crate::ToolError> {
        if self.session_tool_lease.is_none() && self.session_allowlist.is_none() {
            // Ordinary sessions also cannot dispatch a captured MCP handle
            // whose model name now identifies more than one raw capability.
            if tool.mcp_tool_identity().is_none() || !self.mcp_name_is_ambiguous(tool.name()) {
                return Ok(());
            }
        }
        let allowed = self
            .find_by_name(tool.name())
            .is_some_and(|current| std::ptr::eq::<dyn Tool>(current.as_ref(), tool));
        if allowed {
            Ok(())
        } else {
            Err(crate::ToolError::InvalidInput(
                "Tool capability is unavailable or has been revoked for this invocation".into(),
            ))
        }
    }

    fn session_allows_mcp(&self, tool: &dyn Tool) -> bool {
        // A host-owned protocol projection (in-process Computer Use) is a view
        // of its builtin owner, not an independent server: a `--tools`
        // selection, bare catalog or profile that excludes the owner excludes
        // the whole family.
        tool.computer_control_owner()
            .is_none_or(|owner| self.builtin_allowed(owner.name()))
            && self.session_allowlist.is_none()
            && self.session_tool_lease.as_ref().is_none_or(|lease| {
                tool.mcp_tool_identity()
                    .is_some_and(|identity| lease.allows_mcp(identity))
            })
    }

    fn mcp_name_is_ambiguous(&self, name: &str) -> bool {
        self.mcp_tools
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .flat_map(|(_, tools)| tools.iter())
            .filter(|tool| {
                self.session_allows_mcp(tool.as_ref())
                    && (tool.name() == name || tool.aliases().contains(&name))
            })
            .take(2)
            .count()
            > 1
    }

    fn unambiguous_mcp_tools(&self) -> Vec<Arc<dyn Tool>> {
        let registered = self
            .mcp_tools
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let hosted_names = registered
            .iter()
            .flat_map(|(_, tools)| tools.iter())
            .filter(|tool| tool.computer_control_owner().is_some())
            .map(|tool| tool.name().to_owned())
            .collect::<std::collections::HashSet<_>>();
        let mut tools = registered
            .iter()
            .flat_map(|(_, tools)| tools.iter())
            .filter(|tool| {
                self.session_allows_mcp(tool.as_ref())
                    && (tool.computer_control_owner().is_some()
                        || !hosted_names.contains(tool.name()))
            })
            .cloned()
            .collect::<Vec<_>>();
        let mut counts = std::collections::HashMap::<String, usize>::new();
        for tool in &tools {
            if tool.computer_control_owner().is_none() {
                *counts.entry(tool.name().to_owned()).or_default() += 1;
            }
        }
        tools.retain(|tool| {
            tool.computer_control_owner().is_some() || counts.get(tool.name()) == Some(&1)
        });
        tools
    }

    fn session_allows(&self, name: &str) -> bool {
        self.session_allowlist
            .as_ref()
            .is_none_or(|allowed| allowed.contains(name))
            && self
                .session_tool_lease
                .as_ref()
                .is_none_or(|lease| lease.allows_builtin(name))
    }

    fn session_allows_dynamic(&self, name: &str) -> bool {
        self.session_allowlist.is_none()
            && self.session_tool_lease.is_none()
            && self.session_allows(name)
    }

    fn native_catalog_allows(&self, name: &str) -> bool {
        if !self.native_headless_defaults {
            return true;
        }
        match name {
            "Config" | "ObserverReport" | "RemoteTrigger" | "Sleep" | "TaskOutput" => false,
            "PowerShell" | "Glob" | "Grep" => cfg!(windows),
            _ => true,
        }
    }

    fn builtin_allowed(&self, name: &str) -> bool {
        self.session_allows(name)
            && (self.required_builtins.contains(name)
                || (self.native_catalog_allows(name)
                    && self
                        .builtin_catalog
                        .as_ref()
                        .is_none_or(|catalog| catalog.contains(name))
                    && self
                        .builtin_filter
                        .as_ref()
                        .is_none_or(|filter| filter.allows(name))))
    }

    /// The shared Tool Search deferral state.
    #[must_use]
    pub fn deferral(&self) -> &Arc<DeferralState> {
        &self.deferral
    }

    /// The shared live view cell fed to the `ToolSearchTool`.
    #[must_use]
    pub fn tool_search_view(&self) -> Arc<SharedToolSearchView> {
        self.tool_search_view.clone()
    }

    /// Register a builtin tool. Insertion order is preserved.
    pub fn register_builtin(&mut self, tool: Arc<dyn Tool>) {
        self.builtin.push(tool);
    }

    /// Publish the session's main-loop model, the port of claude-code's
    /// `Dx(()=>HR(rt()))` registration of `mainLoopCanonical`.
    ///
    /// The value must already be canonical — alias-resolved and `[1m]`-stripped,
    /// i.e. what `HR()` returns — because [`crate::todo_tools_gate`] matches it
    /// against the oracle's literal model regex. The orchestrator republishes it
    /// each turn from the live session, so `/model` switches and resumes are
    /// picked up without a second wiring point.
    ///
    /// Takes `&self`: the registry is shared as an `Arc` by the time a session
    /// is running.
    pub fn set_main_loop_model(&self, model: Option<String>) {
        *self
            .main_loop_model
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = model;
    }

    /// The session's main-loop model, if one has been published.
    #[must_use]
    pub fn main_loop_model(&self) -> Option<String> {
        self.main_loop_model
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Fill [`ToolStaticContext::main_loop_model`] from the registry when the
    /// caller left it empty, so every advertise path evaluates the same gate
    /// without each call site having to reach for the session. An explicit
    /// value on the incoming context wins, which is what lets a test pin a
    /// model without touching registry state.
    fn effective_static_ctx(&self, ctx: &ToolStaticContext) -> ToolStaticContext {
        let mut ctx = ctx.clone();
        if ctx.main_loop_model.is_none() {
            ctx.main_loop_model = self.main_loop_model();
        }
        if self.native_headless_defaults {
            ctx.feature_flags
                .insert("native_headless_defaults".into(), true);
        }
        ctx
    }

    /// Whether this registry belongs to the native CLI default composition.
    pub fn native_headless_defaults(&self) -> bool {
        self.native_headless_defaults
    }

    /// Return all tools enabled for the given static context, in claude-code's
    /// wire order: builtins (gated on [`Tool::is_enabled`]) sorted by
    /// [`locale_cmp`] as a contiguous prefix, then the MCP + LSP + plugin tools
    /// sorted by [`locale_cmp`]. This mirrors `assembleToolPool` /
    /// `mergeAndFilterTools` (`tools.ts:345-367`, `utils/toolPool.ts:65-70`),
    /// which partition-sort with `name.localeCompare` keeping built-ins a
    /// contiguous prefix for the server-side prompt-cache breakpoint. Builtins
    /// win on a name conflict (their entry is emitted; the later dynamic one is
    /// dropped), matching `uniqBy`'s built-in-precedence dedup.
    ///
    /// MCP / LSP / plugin tools follow the optional session capability
    /// allowlist in addition to their owning subsystem's lifecycle policy.
    #[must_use]
    pub fn available_tools(&self, ctx: &ToolStaticContext) -> Vec<Arc<dyn Tool>> {
        let ctx = &self.effective_static_ctx(ctx);
        // Builtin prefix: enabled builtins, locale-sorted by name.
        let mut builtins: Vec<Arc<dyn Tool>> = self
            .builtin
            .iter()
            .filter(|t| self.builtin_allowed(t.name()) && t.is_enabled(ctx) && t.is_advertised(ctx))
            .cloned()
            .collect();
        builtins.sort_by(|a, b| locale_cmp(a.name(), b.name()));

        // Dynamic partition: MCP + Mod + LSP + plugin, locale-sorted by name.
        let mut dynamic: Vec<Arc<dyn Tool>> = Vec::new();
        dynamic.extend(
            self.unambiguous_mcp_tools()
                .into_iter()
                .filter(|tool| tool.computer_control_owner().is_none() || tool.is_enabled(ctx))
                .filter(|tool| tool.is_advertised(ctx)),
        );
        for (_plugin, ts) in self
            .mod_tools
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
        {
            dynamic.extend(
                ts.iter()
                    .filter(|tool| self.session_allows_dynamic(tool.name()))
                    .cloned(),
            );
        }
        dynamic.extend(
            self.lsp_tools
                .iter()
                .filter(|tool| self.session_allows_dynamic(tool.name()))
                .cloned(),
        );
        for (_id, ts) in &self.plugin_tools {
            dynamic.extend(
                ts.iter()
                    .filter(|tool| self.session_allows_dynamic(tool.name()))
                    .cloned(),
            );
        }
        // Two granted raw tools can still share one normalized model name.
        // An isolated invocation must not choose either target arbitrarily.
        if self.session_tool_lease.is_some() {
            let mut counts = std::collections::HashMap::<String, usize>::new();
            for tool in &dynamic {
                *counts.entry(tool.name().to_owned()).or_default() += 1;
            }
            dynamic.retain(|tool| counts.get(tool.name()) == Some(&1));
        }
        // Host-owned in-process Computer Use entries are builtin services even
        // though their protocol is MCP. A configured external server cannot
        // replace that trusted owner merely by choosing the same display FQN.
        let hosted_names: std::collections::HashSet<String> = self
            .mcp_tools
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .flat_map(|(_, tools)| tools.iter())
            .filter(|tool| tool.computer_control_owner().is_some())
            .map(|tool| tool.name().to_owned())
            .collect();
        dynamic.retain(|tool| {
            tool.computer_control_owner().is_some() || !hosted_names.contains(tool.name())
        });
        dynamic.sort_by(|a, b| locale_cmp(a.name(), b.name()));

        // Builtin-precedence dedup (uniqBy): drop a dynamic tool whose name
        // collides with a builtin already in the prefix.
        let builtin_names: std::collections::HashSet<String> =
            builtins.iter().map(|t| t.name().to_string()).collect();
        let mut out = builtins;
        for t in dynamic {
            if !builtin_names.contains(t.name()) {
                out.push(t);
            }
        }
        out
    }

    /// Find a tool by name or alias across all partitions, ignoring the
    /// session allowlist and builtin filter. This is the full registered
    /// catalog (`Pk()`), used when an unknown-tool suffix needs to know
    /// whether a name is a real product tool that is merely hidden here.
    #[must_use]
    pub fn find_registered(&self, name: &str) -> Option<Arc<dyn Tool>> {
        if let Some(tool) = self
            .builtin
            .iter()
            .find(|t| t.name() == name || t.aliases().contains(&name))
        {
            return Some(tool.clone());
        }
        {
            let mcp_tools = self
                .mcp_tools
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(tool) = mcp_tools
                .iter()
                .flat_map(|(_id, tools)| tools.iter())
                .find(|t| t.name() == name || t.aliases().contains(&name))
            {
                return Some(tool.clone());
            }
        }
        if let Some(tool) = self
            .mod_tools
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .flat_map(|(_, tools)| tools.iter())
            .find(|tool| tool.name() == name || tool.aliases().contains(&name))
        {
            return Some(tool.clone());
        }
        self.lsp_tools
            .iter()
            .chain(self.plugin_tools.iter().flat_map(|(_id, ts)| ts.iter()))
            .find(|t| t.name() == name || t.aliases().contains(&name))
            .cloned()
    }

    /// Find a tool by name or alias across all partitions. Returns the first
    /// matching tool in iteration order (builtin first).
    #[must_use]
    pub fn find_by_name(&self, name: &str) -> Option<Arc<dyn Tool>> {
        if let Some(tool) = self.builtin.iter().find(|t| {
            self.builtin_allowed(t.name()) && (t.name() == name || t.aliases().contains(&name))
        }) {
            return Some(tool.clone());
        }
        {
            let mcp_tools = self
                .mcp_tools
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // A disabled host adapter still owns its registered identity.
            // Never hand its preauthorized FQN to a same-name external server.
            if let Some(hosted) =
                mcp_tools
                    .iter()
                    .flat_map(|(_, tools)| tools.iter())
                    .find(|tool| {
                        tool.computer_control_owner().is_some()
                            && (tool.name() == name || tool.aliases().contains(&name))
                    })
            {
                return (self.session_allows_mcp(hosted.as_ref())
                    && hosted
                        .is_enabled(&self.effective_static_ctx(&ToolStaticContext::default())))
                .then(|| hosted.clone());
            }
            let matching = mcp_tools
                .iter()
                .flat_map(|(_id, tools)| tools.iter())
                .filter(|t| {
                    self.session_allows_mcp(t.as_ref())
                        && (t.computer_control_owner().is_none()
                            || t.is_enabled(
                                &self.effective_static_ctx(&ToolStaticContext::default()),
                            ))
                        && (t.name() == name || t.aliases().contains(&name))
                });
            let mut matching = matching.collect::<Vec<_>>();
            if let Some(tool) = matching
                .iter()
                .find(|tool| tool.computer_control_owner().is_some())
            {
                return Some(Arc::clone(tool));
            }
            let mut matching = matching.drain(..);
            if let Some(tool) = matching.next() {
                if matching.next().is_some() {
                    return None;
                }
                return Some(tool.clone());
            }
        }
        if let Some(tool) = self
            .mod_tools
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .flat_map(|(_, tools)| tools.iter())
            .find(|tool| {
                self.session_allows_dynamic(tool.name())
                    && (tool.name() == name || tool.aliases().contains(&name))
            })
        {
            return Some(tool.clone());
        }
        self.lsp_tools
            .iter()
            .chain(self.plugin_tools.iter().flat_map(|(_id, ts)| ts.iter()))
            .find(|t| {
                self.session_allows_dynamic(t.name())
                    && (t.name() == name || t.aliases().contains(&name))
            })
            .cloned()
    }

    /// Return ALL registered tool names across every partition (builtin
    /// + MCP + LSP + plugin), unfiltered by `Tool::is_enabled`.
    ///
    /// Used by `lingxi-orchestrator`'s M5-03 system prompt assembler:
    /// the `<tools>` block emits names alphabetically so the model
    /// knows what to call by name. Filtering by enable-flag would
    /// require a `ToolStaticContext`, which only carries meaning at
    /// dispatch time. The order returned here is partition iteration
    /// order; the assembler re-sorts alphabetically for byte stability.
    #[must_use]
    pub fn all_names(&self) -> Vec<String> {
        if self.session_tool_lease.is_some() {
            // Application policies also reject ambiguous normalized MCP names.
            return self
                .available_tools(&ToolStaticContext::default())
                .iter()
                .map(|tool| tool.name().to_owned())
                .collect();
        }
        let mut names = self
            .builtin
            .iter()
            .filter(|t| self.builtin_allowed(t.name()))
            .map(|t| t.name().to_string())
            .collect::<Vec<_>>();
        names.extend(
            self.unambiguous_mcp_tools()
                .iter()
                .map(|tool| tool.name().to_owned()),
        );
        names.extend(
            self.mod_tools
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .flat_map(|(_, tools)| tools.iter())
                .filter(|tool| self.session_allows_dynamic(tool.name()))
                .map(|tool| tool.name().to_string()),
        );
        names.extend(
            self.lsp_tools
                .iter()
                .filter(|tool| self.session_allows_dynamic(tool.name()))
                .map(|t| t.name().to_string()),
        );
        names.extend(
            self.plugin_tools
                .iter()
                .flat_map(|(_id, tools)| tools.iter())
                .filter(|tool| self.session_allows_dynamic(tool.name()))
                .map(|t| t.name().to_string()),
        );
        names
    }
}

impl Default for ToolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

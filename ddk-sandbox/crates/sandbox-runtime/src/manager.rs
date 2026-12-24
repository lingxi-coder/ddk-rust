//! The `SandboxManager` orchestrator — a faithful port of `sandbox-manager.js`
//! (the lifecycle/integration capstone). It ties together config validation
//! ([`crate::config`]), the TLS-termination CA ([`crate::mitm_ca`]), the host
//! forward proxies ([`crate::http_proxy`] and [`crate::socks_proxy`]), the
//! Linux `socat` bridge plus the bwrap wrap ([`crate::linux`]), the
//! ask-callback filter ([`crate::matcher`]), and the violation store
//! ([`crate::violation_store`]).
//!
//! # Owned struct, not a singleton (documented faithful refactor)
//!
//! The TS module keeps **module-level mutable state** (`let config`,
//! `httpProxyServer`, `managerContext`, `mitmCA`, a process-wide
//! `sandboxViolationStore`, plus `process.once('exit'/'SIGINT'/'SIGTERM')`
//! cleanup handlers). The Rust port collapses all of that into an **owned
//! [`SandboxManager`] struct** with NO global mutable state: each instance owns
//! its config, violation store, ask-callback, and the live [`RunningState`].
//! This is the idiomatic-Rust equivalent and removes the singleton's
//! re-entrancy hazards (the TS `initializationPromise` guard). The TS
//! process-signal cleanup handler is intentionally NOT ported — teardown is
//! [`SandboxManager::reset`] (called explicitly) plus `Drop` on the owned
//! [`crate::linux::LinuxBridge`]/[`crate::mitm_ca::MitmCa`]; a host that wants
//! signal-driven cleanup installs its own handler that calls `reset`.
//!
//! # Platform
//!
//! The Linux and macOS `wrap_with_sandbox` branches are wired (bwrap and
//! Seatbelt `sandbox-exec` respectively). Windows deliberately uses the
//! structured [`SandboxManager::wrap_with_sandbox_argv`] path so command bytes
//! are never reparsed by a host shell. Proxy/CA initialization and the filter
//! run on every platform; the `socat` bridge is Linux-only.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::config::{shared_network_config, SandboxRuntimeConfig, SharedNetworkConfig};
use crate::env::{generate_proxy_auth_token, Platform};
use crate::fs_args::{ReadConfig, WriteConfig};
use crate::http_proxy::{serve, ProxyOptions};
use crate::linux::{
    check_linux_dependencies, cleanup_bwrap_mount_points, initialize_bridge_async,
    wrap_linux_cancellable, LinuxBridge, LinuxDependencyCheck, LinuxDependencyOpts, WrapParams,
};
#[cfg(target_os = "macos")]
use crate::macos::{start_macos_sandbox_log_monitor, MacosLogMonitor};
use crate::macos::{wrap_command_with_sandbox_macos, WrapParams as MacosWrapParams};
use crate::matcher::AskFn;
use crate::mitm_ca::{create_mitm_ca, dispose_mitm_ca, MitmCa, MitmCaOptions};
use crate::parent_proxy::resolve_parent_proxy;
use crate::path_utils::{
    contains_glob_chars, get_default_write_paths, remove_trailing_glob_suffix, GlobListingCache,
};
use crate::socks_proxy::{serve_socks, SocksOptions};
use crate::violation_store::SandboxViolationStore;
use crate::windows::{
    check_windows_dependencies, get_srt_win_path, wrap_windows_invocation, WindowsGroupRef,
    WindowsInvocation, WindowsWrapParams,
};

/// The host OS the manager is running on. Mirrors the TS `getPlatform()` (the
/// Rust [`Platform`] enum only carries the two variants the proxy-env generator
/// branches on, so the manager keeps its own three-way detection for the
/// wrap-branch dispatch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostOs {
    Linux,
    Macos,
    Windows,
    Other,
}

/// Detect the current host OS via `cfg!` (compile-time; matches the TS
/// `process.platform` switch at runtime on the host this binary runs on).
fn host_os() -> HostOs {
    if cfg!(target_os = "linux") {
        HostOs::Linux
    } else if cfg!(target_os = "macos") {
        HostOs::Macos
    } else if cfg!(target_os = "windows") {
        HostOs::Windows
    } else {
        HostOs::Other
    }
}

/// Resolve the sandbox tmpdir ([`TMPDIR_ENV`](crate::product::TMPDIR_ENV) or
/// [`DEFAULT_TMPDIR`](crate::product::DEFAULT_TMPDIR)), matching the TS env resolution baked into
/// `generateProxyEnvVars`, and create it if it is missing, as Claude Code does
/// for each command (`Shell.ts`). A command may do without it, so that may fail.
fn resolve_tmpdir() -> String {
    let tmpdir = std::env::var(crate::product::TMPDIR_ENV)
        .unwrap_or_else(|_| crate::product::DEFAULT_TMPDIR.to_string());
    let mut dir = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
    let _ = dir.recursive(true).create(&tmpdir);
    tmpdir
}

/// Build-time workspace/package root used as the fallback search base for the
/// vendored `srt-win.exe`. `SRT_WIN_PATH` remains the first-priority runtime
/// override, so packaged installations can place the helper anywhere.
fn windows_repo_root() -> &'static std::path::Path {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
}

/// The live network infrastructure produced by [`SandboxManager::initialize`]
/// (the TS `managerContext` + the proxy server handles + the loaded CA, gathered
/// into one owned value so [`SandboxManager::reset`] can tear it all down).
#[derive(Debug)]
struct RunningState {
    /// Host HTTP proxy port (local listener port, or the external port from
    /// `network.http_proxy_port`).
    http_port: u16,
    /// Host SOCKS proxy port (local listener port, or the external port from
    /// `network.socks_proxy_port`).
    socks_port: u16,
    /// The HTTP proxy `serve` accept-loop task. `None` when an external HTTP
    /// proxy is used (we never started a server). Aborted by `reset`.
    http_task: Option<ProxyTask>,
    /// The SOCKS proxy `serve_socks` accept-loop task. `None` for an external
    /// SOCKS proxy. Aborted by `reset`.
    socks_task: Option<ProxyTask>,
    /// The Linux `socat` bridge (Unix sockets ↔ host proxy ports). `None` off
    /// Linux. Its `Drop` SIGTERMs the bridge children.
    bridge: Option<LinuxBridge>,
    /// The TLS-termination CA, when `network.tls_terminate` is set.
    mitm_ca: Option<Arc<MitmCa>>,
    /// HTTP bridge Unix socket path (Linux only), threaded into the wrap.
    http_socket_path: Option<String>,
    /// SOCKS bridge Unix socket path (Linux only), threaded into the wrap.
    socks_socket_path: Option<String>,
    /// The LIVE network config the running proxies read per request. Shared with
    /// both proxy tasks; [`SandboxManager::update_config`] writes the new
    /// `network` here so an allow/deny change is live with no rebind (the TS
    /// per-request read of the shared module `config`).
    shared_network: SharedNetworkConfig,
    /// Per-session token that validates per-command proxy credentials.
    proxy_auth_token: Option<String>,
    /// macOS `log stream` monitor started by Native when an ask callback is
    /// present and monitor logging is enabled.
    #[cfg(target_os = "macos")]
    macos_log_monitor: Option<MacosLogMonitor>,
}

/// Errors from [`SandboxManager`] operations.
#[derive(Debug)]
pub enum ManagerError {
    /// Config validation failed (`config.validate()`); carries the message.
    InvalidConfig(String),
    /// `network.tlsTerminate` and `network.mitmProxy` are both set (the TS
    /// hard error: they are mutually exclusive).
    TlsTerminateAndMitmProxy,
    /// CA creation failed (`create_mitm_ca`).
    MitmCa(String),
    /// A dependency required to run the sandbox is missing (the joined error
    /// strings from the platform dependency check).
    DependenciesMissing(String),
    /// An I/O failure (proxy bind, bridge spawn, or the bwrap wrap).
    Io(String),
    /// A platform-inappropriate wrapping API was used, the platform is not
    /// supported, or wrapping was requested before initialization.
    Unsupported(String),
}

impl std::fmt::Display for ManagerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfig(m) => write!(f, "invalid sandbox config: {m}"),
            Self::TlsTerminateAndMitmProxy => {
                f.write_str("network.tlsTerminate and network.mitmProxy are mutually exclusive")
            }
            Self::MitmCa(m) => write!(f, "mitm CA: {m}"),
            Self::DependenciesMissing(m) => write!(f, "Sandbox dependencies not available: {m}"),
            Self::Io(m) => write!(f, "sandbox io error: {m}"),
            Self::Unsupported(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ManagerError {}

/// Orchestrates network + filesystem sandbox restrictions for a session. Runs
/// OUTSIDE the sandbox, on the host. Owns all state (no module-level globals —
/// see the module docs).
pub struct SandboxManager {
    /// The active config (`Some` after [`Self::initialize`]). `None` ⇒ sandbox
    /// disabled (the TS `config === undefined`).
    config: Option<SandboxRuntimeConfig>,
    /// The session violation store (the TS process-wide singleton, here owned).
    violation_store: Arc<SandboxViolationStore>,
    /// The live infrastructure; `Some` between `initialize` and `reset`.
    running: Option<RunningState>,
    /// The interactive ask-callback threaded into the live proxy filters.
    ask_callback: Option<AskFn>,
}

// Bind the listener lifetime to its owner even if initialization fails
// between spawning the two accept loops and publishing RunningState.
#[derive(Debug)]
struct ProxyTask(JoinHandle<()>, Connections);

type Connections = Arc<std::sync::Mutex<Option<tokio::task::JoinSet<()>>>>;
tokio::task_local! {
    static CONNECTIONS: std::sync::Weak<std::sync::Mutex<Option<tokio::task::JoinSet<()>>>>;
}

// Bound accepted clients per listener. Children (including HTTP upgrades)
// share their parent's slot so they cannot deadlock waiting for another one.
pub(crate) const MAX_PROXY_CLIENTS: usize = 256;
tokio::task_local! {
    static CLIENT_SLOT: Arc<tokio::sync::OwnedSemaphorePermit>;
}

pub(crate) async fn admit_client(
    slots: &Arc<tokio::sync::Semaphore>,
    future: impl std::future::Future<Output = ()> + Send + 'static,
) {
    if let Ok(permit) = slots.clone().acquire_owned().await {
        spawn_connection(CLIENT_SLOT.scope(Arc::new(permit), future));
    }
}

// Nested CONNECT and upstream drivers inherit the listener's group. Weak
// references prevent the group from owning itself through a stalled client.
pub(crate) fn spawn_connection(future: impl std::future::Future<Output = ()> + Send + 'static) {
    CONNECTIONS.with(|weak| {
        if let Some(group) = weak.upgrade() {
            let mut guard = group
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(set) = guard.as_mut() {
                while set.try_join_next().is_some() {}
                let task = CONNECTIONS.scope(weak.clone(), future);
                if let Ok(slot) = CLIENT_SLOT.try_with(Arc::clone) {
                    set.spawn(CLIENT_SLOT.scope(slot, task));
                } else {
                    set.spawn(task);
                }
            }
        }
    });
}

pub(crate) async fn serve_group<T>(future: impl std::future::Future<Output = T>) -> T {
    if CONNECTIONS.try_with(|_| ()).is_ok() {
        return future.await;
    }
    let group = Arc::new(std::sync::Mutex::new(Some(tokio::task::JoinSet::new())));
    CONNECTIONS.scope(Arc::downgrade(&group), future).await
}

impl ProxyTask {
    fn start(future: impl std::future::Future<Output = ()> + Send + 'static) -> Self {
        let group = Arc::new(std::sync::Mutex::new(Some(tokio::task::JoinSet::new())));
        Self(
            tokio::spawn(CONNECTIONS.scope(Arc::downgrade(&group), future)),
            group,
        )
    }
    fn close(&self) -> Option<tokio::task::JoinSet<()>> {
        self.0.abort();
        self.1
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

impl Drop for ProxyTask {
    fn drop(&mut self) {
        drop(self.close());
    }
}

impl Drop for SandboxManager {
    fn drop(&mut self) {
        self.reset();
    }
}

impl Default for SandboxManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SandboxManager {
    /// Create an idle manager (no config, no running infrastructure).
    #[must_use]
    pub fn new() -> Self {
        Self {
            config: None,
            violation_store: Arc::new(SandboxViolationStore::new()),
            running: None,
            ask_callback: None,
        }
    }

    /// `SandboxManager.getSandboxViolationStore()`.
    #[must_use]
    pub fn violation_store(&self) -> &SandboxViolationStore {
        self.violation_store.as_ref()
    }

    /// User-facing sandbox violation lines recorded for `command`.
    #[must_use]
    pub fn violation_lines_for_command(&self, command: &str) -> Vec<String> {
        self.violation_store
            .get_violation_lines_for_command(command)
    }

    /// `SandboxManager.getConfig()` — the active config, or `None` if not
    /// initialized.
    #[must_use]
    pub fn get_config(&self) -> Option<&SandboxRuntimeConfig> {
        self.config.as_ref()
    }

    /// `SandboxManager.isSandboxingEnabled()` — `true` once a config is set.
    #[must_use]
    pub fn is_sandboxing_enabled(&self) -> bool {
        self.config.is_some()
    }

    /// Loaded TLS-termination CA, when `network.tls_terminate` is set and the
    /// manager is initialized (the TS `getMitmCA()`).
    #[must_use]
    pub fn mitm_ca(&self) -> Option<&Arc<MitmCa>> {
        self.running.as_ref().and_then(|r| r.mitm_ca.as_ref())
    }

    /// Host HTTP proxy port, when initialized (the TS `getProxyPort()`).
    #[must_use]
    pub fn http_proxy_port(&self) -> Option<u16> {
        self.running.as_ref().map(|r| r.http_port)
    }

    /// Host SOCKS proxy port, when initialized (the TS `getSocksProxyPort()`).
    #[must_use]
    pub fn socks_proxy_port(&self) -> Option<u16> {
        self.running.as_ref().map(|r| r.socks_port)
    }

    /// `SandboxManager.checkDependencies()` — the platform dependency check
    /// (`sandbox-manager.js:359-388`). Linux delegates to
    /// [`check_linux_dependencies`] (reading `bwrapPath`/`socatPath`/`seccomp`
    /// from the active config); macOS needs no external dependencies (Seatbelt
    /// is built in) and returns no errors — matching the TS, which only runs the
    /// Linux/Windows branches and returns an empty result on macOS. Windows
    /// checks the discriminator group and WFP filter state through `srt-win`.
    /// Truly unsupported platforms report `Unsupported platform`.
    #[must_use]
    pub fn check_dependencies(&self) -> LinuxDependencyCheck {
        match host_os() {
            HostOs::Linux => {
                let cfg = self.config.as_ref();
                let seccomp = cfg.and_then(|c| c.seccomp.as_ref());
                check_linux_dependencies(&LinuxDependencyOpts {
                    bwrap_path: cfg.and_then(|c| c.bwrap_path.clone()),
                    socat_path: cfg.and_then(|c| c.socat_path.clone()),
                    seccomp_apply_path: seccomp.and_then(|s| s.apply_path.clone()),
                    seccomp_apply_argv0: seccomp.and_then(|s| s.argv0.clone()),
                })
            }
            // macOS is a supported platform with no external sandbox deps.
            HostOs::Macos => LinuxDependencyCheck {
                errors: vec![],
                warnings: vec![],
            },
            HostOs::Windows => {
                let win = self
                    .config
                    .as_ref()
                    .and_then(|c| c.windows.clone())
                    .unwrap_or_default();
                let group = WindowsGroupRef {
                    group_name: Some(win.group_name),
                    group_sid: win.group_sid,
                };
                let report = check_windows_dependencies(
                    &group,
                    win.wfp_sublayer_guid.as_deref(),
                    windows_repo_root(),
                );
                LinuxDependencyCheck {
                    errors: report.errors,
                    warnings: report.warnings,
                }
            }
            HostOs::Other => LinuxDependencyCheck {
                errors: vec!["Unsupported platform".to_string()],
                warnings: vec![],
            },
        }
    }

    /// `SandboxManager.initialize(config, sandboxAskCallback, enableLogMonitor)`
    /// (`sandbox-manager.js:237-330`).
    ///
    /// Validates the config, loads the TLS-termination CA (if
    /// `network.tls_terminate`), checks dependencies, starts the HTTP + SOCKS
    /// forward proxies bound on localhost (or uses the external
    /// `http_proxy_port`/`socks_proxy_port` when set), and on Linux brings up
    /// the `socat` bridge. The proxies' allowlist filter consults
    /// [`crate::matcher::filter_network_request_with_ask`] with this config +
    /// `ask_callback` (threaded via [`ProxyOptions::ask`]/[`SocksOptions::ask`]).
    ///
    /// `enable_log_monitor` starts the macOS `log stream` observer when true;
    /// Native passes true when it initializes with an ask callback. It has no
    /// effect on Linux or Windows.
    ///
    /// # Errors
    /// [`ManagerError`] on invalid config, the tls-terminate/mitm-proxy mutual
    /// exclusion, CA load failure, missing dependencies, or proxy/bridge I/O.
    pub async fn initialize(
        &mut self,
        config: SandboxRuntimeConfig,
        ask_callback: Option<AskFn>,
        enable_log_monitor: bool,
    ) -> Result<(), ManagerError> {
        config
            .validate()
            .map_err(|e| ManagerError::InvalidConfig(e.0))?;

        // tlsTerminate and mitmProxy are mutually exclusive (TS hard error).
        if config.network.tls_terminate.is_some() && config.network.mitm_proxy.is_some() {
            return Err(ManagerError::TlsTerminateAndMitmProxy);
        }

        // Load the TLS-termination CA (explicit opt-in → a bad config is fatal).
        let mitm_ca: Option<Arc<MitmCa>> = match &config.network.tls_terminate {
            Some(tls) => {
                let opts = MitmCaOptions {
                    ca_cert_path: tls.ca_cert_path.clone().map(PathBuf::from),
                    ca_key_path: tls.ca_key_path.clone().map(PathBuf::from),
                };
                Some(Arc::new(
                    create_mitm_ca(opts).map_err(|e| ManagerError::MitmCa(e.to_string()))?,
                ))
            }
            None => None,
        };

        self.config = Some(config);
        self.ask_callback = ask_callback;

        // Dependency check (after config is stored so it is consulted).
        let deps = self.check_dependencies();
        if !deps.errors.is_empty() {
            // Roll back the partially-applied state so a retry starts clean.
            self.config = None;
            self.ask_callback = None;
            return Err(ManagerError::DependenciesMissing(deps.errors.join(", ")));
        }

        // From here, any failure must tear down what we started.
        match self.start_infrastructure(mitm_ca, enable_log_monitor).await {
            Ok(()) => Ok(()),
            Err(e) => {
                self.reset();
                Err(e)
            }
        }
    }

    /// Bring up the proxies + (on Linux) the bridge and store [`RunningState`].
    /// Split out so `initialize` can `reset()` on any error.
    async fn start_infrastructure(
        &mut self,
        mitm_ca: Option<Arc<MitmCa>>,
        enable_log_monitor: bool,
    ) -> Result<(), ManagerError> {
        // Safe: `initialize` set `self.config` before calling us.
        let config = self
            .config
            .as_ref()
            .expect("config set before start_infrastructure");

        #[cfg(target_os = "macos")]
        let macos_log_monitor = if enable_log_monitor && host_os() == HostOs::Macos {
            let store = Arc::clone(&self.violation_store);
            let on_violation = move |violation: crate::macos::LogViolation| {
                store.add_violation(crate::violation_store::Violation {
                    encoded_command: violation.encoded_command.unwrap_or_default(),
                    line: Some(violation.line),
                    ..Default::default()
                });
            };
            match start_macos_sandbox_log_monitor(
                on_violation,
                config.ignore_violations.clone(),
                config.ignore_violations_utf16.clone(),
            ) {
                Ok(monitor) => Some(monitor),
                Err(error) => {
                    eprintln!("sandbox: failed to start macOS violation monitor: {error}");
                    None
                }
            }
        } else {
            None
        };
        #[cfg(not(target_os = "macos"))]
        let _ = enable_log_monitor;

        let net = &config.network;
        let parent_proxy =
            resolve_parent_proxy(net.parent_proxy.as_ref(), &env_map()).map(Arc::new);
        // The LIVE, swappable network config both proxies read per request.
        let shared_network = shared_network_config(net.clone());
        let proxy_auth_token = if net.http_proxy_port.is_none() {
            Some(generate_proxy_auth_token())
        } else {
            None
        };

        // ── HTTP proxy ──
        let (http_port, http_task) = if let Some(p) = net.http_proxy_port {
            (p, None) // external proxy; we don't start a server.
        } else {
            let listener = TcpListener::bind(("127.0.0.1", 0))
                .await
                .map_err(|e| ManagerError::Io(format!("HTTP proxy bind: {e}")))?;
            let port = listener
                .local_addr()
                .map_err(|e| ManagerError::Io(format!("HTTP proxy addr: {e}")))?
                .port();
            let options = Arc::new(ProxyOptions {
                config: Arc::clone(&shared_network),
                parent_proxy: parent_proxy.clone(),
                // The TS `config.network.filterRequest` is a runtime closure the
                // host supplies; the Rust `NetworkConfig` is a serde struct and
                // cannot carry a closure, so the per-request body hook is wired
                // separately by the library consumer (the manager defaults it to
                // None — a documented faithful gap, not a behavioral change to
                // the allowlist filter).
                filter_request: None,
                mitm_ca: mitm_ca.clone(),
                tls_terminate_upstream_ca: None,
                ask: self.ask_callback.clone(),
                proxy_auth_token: proxy_auth_token.clone(),
                violation_store: Some(Arc::clone(&self.violation_store)),
            });
            let task = ProxyTask::start(async move { serve(listener, options).await });
            (port, Some(task))
        };

        // ── SOCKS proxy ──
        let (socks_port, socks_task) = if let Some(p) = net.socks_proxy_port {
            (p, None)
        } else {
            let listener = TcpListener::bind(("127.0.0.1", 0))
                .await
                .map_err(|e| ManagerError::Io(format!("SOCKS proxy bind: {e}")))?;
            let port = listener
                .local_addr()
                .map_err(|e| ManagerError::Io(format!("SOCKS proxy addr: {e}")))?
                .port();
            let options = Arc::new(SocksOptions {
                config: Arc::clone(&shared_network),
                parent_proxy: parent_proxy.clone(),
                ask: self.ask_callback.clone(),
                proxy_auth_token: proxy_auth_token.clone(),
                violation_store: Some(Arc::clone(&self.violation_store)),
            });
            let task = ProxyTask::start(async move {
                let _ = serve_socks(listener, options).await;
            });
            (port, Some(task))
        };

        // ── Linux socat bridge ──
        let (bridge, http_socket_path, socks_socket_path) = if host_os() == HostOs::Linux {
            let bridge = initialize_bridge_async(http_port, socks_port, config.socat_path.clone())
                .await
                .map_err(|e| ManagerError::Io(format!("Linux network bridge: {e}")))?;
            let http_sock = bridge.http_socket_path.to_string_lossy().into_owned();
            let socks_sock = bridge.socks_socket_path.to_string_lossy().into_owned();
            (Some(bridge), Some(http_sock), Some(socks_sock))
        } else {
            (None, None, None)
        };

        self.running = Some(RunningState {
            http_port,
            socks_port,
            http_task,
            socks_task,
            bridge,
            mitm_ca,
            http_socket_path,
            socks_socket_path,
            shared_network,
            proxy_auth_token,
            #[cfg(target_os = "macos")]
            macos_log_monitor,
        });
        Ok(())
    }

    /// `SandboxManager.wrapWithSandbox(command, binShell, customConfig)`
    /// (`sandbox-manager.js:533-665`) — the LINUX branch only.
    ///
    /// Maps the user-facing [`crate::config::FilesystemConfig`] (custom config
    /// overrides the active config) into the derived
    /// [`ReadConfig`]/[`WriteConfig`], threads the running proxy
    /// sockets/ports/CA into the Linux wrapper, and returns
    /// `(wrapped_command, mount_points)`.
    ///
    /// FS mapping (faithful to the TS):
    /// - **write** `allow_only = get_default_write_paths() ++
    ///   strip_write_globs(allowWrite)`, `deny_within_allow =
    ///   strip_write_globs(denyWrite)` — `strip_write_globs` = map
    ///   [`remove_trailing_glob_suffix`], then drop entries that still
    ///   [`contains_glob_chars`] on Linux (bwrap has no globs).
    /// - **read** `deny_only = expand(denyRead)`, `allow_within_deny =
    ///   expand(allowRead) ++ ca_cert_path (if a CA is loaded)` — `expand` =
    ///   [`remove_trailing_glob_suffix`]; if it still
    ///   [`contains_glob_chars`] on Linux → [`expand_glob_pattern`], else the
    ///   stripped path. The CA cert is force-added to `allow_within_deny` so the
    ///   sandboxed child can read it even under a user `denyRead`.
    /// - `needs_network_restriction` = the active/custom config defines
    ///   `network` (even empty `allowedDomains` ⇒ block-all).
    ///
    /// On macOS the wrap maps the same user-facing filesystem config into
    /// `ReadConfig`/`WriteConfig` (globs are kept — Seatbelt subpath matching is
    /// recursive), threads the running proxy ports + CA into
    /// [`wrap_command_with_sandbox_macos`], and returns the shell-string
    /// `env <PROXY...> /usr/bin/sandbox-exec -p <profile> <shell> -c <command>`
    /// (with an empty mount-point list — macOS has no bwrap mount artifacts). The
    /// caller runs that string via `sh -c` (the TS `spawn(cmd, {shell:true})`).
    ///
    /// # Errors
    /// [`ManagerError::Unsupported`] when the shell-string API is used on
    /// Windows (call [`Self::wrap_with_sandbox_argv`] instead) or on an
    /// unsupported platform; [`ManagerError::Io`] from the platform wrap.
    pub fn wrap_with_sandbox(
        &self,
        command: &str,
        bin_shell: Option<&str>,
        custom_config: Option<&SandboxRuntimeConfig>,
        cwd: &str,
    ) -> Result<(String, Vec<PathBuf>), ManagerError> {
        self.wrap_with_cancellation(command, bin_shell, custom_config, cwd, &|| false)
    }

    /// Cancel a pending mandatory scan when its caller has gone away.
    pub fn wrap_with_cancellation(
        &self,
        command: &str,
        bin_shell: Option<&str>,
        custom_config: Option<&SandboxRuntimeConfig>,
        cwd: &str,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(String, Vec<PathBuf>), ManagerError> {
        match host_os() {
            HostOs::Linux => self.wrap_linux(command, bin_shell, custom_config, cwd, cancelled),
            HostOs::Macos => self.wrap_macos(command, bin_shell, custom_config, cwd),
            HostOs::Windows => Err(ManagerError::Unsupported(
                "wrap_with_sandbox: Windows requires wrap_with_sandbox_argv".to_string(),
            )),
            HostOs::Other => Err(ManagerError::Unsupported(
                "wrap_with_sandbox: unsupported platform".to_string(),
            )),
        }
    }

    /// Windows argv-form twin of [`Self::wrap_with_sandbox`].
    ///
    /// `srt-win.exe` must be spawned directly (never through a shell), so the
    /// Windows backend exposes a structured argv/environment descriptor.  The
    /// descriptor inherits the caller's environment; its proxy variables are
    /// applied as overrides by the spawn site.
    ///
    /// # Errors
    /// Returns [`ManagerError::Unsupported`] off Windows or before
    /// initialization, and [`ManagerError::Io`] when `srt-win.exe` cannot be
    /// resolved.
    pub fn wrap_with_sandbox_argv(
        &self,
        command: &str,
        bin_shell: Option<&str>,
        custom_config: Option<&SandboxRuntimeConfig>,
    ) -> Result<WindowsInvocation, ManagerError> {
        self.windows_invocation(command, bin_shell, custom_config, None)
    }

    /// Run an executable with literal arguments (Windows srt positional mode).
    pub fn wrap_windows_program(&self, args: &[String]) -> Result<WindowsInvocation, ManagerError> {
        if args.is_empty() {
            return Err(ManagerError::Unsupported("missing executable".into()));
        }
        self.windows_invocation("", None, None, Some(args))
    }

    fn windows_invocation(
        &self,
        command: &str,
        bin_shell: Option<&str>,
        custom_config: Option<&SandboxRuntimeConfig>,
        positional: Option<&[String]>,
    ) -> Result<WindowsInvocation, ManagerError> {
        if host_os() != HostOs::Windows {
            return Err(ManagerError::Unsupported(
                "wrap_with_sandbox_argv: Windows-only".to_string(),
            ));
        }
        let active = custom_config.or(self.config.as_ref()).ok_or_else(|| {
            ManagerError::Unsupported(
                "wrap_with_sandbox_argv: sandbox is not initialized".to_string(),
            )
        })?;
        let win = active.windows.clone().unwrap_or_default();
        let running = self.running.as_ref();
        let srt_win =
            get_srt_win_path(windows_repo_root()).map_err(|e| ManagerError::Io(e.to_string()))?;
        Ok(wrap_windows_invocation(
            &WindowsWrapParams {
                command: command.to_string(),
                group: WindowsGroupRef {
                    group_name: Some(win.group_name),
                    group_sid: win.group_sid,
                },
                http_proxy_port: running.map(|r| r.http_port),
                socks_proxy_port: running.map(|r| r.socks_port),
                bin_shell: bin_shell.map(str::to_string),
                system_root: std::env::var("SystemRoot").ok(),
                srt_win_path: srt_win.to_string_lossy().into_owned(),
            },
            positional,
        ))
    }

    /// The Linux `wrap_with_sandbox` branch (`sandbox-manager.js:632-662`).
    fn wrap_linux(
        &self,
        command: &str,
        bin_shell: Option<&str>,
        custom_config: Option<&SandboxRuntimeConfig>,
        cwd: &str,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(String, Vec<PathBuf>), ManagerError> {
        let active = self.config.as_ref();
        let ca_cert_path = self
            .mitm_ca()
            .map(|ca| ca.cert_path.to_string_lossy().into_owned());
        let (read_config, write_config) =
            build_fs_configs(active, custom_config, ca_cert_path.as_deref(), cwd);

        // Network restriction is needed whenever network config defines
        // allowedDomains (even empty = block-all). Mirrors the TS
        // `hasNetworkConfig`: custom or active config carries an allowedDomains
        // field. `NetworkConfig.allowed_domains` is a non-Option `Vec`, so a
        // present `network` block always counts. Defined when a config exists.
        let needs_network_restriction = custom_config.is_some() || active.is_some();

        // Only thread proxy sockets/ports when the proxy is running (= we have
        // network config AND a RunningState). Empty allowlist still routes
        // through the proxy so it can block-all.
        let running = self.running.as_ref();
        let proxy_live = needs_network_restriction && running.is_some();
        let http_socket_path = if proxy_live {
            running.and_then(|r| r.http_socket_path.as_deref())
        } else {
            None
        };
        let socks_socket_path = if proxy_live {
            running.and_then(|r| r.socks_socket_path.as_deref())
        } else {
            None
        };
        let http_proxy_port = if proxy_live {
            running.map(|r| r.http_port)
        } else {
            None
        };
        let socks_proxy_port = if proxy_live {
            running.map(|r| r.socks_port)
        } else {
            None
        };
        let proxy_auth_token = if proxy_live {
            running.and_then(|r| r.proxy_auth_token.as_deref())
        } else {
            None
        };

        let seccomp = active.and_then(|c| c.seccomp.as_ref());
        let ripgrep_cmd = active
            .and_then(|c| c.ripgrep.as_ref().map(|r| r.command.clone()))
            .unwrap_or_else(|| "rg".to_string());
        let mandatory_deny_search_depth = active
            .and_then(|c| c.mandatory_deny_search_depth)
            .unwrap_or(3) as usize;
        let allow_git_config = active
            .and_then(|c| c.filesystem.allow_git_config)
            .unwrap_or(false);
        let enable_weaker_nested_sandbox = active
            .and_then(|c| c.enable_weaker_nested_sandbox)
            .unwrap_or(false);
        let allow_all_unix_sockets = active
            .and_then(|c| c.network.allow_all_unix_sockets)
            .unwrap_or(false);
        let bwrap_path = active.and_then(|c| c.bwrap_path.as_deref());
        let socat_path = active.and_then(|c| c.socat_path.as_deref());
        let tmpdir = resolve_tmpdir();

        let params = WrapParams {
            command,
            needs_network_restriction,
            http_socket_path,
            socks_socket_path,
            http_proxy_port,
            socks_proxy_port,
            ca_cert_path: ca_cert_path.as_deref(),
            read_config: filesystem_restricted(active, custom_config).then_some(&read_config),
            write_config: filesystem_restricted(active, custom_config).then_some(&write_config),
            enable_weaker_nested_sandbox,
            allow_all_unix_sockets,
            seccomp_apply_path: seccomp.and_then(|s| s.apply_path.as_deref()),
            seccomp_apply_argv0: seccomp.and_then(|s| s.argv0.as_deref()),
            bin_shell,
            ripgrep_cmd: &ripgrep_cmd,
            mandatory_deny_search_depth,
            allow_git_config,
            bwrap_path,
            socat_path,
            cwd,
            platform: Platform::Linux,
            tmpdir: &tmpdir,
            proxy_auth_token,
        };
        wrap_linux_cancellable(&params, cancelled).map_err(|e| ManagerError::Io(e.to_string()))
    }

    /// The macOS `wrap_with_sandbox` branch (`sandbox-manager.js:609-631`).
    /// Returns `(wrapped_shell_string, vec![])` — macOS has no bwrap mount-point
    /// artifacts, so the mount-point list is always empty (the TS
    /// `cleanupAfterCommand` is a no-op on macOS).
    fn wrap_macos(
        &self,
        command: &str,
        bin_shell: Option<&str>,
        custom_config: Option<&SandboxRuntimeConfig>,
        cwd: &str,
    ) -> Result<(String, Vec<PathBuf>), ManagerError> {
        let active = self.config.as_ref();
        let ca_cert_path = self
            .mitm_ca()
            .map(|ca| ca.cert_path.to_string_lossy().into_owned());
        // macOS keeps glob patterns (Seatbelt subpath matching is recursive),
        // so the FS mapping only strips a trailing `/**` and never filters or
        // expands globs (unlike the Linux branch).
        let (read_config, write_config) =
            build_fs_configs_macos(active, custom_config, ca_cert_path.as_deref());

        let needs_network_restriction = custom_config.is_some() || active.is_some();

        // Only thread proxy ports when the proxy is running (network config AND
        // a RunningState). Empty allowlist still routes through the proxy.
        let running = self.running.as_ref();
        let proxy_live = needs_network_restriction && running.is_some();
        let http_proxy_port = if proxy_live {
            running.map(|r| r.http_port)
        } else {
            None
        };
        let socks_proxy_port = if proxy_live {
            running.map(|r| r.socks_port)
        } else {
            None
        };
        let proxy_auth_token = if proxy_live {
            running.and_then(|r| r.proxy_auth_token.as_deref())
        } else {
            None
        };

        let net = active.map(|c| &c.network);
        let allow_unix_sockets = net.and_then(|n| n.allow_unix_sockets.as_deref());
        let allow_all_unix_sockets = net.and_then(|n| n.allow_all_unix_sockets).unwrap_or(false);
        let allow_local_binding = net.and_then(|n| n.allow_local_binding).unwrap_or(false);
        let allow_mach_lookup = net.and_then(|n| n.allow_mach_lookup.as_deref());
        let allow_pty = active.and_then(|c| c.allow_pty).unwrap_or(false);
        let allow_git_config = active
            .and_then(|c| c.filesystem.allow_git_config)
            .unwrap_or(false);
        let enable_weaker_network_isolation = active
            .and_then(|c| c.enable_weaker_network_isolation)
            .unwrap_or(false);
        let allow_apple_events = active.and_then(|c| c.allow_apple_events).unwrap_or(false);
        let tmpdir = resolve_tmpdir();

        let params = MacosWrapParams {
            command,
            needs_network_restriction,
            http_proxy_port,
            socks_proxy_port,
            ca_cert_path: ca_cert_path.as_deref(),
            allow_unix_sockets,
            allow_all_unix_sockets,
            allow_local_binding,
            allow_mach_lookup,
            read_config: filesystem_restricted(active, custom_config).then_some(&read_config),
            write_config: filesystem_restricted(active, custom_config).then_some(&write_config),
            allow_pty,
            allow_git_config,
            enable_weaker_network_isolation,
            allow_apple_events,
            bin_shell,
            tmpdir: &tmpdir,
            proxy_auth_token,
            cwd: Some(cwd),
        };
        let wrapped = wrap_command_with_sandbox_macos(&params)
            .map_err(|e| ManagerError::Io(e.to_string()))?;
        Ok((wrapped, Vec::new()))
    }

    /// `SandboxManager.updateConfig(newConfig)` (`sandbox-manager.js:736-748`).
    ///
    /// Replaces the active config AND **live-swaps the running proxies' network
    /// allow/deny lists** by writing `new_config.network` into the
    /// [`SharedNetworkConfig`] the proxies read per request — so an allow/deny
    /// change takes effect on already-running connections with NO rebind and no
    /// port change, on every platform (the TS reassigns the shared module
    /// `config`, whose `filterNetworkRequest` re-reads `allowedDomains` /
    /// `deniedDomains` each request).
    ///
    /// # Live vs structural (faithful to the TS)
    ///
    /// Only the **network allow/deny domain lists** are live — that is all the
    /// TS per-request `filterNetworkRequest` re-reads. **Structural** changes
    /// (proxy ports, MITM/`tlsTerminate`, parent proxy, filesystem read/write
    /// rules) are NOT applied to the running session: the proxies/bridge are
    /// bound and the FS rules are baked into the bwrap/seatbelt wrap at
    /// `wrap_with_sandbox` time. Those take effect only for the next
    /// `wrap_with_sandbox` (FS/network mapping reads `self.config`) and the next
    /// `reset()` + `initialize()`. To change ports/MITM/FS live, `reset()` then
    /// `initialize()` with the new config. (Same as the TS, whose
    /// `updateConfig` also re-resolves `parentProxy` only for the next
    /// `initialize`, and bakes FS at wrap time.)
    pub fn update_config(&mut self, new_config: SandboxRuntimeConfig) {
        self.update_network(&new_config.network);
        self.config = Some(new_config);
    }

    /// Swap live proxy policy without taking exclusive ownership of the manager.
    /// Existing wraps retain their filesystem snapshot.
    pub fn update_network(&self, network: &crate::config::NetworkConfig) {
        if let Some(running) = &self.running {
            *running
                .shared_network
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(network.clone());
        }
    }

    /// Reset and wait for both owned accept loops to release their sockets.
    /// Handles remain abort-on-drop if the caller cancels during shutdown.
    pub async fn reset_and_wait(&mut self) {
        let tasks = self
            .running
            .as_mut()
            .map(|state| [state.http_task.take(), state.socks_task.take()])
            .unwrap_or_default();
        self.reset();
        let mut groups = tasks
            .iter()
            .flatten()
            .filter_map(ProxyTask::close)
            .collect::<Vec<_>>();
        for group in &mut groups {
            group.abort_all();
        }
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async move {
            for mut task in tasks.into_iter().flatten() {
                let _ = (&mut task.0).await;
            }
            for mut group in groups {
                group.shutdown().await;
            }
        })
        .await;
    }

    /// `SandboxManager.reset()` (`sandbox-manager.js:872-937`): tear everything
    /// down. Aborts the proxy accept-loop tasks, drops the bridge (its `Drop`
    /// SIGTERMs the `socat` children + the manager removes the socket files),
    /// disposes the CA (`dispose_mitm_ca` — removes the ephemeral temp dir),
    /// cleans up leftover bwrap mount points, and clears the running state.
    /// Idempotent.
    pub fn reset(&mut self) {
        // The TS reset() force-cleans an accumulated module-level mount-point
        // set. The Rust `cleanup_bwrap_mount_points` is stateless — it takes the
        // exact mount points to clean — and `wrap_with_sandbox` returns those to
        // its caller (who cleans up after each command, the TS
        // `cleanupAfterCommand`). The manager therefore holds no mount-point set
        // to clean here; the empty-slice call documents the seam and is a no-op.
        cleanup_bwrap_mount_points(&[]);

        if let Some(mut running) = self.running.take() {
            #[cfg(target_os = "macos")]
            drop(running.macos_log_monitor.take());
            drop(running.http_task.take());
            drop(running.socks_task.take());
            // The bridge owns both children and socket paths during startup and shutdown.
            drop(running.bridge.take());
            if let Some(ca) = running.mitm_ca.take() {
                dispose_mitm_ca(&ca);
            }
        }

        self.running = None;
        // The TS reset also clears `config`/`parentProxy`. We keep `config` so
        // `get_config` survives a reset (matching the common host pattern of
        // reset-then-reinitialize with the same config); callers that want a
        // full wipe drop the manager. `ask_callback` is cleared so a dropped
        // session can't leak a stale callback.
        self.ask_callback = None;
    }
}

/// Snapshot `std::env` into the `HashMap` shape [`resolve_parent_proxy`] takes
/// (it reads `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` + lowercase variants).
fn env_map() -> HashMap<String, String> {
    std::env::vars().collect()
}

/// A per-command policy can tighten the session but cannot turn off
/// restrictions that the session requires.
fn effective_filesystem<'a>(
    active: Option<&'a SandboxRuntimeConfig>,
    custom: Option<&'a SandboxRuntimeConfig>,
) -> Option<&'a SandboxRuntimeConfig> {
    match (active, custom) {
        (Some(session), Some(cmd)) if cmd.filesystem.disabled && !session.filesystem.disabled => {
            Some(session)
        }
        _ => custom.or(active),
    }
}

fn filesystem_restricted(
    active: Option<&SandboxRuntimeConfig>,
    custom: Option<&SandboxRuntimeConfig>,
) -> bool {
    !effective_filesystem(active, custom).is_some_and(|c| c.filesystem.disabled)
}

/// Map the user-facing filesystem config (`custom` overrides `active`, else
/// empty) into the derived `(ReadConfig, WriteConfig)` for the Linux wrap, plus
/// force-add `ca_cert_path` (if any) to the read allow-set. The glob handling is
/// the faithful TS port (`sandbox-manager.js:542-587`); see
/// [`SandboxManager::wrap_with_sandbox`] for the rules.
fn build_fs_configs(
    active: Option<&SandboxRuntimeConfig>,
    custom: Option<&SandboxRuntimeConfig>,
    ca_cert_path: Option<&str>,
    cwd: &str,
) -> (ReadConfig, WriteConfig) {
    // Resolve each FS list: custom config wins, else active config, else [].
    let pick = |f: &dyn Fn(&SandboxRuntimeConfig) -> Vec<String>| -> Vec<String> {
        effective_filesystem(active, custom)
            .map(f)
            .unwrap_or_default()
    };
    let allow_write = pick(&|c| c.filesystem.allow_write.clone());
    let deny_write = pick(&|c| c.filesystem.deny_write.clone());
    let deny_read = pick(&|c| c.filesystem.deny_read.clone());
    let allow_read = pick(&|c| c.filesystem.allow_read.clone().unwrap_or_default());

    // strip_write_globs: map remove_trailing_glob_suffix; drop entries that still
    // contain glob chars on Linux (bwrap can't take globs).
    let strip_write_globs = |paths: Vec<String>| -> Vec<String> {
        paths
            .into_iter()
            .map(|p| remove_trailing_glob_suffix(&p))
            .filter(|p| !contains_glob_chars(p))
            .collect()
    };
    let mut allow_only = get_default_write_paths();
    allow_only.extend(strip_write_globs(allow_write));
    let write_config = WriteConfig {
        allow_only,
        deny_within_allow: strip_write_globs(deny_write),
    };

    // expand: remove_trailing_glob_suffix; if still glob on Linux →
    // expand_glob_pattern, else the stripped path.
    let mut listings = GlobListingCache::default();
    let mut expand = |paths: &[String]| -> Vec<String> {
        let mut out = Vec::new();
        for p in paths {
            let stripped = remove_trailing_glob_suffix(p);
            if contains_glob_chars(&stripped) {
                out.extend(listings.expand_in(p, Some(cwd)));
            } else {
                out.push(stripped);
            }
        }
        out
    };
    let deny_only = expand(&deny_read);
    let mut allow_within_deny = expand(&allow_read);
    // The CA cert must be readable by the child even under a denyRead.
    if let Some(ca) = ca_cert_path {
        allow_within_deny.push(ca.to_string());
    }
    (
        ReadConfig {
            deny_only,
            allow_within_deny,
        },
        write_config,
    )
}

/// The macOS counterpart of [`build_fs_configs`] (`sandbox-manager.js:542-587`,
/// the non-Linux branch). Seatbelt subpath matching is recursive, so globs are
/// kept: each path only has a trailing `/**` stripped — no glob filtering
/// (write) and no glob expansion (read). The CA cert is force-added to the read
/// allow-set so the child can read it under a user `denyRead`.
fn build_fs_configs_macos(
    active: Option<&SandboxRuntimeConfig>,
    custom: Option<&SandboxRuntimeConfig>,
    ca_cert_path: Option<&str>,
) -> (ReadConfig, WriteConfig) {
    let pick = |f: &dyn Fn(&SandboxRuntimeConfig) -> Vec<String>| -> Vec<String> {
        effective_filesystem(active, custom)
            .map(f)
            .unwrap_or_default()
    };
    let allow_write = pick(&|c| c.filesystem.allow_write.clone());
    let deny_write = pick(&|c| c.filesystem.deny_write.clone());
    let deny_read = pick(&|c| c.filesystem.deny_read.clone());
    let allow_read = pick(&|c| c.filesystem.allow_read.clone().unwrap_or_default());

    // macOS: map removeTrailingGlobSuffix only (no filter, no expand).
    let strip = |paths: &[String]| -> Vec<String> {
        paths
            .iter()
            .map(|p| remove_trailing_glob_suffix(p))
            .collect()
    };
    let mut allow_only = get_default_write_paths();
    allow_only.extend(strip(&allow_write));
    let write_config = WriteConfig {
        allow_only,
        deny_within_allow: strip(&deny_write),
    };

    let deny_only = strip(&deny_read);
    let mut allow_within_deny = strip(&allow_read);
    if let Some(ca) = ca_cert_path {
        allow_within_deny.push(ca.to_string());
    }
    (
        ReadConfig {
            deny_only,
            allow_within_deny,
        },
        write_config,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{FilesystemConfig, NetworkConfig};

    // Used by the Linux-gated lifecycle test; unused on other hosts.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn github_config() -> SandboxRuntimeConfig {
        SandboxRuntimeConfig {
            network: NetworkConfig {
                allowed_domains: vec!["github.com".into()],
                ..Default::default()
            },
            filesystem: FilesystemConfig::default(),
            ..Default::default()
        }
    }

    #[test]
    fn violation_lines_for_command_delegate_to_store() {
        let mgr = SandboxManager::new();
        mgr.violation_store()
            .add_violation(crate::violation_store::Violation {
                encoded_command: crate::env::encode_sandboxed_command("echo hi"),
                line: Some(
                    "deny network-outbound denied.example:443 (host is not on the allow list)"
                        .into(),
                ),
                ..Default::default()
            });
        assert_eq!(
            mgr.violation_lines_for_command("echo hi"),
            vec!["deny network-outbound denied.example:443 (host is not on the allow list)"]
        );
    }

    #[tokio::test]
    async fn external_http_internal_socks_does_not_mint_proxy_auth_token() {
        let mut mgr = SandboxManager::new();
        let cfg = SandboxRuntimeConfig {
            network: NetworkConfig {
                allowed_domains: vec!["github.com".into()],
                http_proxy_port: Some(3128),
                ..Default::default()
            },
            filesystem: FilesystemConfig::default(),
            ..Default::default()
        };
        mgr.initialize(cfg, None, false)
            .await
            .expect("initialize should succeed");

        assert_eq!(
            mgr.running
                .as_ref()
                .and_then(|running| running.proxy_auth_token.as_deref()),
            None
        );

        mgr.reset();
    }

    /// `wrap_with_sandbox` on macOS wraps the command into the Seatbelt
    /// `sandbox-exec` shell string (the macOS backend is wired) and returns an
    /// empty mount-point list (no bwrap artifacts on macOS). Drives an
    /// initialized manager so a config + proxy ports are present.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn wrap_on_macos_emits_sandbox_exec() {
        use crate::config::{FilesystemConfig, NetworkConfig};
        let mut mgr = SandboxManager::new();
        let cfg = SandboxRuntimeConfig {
            network: NetworkConfig {
                allowed_domains: vec!["github.com".into()],
                ..Default::default()
            },
            filesystem: FilesystemConfig {
                deny_read: vec!["/etc/secret".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        mgr.initialize(cfg, None, false)
            .await
            .expect("initialize should succeed on macOS (proxies bind locally)");
        let (wrapped, mounts) = mgr
            .wrap_with_sandbox("echo hi", Some("bash"), None, "/tmp")
            .expect("wrap should succeed on macOS");
        assert!(
            wrapped.contains("/usr/bin/sandbox-exec"),
            "wrapped: {wrapped}"
        );
        assert!(
            wrapped.contains("-c") && wrapped.contains("echo hi"),
            "wrapped: {wrapped}"
        );
        assert!(mounts.is_empty(), "macOS has no mount-point artifacts");
        mgr.reset();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn external_http_internal_socks_wrap_uses_plain_proxy_urls() {
        use crate::config::{FilesystemConfig, NetworkConfig};

        let mut mgr = SandboxManager::new();
        let cfg = SandboxRuntimeConfig {
            network: NetworkConfig {
                allowed_domains: vec!["github.com".into()],
                http_proxy_port: Some(3128),
                ..Default::default()
            },
            filesystem: FilesystemConfig::default(),
            ..Default::default()
        };
        mgr.initialize(cfg, None, false)
            .await
            .expect("initialize should succeed on macOS");

        let socks_port = mgr.socks_proxy_port().expect("socks proxy port");
        let (wrapped, mounts) = mgr
            .wrap_with_sandbox("echo hi", Some("bash"), None, "/tmp")
            .expect("wrap should succeed on macOS");
        assert!(mounts.is_empty(), "macOS has no mount-point artifacts");
        assert!(wrapped.contains("HTTP_PROXY=http://localhost:3128"));
        assert!(wrapped.contains(&format!("ALL_PROXY=socks5h://localhost:{socks_port}")));
        assert!(!wrapped.contains("srt."), "wrapped: {wrapped}");

        mgr.reset();
    }

    /// LIVE `update_config` proof through the MANAGER on a running proxy
    /// (macOS, where the proxies bind locally with no bridge): initialize with
    /// `allowedDomains=[]` (deny-all) → a CONNECT to github.com via the running
    /// HTTP proxy is 403; `update_config` with `allowedDomains=[github.com]` →
    /// the SAME running proxy now allows a NEW CONNECT (200) — no reset, no
    /// rebind. (We only assert the 200 status line; we don't complete the TLS
    /// tunnel to the real host.)
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn update_config_live_swaps_running_proxy_decision() {
        use crate::config::{NetworkConfig, SandboxRuntimeConfig};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        async fn connect_status(http_port: u16, target: &str) -> String {
            let mut c = TcpStream::connect(("127.0.0.1", http_port)).await.unwrap();
            c.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut buf = vec![0u8; 128];
            let n = c.read(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf[..n])
                .lines()
                .next()
                .unwrap_or("")
                .to_string()
        }

        let mut mgr = SandboxManager::new();
        // Deny-all (empty allowlist) — the proxy still binds and routes.
        mgr.initialize(SandboxRuntimeConfig::default(), None, false)
            .await
            .expect("initialize should bind proxies locally on macOS");
        let http_port = mgr.http_proxy_port().expect("http proxy port");

        // Deny-all → 403.
        let line = connect_status(http_port, "github.com:443").await;
        assert!(
            line.contains("403"),
            "expected 403 before update, got {line}"
        );

        // LIVE update: allow github.com — same running proxy, no reset.
        mgr.update_config(SandboxRuntimeConfig {
            network: NetworkConfig {
                allowed_domains: vec!["github.com".into()],
                ..Default::default()
            },
            ..Default::default()
        });

        // A NEW CONNECT is now allowed (200 Connection Established line).
        let line = connect_status(http_port, "github.com:443").await;
        assert!(
            line.contains("200"),
            "expected 200 after live update, got {line}"
        );

        mgr.reset();
    }

    /// The shell-string API stays unavailable on Windows because callers must
    /// use the direct-spawn argv API.
    #[cfg(target_os = "windows")]
    #[test]
    fn wrap_on_windows_requires_argv_api() {
        let mgr = SandboxManager::new();
        let err = mgr
            .wrap_with_sandbox("echo hi", Some("bash"), None, "C:\\")
            .unwrap_err();
        match err {
            ManagerError::Unsupported(msg) => {
                assert!(msg.contains("wrap_with_sandbox_argv"));
            }
            other => panic!("expected Unsupported argv guidance, got {other:?}"),
        }
    }

    /// The FS-config mapping is host-independent in its glob/default-write/CA
    /// shape, but `wrap_with_sandbox` only runs the mapping on Linux (else it
    /// is platform-specific). This Linux-gated test drives the full lifecycle:
    /// initialize → proxies bound → wrap string shape → denied host blocked →
    /// reset. It runtime-skips when bwrap/socat are unavailable so it is a no-op
    /// on a Linux box without the sandbox deps (and the body always compiles).
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_lifecycle_init_wrap_deny_reset() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let mut mgr = SandboxManager::new();

        // Skip if the sandbox dependencies (bwrap/socat) are missing.
        {
            let probe = {
                let mut m = SandboxManager::new();
                m.config = Some(github_config());
                m.check_dependencies()
            };
            if !probe.errors.is_empty() {
                eprintln!("skipping: sandbox deps unavailable: {:?}", probe.errors);
                return;
            }
        }

        // ── initialize: tlsTerminate set so the CA cert path is exercised ──
        let mut cfg = github_config();
        cfg.network.tls_terminate = Some(crate::config::TlsTerminateConfig::default());
        mgr.initialize(cfg, None, false)
            .await
            .expect("initialize should succeed with deps present");

        // Proxies are listening on bound ports.
        let http_port = mgr.http_proxy_port().expect("http proxy port");
        let socks_port = mgr.socks_proxy_port().expect("socks proxy port");
        assert!(http_port > 0 && socks_port > 0);
        assert!(
            TcpStream::connect(("127.0.0.1", http_port)).await.is_ok(),
            "HTTP proxy port should be bound"
        );
        assert!(
            TcpStream::connect(("127.0.0.1", socks_port)).await.is_ok(),
            "SOCKS proxy port should be bound"
        );
        let ca_cert = mgr
            .mitm_ca()
            .map(|c| c.cert_path.to_string_lossy().into_owned())
            .expect("CA loaded for tlsTerminate");

        // ── wrap: assert the bwrap string shape ──
        // A strict scan must not traverse other users' temporary directories.
        let workspace = tempfile::tempdir().unwrap();
        let (wrapped, _mounts) = mgr
            .wrap_with_sandbox(
                "echo hi",
                Some("bash"),
                None,
                workspace.path().to_str().unwrap(),
            )
            .expect("wrap should succeed on Linux with deps");
        assert!(wrapped.contains("--unshare-net"), "wrapped: {wrapped}");
        assert!(wrapped.contains("--bind"), "socket binds: {wrapped}");
        assert!(
            wrapped.contains("--setenv") && wrapped.contains("HTTP_PROXY"),
            "proxy env: {wrapped}"
        );
        assert!(
            wrapped.contains("socat"),
            "sandbox socat command: {wrapped}"
        );
        // tlsTerminate → the CA cert path is wired into the read allow set,
        // which surfaces as a bwrap arg referencing the cert path.
        assert!(
            wrapped.contains(&ca_cert),
            "CA cert path should be readable in the sandbox: {ca_cert}"
        );

        // ── denied host through the running HTTP proxy → 403 ──
        {
            let mut c = TcpStream::connect(("127.0.0.1", http_port)).await.unwrap();
            c.write_all(
                b"CONNECT denied.example.com:443 HTTP/1.1\r\nHost: denied.example.com:443\r\n\r\n",
            )
            .await
            .unwrap();
            let mut buf = vec![0u8; 256];
            let n = c.read(&mut buf).await.unwrap();
            let head = String::from_utf8_lossy(&buf[..n]);
            assert!(head.contains("403"), "expected 403, got: {head}");
        }

        // ── denied host through the running SOCKS proxy → REP_NOT_ALLOWED ──
        {
            let mut c = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
            c.write_all(&[0x05, 0x01, 0x00]).await.unwrap(); // greeting
            let mut sel = [0u8; 2];
            c.read_exact(&mut sel).await.unwrap();
            assert_eq!(sel, [0x05, 0x00]);
            let name = b"denied.example.com";
            let dlen = u8::try_from(name.len()).expect("test domain fits in a byte");
            let mut req = vec![0x05, 0x01, 0x00, 0x03, dlen];
            req.extend_from_slice(name);
            req.extend_from_slice(&443u16.to_be_bytes());
            c.write_all(&req).await.unwrap();
            let mut reply = [0u8; 10];
            c.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], crate::socks_proxy::REP_NOT_ALLOWED);
        }

        // ── reset tears down: ports no longer bound ──
        mgr.reset();
        assert!(mgr.http_proxy_port().is_none());
        // Give the aborted accept loop a moment, then confirm the port is free
        // (a fresh bind on the same port succeeds).
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            TcpListener::bind(("127.0.0.1", http_port)).await.is_ok(),
            "HTTP proxy port should be released after reset"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn external_http_internal_socks_wrap_omits_runner_auth() {
        let mut mgr = SandboxManager::new();

        {
            let probe = {
                let mut m = SandboxManager::new();
                m.config = Some(github_config());
                m.check_dependencies()
            };
            if !probe.errors.is_empty() {
                eprintln!("skipping: sandbox deps unavailable: {:?}", probe.errors);
                return;
            }
        }

        let cfg = SandboxRuntimeConfig {
            network: NetworkConfig {
                allowed_domains: vec!["github.com".into()],
                http_proxy_port: Some(3128),
                ..Default::default()
            },
            filesystem: FilesystemConfig::default(),
            ..Default::default()
        };
        mgr.initialize(cfg, None, false)
            .await
            .expect("initialize should succeed with deps present");

        // A strict scan must not traverse other users' temporary directories.
        let workspace = tempfile::tempdir().unwrap();
        let (wrapped, _mounts) = mgr
            .wrap_with_sandbox(
                "git ls-remote git@github.com:anthropics/claude-code.git",
                Some("bash"),
                None,
                workspace.path().to_str().unwrap(),
            )
            .expect("wrap should succeed on Linux with deps");
        assert!(
            wrapped.contains("--setenv HTTP_PROXY http://localhost:3128"),
            "wrapped: {wrapped}"
        );
        assert!(
            wrapped.contains("--setenv ALL_PROXY socks5h://localhost:1080"),
            "wrapped: {wrapped}"
        );
        assert!(wrapped.contains("GIT_SSH_COMMAND"), "wrapped: {wrapped}");
        assert!(!wrapped.contains("proxyauth="), "wrapped: {wrapped}");
        assert!(!wrapped.contains("srt."), "wrapped: {wrapped}");

        mgr.reset();
    }
}

#[cfg(all(test, target_os = "macos"))]
#[tokio::test]
async fn sandbox_last_owner_releases_both_proxy_listeners() {
    let mut manager = SandboxManager::new();
    manager
        .initialize(Default::default(), None, false)
        .await
        .unwrap();
    let ports = [
        manager.http_proxy_port().unwrap(),
        manager.socks_proxy_port().unwrap(),
    ];
    drop(manager);
    tokio::task::yield_now().await;
    for port in ports {
        std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    }
}

#[cfg(all(test, target_os = "macos"))]
#[tokio::test]
async fn sandbox_shutdown_drains_accepted_idle_clients() {
    use tokio::io::AsyncReadExt;
    let mut manager = SandboxManager::new();
    manager
        .initialize(Default::default(), None, false)
        .await
        .unwrap();
    let mut clients = Vec::new();
    for port in [
        manager.http_proxy_port().unwrap(),
        manager.socks_proxy_port().unwrap(),
    ] {
        let client = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        clients.push(client);
    }
    // Wait for both accept loops to own a client without sending protocol
    // bytes. A malformed HTTP request would enqueue a 400 response before EOF.
    let running = manager.running.as_ref().unwrap();
    for task in [&running.http_task, &running.socks_task] {
        let group = &task.as_ref().unwrap().1;
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while group.lock().unwrap().as_ref().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
    manager.reset_and_wait().await;
    for mut client in clients {
        let mut buf = [0; 1];
        let result = tokio::time::timeout(std::time::Duration::from_secs(1), client.read(&mut buf))
            .await
            .unwrap();
        assert!(matches!(result, Ok(0) | Err(_)));
    }
}

#[cfg(test)]
#[tokio::test]
async fn proxy_upgrade_owns_slot_until_completion() {
    serve_group(async {
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, wait) = tokio::sync::oneshot::channel();
        admit_client(&slots, async move {
            spawn_connection(async move {
                started.send(()).unwrap();
                let _ = wait.await;
            });
        })
        .await;
        ready.await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(slots.available_permits(), 0);
        release.send(()).unwrap();
        let permit = tokio::time::timeout(std::time::Duration::from_secs(2), slots.acquire())
            .await
            .unwrap()
            .unwrap();
        drop(permit);
    })
    .await;
}

#[cfg(test)]
#[test]
fn command_file_policy_can_tighten_but_never_relax_the_session() {
    let strict = SandboxRuntimeConfig::default();
    let mut relaxed = strict.clone();
    relaxed.filesystem.disabled = true;
    assert!(filesystem_restricted(Some(&strict), Some(&relaxed)));
    assert!(filesystem_restricted(Some(&relaxed), Some(&strict)));
    assert!(!filesystem_restricted(Some(&relaxed), None));
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("sample.txt"), "fixture").unwrap();
    let mut cmd = strict.clone();
    cmd.filesystem.deny_read = vec!["*.txt".into()];
    let root = dir.path().canonicalize().unwrap();
    let (protected, _) = build_fs_configs(Some(&cmd), Some(&relaxed), None, root.to_str().unwrap());
    assert_eq!(protected.deny_only.len(), 1);
    let (read, _) = build_fs_configs(Some(&strict), Some(&cmd), None, root.to_str().unwrap());
    assert!(read
        .deny_only
        .contains(&root.join("sample.txt").to_string_lossy().into_owned()));
}

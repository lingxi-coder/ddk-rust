// Written for DDK in place of LingXi's `telemetry/src/otel`, which exports to OpenTelemetry collectors.
//! Counts what the tools did: commits, pull requests, changed lines.
//!
//! Nothing is counted until [`install_process_with_config`] switches it on, and nothing leaves the
//! process. [`prometheus_text`] renders the counters.

mod git_ops;
pub mod metrics;

use crate::sink::LogEventMetadata;
use git_ops::git_counter_hits;
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

/// Switches the counters on.
pub const ENV_ENABLE_TELEMETRY: &str = "CLAUDE_CODE_ENABLE_TELEMETRY";

/// Whether to count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtelConfig {
    /// Whether the counters are on.
    pub enabled: bool,
}

impl OtelConfig {
    /// Reads the configuration from `get`, such as the environment.
    #[must_use]
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        let on = |value: String| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        };
        Self {
            enabled: get(ENV_ENABLE_TELEMETRY).is_some_and(on),
        }
    }
}

/// A counter and what it is split by.
type Series = (&'static str, Vec<(&'static str, String)>);

static COUNTERS: Mutex<Option<BTreeMap<Series, u64>>> = Mutex::new(None);

fn counters() -> MutexGuard<'static, Option<BTreeMap<Series, u64>>> {
    COUNTERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Counts until it is dropped.
#[derive(Debug)]
pub struct TelemetryGuard {
    installed: bool,
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        if self.installed {
            *counters() = None;
        }
    }
}

/// Starts to count, from zero, if the configuration says so.
pub fn install_process_with_config(
    _entrypoint: &'static str,
    _record_session_metric: bool,
    config: OtelConfig,
) -> TelemetryGuard {
    if config.enabled {
        *counters() = Some(BTreeMap::new());
    }
    TelemetryGuard {
        installed: config.enabled,
    }
}

fn count(name: &'static str, value: u64, attributes: Vec<(&'static str, String)>) {
    if let Some(counters) = counters().as_mut() {
        *counters.entry((name, attributes)).or_default() += value;
    }
}

/// Counts the commits and pull requests a finished shell command made.
pub fn record_git_operation_counters(command: &str, exit_code: i32) {
    if exit_code != 0 || counters().is_none() {
        return;
    }
    let hits = git_counter_hits(command);
    if hits.commits > 0 {
        count(metrics::COMMIT_COUNT, hits.commits.into(), Vec::new());
    }
    if hits.pull_requests > 0 {
        count(
            metrics::PULL_REQUEST_COUNT,
            hits.pull_requests.into(),
            Vec::new(),
        );
    }
}

/// Counts the lines a model added to and removed from a file.
pub fn record_lines_of_code_change(model: &str, added: u64, removed: u64) {
    for (kind, lines) in [("added", added), ("removed", removed)] {
        if lines > 0 {
            let attributes = vec![("model", model.to_string()), ("type", kind.to_string())];
            count(metrics::LINES_OF_CODE_COUNT, lines, attributes);
        }
    }
}

/// The counters as Prometheus text, or `None` when nothing is counted.
#[must_use]
pub fn prometheus_text() -> Option<String> {
    let counters = counters();
    let mut text = String::new();
    for ((name, attributes), value) in counters.as_ref()? {
        text.push_str(&name.replace('.', "_"));
        if !attributes.is_empty() {
            let labels: Vec<_> = attributes
                .iter()
                .map(|(name, value)| format!("{name}={value:?}"))
                .collect();
            text.push_str(&format!("{{{}}}", labels.join(",")));
        }
        text.push_str(&format!(" {value}\n"));
    }
    Some(text)
}

/// Names of the signals LingXi exports.
pub mod logs {
    /// The structured events.
    pub const EVENTS_SIGNAL: &str = "claude_code.events";
    /// The traces.
    pub const TRACING_SIGNAL: &str = "claude_code.tracing";
}

/// Where the analytics bus looks for other listeners.
pub(crate) mod runtime {
    pub(crate) use super::{has_analytics_consumer, mirror_analytics_event};
}

/// Whether anything else listens to the events of the analytics bus.
pub(crate) fn has_analytics_consumer() -> bool {
    false
}

/// Shows an event of the analytics bus to other listeners. There are none.
pub(crate) fn mirror_analytics_event(_name: &str, _metadata: &LogEventMetadata) {}

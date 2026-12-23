// Reduced from LingXi `harness-runtime/crates/hooks/src/registry.rs`: only what the tools here use.
//! Hook registry — indexes hook definitions by source and dispatches matches
//! to the executor in priority order.
use std::sync::Arc;

/// Per-call context handed to hooks alongside the event payload.
///
/// M1.4 shape carried only `session_id`, `agent_id`, `cwd`. M5-06 extends
/// it with `transcript_path`, `permission_mode`, `agent_type`, and
/// `inherit` (the subagent capability bundle used by the Agent-arm
/// executor). All new fields are `Option` (or default-empty `PathBuf`) so
/// existing call sites adopt them with `..Default::default()` rather than
/// having to populate everything.
#[derive(Clone, Default)]
pub struct HookContext {
    /// Optional lease for visible side effects produced by this hook dispatch.
    /// Tool dispatches set it to their executor generation; lifecycle and
    /// standalone hook calls leave it absent.
    pub publication_guard: Option<Arc<dyn crate::attachment::HookPublicationGuard>>,
}

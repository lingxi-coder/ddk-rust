// Reduced from LingXi `harness-runtime/crates/telemetry/src/tengu/oauth.rs`: only what the tools here use.
//! `tengu_oauth_*` event schemas — 8 events.
//!
//! Spec §7 line 712-721. The five M3-04-emitted events
//! (`tengu_oauth_refresh_started`, `_succeeded`, `_failed`,
//! `tengu_oauth_scope_upgraded`, `tengu_oauth_proactive_canceled`) byte-match
//! the wire shape emitted by `llm_runtime::auth::anthropic::refresh` and
//! `scope_upgrade`. The three PKCE schemas are M4-staged but locked here so
//! the PKCE runner can emit without bumping the schema tree.

/// `tengu_oauth_refresh_started` — proactive or reactive refresh began.
pub const REFRESH_STARTED: &str = "tengu_oauth_refresh_started";
/// `tengu_oauth_refresh_succeeded` — refresh produced a new bearer token.
pub const REFRESH_SUCCEEDED: &str = "tengu_oauth_refresh_succeeded";
/// `tengu_oauth_refresh_failed` — refresh hit a transport or upstream error.
pub const REFRESH_FAILED: &str = "tengu_oauth_refresh_failed";
/// `tengu_oauth_scope_upgraded` — scope upgrade succeeded (granted ⊇ required).
pub const SCOPE_UPGRADED: &str = "tengu_oauth_scope_upgraded";
/// `tengu_oauth_proactive_canceled` — proactive task aborted (shutdown, jitter).
pub const PROACTIVE_CANCELED: &str = "tengu_oauth_proactive_canceled";
/// `tengu_oauth_pkce_started` — PKCE authorization-code flow began.
pub const PKCE_STARTED: &str = "tengu_oauth_pkce_started";
/// `tengu_oauth_pkce_completed` — PKCE handshake yielded a token.
pub const PKCE_COMPLETED: &str = "tengu_oauth_pkce_completed";
/// `tengu_oauth_pkce_failed` — PKCE handshake errored before token exchange.
pub const PKCE_FAILED: &str = "tengu_oauth_pkce_failed";

pub(crate) const NAMES: &[&str] = &[
    REFRESH_STARTED,
    REFRESH_SUCCEEDED,
    REFRESH_FAILED,
    SCOPE_UPGRADED,
    PROACTIVE_CANCELED,
    PKCE_STARTED,
    PKCE_COMPLETED,
    PKCE_FAILED,
];

// ── AWS auth-refresh trust-gate events (2.1.198) ────────────────────────────
//
// Kept OUT of the `tengu_oauth_` prefix block above (the
// category_ordering_preserved test locks per-block prefixes); appended at the
// GLOBAL TAIL of `ALL_EVENT_NAMES` like `tool::FILE_READ_ANALYTICS_NAMES`.
// Both events carry an EMPTY payload — the binary emits
// `G("tengu_awsAuthRefresh_missing_trust",{})` — so no `*Payload` struct.

/// `tengu_awsAuthRefresh_missing_trust` — the `awsAuthRefresh` command resolved
/// from project/local settings before workspace trust was confirmed; execution
/// refused (2.1.198 `ZBd` security gate). Emitted by
/// `llm_runtime::auth::external_aws::AwsAuthRefresher::refresh`.
pub const AWS_AUTH_REFRESH_MISSING_TRUST: &str = "tengu_awsAuthRefresh_missing_trust";

/// `tengu_awsCredentialExport_missing_trust` — same trust gate for the
/// `awsCredentialExport` command (2.1.198 `t2d`). Emitted by
/// `llm_runtime::auth::external_aws::AwsAuthRefresher::export_credentials`.
pub const AWS_CREDENTIAL_EXPORT_MISSING_TRUST: &str = "tengu_awsCredentialExport_missing_trust";

/// Global-tail block for the two AWS auth trust-gate events. Public so the
/// completeness test can assert the tail slice against this list.
pub const AWS_AUTH_NAMES: &[&str] = &[
    AWS_AUTH_REFRESH_MISSING_TRUST,
    AWS_CREDENTIAL_EXPORT_MISSING_TRUST,
];

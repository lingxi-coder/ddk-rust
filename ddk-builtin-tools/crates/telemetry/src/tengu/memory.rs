// Reduced from LingXi `harness-runtime/crates/telemetry/src/tengu/memory.rs`: only what the tools here use.
//! `tengu_memory_*` event schemas — 12 events (M3-02 emits).
//!
//! Spec §7 line 757-768. Covers LINGXI.md hierarchy load, case-mismatch
//! detection, oversize gating, secret-scanner redactions, age-based ranking,
//! and team-memory scans. Paths route through [`PiiTagged`] (privileged
//! `BigQuery` proto column); rule identifiers and filenames route through
//! [`Verified`].

/// `tengu_memory_loaded` — LINGXI.md hierarchy successfully loaded.
pub const LOADED: &str = "tengu_memory_loaded";
/// `tengu_memory_load_failed` — load aborted before any file resident.
pub const LOAD_FAILED: &str = "tengu_memory_load_failed";
/// `tengu_memory_case_mismatch` — a LINGXI.md sibling exists under a different case.
pub const CASE_MISMATCH: &str = "tengu_memory_case_mismatch";
/// `tengu_memory_file_too_large` — file exceeded the 10 MB cap.
pub const FILE_TOO_LARGE: &str = "tengu_memory_file_too_large";
/// `tengu_memory_secret_redacted` — secret scanner replaced a match.
pub const SECRET_REDACTED: &str = "tengu_memory_secret_redacted";
/// `tengu_memory_age_penalty_applied` — relevance reduced by age decay.
pub const AGE_PENALTY_APPLIED: &str = "tengu_memory_age_penalty_applied";
/// `tengu_memory_dropped_for_age` — entry dropped past the age threshold.
pub const DROPPED_FOR_AGE: &str = "tengu_memory_dropped_for_age";
/// `tengu_memory_rank_computed` — final relevance score computed for an entry.
pub const RANK_COMPUTED: &str = "tengu_memory_rank_computed";
/// `tengu_memory_team_scan_started` — team-memory directory scan began.
pub const TEAM_SCAN_STARTED: &str = "tengu_memory_team_scan_started";
/// `tengu_memory_team_scan_completed` — team-memory directory scan finished.
pub const TEAM_SCAN_COMPLETED: &str = "tengu_memory_team_scan_completed";
/// `tengu_memory_team_scan_failed` — team-memory directory scan errored.
pub const TEAM_SCAN_FAILED: &str = "tengu_memory_team_scan_failed";
/// `tengu_memory_claude_md_hierarchy_walked` — full LINGXI.md walk completed.
pub const CLAUDE_MD_HIERARCHY_WALKED: &str = "tengu_memory_claude_md_hierarchy_walked";

pub(crate) const NAMES: &[&str] = &[
    LOADED,
    LOAD_FAILED,
    CASE_MISMATCH,
    FILE_TOO_LARGE,
    SECRET_REDACTED,
    AGE_PENALTY_APPLIED,
    DROPPED_FOR_AGE,
    RANK_COMPUTED,
    TEAM_SCAN_STARTED,
    TEAM_SCAN_COMPLETED,
    TEAM_SCAN_FAILED,
    CLAUDE_MD_HIERARCHY_WALKED,
];

// Reduced from LingXi `harness-runtime/crates/session/src/jsonl/mod.rs`: only what the tools here use.
//! On-disk JSONL transcript format — byte-equivalent to claude-code's
//! `~/.lingxi/projects/<sanitized-cwd>[-<djb2>]/<session-uuid>.jsonl`.
//!
//! Submodules:
//! - `djb2` — modified-djb2 hash (1:1 port of `claude-code/src/utils/hash.ts`).
//! - `uuid` — UUID v4 validation regex from `sessionStoragePortable.ts:23-24`.
//! - `path` — project-dir resolver (sanitize-path + djb2-suffix fallback).
//! - `schema` — `JsonlMessage` struct with the locked outer field set.
//! - `writer` — append-only `JsonlWriter` (one line = one JSON object + `\n`).
//! - `reader` — full `read_all` + 64 KB-head `read_lite` byte-byte algorithms.
//! - `recover` — pre-existing crash-recovery reader (M1/M3 surface, unchanged).
//! - `loader` — M5-08 resume enumeration + chain validation + interactive picker.
//! - `title` — M5-08 first-user-message title extraction.
//! - `transcript_compact` — SC-08 transcript-file rewrite (`performCompactTranscript`).

/// Persisted behavior profile shared with the host and orchestrator.
pub use lingxi_core::host::session_context::ConversationMode as SessionMode;
pub mod djb2;
pub mod path;
pub use path::{project_dir_name, tool_results_dir};

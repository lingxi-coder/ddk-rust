// Reduced from LingXi `harness-runtime/crates/platforms/common/src/lib.rs`: only what the tools here use.
//! Cross-platform primitives and transport helpers.
//!
//! The system clock, Tokio task spawner, HTTP/MCP connectors, mobile Linux
//! adapters, and shared configuration are available to all consumers. The
//! `desktop` feature enables the native watcher and desktop LSP transport;
//! POSIX and Windows keep their respective child-process command policies.

#![forbid(unsafe_code)]

pub mod clock;
pub mod runtime;
#[cfg(feature = "desktop")]
pub mod watch_helper;

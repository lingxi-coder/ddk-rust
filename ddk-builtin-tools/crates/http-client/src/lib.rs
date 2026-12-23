// Reduced from LingXi `harness-runtime/crates/http-client/src/lib.rs`: only what the tools here use.
//! Shared pure-Rust HTTP transport (`reqwest` + `rustls-tls`).
//!
//! Single source of truth for the production [`lingxi_core::host::http::HttpTransport`]
//! used by every host (desktop, windows, mobile). Replaces the formerly
//! duplicated `platforms/{common,windows,posix}` copies.

mod mcp_system_roots;
pub mod reqwest_http;
mod tls_config;

pub use reqwest_http::ReqwestHttp;
pub use tls_config::prewarm_native_roots;

mod monitor_websocket;

// Reduced from LingXi `harness-runtime/crates/test-harness/src/mocks/mod.rs`: only what the tools here use.
//! Mock implementations of platform traits for deterministic engine tests.
pub mod mock_http;
pub use mock_http::{MockHttpTransport, ScriptedResponse};

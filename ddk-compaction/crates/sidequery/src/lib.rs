// Reduced from LingXi `harness-runtime/crates/sidequery/src/lib.rs`: what its compaction uses.
//! The model call of a compaction: a fork of the conversation that repeats its prompt byte for
//! byte.
//!
//! - [`side_query`]: one-shot, stateless, no tools-in-loop.
//! - [`forked_agent`]: a fork of the parent's conversation, byte-exact cache reuse.
//! - [`cache_safe_params`]: the shared slot forks read the latest snapshot from.

#![forbid(unsafe_code)]

pub mod cache_safe_params;
mod fork_response;
pub mod forked_agent;
pub mod provider_input;
pub mod provider_side_query;
pub mod purposes;
pub mod side_query;

pub use cache_safe_params::{CacheSafeParams, CacheSafeParamsSlot};
pub use forked_agent::{ForkError, ForkedAgentRequest, ForkedAgentResult, ForkedAgentRunner};
pub use purposes::QuerySource;
pub use side_query::{
    ForkedSideQueryOptions, ForkedSideQueryResponse, ForkedUsageObserver, SideQueryClient,
    SideQueryError, SideQueryRequest, SideQueryResponse,
};

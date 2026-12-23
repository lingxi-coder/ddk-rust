// Reduced from LingXi `harness-runtime/crates/branding/src/lib.rs`: the three names its compaction
// uses.
//! Names that belong to the product.
#![forbid(unsafe_code)]

/// Human-facing product name (banners, system-prompt identity, help text).
pub const PRODUCT_NAME: &str = "LingXi";

/// Product setting for max output tokens.
pub const MAX_OUTPUT_TOKENS_ENV: &str = "LINGXI_MAX_OUTPUT_TOKENS";

/// Native JavaScript-truthy switch disabling 1M model alias parsing.
pub const DISABLE_1M_CONTEXT_ENV: &str = "LINGXI_DISABLE_1M_CONTEXT";

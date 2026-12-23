// Reduced from LingXi `harness-runtime/crates/core/src/settings/raw_layer_stack.rs`: only what the tools here use.
//! Source-preserving views of the effective settings tier stack.
//!
//! This is used by host projections that need the exact merged JSON values
//! alongside the source tier that contributed them. The all-source merge is an
//! evidence view; the admitted merge contains ordinary raw projections that
//! passed typed validation plus the Native-selected normalized managed-policy
//! projection. Both merges avoid routing source JSON through `serde_json::Value`.
use crate::settings::tracer;
use crate::types::utf16_json::Utf16JsonProjection;
use std::path::PathBuf;

/// One syntactically valid source tier and its value before raw merges.
#[derive(Debug, Clone, PartialEq)]
pub struct SettingsRawLayer {
    /// Source identity used by native policy and provenance checks.
    pub source: tracer::Source,
    /// File path for disk-backed settings; absent for synthesized layers.
    pub path: Option<PathBuf>,
    /// Exact JSON value for this layer, including UTF-16 string code units.
    pub projection: Utf16JsonProjection,
}

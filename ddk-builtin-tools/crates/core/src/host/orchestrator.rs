// Reduced from LingXi `harness-runtime/crates/core/src/host/orchestrator.rs`: only what the tools here use.
//! Orchestrator-level traits — the public surface that slash commands
//! (via `SlashContext`, M5-09) and the CLI binary (M5-12) consume.
//!
//! The concrete `ConversationOrchestrator` lives in `lingxi-orchestrator`;
//! these traits live here so consumers can depend on them without pulling
//! in the orchestrator (preserves the leaf position of `core::host`).
//!
//! See spec §2.3 (key traits) for the matched design.

use crate::types::utf16_json::Utf16JsonProjection;
use serde::{Deserialize, Serialize};

/// A provider-local route that is known to the current model registry.
/// Session and host routing always use this pair, never an unregistered source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelRouteAnchor {
    /// Provider-local model identifier used for endpoint and capability routing.
    pub model: String,
    /// Provider profile paired with `model`.
    #[serde(default)]
    pub profile: Option<String>,
}

/// Exact model-source identity paired with the known route that carries it.
/// `display_model` is the current Native-resolved target for known aliases and
/// the display-safe trimmed source for an accepted unregistered Claude model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelSourceBinding {
    /// Exact user/configured source used by Native relative-model selection.
    #[serde(
        serialize_with = "crate::types::utf16_json::raw_json_serde::serialize",
        deserialize_with = "crate::session::deserialize_todo_source_text"
    )]
    pub source: Utf16JsonProjection,
    /// Effective Native-selected model source used for requests and client
    /// presentation. Known aliases contain their resolved canonical model;
    /// unregistered Claude sources retain their exact UTF-16 units.
    #[serde(
        serialize_with = "crate::types::utf16_json::raw_json_serde::serialize",
        deserialize_with = "crate::session::deserialize_todo_source_text"
    )]
    pub effective_source: Utf16JsonProjection,
    /// Known provider route used for authentication and SDK endpoint selection.
    pub route_anchor: ModelRouteAnchor,
}

/// Provider-neutral source of a model's active/default selection.
///
/// Keeping this separate from provider identity avoids inferring organization
/// ownership from a provider name or auth mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelProvenance {
    /// A managed policy supplied or forced the model selection.
    ManagedAdministratorDefault,
    /// A user, CLI, or environment setting supplied the selection.
    UserOrEnv,
    /// The built-in/provider catalog supplied the selection.
    #[default]
    ProviderCatalogTier,
}

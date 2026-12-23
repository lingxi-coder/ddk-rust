// Reduced from LingXi `harness-runtime/crates/core/src/host/fusion_strategy.rs`: only what the tools here use.
//! Fusion strategy identity and source-aware resolution shared by all hosts.

use crate::settings::schema::FusionSettingsJson;
use crate::types::scope::WritableScope;
use serde::{Deserialize, Serialize};

/// Stable identity; naming and default changes never retarget this reference.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FusionStrategyRef {
    #[serde(with = "scope_wire")]
    pub scope: WritableScope,
    #[serde(deserialize_with = "deserialize_strategy_id")]
    pub id: String,
}

fn deserialize_strategy_id<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    let id = String::deserialize(deserializer)?;
    if crate::settings::schema::valid_fusion_strategy_id(&id) {
        Ok(id)
    } else {
        Err(serde::de::Error::custom("Fusion strategy id must contain only ASCII letters, digits, hyphens, underscores or periods"))
    }
}

impl std::fmt::Display for FusionStrategyRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", scope_wire::name(self.scope), self.id)
    }
}

impl std::str::FromStr for FusionStrategyRef {
    type Err = FusionStrategyError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (scope, id) = value.split_once(':').ok_or_else(|| {
            FusionStrategyError::InvalidConfiguration(
                "Fusion strategy must be <user|project|local>:<id>".into(),
            )
        })?;
        let scope = scope_wire::parse(scope).ok_or_else(|| {
            FusionStrategyError::InvalidConfiguration(
                "Fusion strategy scope must be user, project or local".into(),
            )
        })?;
        if !crate::settings::schema::valid_fusion_strategy_id(id) {
            return Err(FusionStrategyError::InvalidConfiguration(
                "Fusion strategy id must contain only ASCII letters, digits, hyphens, underscores or periods".into(),
            ));
        }
        Ok(Self {
            scope,
            id: id.into(),
        })
    }
}

mod scope_wire {
    use super::*;

    pub(super) fn name(scope: WritableScope) -> &'static str {
        match scope {
            WritableScope::User => "user",
            WritableScope::Project => "project",
            WritableScope::Local => "local",
        }
    }

    pub(super) fn parse(value: &str) -> Option<WritableScope> {
        match value {
            "user" => Some(WritableScope::User),
            "project" => Some(WritableScope::Project),
            "local" => Some(WritableScope::Local),
            _ => None,
        }
    }

    pub(super) fn serialize<S: serde::Serializer>(
        scope: &WritableScope,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(name(*scope))
    }

    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<WritableScope, D::Error> {
        let value = String::deserialize(deserializer)?;
        parse(&value).ok_or_else(|| {
            serde::de::Error::custom("Fusion strategy scope must be user, project or local")
        })
    }
}

/// Immutable prepared selection. Execution uses this exact configuration;
/// live checks resolve `reference` again only to enforce current restrictions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FusionStrategySelection {
    pub reference: FusionStrategyRef,
    pub name: String,
    pub config: FusionSettingsJson,
    pub revision: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FusionStrategyError {
    #[error("Select a Fusion strategy or configure a default strategy")]
    SelectionRequired,
    #[error("Fusion strategy `{0}` no longer exists in its scope")]
    NotFound(FusionStrategyRef),
    #[error("{0}")]
    InvalidConfiguration(String),
}

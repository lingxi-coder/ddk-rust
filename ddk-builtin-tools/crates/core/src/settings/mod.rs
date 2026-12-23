// Reduced from LingXi `harness-runtime/crates/core/src/settings/mod.rs`: only what the tools here use.
//! Settings loader and merge orchestration.
//!
//! Entry point: [`Settings::load`]. Per-field merge rules live in
//! [`merger`]; provenance for `/doctor` (M6) lives in [`tracer`].

use crate::types::utf16_json::Utf16JsonProjectionError;
use std::path::PathBuf;
pub mod raw_layer_stack;
pub mod schema;
pub mod tracer;

/// Errors returned by [`Settings::load`] and its sub-modules.
///
/// Mirrors spec §5 `SettingsError`.
#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    /// A settings file at this path could not be found.
    #[error("settings file not found: {0}")]
    Missing(PathBuf),
    /// JSON parse failure for the file at this path.
    #[error("settings file malformed at {path}: {source}")]
    ParseError {
        /// The file whose JSON failed to parse.
        path: PathBuf,
        /// The underlying serde error.
        #[source]
        source: serde_json::Error,
    },
    /// An env var holds a value that can't be coerced into its target type.
    #[error("env var {var} has invalid value {value:?}")]
    InvalidEnv {
        /// The env var name (e.g. `LINGXI_TRUSTED_DIRECTORIES`).
        var: String,
        /// The raw value as received from the process env.
        value: String,
    },
    /// A source that the request requires is unavailable.
    #[error("settings source unavailable: {0}")]
    SourceUnavailable(&'static str),
    /// A managed selection is incomplete, but any healthy source projection
    /// remains available to the caller for Native-shaped partial composition.
    #[error("settings source selection is incomplete")]
    SourceFailure {
        /// Source state discriminator supplied by the policy reader.
        kind: String,
        /// Exact user-facing source message as a root-string projection.
        message: crate::types::utf16_json::Utf16JsonProjection,
        /// Exact source diagnostics, retained as an object or ordered array.
        diagnostics: crate::types::utf16_json::Utf16JsonProjection,
        /// Healthy effective source assembled despite other read failures.
        effective: Option<crate::types::utf16_json::Utf16JsonProjection>,
    },
    /// An exact source projection could not be merged or materialized.
    #[error(transparent)]
    Projection(#[from] Utf16JsonProjectionError),
    /// Semantic validation ([`SettingsJson::validate`]) rejected the file
    /// (e.g. empty string in an array field). Unknown fields are NOT a
    /// violation — they are tolerated-and-ignored (zod `.passthrough()`
    /// parity, `types.ts:1072`).
    #[error("schema validation failed: {0}")]
    SchemaViolation(String),
    /// Underlying IO failure (permission denied, etc.).
    #[error("io error reading {path}: {source}")]
    Io {
        /// The file the I/O happened on.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: std::io::Error,
    },
}

impl SettingsError {
    /// Return the exact root-string message for user-facing display.
    #[must_use]
    pub fn message_projection(&self) -> crate::types::utf16_json::Utf16JsonProjection {
        match self {
            Self::SourceFailure { message, .. } => message.clone(),
            _ => crate::types::utf16_json::Utf16JsonProjection::from(self.to_string()),
        }
    }

    /// Project a settings failure for command dispatch without discarding the
    /// exact input that caused a Native array-length coercion error.
    #[must_use]
    pub fn diagnostic_projection(&self) -> crate::types::utf16_json::Utf16JsonProjection {
        use crate::types::utf16_json::{Utf16JsonProjection as Source, Utf16JsonProjectionError};
        let object = |kind: &str, message: String| {
            Source::object(vec![
                ("kind".into(), Source::from(kind)),
                ("message".into(), Source::from(message)),
            ])
            .expect("settings diagnostic is a valid JSON object")
        };
        let projection_error = |raw_value: &Source| {
            Source::object(vec![
                ("kind".into(), Source::from("settings_projection")),
                ("message".into(), Source::from(self.to_string())),
                ("sourceValue".into(), raw_value.clone()),
            ])
            .expect("settings projection diagnostic is a valid JSON object")
        };
        match self {
            Self::Projection(Utf16JsonProjectionError::InvalidArraySetLength {
                raw_value, ..
            })
            | Self::Projection(Utf16JsonProjectionError::InvalidArrayLengthPrimitive {
                raw_value,
            }) => projection_error(raw_value),
            Self::Missing(path) => {
                let mut value = object("missing", self.to_string());
                value
                    .set_field("path", Source::from(path.display().to_string()))
                    .expect("settings diagnostic path field");
                value
            }
            Self::ParseError { path, source } => {
                let mut value = object("parse", source.to_string());
                value
                    .set_field("path", Source::from(path.display().to_string()))
                    .expect("settings diagnostic path field");
                value
            }
            Self::InvalidEnv { var, value } => {
                let mut diagnostic = object("invalid_env", self.to_string());
                diagnostic
                    .set_field("var", Source::from(var.as_str()))
                    .expect("settings diagnostic variable field");
                diagnostic
                    .set_field("sourceValue", Source::from(value.as_str()))
                    .expect("settings diagnostic source field");
                diagnostic
            }
            Self::SourceUnavailable(_) => object("source_unavailable", self.to_string()),
            Self::SourceFailure {
                kind,
                message,
                diagnostics,
                effective,
            } => {
                let mut fields = vec![
                    ("kind".into(), Source::from(kind.as_str())),
                    ("message".into(), message.clone()),
                    ("diagnostics".into(), diagnostics.clone()),
                ];
                if let Some(effective) = effective {
                    fields.push(("effective".into(), effective.clone()));
                }
                Source::object(fields).expect("source failure diagnostic is an object")
            }
            Self::Projection(_) => object("projection", self.to_string()),
            Self::SchemaViolation(_) => object("schema", self.to_string()),
            Self::Io { path, source } => {
                let mut value = object("io", source.to_string());
                value
                    .set_field("path", Source::from(path.display().to_string()))
                    .expect("settings diagnostic path field");
                value
            }
        }
    }
}
pub use raw_layer_stack::SettingsRawLayer;

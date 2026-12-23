// Reduced from LingXi `harness-runtime/crates/core/src/host/instructions.rs`: only what the tools here use.
//! Host-owned instruction loading shared by the main loop and child runners.
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InstructionFileType {
    Managed,
    User,
    Project,
    Local,
    #[serde(alias = "AutoMemPinned")]
    AutoMem,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionFile {
    /// Exact JavaScript path/name source. Only genuine filesystem operations
    /// may request a strict UTF-16-to-OS-string conversion.
    #[serde(
        serialize_with = "crate::types::utf16_json::raw_json_serde::serialize",
        deserialize_with = "deserialize_instruction_string"
    )]
    pub path: crate::types::utf16_json::Utf16JsonProjection,
    #[serde(
        rename = "type",
        default = "user_instruction_type",
        deserialize_with = "instruction_type"
    )]
    pub kind: InstructionFileType,
    /// Exact JavaScript string source. The serde adapter preserves the public
    /// JSON field as a string instead of exposing the projection's flat arena.
    #[serde(
        serialize_with = "crate::types::utf16_json::raw_json_serde::serialize",
        deserialize_with = "deserialize_instruction_string"
    )]
    pub content: crate::types::utf16_json::Utf16JsonProjection,
    /// Explicit acquisition clipping marker. It is independent of content
    /// transformations and remains optional in durable native attachments.
    #[serde(
        rename = "startOnly",
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "instruction_optional_bool"
    )]
    pub start_only: Option<bool>,
}

impl InstructionFile {
    /// Build one descriptor from ordinary Rust text or an exact source string.
    #[must_use]
    pub fn new(
        path: impl Into<crate::types::utf16_json::Utf16JsonProjection>,
        kind: InstructionFileType,
        content: impl Into<crate::types::utf16_json::Utf16JsonProjection>,
    ) -> Self {
        Self {
            path: path.into(),
            kind,
            content: content.into(),
            start_only: None,
        }
    }

    /// Return the descriptor's exact content code units.
    #[must_use]
    pub fn content_units(&self) -> Vec<u16> {
        self.content
            .string_units("")
            .expect("instruction file content is a root string")
    }

    /// Return the exact path/name code units.
    #[must_use]
    pub fn path_units(&self) -> Vec<u16> {
        self.path
            .string_units("")
            .expect("instruction file path is a root string")
    }
}

fn user_instruction_type() -> InstructionFileType {
    InstructionFileType::User
}

fn instruction_optional_bool<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<bool>, D::Error> {
    Ok(serde_json::Value::deserialize(deserializer)?.as_bool())
}

fn instruction_type<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<InstructionFileType, D::Error> {
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(match value.as_str() {
        Some("Managed") => InstructionFileType::Managed,
        Some("Project") => InstructionFileType::Project,
        Some("Local") => InstructionFileType::Local,
        Some("AutoMem" | "AutoMemPinned") => InstructionFileType::AutoMem,
        _ => InstructionFileType::User,
    })
}

fn deserialize_instruction_string<'de, D>(
    deserializer: D,
) -> Result<crate::types::utf16_json::Utf16JsonProjection, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = crate::types::utf16_json::raw_json_serde::deserialize(deserializer)?;
    if value.string_units("").is_some() {
        Ok(value)
    } else {
        Err(serde::de::Error::custom(
            "expected an instruction source string",
        ))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InstructionRendering {
    #[default]
    Announced,
    Inline,
}

/// Live host inputs for named roles that declare a writable memory scope.
/// Never recover filesystem locations from a serialized conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentMemoryContext {
    pub config_home: Option<PathBuf>,
    pub project_root: PathBuf,
    pub protocol: &'static str,
}

/// Frozen user context and lazy-instruction cursor inherited by forks.
/// This is host metadata, never parsed from model-authored tool input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionContext {
    /// None means descriptors are unavailable; Some(empty) is a successful
    /// load with no eligible instruction files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eager_instructions: Option<Vec<InstructionFile>>,
    /// Live routing from the parent prompt snapshot; never a Gv disk cache.
    #[serde(skip)]
    pub rendering: InstructionRendering,
    /// Active file-memory store for Read's age hint, including when MEMORY.md
    /// is absent. Presentation only. This never grants access to a path.
    #[serde(skip)]
    pub auto_memory_directory: Option<PathBuf>,
    /// Present only for an active, unrestricted instruction context.
    #[serde(skip)]
    pub agent_memory: Option<AgentMemoryContext>,
    /// Actual typed attachment payloads in visible history order. Cold restore
    /// recovers these from existing attachment rows, never from reminder prose.
    #[serde(skip)]
    pub announcement_history: Vec<crate::types::utf16_json::Utf16JsonProjection>,
    /// Typed output-style/language rows retained by an independently resumed
    /// query. These remain separate from user-context instruction sources.
    #[serde(skip)]
    pub native_settings_attachments: Vec<(
        crate::types::MessageId,
        crate::types::utf16_json::Utf16JsonProjection,
    )>,
    /// The exact, insertion-ordered JavaScript `userContext` object. This is
    /// the authoritative source for prompt, fork, and Mod projections.
    #[serde(
        default = "empty_user_context",
        serialize_with = "crate::types::utf16_json::raw_json_serde::serialize",
        deserialize_with = "deserialize_user_context"
    )]
    pub user_context: crate::types::utf16_json::Utf16JsonProjection,
    #[serde(default)]
    pub managed_instructions_only: bool,
    #[serde(default)]
    pub sent_paths: HashSet<PathBuf>,
    #[serde(default)]
    pub project_instruction_bodies: HashSet<String>,
    #[serde(default)]
    pub instructions_root: Option<PathBuf>,
}

impl Default for InstructionContext {
    fn default() -> Self {
        Self {
            eager_instructions: None,
            rendering: InstructionRendering::default(),
            auto_memory_directory: None,
            agent_memory: None,
            announcement_history: Vec::new(),
            native_settings_attachments: Vec::new(),
            user_context: empty_user_context(),
            managed_instructions_only: false,
            sent_paths: HashSet::new(),
            project_instruction_bodies: HashSet::new(),
            instructions_root: None,
        }
    }
}

fn empty_user_context() -> crate::types::utf16_json::Utf16JsonProjection {
    crate::types::utf16_json::Utf16JsonProjection::object(Vec::new())
        .expect("empty userContext is an object")
}

fn deserialize_user_context<'de, D>(
    deserializer: D,
) -> Result<crate::types::utf16_json::Utf16JsonProjection, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = crate::types::utf16_json::raw_json_serde::deserialize(deserializer)?;
    if value.object_entries().is_some() {
        Ok(value)
    } else {
        Err(serde::de::Error::custom(
            "expected userContext to be an object",
        ))
    }
}

//! Slash-command dispatch surface — implemented by `lingxi-commands`,
//! called by `lingxi-orchestrator` and the CLI binary.
//!
//! Introduced by M5-09 (commands surface). The trait lives here in
//! `core::host` so the orchestrator and CLI can depend on the dispatch
//! abstraction without pulling in `lingxi-commands` directly.

use crate::types::utf16_json::Utf16JsonProjection;
use async_trait::async_trait;
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;

/// Trusted identity of a directory Skill supplied by the command producer.
/// The name remains an exact JavaScript string, including isolated UTF-16 units.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SlashSkillIdentity {
    #[serde(with = "crate::types::utf16_json::raw_json_serde")]
    pub name: Utf16JsonProjection,
    pub path: PathBuf,
    /// Fingerprint of the unexpanded command at dispatch time. Older queued rows omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition_sha256: Option<[u8; 32]>,
}

/// Result of [`SlashCommandDispatcher::dispatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlashDispatchResult {
    /// Handler ran and returned a display string. The host PRINTS this (e.g.
    /// `/help`, `/model`, builtins) — it is NOT fed back to the model. Mirrors
    /// claude-code's `type: "local" | "local-jsx"` commands.
    Handled {
        /// Exact source text the dispatcher wants to surface to the user.
        display: Utf16JsonProjection,
    },
    /// A prompt-expanding slash command (claude-code `type: "prompt"`: bundled
    /// skills like `/loop`, plus Markdown/Plugin prompt commands). The host must
    /// feed `prompt` to its `run_turn` path AS the user turn — running the model
    /// — rather than printing it. This is what makes a typed `/loop 5m /foo`
    /// actually schedule + execute, matching the binary which injects the
    /// `getPromptForCommand` result as the user message.
    RunAsTurn {
        /// The exact source projection of the expanded prompt to submit as the user turn.
        prompt: Utf16JsonProjection,
    },
    /// A Native command with a command row, body companion and optional
    /// hook-produced history rows. Only `skill: Some` is a Skill.
    RunSkillAsTurn {
        /// Exact `<command-message>` / `<command-name>` command header.
        command: Utf16JsonProjection,
        /// Expanded prompt text or companion content blocks.
        body: Utf16JsonProjection,
        /// Ordered Native history rows emitted by UserPromptExpansion hooks.
        hook_messages: Vec<Utf16JsonProjection>,
        /// Directory Skill identity, or `None` for ordinary prompt expansions.
        skill: Option<SlashSkillIdentity>,
    },
    /// A command handler failed before producing a user-visible result.
    Failed {
        /// Source-preserving structured diagnostic for the command failure.
        diagnostic: Utf16JsonProjection,
    },
    /// Input did not start with `/` — treat as a regular user prompt.
    NotASlashCommand,
    /// Input started with `/` but the parser could not extract a command name.
    /// Interactive hosts can show the syntax hint; noninteractive hosts should
    /// submit `input` as an ordinary user turn, matching Native behavior.
    ParseFailure {
        /// The original slash-start input, retained exactly for ordinary-turn
        /// fallback and diagnostics.
        input: Utf16JsonProjection,
    },
    /// Input started with `/` but the name is not registered.
    Unknown {
        /// The exact unknown command name (without leading `/`).
        name: Utf16JsonProjection,
        /// The locked `"Unknown command: /{name}"` literal, retaining name units.
        display: Utf16JsonProjection,
        /// Native's nearest Headless prompt name or alias when it is within two
        /// edits. The reminder renderer applies Native's display-safety filter.
        suggestion: Option<Utf16JsonProjection>,
    },
}

/// Routes a raw `/<name> <args>` user input to a registered handler.
#[async_trait]
pub trait SlashCommandDispatcher: Send + Sync {
    /// Dispatch the raw input (with or without leading `/`) and return the
    /// handler's display string, or the locked unknown-command literal if
    /// the name is not registered.
    async fn dispatch(
        &self,
        raw: Utf16JsonProjection,
        cancellation: CancellationToken,
    ) -> SlashDispatchResult;
}

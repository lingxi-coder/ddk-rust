// Reduced from LingXi `harness-runtime/crates/core/src/types/scope.rs`: only what the tools here use.
//! The one scope vocabulary.
//!
//! Before this module the engine modelled "which rung does this configuration
//! sit on" twenty-four separate times — `SettingsLayer`, `HookSource`,
//! `SkillSource`, `CommandSource`, `ConfigScope`, `MemoryTier`, … — across
//! twenty-one crates. They drifted, and the drift has already cost a bug:
//! `permission`'s citation ladder once ranked `session` highest, the reverse of
//! the reference implementation.
//!
//! Three facts were tangled together in those enums. This module separates
//! them:
//!
//! 1. [`Scope`] — **which store** the thing lives in (`~/.lingxi/`, the project
//!    tree, the binary, this session's memory, …).
//! 2. Each subsystem's own *producer* set — plugin, MCP server, agent
//!    front-matter, skill bundle — which stays in that subsystem. Those sets
//!    are all slightly different and none of them ever drifted; hoisting them
//!    into one shared enum only hands every `match` arms it can never reach.
//!    A source enum therefore looks like
//!    `enum HookSource { Settings(SettingsScope), Plugin, Skill, … }`: the rung
//!    half shared, the producer half exact.
//! 3. Resolved locations (`repo_root`, `team_dir`, …) — deliberately NOT here.
//!    Those belong to whichever crate resolved them, next to a [`Scope`] field.
//!
//! # `Scope` is unordered on purpose
//!
//! It would be natural to `derive(PartialOrd, Ord)` here and call the result
//! "the precedence ladder". That would be wrong, and the codebase proves it:
//! the same rungs are ordered several mutually contradictory ways, each
//! correct for its own question.
//!
//! | Question | `User` vs `Project` vs `Local` |
//! |---|---|
//! | Which settings *value* wins? | `Local` > `Project` > `User` |
//! | Which rule does a denial *cite*? | `User` > `Project` > `Local` |
//! | What order is `LINGXI.md` spliced in? | `User` before `Project` before `Local` |
//!
//! The first two are exact opposites and both match the reference
//! implementation — value-precedence and citation-precedence are genuinely
//! different axes. A derived `Ord` would silently pick one and invert the
//! others, which is the same failure that produced the original bug, only
//! harder to see.
//!
//! So: **`Scope` carries identity, never order.** Each question owns a named
//! ordering function next to the code that asks it, and each such function owns
//! a test pinning the pairs it depends on. The `scope_is_not_ordered` test
//! below keeps a comparison trait from being derived here.
//!
//! ## The orderings, and the question each answers
//!
//! There is no canonical order. These all rank overlapping rungs, and several
//! disagree with each other on purpose. Before adding a twelfth, check whether
//! one of these already answers your question — and before "fixing" an apparent
//! inconsistency between two of them, read both questions.
//!
//! | Question | Where |
//! |---|---|
//! | Which settings VALUE wins a conflict? | `core::settings::Settings::load_with_layers` |
//! | Which rule does a denial CITE? | `permission::PermissionRuleSource::priority` |
//! | What order is `LINGXI.md` spliced into the prompt? | `memory::lingxi_md::hierarchy::walk` |
//! | Which tier's command/skill definition wins a name clash? | `command_api::markdown_loader` |
//! | May a later load replace a registered command? | `command_api::registry::CommandRegistry::register_command` |
//! | Which status-line config is used? | `cli::mode::read_status_line_configs_from` |
//! | Which agent directory wins? | `agent::catalog::agent_dir_precedence` |
//! | Which memory is most RELEVANT? | `memory::memdir::find::tier_weight_bps` |
//! | Which memory tier gets scarce BUDGET first? | `memory::memdir::scan::tier_priority` |
//! | Which settings files does the admin panel read, in order? | `configuration_admin::settings_bridge::FILE_LAYERS` |
//! | Which scope does `plugin enable` auto-detect first? | `configuration_admin::plugin_settings::SCOPES` |
//!
//! Two pairs are known to disagree, each for a good reason, and each is pinned
//! by a test that says so: citation precedence runs `user > project > local`
//! while value precedence runs the other way
//! (`citation_precedence_is_the_reverse_of_value_precedence_for_the_file_tiers`),
//! and memdir ranks `Project` second for relevance but last for budget
//! (`the_two_tier_orderings_disagree_on_purpose`).
//!
//! A twelfth entry is a partition rather than an order, and is security-bearing:
//! `agent::hooks_trust::source_is_self_trusting` decides which agent sources
//! must prove folder trust.

use serde::{Deserialize, Serialize};

/// Which store a piece of configuration lives in.
///
/// Identity only — see the module docs for why this type is deliberately not
/// ordered and not comparable beyond equality.
///
/// The derived `Serialize` form is PascalCase (`"Project"`), which preserves
/// the historical `MemoryEntry` round-trip. It is **one** of several spellings
/// this engine emits, not the canonical one: the hook payload wants
/// `snake_case`, the MCP telemetry inventory wants a different bucket name
/// entirely (`Local` reports as `"user"` there), and the settings admin panel
/// wants its own. Never reach for the derived form to satisfy one of those —
/// each has its own mapping function, and they are not interchangeable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Scope {
    /// Compiled into the binary. No file backs it.
    Builtin,
    /// Environment variables.
    Env,
    /// Arguments given on the command line for this run.
    Cli,
    /// Configuration attached to a feature flag.
    Flag,
    /// Lives only for the current session; never written to disk.
    Session,
    /// `<project>/.lingxi/*.local.json` — per-clone, gitignored.
    Local,
    /// `<project>/.lingxi/` — checked into the project.
    Project,
    /// `~/.lingxi/` — this user, all projects.
    User,
    /// A shared team directory.
    Team,
    /// Administrator-managed policy.
    Managed,
}

/// The three rungs a user can WRITE configuration to.
///
/// Six of the enums this module replaced were *exactly* this subset —
/// `configuration-admin`'s `Scope`, the CLI's `Scope`, `SettingsSource`,
/// `AgentMemoryScope`, and the two wire DTOs — so it earns a shared type
/// rather than a sixfold repeat.
///
/// It exists to keep a guarantee that a bare [`Scope`] would lose. A field
/// typed `Option<Scope>` accepts `Managed` and `Env`; several of those six
/// reach `serde` on a production path (an `--agents` JSON blob is
/// deserialized straight into `AgentDefinition`), so widening the type would
/// quietly widen what those paths accept, in the permissive direction. The
/// narrowing is therefore a type, not a runtime check: values outside the
/// triple fail to parse instead of being honoured.
///
/// Converting *up* to [`Scope`] is total; converting *down* is fallible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WritableScope {
    /// `~/.lingxi/settings.json`.
    User,
    /// `<project>/.lingxi/settings.json` — checked in.
    Project,
    /// `<project>/.lingxi/settings.local.json` — gitignored.
    Local,
}

impl From<WritableScope> for Scope {
    fn from(value: WritableScope) -> Self {
        match value {
            WritableScope::User => Self::User,
            WritableScope::Project => Self::Project,
            WritableScope::Local => Self::Local,
        }
    }
}

impl TryFrom<Scope> for WritableScope {
    type Error = Scope;

    /// Returns the offending [`Scope`] as the error so a caller can name it in
    /// a message ("cannot write to the managed settings tier").
    fn try_from(value: Scope) -> Result<Self, Self::Error> {
        match value {
            Scope::User => Ok(Self::User),
            Scope::Project => Ok(Self::Project),
            Scope::Local => Ok(Self::Local),
            other => Err(other),
        }
    }
}

/// Every rung backed by a settings file, including the read-only
/// administrator-managed one.
///
/// Distinct from [`WritableScope`] by exactly one variant, and the difference
/// is load-bearing: `Managed` is a tier the engine READS (it is spliced into
/// `LINGXI.md` and reported on the `InstructionsLoaded` hook payload) but never
/// writes, which is why `plugin enable --scope managed` is refused.
///
/// Narrower than [`Scope`] for two different reasons depending on the caller.
/// For the hook payload it is wire safety — 1:1 with claude-code's
/// `INSTRUCTIONS_MEMORY_TYPES`, so a bare [`Scope`] would let the engine emit
/// `Team` or `Session` tiers the reference never sends. For the `LINGXI.md`
/// splice it is just honesty: that code can never see the other six rungs, and
/// a wide type would hand every `match` six unreachable arms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SettingsScope {
    /// `~/.lingxi/settings.json`.
    User,
    /// `<project>/.lingxi/settings.json` — checked in.
    Project,
    /// `<project>/.lingxi/settings.local.json` — gitignored.
    Local,
    /// Administrator-managed policy. Read-only.
    Managed,
}

impl From<WritableScope> for SettingsScope {
    fn from(value: WritableScope) -> Self {
        match value {
            WritableScope::User => Self::User,
            WritableScope::Project => Self::Project,
            WritableScope::Local => Self::Local,
        }
    }
}

impl TryFrom<SettingsScope> for WritableScope {
    type Error = SettingsScope;

    /// Fails only on [`SettingsScope::Managed`] — the one tier that is read but
    /// never written.
    fn try_from(value: SettingsScope) -> Result<Self, Self::Error> {
        match value {
            SettingsScope::User => Ok(Self::User),
            SettingsScope::Project => Ok(Self::Project),
            SettingsScope::Local => Ok(Self::Local),
            SettingsScope::Managed => Err(value),
        }
    }
}

impl From<SettingsScope> for Scope {
    fn from(value: SettingsScope) -> Self {
        match value {
            SettingsScope::User => Self::User,
            SettingsScope::Project => Self::Project,
            SettingsScope::Local => Self::Local,
            SettingsScope::Managed => Self::Managed,
        }
    }
}

impl TryFrom<Scope> for SettingsScope {
    type Error = Scope;

    fn try_from(value: Scope) -> Result<Self, Self::Error> {
        match value {
            Scope::User => Ok(Self::User),
            Scope::Project => Ok(Self::Project),
            Scope::Local => Ok(Self::Local),
            Scope::Managed => Ok(Self::Managed),
            other => Err(other),
        }
    }
}

/// The four tiers a memdir entry can live in.
///
/// A narrowing of [`Scope`] like the two above, but it earns its own type for a
/// different reason: `memdir` ranks these four three separate ways (relevance
/// weight, tie-break order, and what survives a byte budget), and each ranking
/// is a `match`. Widening to [`Scope`] would hand all three six arms that can
/// never be reached.
///
/// `Team` appears here and nowhere else in the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MemoryEntryTier {
    /// Session-scoped entry.
    Session,
    /// Project-scoped entry.
    Project,
    /// Team-scoped entry (subject to the team-boost gate).
    Team,
    /// User-scoped entry.
    User,
}

impl From<MemoryEntryTier> for Scope {
    fn from(value: MemoryEntryTier) -> Self {
        match value {
            MemoryEntryTier::Session => Self::Session,
            MemoryEntryTier::Project => Self::Project,
            MemoryEntryTier::Team => Self::Team,
            MemoryEntryTier::User => Self::User,
        }
    }
}

impl TryFrom<Scope> for MemoryEntryTier {
    type Error = Scope;

    fn try_from(value: Scope) -> Result<Self, Self::Error> {
        match value {
            Scope::Session => Ok(Self::Session),
            Scope::Project => Ok(Self::Project),
            Scope::Team => Ok(Self::Team),
            Scope::User => Ok(Self::User),
            other => Err(other),
        }
    }
}

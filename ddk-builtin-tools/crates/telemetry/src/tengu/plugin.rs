// Reduced from LingXi `harness-runtime/crates/telemetry/src/tengu/plugin.rs`: only what the tools here use.
//! `tengu_plugin_*` event schemas (2.1.251 byte-alignment §20c).
//!
//! # ⚠️ SUBSTRATE ONLY — none of these 24 events is emitted anywhere yet
//!
//! This module defines names and payload shapes. **It has no production
//! emit site.** A repo-wide
//! `grep -rn --include='*.rs' -e 'tengu::plugin' -e 'tengu_plugin'` matches
//! only this file, `tengu/mod.rs`, and two test files: no crate outside
//! `telemetry` references the module at all. `ALL_EVENT_NAMES` has no
//! runtime consumer (only tests read it), so nothing misbehaves — but the
//! registry advertises 24 plugin events that cannot appear in any telemetry
//! stream, and §20c is therefore **OPEN, not closed**. Do not read the
//! registered names, the count-lock test, or the parity fixture as evidence
//! that plugin telemetry ships.
//!
//! The nearest miss is `tengu_plugin_uninstalled_cli`: the oracle's `LIn`
//! (@166666396) emits it on the line immediately before `QWn(se.orphans,P)`,
//! and `QWn` IS ported (as `uninstall_orphan_suffix`,
//! `apps/cli/src/commands/plugin_install.rs`) — the emit two statements
//! earlier was walked past. Wiring the emit sites is deliberately deferred
//! to a task that owns those call sites rather than guessed at from here.
//!
//! `tengu_plugin_enabled_for_session` is the flagship event (fired once per
//! loaded plugin, every session) and is fully traced against the oracle
//! below. Its four siblings that are ALSO fully traced
//! ([`NameCollisionPayload`], [`FolderShadowedPayload`], [`RenamedPayload`],
//! [`LoadFailedPayload`]) get their own payload structs; the remaining CLI
//! lifecycle events are registered by name only — minting a payload shape
//! from a guess rather than the actual call site risks locking in a wrong
//! wire shape (the §20b lesson from `tengu::mcp`'s `ToolsListedPayload`).
//!
//! ## The shared `_PROTO_*` / redacted identity fields
//!
//! Every identity-bearing event below spreads the oracle's `q1(name,
//! marketplace, …)` helper, which in turn spreads `y5t(name, marketplace,
//! …)`. Traced verbatim from the 2.1.251 binary:
//!
//! ```text
//! function y5t(e,t,r=null){
//!   let o=B1(e,t,r), u=h5t(o)||Wmt(e,t);
//!   return {
//!     plugin_id_hash: nk(e,t),
//!     plugin_scope: c(o),
//!     plugin_name_redacted: u ? e : Jw,
//!     marketplace_name_redacted: u && t ? t : Jw,
//!     is_official_plugin: j1(o),
//!   };
//! }
//! function q1(e,t,r=null){
//!   let o = yme(e,t) ?? t;
//!   return {
//!     _PROTO_plugin_name: e,
//!     ...(o && { _PROTO_marketplace_name: o }),
//!     ...y5t(e,t,r),
//!   };
//! }
//! ```
//!
//! So every one of these events carries BOTH the redacted/hashed fields the
//! byte-alignment doc named (`plugin_id_hash`, `plugin_name_redacted`,
//! `marketplace_name_redacted`) AND two raw, un-redacted `_PROTO_*` fields
//! (`_PROTO_plugin_name`, `_PROTO_marketplace_name`) the doc's §20c summary
//! did not call out — this is the crate's `PiiTagged` case exactly (routed to
//! privileged `BigQuery` proto columns, stripped by
//! [`crate::pii::strip_proto_fields`] for any sink that isn't proto-aware).
//! There is no shared Rust struct for this identity block: `#[serde(flatten)]`
//! and `#[serde(deny_unknown_fields)]` cannot be combined on the same
//! container (a hard serde restriction), and this module's convention
//! mandates `deny_unknown_fields` on every payload struct, so the six fields
//! are duplicated verbatim into each event that spreads them — matching the
//! oracle's actual (flattened) wire shape rather than nesting them under a
//! synthetic key.
//!
//! ## `enabled_via` — the byte-alignment doc's value set does not hold
//!
//! §20c lists `enabled_via (org-policy / auto_install / admin-install /
//! seed-mount)`. Traced to its producer (`zin`, called as `c(me)` at the
//! `tengu_plugin_enabled_for_session` call site):
//!
//! ```text
//! function zin(e,t,r){
//!   if(e.isBuiltin) return "default-enable";
//!   if(t?.has(e.name)) return "org-policy";
//!   if(e.installationPreference==="required"
//!      || e.installationPreference==="auto_install") return "admin-install";
//!   if(r.some(o=>e.path.startsWith(...))) return "seed-mount";
//!   return "user-install";
//! }
//! ```
//!
//! `auto_install` is an *input* (`installationPreference`) the function
//! *tests*, never an `enabled_via` *output* — the real five-member output set
//! is `default-enable` / `org-policy` / `admin-install` / `seed-mount` /
//! `user-install` (all consistently kebab-case, so [`EnabledVia`] uses a
//! single `rename_all = "kebab-case"` rather than per-variant renames).

/// `tengu_plugin_enabled_for_session` — emitted once per loaded, enabled
/// plugin at session start.
pub const ENABLED_FOR_SESSION: &str = "tengu_plugin_enabled_for_session";
/// `tengu_plugin_name_collision` — two or more plugin-declared components
/// (skills, commands, agents) resolved to the same name.
pub const NAME_COLLISION: &str = "tengu_plugin_name_collision";
/// `tengu_plugin_folder_shadowed` — a plugin's on-disk folder was shadowed by
/// a same-named entry from another source.
pub const FOLDER_SHADOWED: &str = "tengu_plugin_folder_shadowed";
/// `tengu_plugin_renamed` — a plugin's canonical name changed across a
/// resolve chain (rename-chain resolution outcome).
pub const RENAMED: &str = "tengu_plugin_renamed";
/// `tengu_plugin_load_failed` — a plugin or marketplace failed to load.
pub const LOAD_FAILED: &str = "tengu_plugin_load_failed";
/// `tengu_plugin_installed` — a plugin install completed (non-CLI path).
pub const INSTALLED: &str = "tengu_plugin_installed";
/// `tengu_plugin_installed_cli` — `claude plugin install` completed.
pub const INSTALLED_CLI: &str = "tengu_plugin_installed_cli";
/// `tengu_plugin_uninstalled_cli` — `claude plugin uninstall` completed.
pub const UNINSTALLED_CLI: &str = "tengu_plugin_uninstalled_cli";
/// `tengu_plugin_enabled_cli` — `claude plugin enable` completed.
pub const ENABLED_CLI: &str = "tengu_plugin_enabled_cli";
/// `tengu_plugin_disabled_cli` — `claude plugin disable` completed.
pub const DISABLED_CLI: &str = "tengu_plugin_disabled_cli";
/// `tengu_plugin_disabled_all_cli` — `claude plugin disable --all` (or
/// equivalent) completed.
pub const DISABLED_ALL_CLI: &str = "tengu_plugin_disabled_all_cli";
/// `tengu_plugin_updated_cli` — `claude plugin update` completed.
pub const UPDATED_CLI: &str = "tengu_plugin_updated_cli";
/// `tengu_plugin_command_failed` — a `claude plugin …` CLI subcommand
/// errored.
pub const COMMAND_FAILED: &str = "tengu_plugin_command_failed";
/// `tengu_plugin_remote_fetch` — a marketplace/plugin archive fetch over the
/// network (git or direct download).
pub const REMOTE_FETCH: &str = "tengu_plugin_remote_fetch";
/// `tengu_plugin_install_command` — the install CLI surface was invoked.
pub const INSTALL_COMMAND: &str = "tengu_plugin_install_command";
/// `tengu_plugin_uninstall_command` — the uninstall CLI surface was invoked.
pub const UNINSTALL_COMMAND: &str = "tengu_plugin_uninstall_command";
/// `tengu_plugin_enable_command` — the enable CLI surface was invoked.
pub const ENABLE_COMMAND: &str = "tengu_plugin_enable_command";
/// `tengu_plugin_disable_command` — the disable CLI surface was invoked.
pub const DISABLE_COMMAND: &str = "tengu_plugin_disable_command";
/// `tengu_plugin_update_command` — the update CLI surface was invoked.
pub const UPDATE_COMMAND: &str = "tengu_plugin_update_command";
/// `tengu_plugin_list_command` — the list CLI surface was invoked.
pub const LIST_COMMAND: &str = "tengu_plugin_list_command";
/// `tengu_plugin_details_command` — the details CLI surface was invoked.
pub const DETAILS_COMMAND: &str = "tengu_plugin_details_command";
/// `tengu_plugin_prune_command` — the prune CLI surface was invoked.
pub const PRUNE_COMMAND: &str = "tengu_plugin_prune_command";
/// `tengu_plugin_prune_cli` — prune removed one or more orphaned plugins.
pub const PRUNE_CLI: &str = "tengu_plugin_prune_cli";
/// `tengu_plugin_state_file_error` — the installed-plugin durable state file
/// could not be read, parsed, or normalized cleanly.
pub const STATE_FILE_ERROR: &str = "tengu_plugin_state_file_error";

/// Registry block — order is locked (append-only). Consumed by
/// [`crate::tengu::ALL_EVENT_NAMES`].
pub const NAMES: &[&str] = &[
    ENABLED_FOR_SESSION,
    NAME_COLLISION,
    FOLDER_SHADOWED,
    RENAMED,
    LOAD_FAILED,
    INSTALLED,
    INSTALLED_CLI,
    UNINSTALLED_CLI,
    ENABLED_CLI,
    DISABLED_CLI,
    DISABLED_ALL_CLI,
    UPDATED_CLI,
    COMMAND_FAILED,
    REMOTE_FETCH,
    INSTALL_COMMAND,
    UNINSTALL_COMMAND,
    ENABLE_COMMAND,
    DISABLE_COMMAND,
    UPDATE_COMMAND,
    LIST_COMMAND,
    DETAILS_COMMAND,
    PRUNE_COMMAND,
    PRUNE_CLI,
    STATE_FILE_ERROR,
];

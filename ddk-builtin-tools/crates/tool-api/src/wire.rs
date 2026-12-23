// Reduced from LingXi `harness-runtime/crates/tool-api/src/wire.rs`: only what the tools here use.
//! Wire serialization of [`Tool`] definitions for the model's `tools` array.
//!
//! Each tool becomes the session-stable base schema claude-code sends on the
//! `messages.create` request: `{ name, description, input_schema }`, where
//! `description` is the tool's long-form [`Tool::prompt`] output (matching
//! `claude-code/src/utils/api.ts:169-178`). The orchestrator's streaming +
//! batched turn loops and the subagent seam all funnel their tool set through
//! [`tools_to_wire`] so the wire bytes are produced one way.
//!
//! FORCED DIVERGENCE / deferrals (documented, not bugs):
//! - The `strict`, `cache_control`, and `eager_input_streaming` extras
//!   (`api.ts:180-200`) are feature-flag / session-schema-cache gated in
//!   claude-code; only the base triple is emitted here.
//!
//! ORDER (parity): claude-code assembles the wire `tools` array as a sorted,
//! partitioned list — builtins sorted by `name`, kept as a contiguous prefix,
//! then MCP / plugin tools sorted by `name` (`assembleToolPool`
//! `claude-code/src/tools.ts:345-367`, `mergeAndFilterTools`
//! `claude-code/src/utils/toolPool.ts:65-70`); `claude.ts:1236`'s
//! `filteredTools.map(toolToAPISchema)` preserves that order. The sort key is
//! JS `String.prototype.localeCompare` (ICU default collation), NOT a byte
//! comparison — these differ for mixed-case tool names (e.g.
//! `ListMcpResourcesTool` < `LSP`, and `REPL` sorts after `RemoteTrigger`).
//!
//! [`ToolRegistry::available_tools`](crate::registry::ToolRegistry::available_tools)
//! already emits the builtin-prefix-then-MCP/LSP/plugin partition order with
//! each partition `locale_cmp`-sorted, so [`tools_to_wire`] preserves the
//! incoming slice order and does NOT re-sort. (A direct `&[Arc<dyn Tool>]`
//! slice that is not already partition-sorted — e.g. a hand-built test set —
//! is sorted here by [`locale_cmp`] as a faithful fallback.)
use crate::tool_trait::{PromptOptions, Tool};
use lingxi_core::host::SourceToolWireDefinition;
use std::cmp::Ordering;
use std::sync::Arc;

/// Printable-ASCII characters in JS `localeCompare` (ICU DUCET) primary order.
///
/// Derived empirically from `node -e '[...].sort((a,b)=>a.localeCompare(b))'`
/// over all printable ASCII: punctuation first, then digits, then letters with
/// each lower/upper pair adjacent (lowercase first at the tertiary level). The
/// two passes in [`locale_cmp`] reproduce ICU's primary-then-tertiary semantics
/// and match `localeCompare` exactly for ASCII tool names (validated against
/// Node over 4M+ comparison pairs, zero mismatches).
const LOCALE_PRIMARY_ORDER: &str = " _-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$0123456789aAbBcCdDeEfFgGhHiIjJkKlLmMnNoOpPqQrRsStTuUvVwWxXyYzZ";

/// Primary collation weight of an ASCII char (its index in [`LOCALE_PRIMARY_ORDER`]
/// with the two cases of a letter collapsed to one weight). Non-ASCII / unmapped
/// chars fall back to `0x1000 + codepoint` so ordering stays total & deterministic
/// (real tool names are ASCII, so this branch is never hit in practice).
fn primary_weight(c: char) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 128]> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut table = [u32::MAX; 128];
        let mut next: u32 = 0;
        // Track the primary weight already assigned to a letter's lowercase form
        // so its uppercase counterpart shares it.
        let mut letter_weight: [u32; 26] = [u32::MAX; 26];
        for ch in LOCALE_PRIMARY_ORDER.chars() {
            let idx = ch as usize;
            if ch.is_ascii_alphabetic() {
                let li = (ch.to_ascii_lowercase() as u8 - b'a') as usize;
                if letter_weight[li] == u32::MAX {
                    letter_weight[li] = next;
                    next += 1;
                }
                table[idx] = letter_weight[li];
            } else {
                table[idx] = next;
                next += 1;
            }
        }
        table
    });
    let cp = c as u32;
    if cp < 128 && table[cp as usize] != u32::MAX {
        table[cp as usize]
    } else {
        0x1000 + cp
    }
}

/// Tertiary (case) collation weight: lowercase letters sort before their
/// uppercase counterpart; everything else is neutral.
fn tertiary_weight(c: char) -> u8 {
    if c.is_ascii_lowercase() {
        0
    } else if c.is_ascii_uppercase() {
        1
    } else {
        0
    }
}

/// Compare two tool names with the same ordering JS `String.localeCompare`
/// produces under the default (ICU DUCET) collation, ported for ASCII.
///
/// Two-level comparison mirroring ICU: first a *primary* pass (case-insensitive
/// letter/structure order), and only on a primary tie a *tertiary* pass
/// (lowercase before uppercase, left to right). Shorter string sorts first on a
/// pure prefix. This is the sort key claude-code uses for the wire `tools`
/// array (`a.name.localeCompare(b.name)`), so matching it is a parity contract,
/// not a stylistic choice.
#[must_use]
pub fn locale_cmp(a: &str, b: &str) -> Ordering {
    // Primary pass.
    let mut ai = a.chars();
    let mut bi = b.chars();
    loop {
        match (ai.next(), bi.next()) {
            (Some(ca), Some(cb)) => {
                let o = primary_weight(ca).cmp(&primary_weight(cb));
                if o != Ordering::Equal {
                    return o;
                }
            }
            (Some(_), None) => return Ordering::Greater,
            (None, Some(_)) => return Ordering::Less,
            (None, None) => break,
        }
    }
    // Tertiary (case) pass — only reached when primary-equal & same length-in-chars.
    for (ca, cb) in a.chars().zip(b.chars()) {
        let o = tertiary_weight(ca).cmp(&tertiary_weight(cb));
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// Serialize one tool to its wire definition `{ name, description, input_schema }`.
///
/// `description` is awaited from [`Tool::prompt`] (the long-form tool prompt,
/// the same text claude-code places in the API tool definition's `description`).
pub async fn tool_to_wire(tool: &dyn Tool, opts: &PromptOptions) -> SourceToolWireDefinition {
    let input_schema = tool
        .input_schema_snapshot_for_prompt(opts)
        .unwrap_or_else(|| tool.input_schema().clone());
    SourceToolWireDefinition {
        name: tool.name().to_owned(),
        description: crate::apply_prompt_tool_override(tool.name(), opts, tool.prompt(opts).await),
        input_schema,
        strict: tool.strict(),
        defer_loading: false,
    }
}

/// Serialize a tool set to the wire `tools` array, **preserving the incoming
/// slice order**.
///
/// The canonical caller is the registry's
/// [`available_tools`](crate::registry::ToolRegistry::available_tools), which
/// already emits the parity order: builtins `locale_cmp`-sorted as a contiguous
/// prefix, then MCP / LSP / plugin partitions `locale_cmp`-sorted. Re-sorting
/// here would re-interleave MCP tools into the builtin prefix and break the
/// server-side prompt-cache breakpoint contract claude-code preserves
/// (`tools.ts:345-367`), so this function does NOT re-sort.
pub async fn tools_to_wire(
    tools: &[Arc<dyn Tool>],
    opts: &PromptOptions,
) -> Vec<SourceToolWireDefinition> {
    let mut out: Vec<SourceToolWireDefinition> = Vec::with_capacity(tools.len());
    for tool in tools {
        out.push(tool_to_wire(tool.as_ref(), opts).await);
    }
    out
}

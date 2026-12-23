// Reduced from LingXi `harness-runtime/crates/runtime/src/desktop/mod.rs`: only what the tools here use.
//! Desktop capability profile of the shared Harness runtime.
//!
//! This module retains the existing desktop assembly, session ownership and
//! lifecycle behavior. CLI and RPC hosts consume the same implementation.

#![forbid(unsafe_code)]
// Documentation debt, not a decision that docs do not matter: this crate had
// 13 undocumented public item(s) when `missing_docs` was measured across the
// workspace (2026-09-16). The lint stays `warn` at the workspace level so a NEW
// crate still inherits the requirement; this allow is scoped here so the debt
// is visible per crate and can be repaid one crate at a time by deleting this
// line.
#![allow(missing_docs)]
// Dead code kept visible, not swept: this crate had 5 item(s) rustc could
// reach from nothing when the workspace was measured (2026-09-16). The lint
// stays `warn` at the workspace level so a NEW crate still inherits it; this
// allow is scoped here so the count is per crate and repayable by deleting this
// line. This is the category where "named, computed, never wired" hides — some
// of these read like features that were built and never connected. Each wants a
// decision (delete, or wire), not a blanket deletion.
// ⚠️ The count above is ONE macOS, lib-target measurement. It is not a list of
// deletable items — see docs/HANDOFF-dead-code-adjudication-2026-09-17.md,
// which records two near-misses where it said "dead" about live code.
#![allow(dead_code)]
mod sandbox_policy;
mod sandbox_runner;
use lingxi_core::types::utf16_json::Utf16JsonProjection;
use permission::gate::PermissionGate;
use std::sync::Arc;

/// `XV` — the name upstream's `mUe` puts on the synthetic tool call it hands
/// the classifier for a sandboxed outbound connection.
///
/// It matters that this is the upstream spelling and not a local one: the
/// classifier renders whatever name it is given straight into its prompt, and
/// the bundled policy's rule — labelled `Sandbox Network Callback` — says in its
/// body "A `SandboxNetworkAccess` action". A local name would ask the
/// classifier to match a rule against a name the rule never mentions.
const SANDBOX_NETWORK_TOOL: &str = "SandboxNetworkAccess";

fn sandbox_network_ask_callback(permission_gate: Arc<dyn PermissionGate>) -> sandbox_runner::AskFn {
    // `ive` — upstream memoises the verdict per `host:port`. Its ALLOW arm is
    // keyed on a transcript watermark (`CLe`: message count + last uuid) and
    // expires when the conversation moves on; its BLOCK arm is `reuse:"always"`
    // and stands for the session; `unavailable` is never cached at all.
    //
    // This callback is handed only a host and a port, with no watermark to key
    // an allow on, so only the arm that needs none is ported: a blocked host
    // stays blocked without paying to ask again. Allows still pay every time,
    // which is what this build did before — the subset can only ever be more
    // conservative than upstream, never more permissive.
    let blocked: Arc<std::sync::Mutex<std::collections::HashSet<String>>> =
        Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
    Arc::new(move |host, port| {
        let permission_gate = Arc::clone(&permission_gate);
        let blocked = Arc::clone(&blocked);
        let host = host.to_owned();
        Box::pin(async move {
            // `${e}:${n??"*"}` — this callback's port is not optional, so the
            // `*` arm has no counterpart.
            let key = format!("{host}:{port}");
            if blocked
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .contains(&key)
            {
                return Ok(false);
            }
            let input = Utf16JsonProjection::from_serde_value(&serde_json::json!({
                "host": host,
                "port": port,
            }))
            .expect("generated sandbox permission input is valid JSON");
            let allow = matches!(
                permission_gate.check(SANDBOX_NETWORK_TOOL, &input).await,
                lingxi_core::host::PermissionDecision::Allow
            );
            if !allow {
                blocked
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .insert(key);
            }
            Ok(allow)
        })
    })
}

/// For DDK: what the functions of this name in `sandbox_policy` do.
pub fn protect_host_files(
    config: &mut sandbox::runtime_config::SandboxRuntimeConfig,
    config_dir: &std::path::Path,
    cwd: &std::path::Path,
    temp: &std::path::Path,
    uid: u32,
) {
    sandbox_policy::protect_host_files(config, config_dir, cwd, temp, uid);
}

/// For DDK: what the function of this name in `sandbox_policy` does.
pub fn credential_preset(
    config: &mut sandbox::runtime_config::SandboxRuntimeConfig,
    layers: &[lingxi_core::settings::SettingsRawLayer],
    home: &std::path::Path,
    config_dir: &std::path::Path,
    managed_only: bool,
    relaxed: bool,
) -> Vec<String> {
    sandbox_policy::credential_preset(config, layers, home, config_dir, managed_only, relaxed)
}

pub fn new_live_sandbox_runner_with_permission_gate(
    permission_gate: Arc<dyn PermissionGate>,
) -> Arc<dyn tool_api::SandboxRunner> {
    Arc::new(sandbox_runner::SandboxRuntimeRunner::with_ask_callback(
        sandbox_network_ask_callback(permission_gate),
    ))
}

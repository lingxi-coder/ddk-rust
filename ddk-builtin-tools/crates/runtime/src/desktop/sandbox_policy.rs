//! Host-owned sandbox paths. The prompt and command runner read the same policy.
use lingxi_core::settings::{tracer::Source, SettingsRawLayer};
use sandbox::SandboxRuntimeConfig;
use std::path::{Path, PathBuf};

fn path(path: PathBuf) -> String {
    path.to_string_lossy().into_owned()
}

/// A relaxed prompt lists the working directories only. The strict prompt
/// also lists the backend's default writable locations. Neither projection
/// changes the rooted filesystem policy used by the command.
pub(super) fn prompt_write_paths(paths: &[String], cwd: &Path, relaxed: bool) -> Vec<String> {
    let mut writes = if relaxed {
        Vec::new()
    } else {
        sandbox_runtime::get_default_write_paths()
    };
    writes.extend(paths.iter().enumerate().map(|(index, value)| {
        if index == 0 && Path::new(value) == cwd {
            ".".to_owned()
        } else {
            value.clone()
        }
    }));
    writes
}

/// These are application-owned locations, independent of the optional credential preset.
pub(super) fn protect_host_files(
    config: &mut SandboxRuntimeConfig,
    config_dir: &Path,
    cwd: &Path,
    temp: &Path,
    uid: u32,
) {
    let fs = &mut config.filesystem;
    let daemon = format!("cc-daemon-{uid}");
    let mut reads = vec![
        path(config_dir.join("seed-admin")),
        path(config_dir.join("daemon")),
        path(config_dir.join("file-history")),
        path(
            std::fs::canonicalize("/tmp")
                .unwrap_or_else(|_| PathBuf::from("/tmp"))
                .join(&daemon),
        ),
        path(config_dir.join("bridge-spawn")),
        path(config_dir.join("remote/run")),
        path(temp.join("bash-edit-diff")),
    ];
    if cfg!(target_os = "macos") {
        reads.push("/dev/tty[p-w]*".into());
    }
    reads.push(path(config_dir.join("ide")));
    fs.deny_read.splice(..0, reads);
    let dot = cwd.join(branding::DOT_DIR);
    let mut writes = vec![
        path(dot.join("hooks")),
        path(config_dir.join("local")),
        path(dot.join(".cc-writes")),
        path(config_dir.join(".cc-writes")),
    ];
    for name in [
        "jobs",
        "seed-admin",
        "daemon",
        "file-history",
        "bridge-spawn",
        "child-logs",
        "debug",
        "telemetry",
        "shell-snapshots",
        "session-env",
        "plugins",
        "hooks",
        "skills",
        "workflows",
        "commands",
        "agents",
        "routines",
        "rules",
        "output-styles",
        "scheduled_tasks.json",
        "launch.json",
        branding::MEMORY_FILE,
        "CLAUDE.md",
        "projects",
        "daemon.json",
        "policy-limits.json",
        "policy-limits.json.signature.json",
        "policy-limits.json.signature-iat.json",
        "policy-limits.json.stamp.json",
        "backups",
        "loop.md",
        "cowork_plugins",
        "sessions",
        "dev-mods",
        "remote/run",
        "ide",
    ] {
        writes.push(path(config_dir.join(name)));
        match name {
            "file-history" => writes.push(path(Path::new("/tmp").join(&daemon))),
            "telemetry" => writes.push(path(temp.join("bash-edit-diff"))),
            _ => {}
        }
    }
    writes.push(path(temp.join("plugin-tool-staging")));
    fs.deny_write.extend(writes);
}

fn trusted_sources(
    layers: &[SettingsRawLayer],
    managed_only: bool,
) -> impl Iterator<Item = &SettingsRawLayer> {
    layers.iter().rev().filter(move |l| {
        l.source == Source::Managed
            || (!managed_only && matches!(l.source, Source::Cli | Source::User))
    })
}

/// Apply the standard file preset only to sandboxed launches. Never read or
/// enumerate a store. An explicit file deny survives a preset opt-out.
pub(super) fn credential_preset(
    config: &mut SandboxRuntimeConfig,
    layers: &[SettingsRawLayer],
    home: &Path,
    config_dir: &Path,
    managed_only: bool,
    relaxed: bool,
) -> Vec<String> {
    let preset = trusted_sources(layers, managed_only)
        .find_map(|l| l.projection.string_at("/sandbox/credentials/preset"));
    if relaxed || preset == Some("none") {
        return Vec::new();
    }
    let fs = &mut config.filesystem;
    let mut trusted = std::collections::HashSet::new();
    for layer in trusted_sources(layers, managed_only) {
        let key = "/sandbox/filesystem/allowRead";
        let count = layer
            .projection
            .at_pointer(key)
            .and_then(|v| v.array_len())
            .unwrap_or(0);
        for index in 0..count {
            if let Some(entry) = layer.projection.string_at(&format!("{key}/{index}")) {
                let name = entry
                    .strip_prefix("~/")
                    .map_or_else(|| PathBuf::from(entry), |suffix| home.join(suffix));
                if name.is_absolute() {
                    trusted.insert(path(name));
                }
            }
        }
    }
    let mut labels = Vec::new();
    let mut entries = [
        (".ssh", "SSH"),
        (".aws", "AWS"),
        (".config/gcloud", "Google Cloud"),
        (".azure", "Azure"),
        (".okta", "Okta"),
        (".vault-token", "Vault"),
        (".terraform.d/credentials.tfrc.json", "Terraform"),
        (".terraformrc", "Terraform"),
        (".gnupg", "GnuPG"),
    ]
    .map(|(file, label)| (path(home.join(file)), label.to_owned()))
    .to_vec();
    for name in [
        ".credentials.json",
        ".credentials.json.sealed",
        ".device-keys.json",
    ] {
        entries.push((
            path(config_dir.join(name)),
            format!("{} Code sign-in tokens", branding::PRODUCT_NAME),
        ));
    }

    // A project/local exception must not undo a trusted file restriction.
    fs.allow_read.retain(|entry| {
        trusted.contains(entry)
            || (!entry.contains(['*', '?', '['])
                && !entries.iter().any(|(store, _)| {
                    Path::new(entry).starts_with(store) || Path::new(store).starts_with(entry)
                }))
    });
    for (store, label) in entries {
        if trusted.contains(&store) && fs.allow_read.contains(&store) {
            continue;
        }
        if label == "SSH"
            && !managed_only
            && !fs
                .deny_read
                .iter()
                .any(|p| Path::new(&store).starts_with(p))
        {
            for name in ["known_hosts", "allowed_signers"] {
                let public = path(Path::new(&store).join(name));
                if !fs.deny_read.contains(&public) && !fs.allow_read.contains(&public) {
                    fs.allow_read.push(public);
                }
            }
        }
        if !fs.deny_read.contains(&store) {
            fs.deny_read.push(store);
        }
        if !labels.contains(&label) {
            labels.push(label);
        }
    }
    labels
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_relaxed_prompt_lists_session_paths_without_backend_defaults() {
        let cwd = Path::new("/project");
        let paths = vec!["/project".to_owned(), "/extra".to_owned()];
        assert_eq!(prompt_write_paths(&paths, cwd, true), [".", "/extra"]);
        let strict = prompt_write_paths(&paths, cwd, false);
        assert_eq!(strict[0], "/dev/stdout");
        assert_eq!(&strict[strict.len() - 2..], [".", "/extra"]);
        assert_eq!(paths[0], "/project");
    }

    fn layer(source: Source, json: &str) -> SettingsRawLayer {
        SettingsRawLayer {
            source,
            path: None,
            projection: lingxi_core::types::utf16_json::Utf16JsonProjection::parse(json).unwrap(),
        }
    }
    fn apply(
        config: &mut SandboxRuntimeConfig,
        layers: &[SettingsRawLayer],
        managed_only: bool,
    ) -> Vec<String> {
        credential_preset(
            config,
            layers,
            Path::new("/home/test"),
            Path::new("/config"),
            managed_only,
            false,
        )
    }

    #[test]
    fn sandbox_standard_preset_uses_only_trusted_exceptions_and_respects_explicit_denies() {
        let mut cfg = SandboxRuntimeConfig::default();
        cfg.filesystem.allow_read = vec!["/home/test/.aws".into(), "/home/test/.azure".into()];
        cfg.filesystem
            .deny_read
            .push("/home/test/.ssh/known_hosts".into());
        let layers = [
            layer(
                Source::User,
                r#"{"sandbox":{"filesystem":{"allowRead":["~/.aws"]}}}"#,
            ),
            layer(
                Source::Project,
                r#"{"sandbox":{"credentials":{"preset":"none"},"filesystem":{"allowRead":["~/.azure"]}}}"#,
            ),
        ];
        let labels = apply(&mut cfg, &layers, false);
        assert!(!labels.iter().any(|s| s == "AWS"));
        assert!(labels.iter().any(|s| s == "Azure"));
        assert_eq!(labels.iter().filter(|s| *s == "Terraform").count(), 1);
        assert_eq!(
            cfg.filesystem.allow_read,
            ["/home/test/.aws", "/home/test/.ssh/allowed_signers"]
        );
        assert!(cfg
            .filesystem
            .deny_read
            .contains(&"/config/.credentials.json".into()));
    }

    #[test]
    fn sandbox_preset_none_preserves_explicit_denies_and_cannot_override_managed_policy() {
        let mut cfg = SandboxRuntimeConfig::default();
        cfg.filesystem.deny_read.push("/private".into());
        let layers = [layer(
            Source::Cli,
            r#"{"sandbox":{"credentials":{"preset":"none"}}}"#,
        )];
        assert!(apply(&mut cfg, &layers, false).is_empty());
        assert_eq!(cfg.filesystem.deny_read, ["/private"]);
        assert!(!apply(&mut cfg, &layers, true).is_empty());
        assert!(cfg.filesystem.allow_read.is_empty());
        assert!(cfg.filesystem.deny_read.contains(&"/home/test/.aws".into()));
    }
}

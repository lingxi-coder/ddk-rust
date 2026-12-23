//! The sandbox for shell commands, set up from the settings LingXi has for it.

use std::path::Path;

use ddk_core::Result;
use lingxi_core::settings::SettingsRawLayer;
use lingxi_core::settings::tracer::Source;
use lingxi_core::types::utf16_json::Utf16JsonProjection;
use permission::PermissionBehavior;
use platform_posix::sandbox::{PosixSandbox, host_platform};
use sandbox::dependency_check::check_dependencies;
use sandbox::policy_convert::{SandboxConvertContext, convert_settings_to_runtime_config};
use sandbox::runtime_config::{
    Platform, SandboxRuntimeConfig, SandboxSettingsJson, SettingsJson, SettingsPermissions,
};
use serde_json::{Value, json};

use crate::builder::invalid;
use crate::places::Places;

/// Settings that LingXi reads apart from the others.
const READ_APART: [&str; 2] = ["network.allowMachLookup", "credentials.preset"];

/// Where one of them is in `Sandboxing::given`.
const SERVICES: &str = "/sandbox/network/allowMachLookup";

pub(crate) struct Sandboxing {
    settings: SettingsJson,
    /// The settings as they were given, for what is read apart.
    given: SettingsRawLayer,
    pub(crate) platform: Platform,
    /// Whether this computer can confine a command.
    pub(crate) available: bool,
}

impl Sandboxing {
    pub(crate) fn new(
        settings: Option<&Value>,
        rules: &[(PermissionBehavior, String)],
    ) -> Result<Self> {
        let given = settings.cloned().unwrap_or_else(|| json!({}));
        let wrong = |why: String| invalid(format!("the sandbox settings are wrong: {why}"));
        let sandbox: SandboxSettingsJson =
            serde_json::from_value(given.clone()).map_err(|error| wrong(error.to_string()))?;
        let understood = serde_json::to_value(&sandbox).unwrap_or_default();
        if let Some(name) = unknown(&given, &understood, "") {
            return Err(wrong(format!("there is no setting '{name}'")));
        }
        let host = host_platform();
        let listed = host.is_some_and(|host| {
            sandbox.enabled_platforms.as_ref().is_none_or(|listed| listed.contains(&host))
        });
        let enabled = sandbox.enabled.unwrap_or_default();
        if let Some(why) = PosixSandbox::unavailable_reason_for(enabled, listed) {
            if sandbox.fail_if_unavailable.unwrap_or_default() {
                return Err(invalid(format!("the sandbox cannot be used: {why}")));
            }
            tracing::warn!(%why, "the sandbox cannot be used; commands run without it");
        }
        let with = |wanted: PermissionBehavior| {
            let rules = rules.iter().filter(|(behavior, _)| *behavior == wanted);
            rules.map(|(_, rule)| rule.clone()).collect()
        };
        let projection = Utf16JsonProjection::from_serde_value(&json!({"sandbox": given}))
            .map_err(|error| wrong(error.to_string()))?;
        Ok(Self {
            settings: SettingsJson {
                permissions: Some(SettingsPermissions {
                    allow: with(PermissionBehavior::Allow),
                    deny: with(PermissionBehavior::Deny),
                    additional_directories: Vec::new(),
                }),
                sandbox: Some(sandbox),
                settings_dir: None,
            },
            given: SettingsRawLayer { source: Source::Cli, path: None, projection },
            platform: host.unwrap_or(if cfg!(target_os = "macos") {
                Platform::Mac
            } else {
                Platform::Linux
            }),
            available: listed && check_dependencies(host, listed).errors.is_empty(),
        })
    }

    /// The rules for the commands of a session whose background commands write to `outputs`.
    pub(crate) fn config(&self, places: &Places, outputs: &Path) -> SandboxRuntimeConfig {
        let text = |path: &Path| path.to_string_lossy().into_owned();
        let own = places.root.join(branding::DOT_DIR);
        let sandbox = self.settings.sandbox.as_ref();
        let strict = sandbox.and_then(|sandbox| sandbox.network.as_ref());
        let context = SandboxConvertContext {
            // The shell compares it with the end of the path.
            lingxi_temp_dir: Some(format!("{}/", places.temp.display())),
            task_output_dir: Some(text(outputs)),
            settings_file_paths: vec![
                text(&places.config_home.join("settings.json")),
                text(&own.join("settings.json")),
                text(&own.join("settings.local.json")),
            ],
            skills_dirs: vec![text(&own.join("skills"))],
            additional_md_dirs: places.dirs.iter().map(|dir| text(dir)).collect(),
            // LingXi takes these from the person's own settings only, which these are.
            allow_apple_events_override: sandbox.and_then(|sandbox| sandbox.allow_apple_events),
            strict_allowlist_override: strict.map(|network| network.strict_allowlist),
            ripgrep_override: sandbox.and_then(|sandbox| sandbox.ripgrep.clone()),
            ..Default::default()
        };
        let mut settings = self.settings.clone();
        settings.settings_dir = Some(places.root.clone());
        let mut config = convert_settings_to_runtime_config(&settings, &context);
        let services = self.given.projection.at_pointer(SERVICES);
        if let Some(count) = services.and_then(|services| services.array_len()) {
            let name = |at| self.given.projection.string_at(&format!("{SERVICES}/{at}"));
            config.network.allow_mach_lookup =
                (0..count).filter_map(name).map(str::to_owned).collect();
        }
        let (home, temp) = (&places.config_home, &places.temp);
        runtime::desktop::protect_host_files(&mut config, home, &places.root, temp, places.uid);
        if let Some(person) = &places.home {
            let layers = std::slice::from_ref(&self.given);
            runtime::desktop::credential_preset(&mut config, layers, person, home, false, false);
        }
        config
    }
}

/// The first setting in `given` that is not in `understood`. LingXi skips those, and then a
/// misspelled setting leaves commands unconfined.
fn unknown(given: &Value, understood: &Value, path: &str) -> Option<String> {
    let given = given.as_object()?;
    given.iter().find_map(|(name, value)| {
        let path = if path.is_empty() { name.clone() } else { format!("{path}.{name}") };
        if READ_APART.contains(&path.as_str()) {
            return None;
        }
        match understood.get(name) {
            None => Some(path),
            Some(understood) => unknown(value, understood, &path),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrong(settings: Value) -> String {
        Sandboxing::new(Some(&settings), &[]).err().expect("the settings are wrong").message
    }

    #[test]
    fn a_misspelled_setting_is_an_error() {
        assert!(wrong(json!({"enabld": true})).contains("there is no setting 'enabld'"));
        let nested = wrong(json!({"network": {"allowedDomain": ["docs.rs"]}}));
        assert!(nested.contains("there is no setting 'network.allowedDomain'"), "{nested}");
        assert!(wrong(json!({"enabled": "yes"})).contains("invalid type"));
    }

    #[test]
    fn settings_reach_the_sandbox() {
        let settings = json!({
            "enabled": true,
            "network": {"allowedDomains": ["crates.io"], "allowMachLookup": ["com.example.a"]},
            "credentials": {"preset": "none"},
        });
        let rules = [
            (PermissionBehavior::Allow, "WebFetch(domain:docs.rs)".to_owned()),
            (PermissionBehavior::Deny, "Read(./secrets/**)".to_owned()),
        ];
        let sandbox = Sandboxing::new(Some(&settings), &rules).unwrap();
        let places = Places::new("/work".into(), vec!["/more".into()]).unwrap();
        let config = sandbox.config(&places, Path::new("/outputs"));
        assert!(config.enabled);
        let domains = &config.network.allowed_domains;
        assert!(domains.contains(&"crates.io".into()) && domains.contains(&"docs.rs".into()));
        assert_eq!(config.network.allow_mach_lookup, ["com.example.a"]);
        let files = &config.filesystem;
        assert!(files.deny_read.iter().any(|path| path.contains("secrets")), "{files:?}");
        assert!(files.allow_write.contains(&"/more".into()), "{files:?}");
        assert!(files.allow_write.contains(&format!("{}/", places.temp.display())), "{files:?}");
        assert!(files.deny_write.contains(&"/outputs".into()), "{files:?}");
        // `"preset": "none"` leaves the keys of the person readable.
        assert!(!files.deny_read.iter().any(|path| path.ends_with("/.ssh")), "{files:?}");
    }
}

//! What an agent has to know about the computer it works on, in the words of LingXi's prompt.

use orchestrator::prompt::env_block::format_host_environment_with_additional_dirs;
use orchestrator::prompt::{SystemPromptContext, env_meta};

use crate::places::Places;

/// The folder of the tools, the added ones, the shell and the system.
pub(crate) fn describe(places: &Places) -> String {
    let is_repository = places.root.ancestors().any(|dir| dir.join(".git").exists());
    let context = SystemPromptContext {
        cwd: places.root.clone(),
        platform: if cfg!(target_os = "macos") { "darwin" } else { std::env::consts::OS }.into(),
        shell: env_meta::detect_shell(),
        os_version: env_meta::os_version_string(),
        git_status: is_repository.then(Default::default),
        in_worktree: false,
    };
    let dirs: Vec<_> = places.dirs.iter().map(|dir| dir.display().to_string()).collect();
    format_host_environment_with_additional_dirs(&context, &dirs)
}

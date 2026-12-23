//! The folders the tools keep things in.

use std::fs::DirBuilder;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use ddk_core::Result;
use lingxi_core::host::task_output::session_output_dir;

use crate::builder::invalid;

pub(crate) struct Places {
    /// The folder of the tools, where a shell starts.
    pub(crate) root: PathBuf,
    /// Folders whose files count like those inside.
    pub(crate) dirs: Vec<PathBuf>,
    pub(crate) home: Option<PathBuf>,
    /// Where large results and task lists are kept: `~/.ddk`, or what `DDK_CONFIG_DIR` says.
    pub(crate) config_home: PathBuf,
    /// Where shells put temporary files and the output of background commands. The tools'
    /// descriptions name the same folder, so it is LingXi's.
    pub(crate) temp: PathBuf,
    pub(crate) uid: u32,
}

impl Places {
    pub(crate) fn new(root: PathBuf, dirs: Vec<PathBuf>) -> Result<Self> {
        let home = dirs::home_dir();
        let chosen = std::env::var_os(branding::CONFIG_DIR_ENV);
        if home.is_none() && chosen.is_none() {
            let name = branding::CONFIG_DIR_ENV;
            return Err(invalid(format!("there is no home folder; set {name} to a folder to use")));
        }
        let config_home = branding::config_home(home.as_deref().unwrap_or(Path::new("/")), chosen);
        let uid = nix::unistd::getuid().as_raw();
        let base = std::env::var_os("LINGXI_TMPDIR").map_or_else(|| "/tmp".into(), PathBuf::from);
        let base = std::fs::canonicalize(&base).unwrap_or(base);
        Ok(Self { root, dirs, home, config_home, temp: base.join(format!("claude-{uid}")), uid })
    }

    /// Where the results of a session that are too large for the model go.
    pub(crate) fn results(&self, session: &str) -> PathBuf {
        session::jsonl::tool_results_dir(&self.config_home, &self.root.to_string_lossy(), session)
    }

    /// Where a session's commands write their output.
    pub(crate) fn outputs(&self, session: &str) -> PathBuf {
        session_output_dir(&self.temp, &self.root, session)
    }

    /// Makes a folder below the temporary one, which only this user can open.
    pub(crate) fn create(&self, dir: &Path) -> Result<()> {
        let mut private = DirBuilder::new();
        private.recursive(true).mode(0o700);
        let failed = |why: String| invalid(format!("'{}' cannot be used: {why}", dir.display()));
        private.create(&self.temp).map_err(|error| failed(error.to_string()))?;
        // Everyone may write to `/tmp`, so someone else could have made it.
        let made = std::fs::symlink_metadata(&self.temp).map_err(|e| failed(e.to_string()))?;
        if !made.is_dir() || made.uid() != self.uid {
            return Err(failed(format!("'{}' belongs to someone else", self.temp.display())));
        }
        private.create(dir).map_err(|error| failed(error.to_string()))
    }
}

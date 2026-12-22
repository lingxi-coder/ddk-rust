//! The names that differ from the LingXi original of this crate.
//!
//! Everything else is kept as it is there, so a plain `diff -r` against
//! `harness-runtime/crates/sandbox-runtime` shows which fixes still have to be carried over.

/// Directory, in a project and in the home directory, whose `commands` and `agents` a sandboxed
/// command may never edit.
pub const DOT_DIR: &str = ".ddk";

/// Environment variable that overrides [`DEFAULT_TMPDIR`].
pub const TMPDIR_ENV: &str = "DDK_TMPDIR";

/// Directory sandboxed commands get as `TMPDIR`.
pub const DEFAULT_TMPDIR: &str = "/tmp/ddk";

/// Set inside the Linux sandbox to the port of the HTTP proxy on the host.
pub const HOST_HTTP_PROXY_PORT_ENV: &str = "DDK_HOST_HTTP_PROXY_PORT";

/// Set inside the Linux sandbox to the port of the SOCKS proxy on the host.
pub const HOST_SOCKS_PROXY_PORT_ENV: &str = "DDK_HOST_SOCKS_PROXY_PORT";

//! Root-confined, no-follow filesystem primitives for security-sensitive state.
//!
//! These helpers are synchronous so callers can retain ownership handles or
//! advisory locks across a complete filesystem transaction. Unix uses directory file
//! descriptors and `*at` syscalls. Windows uses handle-relative NT file APIs.
//!
//! The crate depends on nothing else in the workspace; `lingxi-core`
//! re-exports it as `host::rooted_fs`.

// Platform filesystem primitives are safe by default. The Windows rooted-file
// implementation is the sole exception: the standard library has no
// handle-relative open/rename API, so that module wraps a small audited set of
// `ntdll` calls. Everywhere else the workspace's `unsafe_code = "deny"` stands.
#![cfg_attr(windows, allow(unsafe_code))]
// Documentation debt carried over from `lingxi-core`, whose `host` module this
// code lived in and allowed `missing_docs` for. It can be repaid here, one item
// at a time, by deleting this line.
#![allow(missing_docs)]

mod journal;
mod text_window;
mod types;

// The standard library does not expose Apple's persistent volume UUID.
// Keep this read-only descriptor query in one small platform module.
#[cfg(target_vendor = "apple")]
#[allow(unsafe_code)]
mod apple_identity;

use fs2::FileExt;
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

pub use journal::{
    append_journal_durable, read_journal_pinned, sync_journal_durable, truncate_journal_durable,
    JournalCursor, JournalRead, JournalWriteError,
};
pub use text_window::{
    read_text_tail_lossy, read_text_window, read_text_window_pinned, TextWindow,
};
pub use types::{FileAppendError, FileAppendStage, FlockGuard, FsError};

/// Failure of a checked atomic replacement. Once `published` is true the
/// destination may already contain the replacement and must not be retried as
/// if no side effect occurred.
#[derive(Debug, thiserror::Error)]
#[error("atomic publish failed (published={published}): {error}")]
pub struct AtomicPublishError {
    pub published: bool,
    #[source]
    pub error: FsError,
}

impl From<FsError> for AtomicPublishError {
    fn from(error: FsError) -> Self {
        Self {
            published: false,
            error,
        }
    }
}

fn read_opened_to_string_limited(
    file: std::fs::File,
    relative: &Path,
    max_bytes: u64,
) -> Result<String, FsError> {
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| map_io(relative, error))?;
    if bytes.len() as u64 > max_bytes {
        return Err(FsError::TooLarge {
            actual: bytes.len() as u64,
            limit: max_bytes,
        });
    }
    String::from_utf8(bytes).map_err(|_| FsError::BinaryFile(relative.display().to_string()))
}

/// Owner-only defaults used for `.lingxi` state.
pub const PRIVATE_DIR_MODE: u32 = 0o700;
/// Owner-only defaults used for `.lingxi` state files.
pub const PRIVATE_FILE_MODE: u32 = 0o600;

/// Stable identity of an opened root directory. Values are derived from the
/// directory handle itself (device/inode on Unix, volume/file id on Windows),
/// never from a canonical pathname, so replacing a directory at the same path
/// is observable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RootIdentity {
    volume: u64,
    file: u64,
}

/// Identity from same-descriptor Unix metadata without reopening a pathname.
#[cfg(unix)]
pub fn metadata_file_identity(metadata: &std::fs::Metadata) -> RootIdentity {
    use std::os::unix::fs::MetadataExt;
    RootIdentity {
        volume: metadata.dev(),
        file: metadata.ino(),
    }
}

/// Leaf identity admitted before permission evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileIdentity {
    Missing,
    Existing(RootIdentity),
}

/// Root and leaf identity for a single pre-admitted mutation.
#[derive(Debug, Clone, Copy)]
pub struct FileMutationIdentity {
    pub root: RootIdentity,
    pub file: FileIdentity,
}

/// Bytes observed while preparing a direct write. Cooperating writers must
/// serialize validation and mutation; an external writer can still race the
/// final validation-to-write boundary of direct file I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootedWriteExpectation {
    Missing,
    Existing { len: u64, sha256: [u8; 32] },
}

impl RootedWriteExpectation {
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self::Existing {
            len: bytes.len() as u64,
            sha256: Sha256::digest(bytes).into(),
        }
    }
}

fn verify_write_expectation(
    file: &mut std::fs::File,
    relative: &Path,
    expectation: &RootedWriteExpectation,
) -> Result<(), RootedFsError> {
    let RootedWriteExpectation::Existing { len, sha256 } = expectation else {
        return Ok(());
    };
    let before = file
        .metadata()
        .map_err(|error| RootedFsError::Fs(map_io(relative, error)))?;
    if before.len() != *len {
        return Err(RootedFsError::ContentChanged);
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|error| RootedFsError::Fs(map_io(relative, error)))?;
    let mut digest = Sha256::new();
    let mut chunk = [0u8; 65_536];
    let mut consumed = 0u64;
    loop {
        let count = match file.read(&mut chunk) {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result.map_err(|error| RootedFsError::Fs(map_io(relative, error)))?,
        };
        if count == 0 {
            break;
        }
        consumed = consumed.saturating_add(count as u64);
        if consumed > *len {
            return Err(RootedFsError::ContentChanged);
        }
        digest.update(&chunk[..count]);
    }
    let actual: [u8; 32] = digest.finalize().into();
    let after = file
        .metadata()
        .map_err(|error| RootedFsError::Fs(map_io(relative, error)))?;
    if consumed != *len
        || actual != *sha256
        || after.len() != *len
        || before.modified().ok() != after.modified().ok()
    {
        return Err(RootedFsError::ContentChanged);
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|error| RootedFsError::Fs(map_io(relative, error)))?;
    Ok(())
}

fn verify_write_admission(
    identity: Option<&FileMutationIdentity>,
    expectation: Option<&RootedWriteExpectation>,
) -> Result<(), RootedFsError> {
    if let (Some(identity), Some(expectation)) = (identity, expectation) {
        if matches!(identity.file, FileIdentity::Missing)
            != matches!(expectation, RootedWriteExpectation::Missing)
        {
            return Err(RootedFsError::ContentChanged);
        }
    }
    Ok(())
}

fn validate_file_identity(file: &std::fs::File, expected: &FileIdentity) -> Result<(), FsError> {
    validate_open_file_single_link(file)?;
    if let FileIdentity::Existing(identity) = expected {
        if opened_file_identity(file)? == *identity {
            return Ok(());
        }
    }
    Err(FsError::OutsideWorkspace(
        "file identity changed after admission".into(),
    ))
}

/// Inspect a regular leaf without reading its contents, below a pinned parent.
pub fn file_identity_pinned(
    root: &Path,
    relative: &Path,
    expected: &RootIdentity,
) -> Result<FileIdentity, FsError> {
    #[cfg(any(unix, windows))]
    {
        imp::file_identity_pinned(root, relative, expected)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (root, relative, expected);
        Err(FsError::Io("file identity unsupported".into()))
    }
}

/// Identity of this opened file, without following its current pathname.
pub fn opened_file_identity(file: &std::fs::File) -> Result<RootIdentity, FsError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata().map_err(|e| FsError::Io(e.to_string()))?;
        Ok(RootIdentity {
            volume: meta.dev(),
            file: meta.ino(),
        })
    }
    #[cfg(windows)]
    {
        imp::root_identity_from_file(file, Path::new("<opened file>"))
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        let _ = file;
        Err(FsError::Io("file identity unsupported".into()))
    }
}
/// Open an existing regular file for recovery, binding both root and file.
/// This never creates, replaces, follows links, or chmods the target.
pub fn open_recovery_file(
    root: &Path,
    relative: &Path,
    expected_root: &RootIdentity,
    expected_file: &RootIdentity,
) -> Result<std::fs::File, FsError> {
    let file = imp::open_recovery_file(root, relative, expected_root)?;
    if opened_file_identity(&file)? != *expected_file {
        return Err(FsError::OutsideWorkspace(relative.display().to_string()));
    }
    Ok(file)
}
/// Atomically publish metadata only under the originally opened directory.
pub fn atomic_write_pinned(
    root: &Path,
    relative: &Path,
    bytes: &[u8],
    options: AtomicWriteOptions,
    expected: &RootIdentity,
) -> Result<(), FsError> {
    imp::atomic_write_pinned(root, relative, bytes, options, expected)
}

/// Atomically replace a rooted file from a bounded-memory writer callback.
/// The destination is staged in a no-follow temporary file, synced, and then
/// renamed under the same pinned parent/root checks as [`atomic_write_pinned`].
/// A callback error leaves the previous destination intact.
pub fn atomic_write_stream_pinned<F>(
    root: &Path,
    relative: &Path,
    options: AtomicWriteOptions,
    expected: &RootIdentity,
    write_body: F,
) -> Result<(), FsError>
where
    F: FnOnce(&mut std::fs::File) -> Result<(), FsError>,
{
    imp::atomic_write_stream_pinned(root, relative, options, expected, write_body)
}

/// Stage and sync a replacement, then run a source guard immediately before
/// publication. On failure the original destination remains untouched. The
/// guard closes staging-time changes; it is not an OS-level compare-and-swap.
pub fn atomic_write_stream_pinned_checked<F, G>(
    root: &Path,
    relative: &Path,
    options: AtomicWriteOptions,
    expected: &RootIdentity,
    write_body: F,
    before_publish: G,
) -> Result<(), AtomicPublishError>
where
    F: FnOnce(&mut std::fs::File) -> Result<(), FsError>,
    G: FnOnce() -> Result<(), FsError>,
{
    imp::atomic_write_stream_pinned_checked(
        root,
        relative,
        options,
        expected,
        write_body,
        before_publish,
    )
}

fn read_opened_tail_bytes(
    file: std::fs::File,
    relative: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, FsError> {
    let length = file
        .metadata()
        .map_err(|error| map_io(relative, error))?
        .len();
    read_opened_tail_bytes_at_length(file, relative, max_bytes, length)
}

fn read_opened_tail_bytes_at_length(
    mut file: std::fs::File,
    relative: &Path,
    max_bytes: u64,
    length: u64,
) -> Result<Vec<u8>, FsError> {
    let start = length.saturating_sub(max_bytes);
    file.seek(SeekFrom::Start(start))
        .map_err(|error| map_io(relative, error))?;
    let mut bytes = Vec::new();
    file.take(length - start)
        .read_to_end(&mut bytes)
        .map_err(|error| map_io(relative, error))?;
    Ok(bytes)
}

/// Options for an atomic root-confined write.
#[derive(Debug, Clone, Copy)]
pub struct AtomicWriteOptions {
    /// Replace an existing regular file when true; otherwise fail with
    /// [`FsError::AlreadyExists`].
    pub overwrite: bool,
    /// Create missing parent directories beneath the trusted root.
    pub create_parents: bool,
    /// Unix mode applied to newly-created directories.
    pub dir_mode: u32,
    /// Unix mode applied to the newly-created file.
    pub file_mode: u32,
}

/// Bytes and metadata read through the same no-follow handle that was opened
/// after the caller's permission check.
///
/// File tools must use this instead of reopening the canonical pathname.  The
/// pathname supplied by a model may contain a symlink, and a canonicalize-then-
/// read sequence otherwise leaves a retarget window between the two syscalls.
#[derive(Debug)]
pub struct RootedFileSnapshot {
    /// The bytes read from the opened regular-file handle.
    pub bytes: Vec<u8>,
    /// Size reported by that same handle.
    pub size: u64,
    /// Modification time reported by that same handle, when available.
    pub modified: Option<SystemTime>,
    /// Unix mode reported by that same handle, when the platform exposes one.
    pub mode: Option<u32>,
}

/// Metadata queried through a no-follow rooted directory chain without reading
/// the file's contents. Regular files need no read-data permission for listing.
#[derive(Debug)]
pub struct RootedFileMetadata {
    /// Size reported by the rooted metadata query.
    pub size: u64,
    /// Modification time reported by that query, when available.
    pub modified: Option<SystemTime>,
    /// Unix mode reported by that query, when the platform exposes one.
    pub mode: Option<u32>,
}

/// Metadata returned by a direct rooted write, without reopening its pathname.
#[derive(Debug, Default)]
pub struct RootedWriteResult {
    /// Identity of the opened file that received the bytes.
    pub identity: Option<RootIdentity>,
    /// Modification time reported by the opened write handle, when available.
    pub modified: Option<SystemTime>,
    /// Physical identity of the directory handle that performed the write.
    /// Missing means no post-write parent receipt is available.
    pub parent: Option<RootedWriteParent>,
}

/// Receipt holding the directory handle that performed a completed write.
#[derive(Debug)]
pub struct RootedWriteParent {
    directory: std::fs::File,
    identity: RootIdentity,
}

impl RootedWriteParent {
    /// Identity obtained from the still-open directory handle.
    pub fn identity(&self) -> Result<RootIdentity, FsError> {
        let identity = opened_file_identity(&self.directory)?;
        if identity != self.identity {
            return Err(FsError::OutsideWorkspace(
                "write parent identity changed".into(),
            ));
        }
        Ok(identity)
    }
}

/// Failures that need operation-specific model-facing messages in file tools.
#[derive(Debug, thiserror::Error)]
pub enum RootedFsError {
    /// A normal rooted filesystem failure.
    #[error(transparent)]
    Fs(#[from] FsError),
    /// The requested path no longer resolves to the approved target.
    #[error("requested symlink resolution changed")]
    SymlinkResolutionChanged,
    /// A requested parent no longer resolves to the approved directory.
    #[error("requested parent-directory symlink resolution changed")]
    ParentSymlinkResolutionChanged,
    /// The final component is a symlink and must be addressed by its target.
    #[error("requested final path component is a symbolic link")]
    LeafSymlink,
    /// The final component is not a regular file (for example, a FIFO).
    #[error("requested final path component is not a regular file")]
    NotRegularFile,
    /// Prepared bytes or the observed missing-file state changed before write.
    #[error("file content changed after write preparation")]
    ContentChanged,
    /// A caller cancelled a chunked snapshot before all bytes were consumed.
    #[error("rooted file read cancelled")]
    Cancelled,
}

fn read_snapshot_bytes(
    file: &mut std::fs::File,
    relative: &Path,
) -> Result<Vec<u8>, RootedFsError> {
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| RootedFsError::Fs(map_io(relative, error)))?;
    Ok(bytes)
}

fn read_snapshot_bytes_cancellable(
    file: &mut std::fs::File,
    relative: &Path,
    mut should_cancel: impl FnMut() -> bool,
) -> Result<Vec<u8>, RootedFsError> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 65_536];
    loop {
        if should_cancel() {
            return Err(RootedFsError::Cancelled);
        }
        match file.read(&mut chunk) {
            Ok(0) => return Ok(bytes),
            Ok(length) => bytes.extend_from_slice(&chunk[..length]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(RootedFsError::Fs(map_io(relative, error))),
        }
    }
}

fn resolution_changed(requested: &Path, approved: &Path) -> RootedFsError {
    // A leaf link's target can have a different parent from the approved
    // target. Treat that as target-resolution drift, not parent-directory
    // drift; the caller can then preserve the Read-vs-Write error wording.
    if std::fs::symlink_metadata(requested)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false)
    {
        return RootedFsError::SymlinkResolutionChanged;
    }
    let requested_parent = requested.parent().unwrap_or_else(|| Path::new("."));
    let approved_parent = approved.parent().unwrap_or_else(|| Path::new("."));
    match std::fs::canonicalize(requested_parent) {
        Ok(parent) if parent == approved_parent => RootedFsError::SymlinkResolutionChanged,
        _ => RootedFsError::ParentSymlinkResolutionChanged,
    }
}

fn verify_resolution(requested: &Path, approved: &Path) -> Result<(), RootedFsError> {
    match std::fs::canonicalize(requested) {
        Ok(current) if current == approved => Ok(()),
        Ok(_) | Err(_) => Err(resolution_changed(requested, approved)),
    }
}

fn verify_parent_resolution(requested: &Path, approved: &Path) -> Result<(), RootedFsError> {
    let requested_parent = requested.parent().unwrap_or_else(|| Path::new("."));
    let approved_parent = approved.parent().unwrap_or_else(|| Path::new("."));
    match std::fs::canonicalize(requested_parent) {
        Ok(current) if current == approved_parent => Ok(()),
        Ok(_) => Err(RootedFsError::ParentSymlinkResolutionChanged),
        Err(_) => {
            // A write may legitimately create missing parent components. In
            // that case the full parent cannot be canonicalized until the
            // rooted mkdirat/handle chain materializes it. Compare the nearest
            // existing ancestors instead, so a retargeted symlink is still
            // rejected before any directory is created.
            fn nearest_existing(path: &Path) -> Option<PathBuf> {
                let mut candidate = path;
                loop {
                    if let Ok(canonical) = std::fs::canonicalize(candidate) {
                        return Some(canonical);
                    }
                    candidate = candidate.parent()?;
                }
            }

            match (
                nearest_existing(requested_parent),
                nearest_existing(approved_parent),
            ) {
                (Some(current), Some(approved)) if current == approved => Ok(()),
                _ => Err(RootedFsError::ParentSymlinkResolutionChanged),
            }
        }
    }
}

fn verify_leaf_not_symlink(requested: &Path) -> Result<(), RootedFsError> {
    match std::fs::symlink_metadata(requested) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(RootedFsError::LeafSymlink),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(RootedFsError::Fs(FsError::Io(format!(
            "{}: {error}",
            requested.display()
        )))),
    }
}

/// Number of directory entries naming the file represented by an open handle.
/// The caller can open with `FILE_FLAG_OPEN_REPARSE_POINT` to avoid following
/// leaf links; querying the handle keeps this count tied to that same file.
///
/// # Errors
/// Returns the Windows error if handle information cannot be queried.
#[cfg(windows)]
pub fn file_link_count(file: &std::fs::File) -> std::io::Result<u32> {
    imp::file_link_count(file)
}

#[cfg(windows)]
mod imp {
    #[allow(clippy::wildcard_imports)]
    use super::*;
    use std::ffi::{c_void, OsStr, OsString};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use std::sync::atomic::{AtomicU64, Ordering};

    type NtStatus = i32;
    type Handle = *mut c_void;

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }

    #[repr(C)]
    struct ObjectAttributes {
        length: u32,
        root_directory: Handle,
        object_name: *mut UnicodeString,
        attributes: u32,
        security_descriptor: *mut c_void,
        security_quality_of_service: *mut c_void,
    }

    #[repr(C)]
    struct IoStatusBlock {
        status_or_pointer: usize,
        information: usize,
    }

    #[repr(C)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time_low: u32,
        creation_time_high: u32,
        last_access_time_low: u32,
        last_access_time_high: u32,
        last_write_time_low: u32,
        last_write_time_high: u32,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtCreateFile(
            file_handle: *mut Handle,
            desired_access: u32,
            object_attributes: *mut ObjectAttributes,
            io_status_block: *mut IoStatusBlock,
            allocation_size: *mut i64,
            file_attributes: u32,
            share_access: u32,
            create_disposition: u32,
            create_options: u32,
            ea_buffer: *mut c_void,
            ea_length: u32,
        ) -> NtStatus;
        fn NtSetInformationFile(
            file_handle: Handle,
            io_status_block: *mut IoStatusBlock,
            file_information: *mut c_void,
            length: u32,
            file_information_class: u32,
        ) -> NtStatus;
        fn RtlNtStatusToDosError(status: NtStatus) -> u32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(
            file: Handle,
            information: *mut ByHandleFileInformation,
        ) -> i32;
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
    }

    const DELETE: u32 = 0x0001_0000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    // The right to change a file, and in a folder the right to add a file.
    const FILE_WRITE_DATA: u32 = 0x0000_0002;
    const FILE_TRAVERSE: u32 = 0x0000_0020;
    const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    const FILE_OPEN: u32 = 1;
    const FILE_CREATE: u32 = 2;
    const FILE_OPEN_IF: u32 = 3;
    const FILE_OVERWRITE_IF: u32 = 5;
    const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
    const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
    const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const FILE_ATTRIBUTE_TEMPORARY: u32 = 0x0000_0100;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
    const OBJ_DONT_REPARSE: u32 = 0x0000_1000;
    const FILE_RENAME_INFORMATION: u32 = 10;
    const FILE_RENAME_INFORMATION_EX: u32 = 65;
    const FILE_RENAME_REPLACE_IF_EXISTS: u32 = 0x0000_0001;
    const FILE_RENAME_POSIX_SEMANTICS: u32 = 0x0000_0002;
    const FILE_DISPOSITION_INFORMATION: u32 = 13;

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    #[cfg(test)]
    std::thread_local! {
        static AFTER_ROOT_ANCHOR_OPEN_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            std::cell::RefCell::new(None);
    }

    #[cfg(test)]
    pub(super) fn install_root_open_hook_for_test(hook: impl FnOnce() + 'static) {
        AFTER_ROOT_ANCHOR_OPEN_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    #[cfg(test)]
    fn run_after_root_anchor_open_hook() {
        let hook = AFTER_ROOT_ANCHOR_OPEN_HOOK.with(|slot| slot.borrow_mut().take());
        if let Some(hook) = hook {
            hook();
        }
    }

    struct LocalSecurityDescriptor(*mut c_void);

    impl Drop for LocalSecurityDescriptor {
        fn drop(&mut self) {
            // SAFETY: the descriptor is allocated by LocalAlloc inside the
            // conversion API and remains uniquely owned by this guard.
            unsafe {
                LocalFree(self.0);
            }
        }
    }

    fn private_security_descriptor() -> Result<LocalSecurityDescriptor, FsError> {
        // Protected DACL: full access for the object owner and LocalSystem.
        let sddl: Vec<u16> = "D:P(A;;GA;;;OW)(A;;GA;;;SY)\0".encode_utf16().collect();
        let mut descriptor = std::ptr::null_mut();
        // SAFETY: the NUL-terminated SDDL and output pointer remain valid for
        // this synchronous call.
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if converted == 0 || descriptor.is_null() {
            Err(FsError::Io(format!(
                "could not create private Windows security descriptor: {}",
                std::io::Error::last_os_error()
            )))
        } else {
            Ok(LocalSecurityDescriptor(descriptor))
        }
    }

    fn nt_error(status: NtStatus) -> std::io::Error {
        // SAFETY: this conversion accepts every NTSTATUS and owns no resources.
        let code = unsafe { RtlNtStatusToDosError(status) };
        if code == u32::MAX {
            std::io::Error::new(
                std::io::ErrorKind::Other,
                format!(
                    "NTSTATUS 0x{:08x}",
                    u32::from_ne_bytes(status.to_ne_bytes())
                ),
            )
        } else {
            std::io::Error::from_raw_os_error(i32::from_ne_bytes(code.to_ne_bytes()))
        }
    }

    fn wide_component(name: &OsStr, path: &Path) -> Result<Vec<u16>, FsError> {
        let wide: Vec<u16> = name.encode_wide().collect();
        if wide.is_empty()
            || wide
                .iter()
                .any(|unit| *unit == 0 || *unit == u16::from(b':'))
            || wide.len() > u16::MAX as usize / 2
        {
            return Err(FsError::OutsideWorkspace(path.display().to_string()));
        }
        Ok(wide)
    }

    fn split(relative: &Path) -> Result<(Vec<OsString>, OsString), FsError> {
        validate_relative_path(relative)?;
        let mut parts: Vec<_> = relative
            .components()
            .filter_map(|component| match component {
                Component::Normal(value) => Some(value.to_os_string()),
                _ => None,
            })
            .collect();
        let file = parts
            .pop()
            .ok_or_else(|| FsError::OutsideWorkspace(relative.display().to_string()))?;
        for part in parts.iter().chain(std::iter::once(&file)) {
            let _ = wide_component(part, relative)?;
        }
        Ok((parts, file))
    }

    #[allow(clippy::too_many_arguments)]
    fn nt_create_relative(
        parent: &std::fs::File,
        name: &OsStr,
        path: &Path,
        desired_access: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        file_attributes: u32,
        security_descriptor: *mut c_void,
    ) -> Result<std::fs::File, FsError> {
        let mut wide = wide_component(name, path)?;
        nt_create(
            parent,
            &mut wide,
            desired_access,
            share_access,
            create_disposition,
            create_options,
            file_attributes,
            security_descriptor,
        )
        .map_err(|error| map_io(path, error))
    }

    /// Open `wide` relative to `parent`. An empty name means `parent` itself.
    #[allow(clippy::too_many_arguments)]
    fn nt_create(
        parent: &std::fs::File,
        wide: &mut [u16],
        desired_access: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        file_attributes: u32,
        security_descriptor: *mut c_void,
    ) -> std::io::Result<std::fs::File> {
        let byte_len = u16::try_from(wide.len() * 2)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        let mut unicode = UnicodeString {
            length: byte_len,
            maximum_length: byte_len,
            buffer: wide.as_mut_ptr(),
        };
        let object_attributes_length = u32::try_from(std::mem::size_of::<ObjectAttributes>())
            .map_err(|_| std::io::Error::other("OBJECT_ATTRIBUTES size exceeds ULONG"))?;
        let mut attributes = ObjectAttributes {
            length: object_attributes_length,
            root_directory: parent.as_raw_handle(),
            object_name: &mut unicode,
            attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
            security_descriptor,
            security_quality_of_service: std::ptr::null_mut(),
        };
        let mut io_status = IoStatusBlock {
            status_or_pointer: 0,
            information: 0,
        };
        let mut handle = std::ptr::null_mut();
        // SAFETY: all pointers reference live, aligned C-layout values for this
        // synchronous call. A successful handle is transferred once to `File`.
        let status = unsafe {
            NtCreateFile(
                &mut handle,
                desired_access,
                &mut attributes,
                &mut io_status,
                std::ptr::null_mut(),
                file_attributes,
                share_access,
                create_disposition,
                create_options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
                std::ptr::null_mut(),
                0,
            )
        };
        if status < 0 {
            return Err(nt_error(status));
        }
        if handle.is_null() {
            return Err(std::io::Error::other("NtCreateFile returned a null handle"));
        }
        // SAFETY: NtCreateFile returned a uniquely owned HANDLE.
        Ok(unsafe { std::fs::File::from_raw_handle(handle as RawHandle) })
    }

    fn is_reparse(metadata: &std::fs::Metadata) -> bool {
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }

    fn ensure_directory(file: &std::fs::File, path: &Path) -> Result<(), FsError> {
        let metadata = file.metadata().map_err(|error| map_io(path, error))?;
        if metadata.is_dir() && !is_reparse(&metadata) {
            Ok(())
        } else {
            Err(FsError::OutsideWorkspace(path.display().to_string()))
        }
    }

    fn ensure_regular(file: &std::fs::File, path: &Path) -> Result<(), FsError> {
        let metadata = file.metadata().map_err(|error| map_io(path, error))?;
        if metadata.is_file() && !is_reparse(&metadata) {
            Ok(())
        } else {
            Err(FsError::OutsideWorkspace(path.display().to_string()))
        }
    }

    fn file_information(file: &std::fs::File) -> std::io::Result<ByHandleFileInformation> {
        let mut information = std::mem::MaybeUninit::<ByHandleFileInformation>::uninit();
        // SAFETY: `file` owns a live handle and the API initializes the output
        // structure before returning success.
        let ok =
            unsafe { GetFileInformationByHandle(file.as_raw_handle(), information.as_mut_ptr()) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: success above guarantees complete initialization.
        Ok(unsafe { information.assume_init() })
    }

    pub(super) fn file_link_count(file: &std::fs::File) -> std::io::Result<u32> {
        Ok(file_information(file)?.number_of_links)
    }

    /// Open the file or folder of `file` once more, with the right to write.
    /// The function of Windows for this, `ReOpenFile`, refuses folders.
    fn reopen_for_write(file: &std::fs::File) -> std::io::Result<std::fs::File> {
        nt_create(
            file,
            &mut [],
            FILE_WRITE_DATA | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            0,
            0,
            std::ptr::null_mut(),
        )
    }

    /// Windows flushes only through a handle with write access.
    pub(super) fn sync_opened(file: &std::fs::File) -> std::io::Result<()> {
        reopen_for_write(file)?.sync_all()
    }

    /// A handle that only appends may not move the end of the file.
    pub(super) fn truncate_opened(file: &std::fs::File, length: u64) -> std::io::Result<()> {
        reopen_for_write(file)?.set_len(length)
    }

    pub(super) fn sync_directory(path: &Path) -> std::io::Result<()> {
        std::fs::OpenOptions::new()
            .access_mode(FILE_WRITE_DATA | SYNCHRONIZE)
            .share_mode(SHARE_ALL)
            // Windows opens a folder only with this flag.
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?
            .sync_all()
    }

    pub(super) fn root_identity_from_file(
        file: &std::fs::File,
        path: &Path,
    ) -> Result<RootIdentity, FsError> {
        let information = file_information(file).map_err(|error| map_io(path, error))?;
        Ok(RootIdentity {
            volume: u64::from(information.volume_serial_number),
            file: (u64::from(information.file_index_high) << 32)
                | u64::from(information.file_index_low),
        })
    }

    fn open_root_checked(
        root: &Path,
        expected: Option<&RootIdentity>,
    ) -> Result<std::fs::File, FsError> {
        use std::path::Prefix;

        // Resolve only lexical coordinates here. Canonicalizing a mutable root
        // first would follow a junction before the no-reparse opens below can
        // protect it. Start at the drive/share anchor and open every filesystem
        // component relative to the preceding, verified directory handle.
        let absolute = std::path::absolute(root).map_err(|error| map_io(root, error))?;
        let mut components = absolute.components();
        let Some(Component::Prefix(prefix)) = components.next() else {
            return Err(FsError::OutsideWorkspace(root.display().to_string()));
        };
        let supported_prefix = match prefix.kind() {
            Prefix::Disk(_)
            | Prefix::VerbatimDisk(_)
            | Prefix::UNC(_, _)
            | Prefix::VerbatimUNC(_, _) => true,
            // canonicalize can also return a volume-GUID filesystem root.
            Prefix::Verbatim(name) => name
                .to_str()
                .is_some_and(|name| name.starts_with("Volume{") && name.ends_with('}')),
            _ => false,
        };
        if !supported_prefix || components.next() != Some(Component::RootDir) {
            return Err(FsError::OutsideWorkspace(root.display().to_string()));
        }
        let mut anchor = PathBuf::from(prefix.as_os_str());
        anchor.push("\\");
        let mut options = std::fs::OpenOptions::new();
        options
            .access_mode(FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .share_mode(SHARE_ALL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
        let mut file = options
            .open(&anchor)
            .map_err(|error| map_io(&anchor, error))?;
        ensure_directory(&file, &anchor)?;
        #[cfg(test)]
        run_after_root_anchor_open_hook();
        for component in components {
            let Component::Normal(name) = component else {
                return Err(FsError::OutsideWorkspace(root.display().to_string()));
            };
            let next = nt_create_relative(
                &file,
                name,
                root,
                FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                SHARE_ALL,
                FILE_OPEN,
                FILE_DIRECTORY_FILE,
                FILE_ATTRIBUTE_DIRECTORY,
                std::ptr::null_mut(),
            )?;
            ensure_directory(&next, root)?;
            file = next;
        }
        if let Some(expected) = expected {
            if root_identity_from_file(&file, root)? != *expected {
                return Err(FsError::OutsideWorkspace(format!(
                    "root directory identity changed: {}",
                    root.display()
                )));
            }
        }
        Ok(file)
    }

    fn open_root(root: &Path) -> Result<std::fs::File, FsError> {
        open_root_checked(root, None)
    }

    pub(super) fn root_identity(root: &Path) -> Result<RootIdentity, FsError> {
        let metadata = std::fs::symlink_metadata(root).map_err(|error| map_io(root, error))?;
        if !metadata.is_dir() || is_reparse(&metadata) {
            return Err(FsError::OutsideWorkspace(root.display().to_string()));
        }
        let root_file = open_root(root)?;
        root_identity_from_file(&root_file, root)
    }

    pub(super) fn file_identity_pinned(
        root: &Path,
        relative: &Path,
        expected: &RootIdentity,
    ) -> Result<FileIdentity, FsError> {
        let (parent, leaf) = open_parent_checked(root, relative, false, Some(expected))?;
        let file = match open_regular(
            &parent,
            &leaf,
            relative,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            FILE_ATTRIBUTE_NORMAL,
        ) {
            Ok(file) => file,
            Err(FsError::NotFound(_)) => return Ok(FileIdentity::Missing),
            Err(error) => return Err(error),
        };
        validate_open_file_single_link(&file)?;
        Ok(FileIdentity::Existing(opened_file_identity(&file)?))
    }

    pub(super) fn ensure_private_directory(
        root: &Path,
        relative: &Path,
        _dir_mode: u32,
    ) -> Result<RootIdentity, FsError> {
        let (parent, directory_name) = open_parent(root, relative, true)?;
        let descriptor = private_security_descriptor()?;
        let directory = nt_create_relative(
            &parent,
            &directory_name,
            relative,
            FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN_IF,
            FILE_DIRECTORY_FILE,
            FILE_ATTRIBUTE_DIRECTORY,
            descriptor.0,
        )?;
        ensure_directory(&directory, relative)?;
        root_identity_from_file(&directory, relative)
    }

    pub(super) fn ensure_directory_identity_pinned(
        root: &Path,
        relative: &Path,
        expected: &RootIdentity,
    ) -> Result<RootIdentity, FsError> {
        let (parent, name) = open_parent_checked(root, relative, false, Some(expected))?;
        let descriptor = private_security_descriptor()?;
        let directory = nt_create_relative(
            &parent,
            &name,
            relative,
            FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN_IF,
            FILE_DIRECTORY_FILE,
            FILE_ATTRIBUTE_DIRECTORY,
            descriptor.0,
        )?;
        ensure_directory(&directory, relative)?;
        sync_parent_pinned(root, relative, Some(expected))?;
        root_identity_from_file(&directory, relative)
    }

    pub(super) fn create_directory_new_pinned(
        root: &Path,
        relative: &Path,
        _dir_mode: u32,
        expected_root: &RootIdentity,
    ) -> Result<std::fs::File, FsError> {
        let (parent, name) = open_parent_checked(root, relative, false, Some(expected_root))?;
        let descriptor = private_security_descriptor()?;
        let directory = nt_create_relative(
            &parent,
            &name,
            relative,
            FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            SHARE_ALL,
            FILE_CREATE,
            FILE_DIRECTORY_FILE,
            FILE_ATTRIBUTE_DIRECTORY,
            descriptor.0,
        )?;
        ensure_directory(&directory, relative)?;
        Ok(directory)
    }

    pub(super) fn remove_tree_pinned(
        root: &Path,
        relative: &Path,
        expected_root: &RootIdentity,
        directory: &std::fs::File,
    ) -> Result<(), FsError> {
        validate_relative_path(relative)?;
        let path = root.join(relative);
        // Windows can deny directory rename/delete for the entire operation.
        // Retain every ancestor while read_dir obtains names; all actual I/O
        // and deletion still address handles opened relative to those parents.
        let _parents = pin_task_path_parents(&path)?;
        let (parent, name) = open_parent_checked(root, relative, false, Some(expected_root))?;
        let tree = nt_create_relative(
            &parent,
            &name,
            relative,
            DELETE | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN,
            FILE_DIRECTORY_FILE,
            FILE_ATTRIBUTE_DIRECTORY,
            std::ptr::null_mut(),
        )?;
        ensure_directory(&tree, relative)?;
        let expected = opened_file_identity(directory)?;
        if root_identity_from_file(&tree, relative)? != expected {
            return Err(FsError::OutsideWorkspace(relative.display().to_string()));
        }
        remove_owned_children(&tree, &path, expected.volume, 0, &mut 16_384)?;
        mark_delete(&tree, relative)
    }

    fn remove_owned_children(
        directory: &std::fs::File,
        path: &Path,
        volume: u64,
        depth: usize,
        remaining: &mut usize,
    ) -> Result<(), FsError> {
        if depth > 64 {
            return Err(FsError::TooLarge {
                actual: depth as u64,
                limit: 64,
            });
        }
        for entry in std::fs::read_dir(path).map_err(|error| map_io(path, error))? {
            let entry = entry.map_err(|error| map_io(path, error))?;
            *remaining = remaining.checked_sub(1).ok_or(FsError::TooLarge {
                actual: 16_385,
                limit: 16_384,
            })?;
            let child_path = path.join(entry.file_name());
            let child = nt_create_relative(
                directory,
                &entry.file_name(),
                &child_path,
                DELETE | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_OPEN,
                0,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )?;
            let metadata = child.metadata().map_err(|error| map_io(path, error))?;
            // Reparse points fail closed, including junctions/mount points.
            if is_reparse(&metadata) || root_identity_from_file(&child, path)?.volume != volume {
                return Err(FsError::OutsideWorkspace(path.display().to_string()));
            }
            if metadata.is_dir() {
                remove_owned_children(&child, &child_path, volume, depth + 1, remaining)?;
            } else if !metadata.is_file() {
                return Err(FsError::OutsideWorkspace(path.display().to_string()));
            }
            mark_delete(&child, &child_path)?;
        }
        Ok(())
    }

    fn open_parent(
        root: &Path,
        relative: &Path,
        create: bool,
    ) -> Result<(std::fs::File, OsString), FsError> {
        open_parent_checked(root, relative, create, None)
    }

    fn open_parent_checked(
        root: &Path,
        relative: &Path,
        create: bool,
        expected: Option<&RootIdentity>,
    ) -> Result<(std::fs::File, OsString), FsError> {
        let (parents, file_name) = split(relative)?;
        let mut directory = open_root_checked(root, expected)?;
        for component in parents {
            let next = nt_create_relative(
                &directory,
                &component,
                relative,
                FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                SHARE_ALL,
                if create { FILE_OPEN_IF } else { FILE_OPEN },
                FILE_DIRECTORY_FILE,
                FILE_ATTRIBUTE_DIRECTORY,
                std::ptr::null_mut(),
            )?;
            ensure_directory(&next, relative)?;
            directory = next;
        }
        Ok((directory, file_name))
    }

    #[allow(clippy::too_many_arguments)]
    fn open_regular(
        parent: &std::fs::File,
        file_name: &OsStr,
        relative: &Path,
        desired_access: u32,
        share_access: u32,
        disposition: u32,
        attributes: u32,
    ) -> Result<std::fs::File, FsError> {
        open_regular_with_security(
            parent,
            file_name,
            relative,
            desired_access,
            share_access,
            disposition,
            attributes,
            std::ptr::null_mut(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn open_regular_with_security(
        parent: &std::fs::File,
        file_name: &OsStr,
        relative: &Path,
        desired_access: u32,
        share_access: u32,
        disposition: u32,
        attributes: u32,
        security_descriptor: *mut c_void,
    ) -> Result<std::fs::File, FsError> {
        let file = nt_create_relative(
            parent,
            file_name,
            relative,
            // Every regular handle is checked with metadata before it is
            // returned, including append-only handles used for task output.
            desired_access | FILE_READ_ATTRIBUTES,
            share_access,
            disposition,
            FILE_NON_DIRECTORY_FILE,
            attributes,
            security_descriptor,
        )?;
        ensure_regular(&file, relative)?;
        Ok(file)
    }

    fn validate_optional_regular(
        parent: &std::fs::File,
        file_name: &OsStr,
        relative: &Path,
    ) -> Result<(), FsError> {
        match open_regular(
            parent,
            file_name,
            relative,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            FILE_ATTRIBUTE_NORMAL,
        ) {
            Ok(file) => {
                drop(file);
                Ok(())
            }
            Err(FsError::NotFound(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn align_up(value: usize, alignment: usize) -> usize {
        (value + alignment - 1) & !(alignment - 1)
    }

    /// With `overwrite`, a file that somebody has open is replaced as well, as
    /// on Unix: the handles opened before keep the old content.
    fn rename_relative(
        source: &std::fs::File,
        parent: &std::fs::File,
        file_name: &OsStr,
        relative: &Path,
        overwrite: bool,
    ) -> Result<(), FsError> {
        if overwrite {
            let replaced = set_name_information(
                source,
                parent,
                file_name,
                relative,
                FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS,
                FILE_RENAME_INFORMATION_EX,
            );
            if replaced.is_ok() {
                return Ok(());
            }
            // Older versions of Windows and file systems other than NTFS refuse
            // this request. The one below replaces a file that nobody has open.
        }
        set_name_information(
            source,
            parent,
            file_name,
            relative,
            u32::from(overwrite),
            FILE_RENAME_INFORMATION,
        )
    }

    fn set_name_information(
        source: &std::fs::File,
        parent: &std::fs::File,
        file_name: &OsStr,
        relative: &Path,
        flags: u32,
        information_class: u32,
    ) -> Result<(), FsError> {
        let wide = wide_component(file_name, relative)?;
        // The older classes have a BOOLEAN `ReplaceIfExists` where the newer ones
        // have `Flags`; its value is the lowest bit of the flags.
        let root_offset = align_up(std::mem::size_of::<u32>(), std::mem::align_of::<Handle>());
        let length_offset = root_offset + std::mem::size_of::<Handle>();
        let name_offset = length_offset + std::mem::size_of::<u32>();
        let name_bytes = wide.len() * std::mem::size_of::<u16>();
        let total = align_up(name_offset + name_bytes, std::mem::align_of::<Handle>());
        let name_bytes_u32 = u32::try_from(name_bytes)
            .map_err(|_| FsError::OutsideWorkspace(relative.display().to_string()))?;
        let total_u32 = u32::try_from(total)
            .map_err(|_| FsError::OutsideWorkspace(relative.display().to_string()))?;
        let word = std::mem::size_of::<usize>();
        let mut storage = vec![0usize; (total + word - 1) / word];
        let base = storage.as_mut_ptr().cast::<u8>();
        // SAFETY: native-word storage is aligned and large enough for the
        // documented variable-sized FILE_RENAME_INFORMATION / FILE_LINK_INFORMATION layout.
        unsafe {
            let flag_bytes = flags.to_ne_bytes();
            std::ptr::copy_nonoverlapping(flag_bytes.as_ptr(), base, flag_bytes.len());
            let root_handle = parent.as_raw_handle();
            std::ptr::copy_nonoverlapping(
                std::ptr::from_ref(&root_handle).cast::<u8>(),
                base.add(root_offset),
                std::mem::size_of::<Handle>(),
            );
            let length_bytes = name_bytes_u32.to_ne_bytes();
            std::ptr::copy_nonoverlapping(
                length_bytes.as_ptr(),
                base.add(length_offset),
                length_bytes.len(),
            );
            std::ptr::copy_nonoverlapping(
                wide.as_ptr().cast::<u8>(),
                base.add(name_offset),
                name_bytes,
            );
        }
        let mut io_status = IoStatusBlock {
            status_or_pointer: 0,
            information: 0,
        };
        // SAFETY: the aligned rename buffer remains live during this call.
        let status = unsafe {
            NtSetInformationFile(
                source.as_raw_handle(),
                &mut io_status,
                storage.as_mut_ptr().cast(),
                total_u32,
                information_class,
            )
        };
        if status >= 0 {
            Ok(())
        } else {
            Err(map_io(relative, nt_error(status)))
        }
    }

    fn mark_delete(file: &std::fs::File, relative: &Path) -> Result<(), FsError> {
        let mut delete_file = 1u8;
        let mut io_status = IoStatusBlock {
            status_or_pointer: 0,
            information: 0,
        };
        // SAFETY: FILE_DISPOSITION_INFORMATION is one BOOLEAN byte.
        let status = unsafe {
            NtSetInformationFile(
                file.as_raw_handle(),
                &mut io_status,
                std::ptr::from_mut(&mut delete_file).cast(),
                1,
                FILE_DISPOSITION_INFORMATION,
            )
        };
        if status >= 0 {
            Ok(())
        } else {
            Err(map_io(relative, nt_error(status)))
        }
    }

    fn temp_name(final_name: &OsStr) -> OsString {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let mut name = OsString::from(".");
        name.push(final_name);
        name.push(format!(".tmp-{}-{sequence}", std::process::id()));
        name
    }

    fn create_temp(
        parent: &std::fs::File,
        file_name: &OsStr,
        relative: &Path,
    ) -> Result<std::fs::File, FsError> {
        let descriptor = private_security_descriptor()?;
        for _ in 0..128 {
            let candidate = temp_name(file_name);
            match open_regular_with_security(
                parent,
                &candidate,
                relative,
                GENERIC_READ | GENERIC_WRITE | DELETE | SYNCHRONIZE,
                SHARE_ALL,
                FILE_CREATE,
                FILE_ATTRIBUTE_TEMPORARY,
                descriptor.0,
            ) {
                Ok(file) => return Ok(file),
                Err(FsError::AlreadyExists(_)) => continue,
                Err(error) => return Err(error),
            }
        }
        Err(FsError::Io(format!(
            "{}: unable to allocate a unique temporary file",
            relative.display()
        )))
    }

    pub(super) fn lock_exclusive(
        root: &Path,
        relative: &Path,
        _dir_mode: u32,
        _file_mode: u32,
    ) -> Result<RootedFileLock, FsError> {
        let (parent, file_name) = open_parent(root, relative, true)?;
        // Omitting FILE_SHARE_DELETE pins the lock directory entry for the
        // guard lifetime, so a racing rename cannot split lock ownership.
        let file = open_regular(
            &parent,
            &file_name,
            relative,
            GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN_IF,
            FILE_ATTRIBUTE_NORMAL,
        )?;
        file.lock_exclusive()
            .map_err(|error| map_io(relative, error))?;
        Ok(RootedFileLock {
            _file: Some(file),
            path: root.join(relative).display().to_string(),
            validation: None,
        })
    }

    pub(super) fn read_to_string(root: &Path, relative: &Path) -> Result<String, FsError> {
        let (parent, file_name) = open_parent(root, relative, false)?;
        let mut file = open_regular(
            &parent,
            &file_name,
            relative,
            GENERIC_READ | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            FILE_ATTRIBUTE_NORMAL,
        )?;
        let mut body = String::new();
        file.read_to_string(&mut body)
            .map_err(|error| map_io(relative, error))?;
        Ok(body)
    }

    pub(super) fn read_to_string_limited(
        root: &Path,
        relative: &Path,
        max_bytes: u64,
    ) -> Result<String, FsError> {
        let (parent, file_name) = open_parent(root, relative, false)?;
        let file = open_regular(
            &parent,
            &file_name,
            relative,
            GENERIC_READ | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            FILE_ATTRIBUTE_NORMAL,
        )?;
        read_opened_to_string_limited(file, relative, max_bytes)
    }

    pub(super) fn read_tail_bytes(
        root: &Path,
        relative: &Path,
        max_bytes: u64,
    ) -> Result<Vec<u8>, FsError> {
        let (parent, file_name) = open_parent(root, relative, false)?;
        let file = open_regular(
            &parent,
            &file_name,
            relative,
            GENERIC_READ | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            FILE_ATTRIBUTE_NORMAL,
        )?;
        read_opened_tail_bytes(file, relative, max_bytes)
    }

    /// Open every source component below a local drive root without following
    /// junctions. UNC and device namespaces are not valid task-output sources.
    fn split_local_task_path(target: &Path) -> Result<(PathBuf, PathBuf), FsError> {
        use std::path::{Component, Prefix};
        let mut components = target.components();
        let Some(Component::Prefix(prefix)) = components.next() else {
            return Err(FsError::OutsideWorkspace(target.display().to_string()));
        };
        if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
            || components.next() != Some(Component::RootDir)
        {
            return Err(FsError::OutsideWorkspace(target.display().to_string()));
        }
        let mut root = PathBuf::from(prefix.as_os_str());
        root.push(std::path::MAIN_SEPARATOR.to_string());
        let mut relative = PathBuf::new();
        for component in components {
            if let Component::Normal(name) = component {
                relative.push(name);
            } else {
                return Err(FsError::OutsideWorkspace(target.display().to_string()));
            }
        }
        Ok((root, relative))
    }

    fn open_task_link_source(target: &Path) -> Result<std::fs::File, FsError> {
        let (root, relative) = split_local_task_path(target)?;
        let (parent, name) = open_parent_checked(&root, &relative, false, None)?;
        open_regular(
            &parent,
            &name,
            target,
            GENERIC_READ | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            FILE_ATTRIBUTE_NORMAL,
        )
    }

    fn same_task_file(a: &std::fs::File, b: &std::fs::File, path: &Path) -> Result<bool, FsError> {
        ensure_regular(a, path)?;
        ensure_regular(b, path)?;
        Ok(root_identity_from_file(a, path)? == root_identity_from_file(b, path)?)
    }

    fn install_task_output_link(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
        target: &Path,
        replace: bool,
    ) -> Result<std::fs::File, FsError> {
        let source = open_task_link_source(target)?;
        let (parent, name) = open_parent_checked(root, relative, false, expected)?;
        let open_destination = || {
            open_regular(
                &parent,
                &name,
                relative,
                GENERIC_READ | SYNCHRONIZE,
                SHARE_ALL,
                FILE_OPEN,
                FILE_ATTRIBUTE_NORMAL,
            )
        };
        match open_destination() {
            Ok(current) if same_task_file(&source, &current, relative)? => return Ok(source),
            Ok(_) if !replace => {
                return Err(FsError::AlreadyExists(relative.display().to_string()));
            }
            Ok(_) => (),
            Err(FsError::NotFound(_)) => (),
            Err(error) => return Err(error),
        }
        // FileLinkInformation links the opened source object, never re-opens its
        // pathname. RootDirectory constrains the final name to the pinned parent.
        // Cross-volume installation fails here before a target is published.
        if let Err(error) =
            set_name_information(&source, &parent, &name, relative, u32::from(replace), 11)
        {
            // A competing retry may already have installed this exact object.
            if let Ok(current) = open_destination() {
                if same_task_file(&source, &current, relative)? {
                    return Ok(source);
                }
            }
            return Err(error);
        }
        let installed = open_destination()?;
        if !same_task_file(&source, &installed, relative)? {
            return Err(FsError::OutsideWorkspace(
                "installed task output identity changed".into(),
            ));
        }
        Ok(source)
    }

    pub(super) fn adopt_task_output_link(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
        target: &Path,
    ) -> Result<std::fs::File, FsError> {
        install_task_output_link(root, relative, expected, target, false)
    }
    /// Freeze every parent against rename while invoking Win32's symlink API,
    /// which supports unprivileged creation in Developer Mode but has no *at API.
    fn pin_task_path_parents(path: &Path) -> Result<Vec<std::fs::File>, FsError> {
        let (root, relative) = split_local_task_path(path)?;
        let root_file = std::fs::OpenOptions::new()
            .access_mode(FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&root)
            .map_err(|error| map_io(path, error))?;
        ensure_directory(&root_file, path)?;
        let mut parents = vec![root_file];
        for component in relative.parent().unwrap_or(Path::new("")).components() {
            let std::path::Component::Normal(name) = component else {
                return Err(FsError::OutsideWorkspace(path.display().to_string()));
            };
            let child = nt_create_relative(
                parents.last().expect("drive root held"),
                name,
                path,
                FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_OPEN,
                FILE_DIRECTORY_FILE,
                FILE_ATTRIBUTE_DIRECTORY,
                std::ptr::null_mut(),
            )?;
            ensure_directory(&child, path)?;
            parents.push(child);
        }
        Ok(parents)
    }

    pub(super) fn link_task_transcript(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
        target: &Path,
    ) -> Result<std::fs::File, FsError> {
        link_task_transcript_with_create(root, relative, expected, target, |source, link| {
            std::os::windows::fs::symlink_file(source, link)
        })
    }

    pub(super) fn link_task_transcript_with_create<F>(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
        target: &Path,
        create: F,
    ) -> Result<std::fs::File, FsError>
    where
        F: FnOnce(&Path, &Path) -> std::io::Result<()>,
    {
        let source = open_task_link_source(target)?;
        let destination = checked_join(root, relative)?;
        let _path_pins = pin_task_path_parents(&destination)?;
        let (parent, name) = open_parent_checked(root, relative, false, expected)?;
        if let Ok(advertised) = std::fs::read_link(&destination) {
            return if advertised == target {
                Ok(source)
            } else {
                Err(FsError::OutsideWorkspace(
                    "task transcript link points elsewhere".into(),
                ))
            };
        }
        validate_optional_regular(&parent, &name, relative)?;
        let temporary = destination.with_file_name(temp_name(&name));
        // Create-new symlink is attempted before touching the ordinary spool.
        // Missing Windows privilege leaves that original file fully intact.
        create(target, &temporary).map_err(|error| map_io(relative, error))?;
        let link = match std::fs::OpenOptions::new()
            .access_mode(DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .share_mode(SHARE_ALL)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&temporary)
        {
            Ok(file) => file,
            Err(error) => {
                let _ = std::fs::remove_file(&temporary);
                return Err(map_io(relative, error));
            }
        };
        let result = (|| {
            let metadata = link.metadata().map_err(|error| map_io(relative, error))?;
            if !metadata.file_type().is_symlink()
                || std::fs::read_link(&temporary).map_err(|error| map_io(relative, error))?
                    != target
            {
                return Err(FsError::OutsideWorkspace(
                    "temporary transcript link identity changed".into(),
                ));
            }
            validate_optional_regular(&parent, &name, relative)?;
            rename_relative(&link, &parent, &name, relative, true)
        })();
        if result.is_err() {
            let _ = mark_delete(&link, relative);
        }
        result?;
        Ok(source)
    }

    pub(super) fn validate_task_output_link(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
        target: &Path,
        pinned: &std::fs::File,
    ) -> Result<(), FsError> {
        let source = open_task_link_source(target)?;
        let path = checked_join(root, relative)?;
        let _path_pins = pin_task_path_parents(&path)?;
        let (parent, name) = open_parent_checked(root, relative, false, expected)?;
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| map_io(relative, error))?;
        if metadata.file_type().is_symlink() {
            let advertised = std::fs::read_link(&path).map_err(|error| map_io(relative, error))?;
            return if advertised == target && same_task_file(pinned, &source, target)? {
                Ok(())
            } else {
                Err(FsError::OutsideWorkspace(
                    "task transcript link identity changed".into(),
                ))
            };
        }
        let destination = open_regular(
            &parent,
            &name,
            relative,
            GENERIC_READ | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            FILE_ATTRIBUTE_NORMAL,
        )?;
        if same_task_file(pinned, &source, target)?
            && same_task_file(pinned, &destination, relative)?
        {
            Ok(())
        } else {
            Err(FsError::OutsideWorkspace(
                "task output link identity changed".into(),
            ))
        }
    }

    pub(super) fn create_new_file(root: &Path, relative: &Path) -> Result<(), FsError> {
        create_new_file_pinned(root, relative, None)
    }

    pub(super) fn create_new_file_pinned(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
    ) -> Result<(), FsError> {
        let file = open_create_new_file_pinned(root, relative, expected)?;
        drop(file);
        Ok(())
    }

    pub(super) fn open_create_new_file_pinned(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
    ) -> Result<std::fs::File, FsError> {
        let (parent, file_name) = open_parent_checked(root, relative, false, expected)?;
        let descriptor = private_security_descriptor()?;
        open_regular_with_security(
            &parent,
            &file_name,
            relative,
            GENERIC_WRITE | SYNCHRONIZE,
            SHARE_ALL,
            FILE_CREATE,
            FILE_ATTRIBUTE_NORMAL,
            descriptor.0,
        )
    }

    pub(super) fn append_file(root: &Path, relative: &Path, content: &str) -> Result<(), FsError> {
        append_file_bytes_pinned(root, relative, content.as_bytes(), None)
    }

    pub(super) fn append_file_bytes(
        root: &Path,
        relative: &Path,
        content: &[u8],
    ) -> Result<(), FsError> {
        append_file_bytes_pinned(root, relative, content, None)
    }

    pub(super) fn append_file_pinned(
        root: &Path,
        relative: &Path,
        content: &str,
        expected: Option<&RootIdentity>,
    ) -> Result<(), FsError> {
        append_file_bytes_pinned(root, relative, content.as_bytes(), expected)
    }

    fn append_file_bytes_pinned(
        root: &Path,
        relative: &Path,
        content: &[u8],
        expected: Option<&RootIdentity>,
    ) -> Result<(), FsError> {
        // FILE_APPEND_DATA makes each write append at the filesystem level;
        // unlike a seek-to-end followed by a write, concurrent workers cannot
        // overwrite one another's chunks.
        const FILE_APPEND_DATA: u32 = 0x0004;
        let (parent, file_name) = open_parent_checked(root, relative, false, expected)?;
        let mut file = open_regular(
            &parent,
            &file_name,
            relative,
            FILE_APPEND_DATA | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN_IF,
            FILE_ATTRIBUTE_NORMAL,
        )?;
        file.write_all(content)
            .map_err(|error| map_io(relative, error))?;
        file.flush().map_err(|error| map_io(relative, error))
    }

    pub(super) fn open_append_file_pinned(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
        require_single_link: bool,
    ) -> Result<std::fs::File, FsError> {
        const FILE_APPEND_DATA: u32 = 0x0004;
        let (parent, file_name) = open_parent_checked(root, relative, false, expected)?;
        let descriptor = private_security_descriptor()?;
        let file = open_regular_with_security(
            &parent,
            &file_name,
            relative,
            FILE_APPEND_DATA | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN_IF,
            FILE_ATTRIBUTE_NORMAL,
            descriptor.0,
        )?;
        if require_single_link {
            validate_open_file_single_link(&file)?;
        }
        Ok(file)
    }

    pub(super) fn read_to_string_pinned(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
    ) -> Result<String, FsError> {
        let (parent, file_name) = open_parent_checked(root, relative, false, expected)?;
        let mut file = open_regular(
            &parent,
            &file_name,
            relative,
            GENERIC_READ | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            FILE_ATTRIBUTE_NORMAL,
        )?;
        let mut body = String::new();
        file.read_to_string(&mut body)
            .map_err(|error| map_io(relative, error))?;
        Ok(body)
    }

    fn atomic_write_inner<F>(
        root: &Path,
        relative: &Path,
        bytes: &[u8],
        options: AtomicWriteOptions,
        expected: Option<&RootIdentity>,
        after_parent_open: F,
    ) -> Result<(), FsError>
    where
        F: FnOnce(),
    {
        let (parent, file_name) =
            open_parent_checked(root, relative, options.create_parents, expected)?;
        after_parent_open();
        validate_optional_regular(&parent, &file_name, relative)?;
        let mut temp = create_temp(&parent, &file_name, relative)?;
        let result = (|| {
            temp.write_all(bytes)
                .map_err(|error| map_io(relative, error))?;
            temp.sync_all().map_err(|error| map_io(relative, error))?;
            validate_optional_regular(&parent, &file_name, relative)?;
            rename_relative(&temp, &parent, &file_name, relative, options.overwrite)
        })();
        if result.is_err() {
            let _ = mark_delete(&temp, relative);
        }
        result
    }

    fn atomic_write_stream_inner<F, G>(
        root: &Path,
        relative: &Path,
        options: AtomicWriteOptions,
        expected: &RootIdentity,
        write_body: F,
        before_publish: G,
    ) -> Result<(), AtomicPublishError>
    where
        F: FnOnce(&mut std::fs::File) -> Result<(), FsError>,
        G: FnOnce() -> Result<(), FsError>,
    {
        let (parent, file_name) =
            open_parent_checked(root, relative, options.create_parents, Some(expected))?;
        validate_optional_regular(&parent, &file_name, relative)?;
        let mut temp = create_temp(&parent, &file_name, relative)?;
        let result: Result<(), AtomicPublishError> = (|| {
            write_body(&mut temp)?;
            temp.sync_all().map_err(|error| map_io(relative, error))?;
            before_publish()?;
            validate_optional_regular(&parent, &file_name, relative)?;
            rename_relative(&temp, &parent, &file_name, relative, options.overwrite)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = mark_delete(&temp, relative);
        }
        result
    }

    pub(super) fn open_recovery_file(
        root: &Path,
        relative: &Path,
        expected: &RootIdentity,
    ) -> Result<std::fs::File, FsError> {
        let (parent, name) = open_parent_checked(root, relative, false, Some(expected))?;
        open_regular(
            &parent,
            &name,
            relative,
            GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            FILE_ATTRIBUTE_NORMAL,
        )
    }
    pub(super) fn atomic_write_pinned(
        root: &Path,
        relative: &Path,
        bytes: &[u8],
        options: AtomicWriteOptions,
        expected: &RootIdentity,
    ) -> Result<(), FsError> {
        atomic_write_inner(root, relative, bytes, options, Some(expected), || {})
    }

    pub(super) fn atomic_write_stream_pinned<F>(
        root: &Path,
        relative: &Path,
        options: AtomicWriteOptions,
        expected: &RootIdentity,
        write_body: F,
    ) -> Result<(), FsError>
    where
        F: FnOnce(&mut std::fs::File) -> Result<(), FsError>,
    {
        atomic_write_stream_inner(root, relative, options, expected, write_body, || Ok(()))
            .map_err(|error| error.error)
    }

    pub(super) fn atomic_write_stream_pinned_checked<F, G>(
        root: &Path,
        relative: &Path,
        options: AtomicWriteOptions,
        expected: &RootIdentity,
        write_body: F,
        before_publish: G,
    ) -> Result<(), AtomicPublishError>
    where
        F: FnOnce(&mut std::fs::File) -> Result<(), FsError>,
        G: FnOnce() -> Result<(), FsError>,
    {
        atomic_write_stream_inner(
            root,
            relative,
            options,
            expected,
            write_body,
            before_publish,
        )
    }

    pub(super) fn atomic_write(
        root: &Path,
        relative: &Path,
        bytes: &[u8],
        options: AtomicWriteOptions,
    ) -> Result<(), FsError> {
        atomic_write_inner(root, relative, bytes, options, None, || {})
    }

    fn read_file_after_permission_inner<F, R>(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        expected: Option<&FileMutationIdentity>,
        after_permission: F,
        read_body: R,
    ) -> Result<RootedFileSnapshot, RootedFsError>
    where
        F: FnOnce(),
        R: FnOnce(&mut std::fs::File) -> Result<Vec<u8>, RootedFsError>,
    {
        let target_exists = std::fs::symlink_metadata(requested).is_ok();
        if target_exists {
            verify_resolution(requested, approved)?;
        } else {
            verify_parent_resolution(requested, approved)?;
        }
        after_permission();
        // Re-check before opening the handle. The handle-relative NT open below
        // is what prevents a subsequent parent reparse-point swap from
        // redirecting the actual I/O.
        if target_exists {
            verify_resolution(requested, approved)?;
        } else {
            verify_parent_resolution(requested, approved)?;
        }
        let (parent, file_name) =
            open_parent_checked(root, relative, false, expected.map(|value| &value.root))
                .map_err(RootedFsError::Fs)?;
        let mut file = open_regular(
            &parent,
            &file_name,
            relative,
            GENERIC_READ | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            FILE_ATTRIBUTE_NORMAL,
        )
        .map_err(|error| match error {
            FsError::OutsideWorkspace(_) => RootedFsError::NotRegularFile,
            error => RootedFsError::Fs(error),
        })?;
        // Validate the requested path after opening, before consuming bytes.
        // A stable leaf symlink is intentionally supported for Read: `relative`
        // addresses its already-approved resolved target.
        if target_exists {
            verify_resolution(requested, approved)?;
        } else {
            verify_parent_resolution(requested, approved)?;
        }
        if let Some(expected) = expected {
            validate_file_identity(&file, &expected.file).map_err(RootedFsError::Fs)?;
        }
        let metadata = file
            .metadata()
            .map_err(|error| RootedFsError::Fs(map_io(relative, error)))?;
        let bytes = read_body(&mut file)?;
        Ok(RootedFileSnapshot {
            size: metadata.len(),
            modified: metadata.modified().ok(),
            mode: None,
            bytes,
        })
    }

    pub(super) fn read_file_after_permission(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
    ) -> Result<RootedFileSnapshot, RootedFsError> {
        read_file_after_permission_inner(
            root,
            relative,
            requested,
            approved,
            None,
            || {},
            |file| read_snapshot_bytes(file, relative),
        )
    }

    pub(super) fn read_file_after_permission_cancellable(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        should_cancel: impl FnMut() -> bool,
    ) -> Result<RootedFileSnapshot, RootedFsError> {
        read_file_after_permission_inner(
            root,
            relative,
            requested,
            approved,
            None,
            || {},
            |file| read_snapshot_bytes_cancellable(file, relative, should_cancel),
        )
    }

    pub(super) fn read_file_after_permission_pinned(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        expected: &FileMutationIdentity,
    ) -> Result<RootedFileSnapshot, RootedFsError> {
        read_file_after_permission_inner(
            root,
            relative,
            requested,
            approved,
            Some(expected),
            || {},
            |file| read_snapshot_bytes(file, relative),
        )
    }

    pub(super) fn metadata_file_after_permission(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
    ) -> Result<RootedFileMetadata, RootedFsError> {
        verify_resolution(requested, approved)?;
        let (parent, file_name) = open_parent(root, relative, false).map_err(RootedFsError::Fs)?;
        let file = nt_create_relative(
            &parent,
            &file_name,
            relative,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            0,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
        .map_err(|error| match error {
            FsError::OutsideWorkspace(_) => RootedFsError::NotRegularFile,
            error => RootedFsError::Fs(error),
        })?;
        let metadata = file
            .metadata()
            .map_err(|error| RootedFsError::Fs(map_io(relative, error)))?;
        if !metadata.is_file() || is_reparse(&metadata) {
            return Err(RootedFsError::NotRegularFile);
        }
        verify_resolution(requested, approved)?;
        Ok(RootedFileMetadata {
            size: metadata.len(),
            modified: metadata.modified().ok(),
            mode: None,
        })
    }

    fn open_file_after_permission_inner(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        expected: Option<&FileMutationIdentity>,
    ) -> Result<std::fs::File, RootedFsError> {
        let target_exists = std::fs::symlink_metadata(requested).is_ok();
        if target_exists {
            verify_resolution(requested, approved)?;
        } else {
            verify_parent_resolution(requested, approved)?;
        }
        let (parent, file_name) = open_parent_checked(
            root,
            relative,
            false,
            expected.map(|identity| &identity.root),
        )
        .map_err(RootedFsError::Fs)?;
        let file = open_regular(
            &parent,
            &file_name,
            relative,
            GENERIC_READ | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            FILE_ATTRIBUTE_NORMAL,
        )
        .map_err(|error| match error {
            FsError::OutsideWorkspace(_) => RootedFsError::NotRegularFile,
            error => RootedFsError::Fs(error),
        })?;
        if target_exists {
            verify_resolution(requested, approved)?;
        } else {
            verify_parent_resolution(requested, approved)?;
        }
        if let Some(expected) = expected {
            if matches!(expected.file, FileIdentity::Missing) {
                return Err(RootedFsError::ContentChanged);
            }
            validate_file_identity(&file, &expected.file).map_err(RootedFsError::Fs)?;
        }
        Ok(file)
    }

    pub(super) fn open_file_after_permission(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
    ) -> Result<std::fs::File, RootedFsError> {
        open_file_after_permission_inner(root, relative, requested, approved, None)
    }

    pub(super) fn open_file_after_permission_pinned(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        expected: &FileMutationIdentity,
    ) -> Result<std::fs::File, RootedFsError> {
        open_file_after_permission_inner(root, relative, requested, approved, Some(expected))
    }

    #[cfg(test)]
    pub(super) fn read_file_after_permission_for_test<F>(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        after_permission: F,
    ) -> Result<RootedFileSnapshot, RootedFsError>
    where
        F: FnOnce(),
    {
        read_file_after_permission_inner(
            root,
            relative,
            requested,
            approved,
            None,
            after_permission,
            |file| read_snapshot_bytes(file, relative),
        )
    }

    fn write_file_after_permission_inner<F>(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        bytes: &[u8],
        expected: Option<&FileMutationIdentity>,
        expectation: Option<&RootedWriteExpectation>,
        after_permission: F,
    ) -> Result<RootedWriteResult, RootedFsError>
    where
        F: FnOnce(),
    {
        verify_write_admission(expected, expectation)?;
        let target_exists = std::fs::symlink_metadata(requested).is_ok();
        if target_exists {
            verify_resolution(requested, approved)?;
            verify_leaf_not_symlink(requested)?;
        } else {
            verify_parent_resolution(requested, approved)?;
        }
        after_permission();
        // Missing parents are materialized by the fixed no-follow directory
        // handle chain. Never create them through the requested pathname:
        // doing so would reopen a retargetable ancestor before rooted I/O.
        let (parent, file_name) =
            open_parent_checked(root, relative, true, expected.map(|value| &value.root))
                .map_err(RootedFsError::Fs)?;
        verify_parent_resolution(requested, approved)?;
        verify_leaf_not_symlink(requested)?;
        let mut file = open_regular(
            &parent,
            &file_name,
            relative,
            GENERIC_WRITE
                | SYNCHRONIZE
                | if matches!(expectation, Some(RootedWriteExpectation::Existing { .. })) {
                    GENERIC_READ
                } else {
                    0
                },
            SHARE_ALL,
            match expectation {
                Some(RootedWriteExpectation::Missing) => FILE_CREATE,
                Some(RootedWriteExpectation::Existing { .. }) => FILE_OPEN,
                None => match expected.map(|value| value.file) {
                    Some(FileIdentity::Missing) => FILE_CREATE,
                    Some(FileIdentity::Existing(_)) => FILE_OPEN,
                    None => FILE_OVERWRITE_IF,
                },
            },
            FILE_ATTRIBUTE_NORMAL,
        )
        .map_err(|error| {
            if matches!(error, FsError::OutsideWorkspace(_))
                && std::fs::symlink_metadata(requested)
                    .map(|metadata| metadata.file_type().is_symlink())
                    .unwrap_or(false)
            {
                RootedFsError::LeafSymlink
            } else if expectation.is_some()
                && matches!(error, FsError::AlreadyExists(_) | FsError::NotFound(_))
            {
                RootedFsError::ContentChanged
            } else {
                RootedFsError::Fs(error)
            }
        })?;
        if target_exists {
            verify_resolution(requested, approved)?;
        } else {
            verify_parent_resolution(requested, approved)?;
        }
        if let Some(expected) = expected {
            validate_open_file_single_link(&file).map_err(RootedFsError::Fs)?;
            if matches!(expected.file, FileIdentity::Existing(_)) {
                validate_file_identity(&file, &expected.file).map_err(RootedFsError::Fs)?;
            }
        }
        if let Some(expectation) = expectation {
            verify_write_expectation(&mut file, relative, expectation)?;
        }
        if expected.is_some() || expectation.is_some() {
            file.set_len(0)
                .map_err(|error| RootedFsError::Fs(map_io(relative, error)))?;
        }
        file.write_all(bytes)
            .map_err(|error| RootedFsError::Fs(map_io(relative, error)))?;
        verify_parent_resolution(requested, approved)?;
        if target_exists {
            verify_resolution(requested, approved)?;
        }
        Ok(RootedWriteResult {
            identity: opened_file_identity(&file).ok(),
            modified: file
                .metadata()
                .ok()
                .and_then(|metadata| metadata.modified().ok()),
            parent: root_identity_from_file(&parent, relative)
                .ok()
                .map(|identity| RootedWriteParent {
                    directory: parent,
                    identity,
                }),
        })
    }

    pub(super) fn write_file_after_permission(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        bytes: &[u8],
    ) -> Result<RootedWriteResult, RootedFsError> {
        write_file_after_permission_inner(
            root,
            relative,
            requested,
            approved,
            bytes,
            None,
            None,
            || {},
        )
    }

    pub(super) fn write_file_after_permission_pinned(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        bytes: &[u8],
        expected: &FileMutationIdentity,
    ) -> Result<RootedWriteResult, RootedFsError> {
        write_file_after_permission_inner(
            root,
            relative,
            requested,
            approved,
            bytes,
            Some(expected),
            None,
            || {},
        )
    }

    pub(super) fn write_file_after_permission_checked(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        bytes: &[u8],
        expectation: &RootedWriteExpectation,
    ) -> Result<RootedWriteResult, RootedFsError> {
        write_file_after_permission_inner(
            root,
            relative,
            requested,
            approved,
            bytes,
            None,
            Some(expectation),
            || {},
        )
    }

    pub(super) fn write_file_after_permission_pinned_checked(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        bytes: &[u8],
        expected: &FileMutationIdentity,
        expectation: &RootedWriteExpectation,
    ) -> Result<RootedWriteResult, RootedFsError> {
        write_file_after_permission_inner(
            root,
            relative,
            requested,
            approved,
            bytes,
            Some(expected),
            Some(expectation),
            || {},
        )
    }

    #[cfg(test)]
    pub(super) fn write_file_after_permission_for_test<F>(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        bytes: &[u8],
        after_permission: F,
    ) -> Result<RootedWriteResult, RootedFsError>
    where
        F: FnOnce(),
    {
        write_file_after_permission_inner(
            root,
            relative,
            requested,
            approved,
            bytes,
            None,
            None,
            after_permission,
        )
    }

    #[cfg(test)]
    pub(super) fn atomic_write_after_parent_open_for_test<F>(
        root: &Path,
        relative: &Path,
        bytes: &[u8],
        options: AtomicWriteOptions,
        after_parent_open: F,
    ) -> Result<(), FsError>
    where
        F: FnOnce(),
    {
        atomic_write_inner(root, relative, bytes, options, None, after_parent_open)
    }

    pub(super) fn remove_file(root: &Path, relative: &Path) -> Result<(), FsError> {
        let (parent, file_name) = open_parent(root, relative, false)?;
        let file = open_regular(
            &parent,
            &file_name,
            relative,
            DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            FILE_ATTRIBUTE_NORMAL,
        )?;
        mark_delete(&file, relative)
    }

    pub(super) fn remove_file_pinned(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
    ) -> Result<(), FsError> {
        let (parent, file_name) = open_parent_checked(root, relative, false, expected)?;
        let file = open_regular(
            &parent,
            &file_name,
            relative,
            DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            FILE_ATTRIBUTE_NORMAL,
        )?;
        super::validate_open_file_single_link(&file)?;
        mark_delete(&file, relative)
    }

    pub(super) fn prepare_lock_exclusive_pinned(
        root: &Path,
        relative: &Path,
        _dir_mode: u32,
        _file_mode: u32,
        expected: Option<&RootIdentity>,
    ) -> Result<RootedFileLockRequest, FsError> {
        let (parent, file_name) = open_parent_checked(root, relative, true, expected)?;
        let file = open_regular(
            &parent,
            &file_name,
            relative,
            GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN_IF,
            FILE_ATTRIBUTE_NORMAL,
        )?;
        let guard = RootedFileLock {
            _file: Some(file),
            path: root.join(relative).display().to_string(),
            validation: expected
                .map(|identity| (root.to_path_buf(), relative.to_path_buf(), *identity)),
        };
        Ok(RootedFileLockRequest {
            guard,
            relative: relative.to_path_buf(),
        })
    }

    pub(super) fn try_lock_exclusive(
        root: &Path,
        relative: &Path,
        _dir_mode: u32,
        _file_mode: u32,
    ) -> Result<RootedFileLock, FsError> {
        let (parent, file_name) = open_parent(root, relative, true)?;
        let file = open_regular(
            &parent,
            &file_name,
            relative,
            GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN_IF,
            FILE_ATTRIBUTE_NORMAL,
        )?;
        file.try_lock_exclusive().map_err(|error| {
            if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() {
                FsError::AlreadyExists(relative.display().to_string())
            } else {
                map_io(relative, error)
            }
        })?;
        Ok(RootedFileLock {
            _file: Some(file),
            path: root.join(relative).display().to_string(),
            validation: None,
        })
    }

    pub(super) fn validate_file_single_link(root: &Path, relative: &Path) -> Result<(), FsError> {
        let pin = root_identity(root)?;
        let (parent, file_name) = open_parent_checked(root, relative, false, Some(&pin))?;
        let file = open_regular(
            &parent,
            &file_name,
            relative,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            FILE_ATTRIBUTE_NORMAL,
        )?;
        if file_link_count(&file).map_err(|error| map_io(relative, error))? == 1 {
            Ok(())
        } else {
            Err(FsError::OutsideWorkspace(relative.display().to_string()))
        }
    }

    pub(super) fn open_read_file_pinned(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
    ) -> Result<std::fs::File, FsError> {
        let (parent, file_name) = open_parent_checked(root, relative, false, expected)?;
        open_regular(
            &parent,
            &file_name,
            relative,
            GENERIC_READ | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            FILE_ATTRIBUTE_NORMAL,
        )
    }

    pub(super) fn sync_parent_pinned(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
    ) -> Result<(), FsError> {
        let (parent, _file_name) = open_parent_checked(root, relative, false, expected)?;
        sync_opened(&parent).map_err(|error| map_io(relative, error))
    }

    pub(super) fn truncate_file_pinned(
        root: &Path,
        relative: &Path,
        length: u64,
        expected: Option<&RootIdentity>,
    ) -> Result<(), FsError> {
        let (parent, file_name) = open_parent_checked(root, relative, false, expected)?;
        let mut file = open_regular(
            &parent,
            &file_name,
            relative,
            GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
            SHARE_ALL,
            FILE_OPEN,
            FILE_ATTRIBUTE_NORMAL,
        )?;
        file.set_len(length)
            .map_err(|error| map_io(relative, error))?;
        file.sync_all().map_err(|error| map_io(relative, error))
    }
}

impl Default for AtomicWriteOptions {
    fn default() -> Self {
        Self {
            overwrite: true,
            create_parents: true,
            dir_mode: PRIVATE_DIR_MODE,
            file_mode: PRIVATE_FILE_MODE,
        }
    }
}

/// OS advisory lock held on a root-confined file.
pub struct RootedFileLock {
    _file: Option<std::fs::File>,
    path: String,
    validation: Option<(PathBuf, PathBuf, RootIdentity)>,
}

/// An opened lock file retained across nonblocking acquisition attempts.
/// Dropping a pending request closes its handle; dropping an acquired result
/// explicitly releases the advisory lock through [`RootedFileLock`].
pub struct RootedFileLockRequest {
    guard: RootedFileLock,
    relative: PathBuf,
}

/// Result of one nonblocking attempt on the same opened lock file.
pub enum RootedFileLockAttempt {
    Acquired(RootedFileLock),
    Contended(RootedFileLockRequest),
}

impl RootedFileLockRequest {
    fn acquire(self) -> Result<RootedFileLock, FsError> {
        let file = self.guard._file.as_ref().expect("lock file is present");
        FileExt::lock_exclusive(file).map_err(|error| map_io(&self.relative, error))?;
        self.guard.validate_current()?;
        Ok(self.guard)
    }

    /// Try the retained handle once, validating the root and file identity
    /// after acquisition exactly as the blocking pinned-lock API does.
    pub fn try_acquire(self) -> Result<RootedFileLockAttempt, FsError> {
        let file = self.guard._file.as_ref().expect("lock file is present");
        match FileExt::try_lock_exclusive(file) {
            Ok(()) => {
                self.guard.validate_current()?;
                Ok(RootedFileLockAttempt::Acquired(self.guard))
            }
            Err(error) if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
                Ok(RootedFileLockAttempt::Contended(self))
            }
            Err(error) => Err(map_io(&self.relative, error)),
        }
    }
}

impl RootedFileLock {
    /// Write the owner marker through the exact locked handle. This avoids
    /// reopening the lock pathname after acquisition.
    pub fn write_owner(&mut self, owner: &str) -> Result<(), FsError> {
        use std::io::{Seek as _, SeekFrom, Write as _};
        let file = self._file.as_mut().expect("lock file is present");
        file.set_len(0)
            .and_then(|()| file.seek(SeekFrom::Start(0)).map(|_| ()))
            .and_then(|()| file.write_all(owner.as_bytes()))
            .and_then(|()| file.sync_all())
            .map_err(|error| FsError::Io(format!("{}: {error}", self.path)))
    }

    /// Transfer the exact locked file handle to a higher-level RAII owner. The
    /// new owner is responsible for explicitly releasing the lock.
    #[must_use]
    pub fn into_file(mut self) -> std::fs::File {
        self._file.take().expect("lock file is present")
    }
}

impl Drop for RootedFileLock {
    fn drop(&mut self) {
        if let Some(file) = &self._file {
            // Closing alone can leave the lock held by a duplicated descriptor,
            // including one inherited by a child before close-on-exec runs.
            let _ = FileExt::unlock(file);
        }
    }
}

impl FlockGuard for RootedFileLock {
    fn path(&self) -> &str {
        &self.path
    }

    fn validate_current(&self) -> Result<(), FsError> {
        let Some((root, relative, expected)) = &self.validation else {
            return Ok(());
        };
        let file = self._file.as_ref().expect("lock file is present");
        validate_open_file_single_link(file)?;
        let current = imp::open_read_file_pinned(root, relative, Some(expected))?;
        validate_open_file_single_link(&current)?;
        if opened_file_identity(&current)? != opened_file_identity(file)? {
            return Err(FsError::OutsideWorkspace(relative.display().to_string()));
        }
        Ok(())
    }
}

/// Reject absolute paths, parent traversal and platform prefixes.
pub fn validate_relative_path(relative: &Path) -> Result<(), FsError> {
    if relative.as_os_str().is_empty() || relative.is_absolute() {
        return Err(FsError::OutsideWorkspace(relative.display().to_string()));
    }
    for component in relative.components() {
        if !matches!(component, Component::Normal(_)) {
            return Err(FsError::OutsideWorkspace(relative.display().to_string()));
        }
    }
    Ok(())
}

/// Join a validated relative path for mock/default filesystem implementations.
pub fn checked_join(root: &Path, relative: &Path) -> Result<PathBuf, FsError> {
    validate_relative_path(relative)?;
    Ok(root.join(relative))
}

/// Capture the stable identity of `root` from an opened no-follow directory
/// handle.
pub fn root_identity(root: &Path) -> Result<RootIdentity, FsError> {
    imp::root_identity(root)
}

/// Identity for durable source receipts. Apple volume UUIDs survive device
/// renumbering across mounts; unsupported volumes retain the existing identity.
/// Use `root_identity`, rather than this value, for pinned filesystem operations.
pub fn persistent_root_identity_pinned(
    root: &Path,
    expected: &RootIdentity,
) -> Result<RootIdentity, FsError> {
    #[cfg(target_vendor = "apple")]
    {
        imp::persistent_root_identity(root, expected)
    }
    #[cfg(not(target_vendor = "apple"))]
    {
        let current = root_identity(root)?;
        if current != *expected {
            return Err(FsError::OutsideWorkspace(
                "source directory identity changed".into(),
            ));
        }
        Ok(current)
    }
}

/// Exclusively create one directory below a pinned root and retain its opened
/// handle. Existing entries, including empty directories and links, are never
/// adopted or chmodded. The parent must already exist.
pub fn create_directory_new_pinned(
    root: &Path,
    relative: &Path,
    dir_mode: u32,
    expected_root: &RootIdentity,
) -> Result<std::fs::File, FsError> {
    imp::create_directory_new_pinned(root, relative, dir_mode, expected_root)
}

/// Remove a retired, exclusively owned tree through no-follow directory
/// handles. `directory` must be the handle retained from its creation; a
/// replacement at the same name is refused. Child links are never traversed
/// (Windows reparse points fail closed). Mounts and trees exceeding 16,384 entries or 64 directory levels
/// are refused; an error can leave a partially removed owned tree.
///
/// The caller must first stop and drain every tool/process that can use the
/// tree. This primitive does not establish that lifecycle proof or recover it
/// after a crash. It must never be called merely because a task was cancelled.
pub fn remove_tree_pinned(
    root: &Path,
    relative: &Path,
    expected_root: &RootIdentity,
    directory: &std::fs::File,
) -> Result<(), FsError> {
    if !directory
        .metadata()
        .map_err(|error| map_io(relative, error))?
        .is_dir()
    {
        return Err(FsError::OutsideWorkspace(relative.display().to_string()));
    }
    imp::remove_tree_pinned(root, relative, expected_root, directory)
}

/// Remove only an empty directory below an unchanged root. Missing entries
/// count as removed, while a nonempty directory is left in place.
#[cfg(unix)]
pub fn remove_empty_directory_pinned(
    root: &Path,
    relative: &Path,
    expected_root: &RootIdentity,
) -> Result<bool, FsError> {
    imp::remove_empty_directory_pinned(root, relative, expected_root)
}

/// Create or open one directory below `root` without following symlinks and
/// return the identity of the opened directory handle. Newly-created Unix
/// directories use `dir_mode`; existing Unix directories are tightened to the
/// same mode before their identity is returned.
pub fn ensure_private_directory(
    root: &Path,
    relative: &Path,
    dir_mode: u32,
) -> Result<RootIdentity, FsError> {
    imp::ensure_private_directory(root, relative, dir_mode)
}

/// Create or open one directory beneath an unchanged root without following
/// links or changing permissions on an existing directory.
pub fn ensure_directory_identity_pinned(
    root: &Path,
    relative: &Path,
    expected: &RootIdentity,
) -> Result<RootIdentity, FsError> {
    imp::ensure_directory_identity_pinned(root, relative, expected)
}

/// Acquire an exclusive lock without following any component below `root`.
pub fn lock_exclusive(
    root: &Path,
    relative: &Path,
    dir_mode: u32,
    file_mode: u32,
) -> Result<RootedFileLock, FsError> {
    imp::lock_exclusive(root, relative, dir_mode, file_mode)
}

/// Read a UTF-8 file without following any component below `root`.
pub fn read_to_string(root: &Path, relative: &Path) -> Result<String, FsError> {
    imp::read_to_string(root, relative)
}

/// Read at most `max_bytes` of UTF-8 without following any component below
/// `root`. The bound is enforced while reading, including when the file grows
/// concurrently.
pub fn read_to_string_limited(
    root: &Path,
    relative: &Path,
    max_bytes: u64,
) -> Result<String, FsError> {
    imp::read_to_string_limited(root, relative, max_bytes)
}

/// Read the final `max_bytes` from a regular file through a rooted no-follow
/// handle. This is intended for bounded log tails; unlike
/// [`read_to_string_limited`], a large file is not an error.
pub fn read_tail_bytes(root: &Path, relative: &Path, max_bytes: u64) -> Result<Vec<u8>, FsError> {
    imp::read_tail_bytes(root, relative, max_bytes)
}

/// Exclusively create a regular file without following any component below
/// `root`.
pub fn create_new_file(root: &Path, relative: &Path) -> Result<(), FsError> {
    imp::create_new_file(root, relative)
}

/// Exclusively create a file only if the opened root still has `expected`
/// identity.
pub fn create_new_file_pinned(
    root: &Path,
    relative: &Path,
    expected: Option<&RootIdentity>,
) -> Result<(), FsError> {
    imp::create_new_file_pinned(root, relative, expected)
}

/// Exclusively create and return a regular file through a pinned, no-follow
/// root handle. Unlike a create-then-reopen sequence, the returned handle is
/// the exact inode whose `O_EXCL` allocation succeeded.
pub fn open_create_new_file_pinned(
    root: &Path,
    relative: &Path,
    expected: Option<&RootIdentity>,
) -> Result<std::fs::File, FsError> {
    imp::open_create_new_file_pinned(root, relative, expected)
}

/// Atomically replace an allocated task output with a registered transcript link.
/// The destination root is pinned and the transcript is opened without following
/// its leaf. The returned handle is the exact transcript inode authorized here.
#[cfg(any(unix, windows))]
pub fn link_task_transcript(
    root: &Path,
    relative: &Path,
    expected: Option<&RootIdentity>,
    target: &Path,
) -> Result<std::fs::File, FsError> {
    // A relative source is opened against the process cwd, but symlinkat
    // would resolve it against the output directory. Require one absolute
    // identity before opening either side or replacing the allocated spool.
    if !target.is_absolute() {
        return Err(FsError::OutsideWorkspace(target.display().to_string()));
    }
    imp::link_task_transcript(root, relative, expected, target)
}

/// Install an adopted output without an intermediate empty spool. An existing
/// leaf is accepted only when it is already the exact authorized source link.
#[cfg(any(unix, windows))]
pub fn adopt_task_output_link(
    root: &Path,
    relative: &Path,
    expected: Option<&RootIdentity>,
    target: &Path,
) -> Result<std::fs::File, FsError> {
    if !target.is_absolute() {
        return Err(FsError::OutsideWorkspace(target.display().to_string()));
    }
    imp::adopt_task_output_link(root, relative, expected, target)
}

/// Verify the rooted transcript link and its source still address the held file.
#[cfg(any(unix, windows))]
pub fn validate_task_output_link(
    root: &Path,
    relative: &Path,
    expected: Option<&RootIdentity>,
    target: &Path,
    pinned: &std::fs::File,
) -> Result<(), FsError> {
    imp::validate_task_output_link(root, relative, expected, target, pinned)
}

/// Bounded byte window for incremental task output. Offsets count file bytes.
#[cfg(unix)]
pub fn read_byte_window_pinned(
    root: &Path,
    relative: &Path,
    expected: Option<&RootIdentity>,
    offset: u64,
    limit: u64,
) -> Result<Vec<u8>, FsError> {
    imp::read_byte_window_pinned(root, relative, expected, offset, limit)
}

/// Append to a regular file without following any component below `root`.
pub fn append_file(root: &Path, relative: &Path, content: &str) -> Result<(), FsError> {
    imp::append_file(root, relative, content)
}

/// Append raw bytes through a rooted no-follow handle.
pub fn append_file_bytes(root: &Path, relative: &Path, content: &[u8]) -> Result<(), FsError> {
    imp::append_file_bytes(root, relative, content)
}

/// Append UTF-8 only if the opened root still has `expected` identity.
pub fn append_file_pinned(
    root: &Path,
    relative: &Path,
    content: &str,
    expected: Option<&RootIdentity>,
) -> Result<(), FsError> {
    imp::append_file_pinned(root, relative, content, expected)
}

/// Open a regular file for filesystem-level append through a no-follow rooted
/// handle. The returned file remains confined even if a pathname is swapped
/// after this call, and `expected` rejects a root directory replacement before
/// the file is opened.
pub fn open_append_file_pinned(
    root: &Path,
    relative: &Path,
    expected: Option<&RootIdentity>,
) -> Result<std::fs::File, FsError> {
    imp::open_append_file_pinned(root, relative, expected, false)
}

/// Open an existing regular file for read/write through a pinned root.
///
/// This never creates a missing target and never follows a final symlink.
pub fn open_existing_file_for_update_pinned(
    root: &Path,
    relative: &Path,
    expected: &RootIdentity,
) -> Result<std::fs::File, FsError> {
    imp::open_recovery_file(root, relative, expected)
}

/// Reject multiple directory links to the same already-opened file.
pub fn validate_open_file_single_link(file: &std::fs::File) -> Result<(), FsError> {
    #[cfg(unix)]
    let links = {
        use std::os::unix::fs::MetadataExt;
        file.metadata()
            .map_err(|error| FsError::Io(error.to_string()))?
            .nlink()
    };
    #[cfg(windows)]
    let links = u64::from(file_link_count(file).map_err(|error| FsError::Io(error.to_string()))?);
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        return Err(FsError::Io(
            "open-file link validation is unsupported".into(),
        ));
    }
    #[cfg(any(unix, windows))]
    if links == 1 {
        Ok(())
    } else {
        Err(FsError::Io("file must have exactly one link".into()))
    }
}

/// Append through one pinned file handle, then sync both contents and parent
/// before a durable recipient journal may acknowledge the appended row.
pub fn append_file_durable(root: &Path, relative: &Path, content: &str) -> Result<(), FsError> {
    let pin = root_identity(root)?;
    // Validate on the very handle used to write, before even changing its
    // permissions. A pathname check would permit a hard-link swap afterward.
    let mut file = imp::open_append_file_pinned(root, relative, Some(&pin), true)?;
    file.write_all(content.as_bytes())
        .map_err(|error| map_io(relative, error))?;
    file.flush().map_err(|error| map_io(relative, error))?;
    file.sync_all().map_err(|error| map_io(relative, error))?;
    sync_parent_pinned(root, relative, Some(&pin))
}

/// Flush an opened file or folder, also through a handle that can only read.
///
/// Unix flushes through every handle. Windows demands write access, so the same
/// file or folder is opened once more there.
pub fn sync_opened(file: &std::fs::File) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        imp::sync_opened(file)
    }
    #[cfg(not(windows))]
    {
        file.sync_all()
    }
}

/// Shorten an opened file, also through a handle that can only append.
///
/// Unix allows that. Windows demands the right to write anywhere in the file.
pub fn truncate_opened(file: &std::fs::File, length: u64) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        imp::truncate_opened(file, length)
    }
    #[cfg(not(windows))]
    {
        file.set_len(length)
    }
}

/// Flush a folder, so that the names created in it survive a crash.
///
/// `File::open(folder)?.sync_all()` does that only on Unix.
pub fn sync_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        imp::sync_directory(path)
    }
    #[cfg(not(windows))]
    {
        std::fs::File::open(path)?.sync_all()
    }
}

/// Synchronize an existing regular recovery handle under a pinned root.
pub fn sync_file_no_follow(root: &Path, relative: &Path) -> Result<(), FsError> {
    let pin = root_identity(root)?;
    let file = imp::open_recovery_file(root, relative, &pin)?;
    file.sync_all().map_err(|error| map_io(relative, error))?;
    sync_parent_pinned(root, relative, Some(&pin))
}

const CHECKED_LEDGER_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Content and root/file identity captured together from a checked ledger.
#[derive(Debug, Clone)]
pub struct CheckedFileSnapshot {
    /// None means the leaf was absent under the captured root.
    pub content: Option<String>,
    root: Option<RootIdentity>,
    file: Option<RootIdentity>,
}

impl CheckedFileSnapshot {
    /// Construct a snapshot for a virtual filesystem that supplies its own
    /// conditional-write implementation. Native implementations reject it.
    pub fn virtual_snapshot(content: Option<String>) -> Self {
        Self {
            content,
            root: None,
            file: None,
        }
    }

    /// Compare the snapshot's captured root with the scheduler lock's root.
    pub fn matches_root(&self, expected: Option<&RootIdentity>) -> bool {
        self.root.as_ref() == expected
    }
}

fn read_checked_ledger(file: &mut std::fs::File, relative: &Path) -> Result<String, FsError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|error| map_io(relative, error))?;
    let mut bytes = Vec::new();
    (&mut *file)
        .take(CHECKED_LEDGER_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| map_io(relative, error))?;
    if bytes.len() as u64 > CHECKED_LEDGER_MAX_BYTES {
        return Err(FsError::TooLarge {
            actual: bytes.len() as u64,
            limit: CHECKED_LEDGER_MAX_BYTES,
        });
    }
    String::from_utf8(bytes).map_err(|_| FsError::BinaryFile(relative.display().to_string()))
}

fn verify_checked_ledger_current(
    root: &Path,
    relative: &Path,
    root_pin: &RootIdentity,
    file: &std::fs::File,
) -> Result<(), FsError> {
    validate_open_file_single_link(file)?;
    // Reopening is only an identity check; all data reads and writes use the
    // original descriptor. The recovery open is no-follow and nonblocking.
    let current = imp::open_recovery_file(root, relative, root_pin)?;
    validate_open_file_single_link(&current)?;
    if opened_file_identity(&current)? != opened_file_identity(file)? {
        return Err(FsError::OutsideWorkspace(relative.display().to_string()));
    }
    Ok(())
}

/// Read an owner ledger through a nonblocking, no-follow, single-link handle.
pub fn read_file_single_link_checked(
    root: &Path,
    relative: &Path,
) -> Result<CheckedFileSnapshot, FsError> {
    let root_pin = root_identity(root)?;
    let mut file = match imp::open_recovery_file(root, relative, &root_pin) {
        Ok(file) => file,
        Err(FsError::NotFound(_)) => {
            if root_identity(root)? != root_pin {
                return Err(FsError::OutsideWorkspace(relative.display().to_string()));
            }
            return Ok(CheckedFileSnapshot {
                content: None,
                root: Some(root_pin),
                file: None,
            });
        }
        Err(error) => return Err(error),
    };
    validate_open_file_single_link(&file)?;
    let content = read_checked_ledger(&mut file, relative)?;
    verify_checked_ledger_current(root, relative, &root_pin, &file)?;
    Ok(CheckedFileSnapshot {
        content: Some(content),
        root: Some(root_pin),
        file: Some(opened_file_identity(&file)?),
    })
}

/// Compare the complete ledger and append or synchronize through one descriptor.
/// The caller serializes cooperating writers; a changed file or path fails closed.
pub fn append_or_sync_file_durable_checked(
    root: &Path,
    relative: &Path,
    expected: &CheckedFileSnapshot,
    append: Option<&str>,
) -> Result<(), FsError> {
    if expected.content.is_none() && append.is_none() {
        return Err(FsError::Io("cannot sync an absent ledger".into()));
    }
    let root_pin = root_identity(root)?;
    let expected_root = expected
        .root
        .as_ref()
        .ok_or_else(|| FsError::Io("native ledger requires a rooted snapshot".into()))?;
    if expected_root != &root_pin {
        return Err(FsError::OutsideWorkspace(relative.display().to_string()));
    }
    let mut file = if expected.content.is_some() {
        let expected_file = expected
            .file
            .as_ref()
            .ok_or_else(|| FsError::Io("native ledger requires a file snapshot".into()))?;
        let opened = imp::open_recovery_file(root, relative, &root_pin)?;
        if &opened_file_identity(&opened)? != expected_file {
            return Err(FsError::OutsideWorkspace(relative.display().to_string()));
        }
        opened
    } else {
        // Exclusive create cannot overwrite an entry that appeared after the
        // caller observed an absent ledger. Pin that new inode when reopening
        // it read/write so the same handle can compare and append.
        let created = imp::open_create_new_file_pinned(root, relative, Some(&root_pin))?;
        validate_open_file_single_link(&created)?;
        let opened = imp::open_recovery_file(root, relative, &root_pin)?;
        if opened_file_identity(&created)? != opened_file_identity(&opened)? {
            return Err(FsError::OutsideWorkspace(relative.display().to_string()));
        }
        opened
    };
    validate_open_file_single_link(&file)?;
    let before = read_checked_ledger(&mut file, relative)?;
    if before != expected.content.as_deref().unwrap_or_default() {
        return Err(FsError::Io(
            "owner ledger changed during transaction".into(),
        ));
    }
    if let Some(line) = append {
        if (before.len() as u64).saturating_add(line.len() as u64) > CHECKED_LEDGER_MAX_BYTES {
            return Err(FsError::TooLarge {
                actual: (before.len() as u64).saturating_add(line.len() as u64),
                limit: CHECKED_LEDGER_MAX_BYTES,
            });
        }
        file.seek(SeekFrom::End(0))
            .map_err(|error| map_io(relative, error))?;
        file.write_all(line.as_bytes())
            .map_err(|error| map_io(relative, error))?;
        file.flush().map_err(|error| map_io(relative, error))?;
        let after = read_checked_ledger(&mut file, relative)?;
        if after.len() != before.len() + line.len()
            || !after.starts_with(&before)
            || &after[before.len()..] != line
        {
            return Err(FsError::Io("owner ledger changed during append".into()));
        }
    }
    file.sync_all().map_err(|error| map_io(relative, error))?;
    sync_parent_pinned(root, relative, Some(&root_pin))?;
    verify_checked_ledger_current(root, relative, &root_pin, &file)
}

/// Append while distinguishing an unopened target from an uncertain write.
pub fn append_file_staged(
    root: &Path,
    relative: &Path,
    content: &str,
    expected: Option<&RootIdentity>,
) -> Result<(), FileAppendError> {
    use std::io::Write;
    let mut file =
        open_append_file_pinned(root, relative, expected).map_err(|error| FileAppendError {
            stage: FileAppendStage::Open,
            error,
        })?;
    file.write_all(content.as_bytes())
        .map_err(|error| FileAppendError {
            stage: FileAppendStage::Write,
            error: FsError::Io(error.to_string()),
        })
}

/// Read UTF-8 only if the opened root still has `expected` identity.
pub fn read_to_string_pinned(
    root: &Path,
    relative: &Path,
    expected: Option<&RootIdentity>,
) -> Result<String, FsError> {
    imp::read_to_string_pinned(root, relative, expected)
}

/// Read bytes and metadata after checking that `requested` still resolves to
/// `approved`. The approved path is opened relative to a fixed, no-follow
/// directory-handle chain, so a concurrent parent swap cannot redirect I/O.
pub fn read_file_after_permission(
    root: &Path,
    relative: &Path,
    requested: &Path,
    approved: &Path,
) -> Result<RootedFileSnapshot, RootedFsError> {
    imp::read_file_after_permission(root, relative, requested, approved)
}

/// Read through the same permission and rooted-handle checks as
/// [`read_file_after_permission`], polling cancellation before each 64 KiB
/// chunk. Cancellation never returns a partial snapshot.
pub fn read_file_after_permission_cancellable(
    root: &Path,
    relative: &Path,
    requested: &Path,
    approved: &Path,
    should_cancel: impl FnMut() -> bool,
) -> Result<RootedFileSnapshot, RootedFsError> {
    imp::read_file_after_permission_cancellable(root, relative, requested, approved, should_cancel)
}

/// Open a regular file after checking that `requested` still resolves to
/// `approved`. The returned handle is opened through a fixed, no-follow
/// directory-handle chain, so callers can safely read it without reopening a
/// pathname after a concurrent parent or leaf swap.
pub fn open_file_after_permission(
    root: &Path,
    relative: &Path,
    requested: &Path,
    approved: &Path,
) -> Result<std::fs::File, RootedFsError> {
    imp::open_file_after_permission(root, relative, requested, approved)
}

/// Open a permission-checked regular file only under the admitted root and leaf
/// identities. The returned descriptor can be inspected before a bounded read.
/// A leaf admitted as missing must remain missing; a newly present file fails.
pub fn open_file_after_permission_pinned(
    root: &Path,
    relative: &Path,
    requested: &Path,
    approved: &Path,
    expected: &FileMutationIdentity,
) -> Result<std::fs::File, RootedFsError> {
    imp::open_file_after_permission_pinned(root, relative, requested, approved, expected)
}

/// Query regular-file metadata after checking that `requested` still resolves
/// to `approved`, without opening the file for reading its contents. The query
/// traverses the same no-follow rooted parent chain as permission-checked reads
/// and rejects a symlink or non-regular file at the approved relative leaf.
pub fn metadata_file_after_permission(
    root: &Path,
    relative: &Path,
    requested: &Path,
    approved: &Path,
) -> Result<RootedFileMetadata, RootedFsError> {
    imp::metadata_file_after_permission(root, relative, requested, approved)
}

/// Write bytes after checking the approved resolution and rejecting a final
/// symlink. The write is performed through a fixed parent directory handle;
/// unlike [`atomic_write`], this preserves direct truncate/write semantics.
pub fn write_file_after_permission(
    root: &Path,
    relative: &Path,
    requested: &Path,
    approved: &Path,
    bytes: &[u8],
) -> Result<RootedWriteResult, RootedFsError> {
    imp::write_file_after_permission(root, relative, requested, approved, bytes)
}

/// Check prepared bytes through the same opened handle that will be
/// truncated. Missing targets are created exclusively. Cooperating callers
/// must serialize complete checked-write transactions.
pub fn write_file_after_permission_checked(
    root: &Path,
    relative: &Path,
    requested: &Path,
    approved: &Path,
    bytes: &[u8],
    expectation: &RootedWriteExpectation,
) -> Result<RootedWriteResult, RootedFsError> {
    #[cfg(any(unix, windows))]
    {
        imp::write_file_after_permission_checked(
            root,
            relative,
            requested,
            approved,
            bytes,
            expectation,
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (root, relative, requested, approved, bytes, expectation);
        Err(RootedFsError::Fs(FsError::Io(
            "checked file I/O unsupported".into(),
        )))
    }
}

/// Checked direct write under the originally admitted root and leaf identity.
pub fn write_file_after_permission_pinned_checked(
    root: &Path,
    relative: &Path,
    requested: &Path,
    approved: &Path,
    bytes: &[u8],
    expected: &FileMutationIdentity,
    expectation: &RootedWriteExpectation,
) -> Result<RootedWriteResult, RootedFsError> {
    #[cfg(any(unix, windows))]
    {
        imp::write_file_after_permission_pinned_checked(
            root,
            relative,
            requested,
            approved,
            bytes,
            expected,
            expectation,
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (
            root,
            relative,
            requested,
            approved,
            bytes,
            expected,
            expectation,
        );
        Err(RootedFsError::Fs(FsError::Io(
            "checked file I/O unsupported".into(),
        )))
    }
}

/// Read one single-link regular file under a root admitted before permissions.
pub fn read_file_after_permission_pinned(
    root: &Path,
    relative: &Path,
    requested: &Path,
    approved: &Path,
    expected: &FileMutationIdentity,
) -> Result<RootedFileSnapshot, RootedFsError> {
    #[cfg(any(unix, windows))]
    {
        imp::read_file_after_permission_pinned(root, relative, requested, approved, expected)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (root, relative, requested, approved, expected);
        Err(RootedFsError::Fs(FsError::Io(
            "pinned file I/O unsupported".into(),
        )))
    }
}

/// Direct-write under the originally admitted root. The opened file must be
/// regular and single-link before any existing contents are truncated.
pub fn write_file_after_permission_pinned(
    root: &Path,
    relative: &Path,
    requested: &Path,
    approved: &Path,
    bytes: &[u8],
    expected: &FileMutationIdentity,
) -> Result<RootedWriteResult, RootedFsError> {
    #[cfg(any(unix, windows))]
    {
        imp::write_file_after_permission_pinned(
            root, relative, requested, approved, bytes, expected,
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (root, relative, requested, approved, bytes, expected);
        Err(RootedFsError::Fs(FsError::Io(
            "pinned file I/O unsupported".into(),
        )))
    }
}

/// Atomically write bytes without following any component below `root`.
pub fn atomic_write(
    root: &Path,
    relative: &Path,
    bytes: &[u8],
    options: AtomicWriteOptions,
) -> Result<(), FsError> {
    imp::atomic_write(root, relative, bytes, options)
}

/// Remove a file without following any component below `root`.
pub fn remove_file(root: &Path, relative: &Path) -> Result<(), FsError> {
    imp::remove_file(root, relative)
}

/// Remove a file through a no-follow parent chain anchored to an expected root.
pub fn remove_file_pinned(
    root: &Path,
    relative: &Path,
    expected: &RootIdentity,
) -> Result<(), FsError> {
    imp::remove_file_pinned(root, relative, Some(expected))
}

#[cfg(test)]
fn read_file_after_permission_for_test<F>(
    root: &Path,
    relative: &Path,
    requested: &Path,
    approved: &Path,
    after_permission: F,
) -> Result<RootedFileSnapshot, RootedFsError>
where
    F: FnOnce(),
{
    imp::read_file_after_permission_for_test(root, relative, requested, approved, after_permission)
}

#[cfg(test)]
fn write_file_after_permission_for_test<F>(
    root: &Path,
    relative: &Path,
    requested: &Path,
    approved: &Path,
    bytes: &[u8],
    after_permission: F,
) -> Result<RootedWriteResult, RootedFsError>
where
    F: FnOnce(),
{
    imp::write_file_after_permission_for_test(
        root,
        relative,
        requested,
        approved,
        bytes,
        after_permission,
    )
}

#[allow(clippy::needless_pass_by_value)]
fn map_io(path: &Path, error: std::io::Error) -> FsError {
    match error.kind() {
        std::io::ErrorKind::NotFound => FsError::NotFound(path.display().to_string()),
        std::io::ErrorKind::PermissionDenied => {
            FsError::PermissionDenied(path.display().to_string())
        }
        std::io::ErrorKind::AlreadyExists => FsError::AlreadyExists(path.display().to_string()),
        _ => FsError::Io(format!("{}: {error}", path.display())),
    }
}

/// Acquire an exclusive lock below a root whose already-opened identity must
/// still match `expected`. The lock and its parent chain are opened without
/// following symlinks.
pub fn lock_exclusive_pinned(
    root: &Path,
    relative: &Path,
    dir_mode: u32,
    file_mode: u32,
    expected: Option<&RootIdentity>,
) -> Result<RootedFileLock, FsError> {
    prepare_lock_exclusive_pinned(root, relative, dir_mode, file_mode, expected)?.acquire()
}

/// Open a root-confined lock once so asynchronous callers can retry contention
/// without reopening its pathname or holding a blocking worker while waiting.
/// Opening and each acquisition attempt still perform synchronous filesystem
/// work and belong on a blocking worker when called from an async runtime.
pub fn prepare_lock_exclusive_pinned(
    root: &Path,
    relative: &Path,
    dir_mode: u32,
    file_mode: u32,
    expected: Option<&RootIdentity>,
) -> Result<RootedFileLockRequest, FsError> {
    imp::prepare_lock_exclusive_pinned(root, relative, dir_mode, file_mode, expected)
}

/// Try to acquire an exclusive root-confined lock without waiting on lock
/// contention. Path traversal/opening is still synchronous filesystem work;
/// callers that run on Tokio must perform the whole operation on a blocking
/// worker rather than assuming this helper makes every syscall nonblocking.
pub fn try_lock_exclusive(
    root: &Path,
    relative: &Path,
    dir_mode: u32,
    file_mode: u32,
) -> Result<RootedFileLock, FsError> {
    imp::try_lock_exclusive(root, relative, dir_mode, file_mode)
}

/// Open a regular file for streaming reads through a no-follow rooted handle.
/// The returned descriptor stays bound to the verified inode even if a path is
/// replaced later, and `expected` rejects replacement of the pinned root.
pub fn open_read_file_pinned(
    root: &Path,
    relative: &Path,
    expected: Option<&RootIdentity>,
) -> Result<std::fs::File, FsError> {
    imp::open_read_file_pinned(root, relative, expected)
}

/// Check an existing regular output under a pinned root without opening its
/// contents for reading. Leaf metadata is obtained without following links.
pub fn validate_file_single_link(root: &Path, relative: &Path) -> Result<(), FsError> {
    #[cfg(unix)]
    {
        imp::validate_file_single_link(root, relative)
    }
    #[cfg(windows)]
    {
        imp::validate_file_single_link(root, relative)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (root, relative);
        Err(FsError::Io(
            "rooted single-link validation is unsupported".into(),
        ))
    }
}

/// Flush the directory containing `relative` through the same pinned root.
/// Call this after the first durable creation of an append-only file so its
/// directory entry, not only its contents, crosses the acknowledgement
/// boundary.
pub fn sync_parent_pinned(
    root: &Path,
    relative: &Path,
    expected: Option<&RootIdentity>,
) -> Result<(), FsError> {
    imp::sync_parent_pinned(root, relative, expected)
}

/// Truncate and fsync a regular file only if the opened root still has
/// `expected` identity. This is used solely for a recoverable malformed final
/// WAL tail; interior corruption must remain untouched.
pub fn truncate_file_pinned(
    root: &Path,
    relative: &Path,
    length: u64,
    expected: Option<&RootIdentity>,
) -> Result<(), FsError> {
    imp::truncate_file_pinned(root, relative, length, expected)
}

#[cfg(all(unix, test))]
std::thread_local! {
    // One-shot injection between a successful pathname type check and openat.
    static AFTER_READ_REGULAR_CHECK_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        std::cell::RefCell::new(None);
}

#[cfg(all(unix, test))]
std::thread_local! {
    static AFTER_WRITE_REGULAR_CHECK_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
}

#[cfg(all(unix, test))]
fn run_after_write_regular_check_hook() {
    AFTER_WRITE_REGULAR_CHECK_HOOK.with(|hook| {
        let callback = hook.borrow_mut().take();
        if let Some(callback) = callback {
            callback();
        }
    });
}

#[cfg(all(unix, test))]
fn run_after_read_regular_check_hook() {
    AFTER_READ_REGULAR_CHECK_HOOK.with(|hook| {
        let callback = hook.borrow_mut().take();
        if let Some(callback) = callback {
            callback();
        }
    });
}

#[cfg(unix)]
mod imp {
    use super::*;
    use rustix::fs::{self, AtFlags, FileType, Mode, OFlags};
    use std::ffi::{OsStr, OsString};
    use std::os::fd::OwnedFd;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn map_unix_io(path: &Path, error: rustix::io::Errno) -> FsError {
        if matches!(error, rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) {
            FsError::OutsideWorkspace(path.display().to_string())
        } else {
            map_io(path, error.into())
        }
    }

    /// Infer the platform mode type (u16 on Apple, u32 on Linux and Android).
    fn mode(bits: u32, path: &Path) -> Result<Mode, FsError> {
        let raw = bits
            .try_into()
            .map_err(|_| FsError::Io(format!("{}: invalid unix mode {bits:o}", path.display())))?;
        Ok(Mode::from_bits_retain(raw))
    }

    fn identity_from_fd(fd: &OwnedFd, path: &Path) -> Result<RootIdentity, FsError> {
        let stat = fs::fstat(fd).map_err(|error| map_unix_io(path, error))?;
        Ok(RootIdentity {
            volume: u64::try_from(stat.st_dev).map_err(|_| {
                FsError::Io(format!("{}: invalid directory device id", path.display()))
            })?,
            file: u64::try_from(stat.st_ino)
                .map_err(|_| FsError::Io(format!("{}: invalid directory inode", path.display())))?,
        })
    }

    #[cfg(any(test, target_os = "ios", target_os = "android"))]
    pub(super) fn open_direct_root_checked(
        root: &Path,
        expected: Option<&RootIdentity>,
    ) -> Result<OwnedFd, FsError> {
        // Mobile apps may open their own container directly, but their sandbox
        // rejects listing protected ancestors (including `/` on Android).
        // Reject every symlink in the supplied path before and after the open,
        // then prove the opened handle still names the resolved directory.
        let canonical_before = std::fs::canonicalize(root).map_err(|error| map_io(root, error))?;
        if canonical_before != root {
            return Err(FsError::OutsideWorkspace(root.display().to_string()));
        }
        let directory = fs::open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| map_unix_io(root, error))?;
        let canonical_after = std::fs::canonicalize(root).map_err(|error| map_io(root, error))?;
        if canonical_after != root {
            return Err(FsError::OutsideWorkspace(root.display().to_string()));
        }
        let opened = fs::fstat(&directory).map_err(|error| map_unix_io(root, error))?;
        let resolved = fs::stat(root).map_err(|error| map_unix_io(root, error))?;
        if opened.st_dev != resolved.st_dev || opened.st_ino != resolved.st_ino {
            return Err(FsError::OutsideWorkspace(format!(
                "root directory identity changed: {}",
                root.display()
            )));
        }
        if let Some(expected) = expected {
            if identity_from_fd(&directory, root)? != *expected {
                return Err(FsError::OutsideWorkspace(format!(
                    "root directory identity changed: {}",
                    root.display()
                )));
            }
        }
        Ok(directory)
    }

    fn open_root_checked(root: &Path, expected: Option<&RootIdentity>) -> Result<OwnedFd, FsError> {
        // Never canonicalize the root before opening it. Canonicalization
        // follows a swapped task-output directory (or one of its parents),
        // turning a safe-looking rooted operation into a write to the swap
        // target. Start from a fixed directory handle and walk every root
        // component with `openat(..., NOFOLLOW)` instead; this pins the
        // parent-directory chain for the operation.
        // Darwin exposes `/tmp`, `/var`, and `/etc` as fixed OS aliases to
        // `/private/*`. Resolve only those kernel-provided aliases before the
        // no-follow walk; arbitrary user/task symlinks still fail closed at
        // the component where they occur.
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        let root_alias_free = {
            let mut components = root.components();
            match (components.next(), components.next()) {
                (Some(Component::RootDir), Some(Component::Normal(first))) => {
                    let mapped = match first.to_str() {
                        Some("etc") | Some("tmp") | Some("var") => {
                            Some(first.to_string_lossy().into_owned())
                        }
                        _ => None,
                    };
                    if let Some(mapped) = mapped {
                        let mut normalized = PathBuf::from("/private");
                        normalized.push(mapped);
                        for component in components {
                            normalized.push(component.as_os_str());
                        }
                        normalized
                    } else {
                        root.to_path_buf()
                    }
                }
                _ => root.to_path_buf(),
            }
        };
        #[cfg(not(any(target_os = "ios", target_os = "macos")))]
        let root_alias_free = root.to_path_buf();

        // iOS and Android grant access to the app container itself without
        // granting directory reads over system-owned ancestors. Directly pin
        // an absolute, alias-free root after the checks above instead of
        // starting the walk at `/`, which the sandbox rejects with EACCES.
        #[cfg(any(target_os = "ios", target_os = "android"))]
        if root_alias_free.is_absolute() {
            return open_direct_root_checked(&root_alias_free, expected);
        }

        let mut directory = if root_alias_free.is_absolute() {
            fs::open(
                Path::new("/"),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|error| map_unix_io(Path::new("/"), error))?
        } else {
            fs::open(
                Path::new("."),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|error| map_unix_io(Path::new("."), error))?
        };

        for component in root_alias_free.components() {
            let name = match component {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(name) => name,
                Component::ParentDir | Component::Prefix(_) => {
                    return Err(FsError::OutsideWorkspace(root.display().to_string()));
                }
            };
            directory = fs::openat(
                &directory,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|error| map_unix_io(root, error))?;
        }
        if let Some(expected) = expected {
            if identity_from_fd(&directory, root)? != *expected {
                return Err(FsError::OutsideWorkspace(format!(
                    "root directory identity changed: {}",
                    root.display()
                )));
            }
        }
        Ok(directory)
    }

    fn open_root(root: &Path) -> Result<OwnedFd, FsError> {
        open_root_checked(root, None)
    }

    pub(super) fn root_identity(root: &Path) -> Result<RootIdentity, FsError> {
        let directory = open_root(root)?;
        identity_from_fd(&directory, root)
    }

    #[cfg(target_vendor = "apple")]
    pub(super) fn persistent_root_identity(
        root: &Path,
        expected: &RootIdentity,
    ) -> Result<RootIdentity, FsError> {
        use std::os::fd::AsFd;
        let directory = open_root_checked(root, Some(expected))?;
        let identity = identity_from_fd(&directory, root)?;
        let persistent = crate::apple_identity::persistent_identity(directory.as_fd(), identity)?;
        let _current = open_root_checked(root, Some(&identity))?;
        Ok(persistent)
    }

    pub(super) fn file_identity_pinned(
        root: &Path,
        relative: &Path,
        expected: &RootIdentity,
    ) -> Result<FileIdentity, FsError> {
        let (parent, leaf) =
            open_parent_checked(root, relative, false, PRIVATE_DIR_MODE, Some(expected))?;
        let stat = match fs::statat(&parent, &leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(rustix::io::Errno::NOENT) => return Ok(FileIdentity::Missing),
            Err(error) => return Err(map_unix_io(relative, error)),
        };
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_nlink != 1 {
            return Err(FsError::OutsideWorkspace(relative.display().to_string()));
        }
        Ok(FileIdentity::Existing(RootIdentity {
            volume: u64::try_from(stat.st_dev)
                .map_err(|_| FsError::Io("invalid device id".into()))?,
            file: u64::try_from(stat.st_ino).map_err(|_| FsError::Io("invalid inode".into()))?,
        }))
    }

    pub(super) fn ensure_private_directory(
        root: &Path,
        relative: &Path,
        dir_mode: u32,
    ) -> Result<RootIdentity, FsError> {
        let (parent, directory_name) = open_parent(root, relative, true, dir_mode)?;
        match fs::mkdirat(&parent, &directory_name, mode(dir_mode, relative)?) {
            Ok(()) => {}
            Err(error) if error == rustix::io::Errno::EXIST => {}
            Err(error) => return Err(map_unix_io(relative, error)),
        }
        let directory = fs::openat(
            &parent,
            &directory_name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| map_unix_io(relative, error))?;
        fs::fchmod(&directory, mode(dir_mode, relative)?)
            .map_err(|error| map_unix_io(relative, error))?;
        identity_from_fd(&directory, relative)
    }

    pub(super) fn ensure_directory_identity_pinned(
        root: &Path,
        relative: &Path,
        expected: &RootIdentity,
    ) -> Result<RootIdentity, FsError> {
        let (parent, name) =
            open_parent_checked(root, relative, false, PRIVATE_DIR_MODE, Some(expected))?;
        let created = match fs::mkdirat(&parent, &name, mode(PRIVATE_DIR_MODE, relative)?) {
            Ok(()) => true,
            Err(error) if error == rustix::io::Errno::EXIST => false,
            Err(error) => return Err(map_unix_io(relative, error)),
        };
        let directory = fs::openat(
            &parent,
            &name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| map_unix_io(relative, error))?;
        if created {
            fs::fsync(&parent).map_err(|error| map_unix_io(relative, error))?;
        }
        identity_from_fd(&directory, relative)
    }

    pub(super) fn create_directory_new_pinned(
        root: &Path,
        relative: &Path,
        dir_mode: u32,
        expected_root: &RootIdentity,
    ) -> Result<std::fs::File, FsError> {
        let (parent, name) =
            open_parent_checked(root, relative, false, dir_mode, Some(expected_root))?;
        fs::mkdirat(&parent, &name, mode(dir_mode, relative)?)
            .map_err(|error| map_unix_io(relative, error))?;
        let directory = fs::openat(
            &parent,
            &name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| map_unix_io(relative, error))?;
        fs::fsync(&parent).map_err(|error| map_unix_io(relative, error))?;
        Ok(std::fs::File::from(directory))
    }

    pub(super) fn remove_tree_pinned(
        root: &Path,
        relative: &Path,
        expected_root: &RootIdentity,
        directory: &std::fs::File,
    ) -> Result<(), FsError> {
        let expected = opened_file_identity(directory)?;
        let (parent, name) =
            open_parent_checked(root, relative, false, PRIVATE_DIR_MODE, Some(expected_root))?;
        let tree = fs::openat(
            &parent,
            &name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| map_unix_io(relative, error))?;
        if identity_from_fd(&tree, relative)? != expected {
            return Err(FsError::OutsideWorkspace(relative.display().to_string()));
        }
        let check_scope = || {
            open_root_checked(root, Some(expected_root))?;
            let current = fs::openat(
                &parent,
                &name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|error| map_unix_io(relative, error))?;
            if identity_from_fd(&current, relative)? != expected {
                return Err(FsError::OutsideWorkspace(relative.display().to_string()));
            }
            Ok(())
        };
        remove_owned_children(
            &tree,
            relative,
            expected.volume,
            0,
            &mut 16_384,
            &check_scope,
        )?;
        check_scope()?;
        fs::unlinkat(&parent, &name, AtFlags::REMOVEDIR)
            .map_err(|error| map_unix_io(relative, error))?;
        fs::fsync(&parent).map_err(|error| map_unix_io(relative, error))
    }

    pub(super) fn remove_empty_directory_pinned(
        root: &Path,
        relative: &Path,
        expected_root: &RootIdentity,
    ) -> Result<bool, FsError> {
        use rustix::io::Errno;
        let (parent, name) =
            match open_parent_checked(root, relative, false, PRIVATE_DIR_MODE, Some(expected_root))
            {
                Ok(directory) => directory,
                Err(FsError::NotFound(_)) => return Ok(true),
                Err(error) => return Err(error),
            };
        match fs::unlinkat(&parent, &name, AtFlags::REMOVEDIR) {
            Ok(()) => {
                fs::fsync(&parent).map_err(|error| map_unix_io(relative, error))?;
                Ok(true)
            }
            Err(Errno::NOENT) => Ok(true),
            Err(Errno::NOTEMPTY | Errno::EXIST) => Ok(false),
            Err(error) => Err(map_unix_io(relative, error)),
        }
    }

    fn remove_owned_children(
        directory: &OwnedFd,
        path: &Path,
        volume: u64,
        depth: usize,
        remaining: &mut usize,
        check_scope: &impl Fn() -> Result<(), FsError>,
    ) -> Result<(), FsError> {
        if depth > 64 {
            return Err(FsError::TooLarge {
                actual: depth as u64,
                limit: 64,
            });
        }
        let mut entries =
            fs::Dir::read_from(directory).map_err(|error| map_unix_io(path, error))?;
        for entry in &mut entries {
            let entry = entry.map_err(|error| map_unix_io(path, error))?;
            let name = entry.file_name();
            if name.to_bytes() == b"." || name.to_bytes() == b".." {
                continue;
            }
            *remaining = remaining.checked_sub(1).ok_or(FsError::TooLarge {
                actual: 16_385,
                limit: 16_384,
            })?;
            check_scope()?;
            let metadata = fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|error| map_unix_io(path, error))?;
            if FileType::from_raw_mode(metadata.st_mode) == FileType::Directory {
                let child = fs::openat(
                    directory,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|error| map_unix_io(path, error))?;
                let identity = identity_from_fd(&child, path)?;
                if identity.volume != volume || identity.file != metadata.st_ino as u64 {
                    return Err(FsError::OutsideWorkspace(path.display().to_string()));
                }
                remove_owned_children(&child, path, volume, depth + 1, remaining, check_scope)?;
                let current = fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
                    .map_err(|error| map_unix_io(path, error))?;
                if current.st_dev != metadata.st_dev || current.st_ino != metadata.st_ino {
                    return Err(FsError::OutsideWorkspace(path.display().to_string()));
                }
                check_scope()?;
                fs::unlinkat(directory, name, AtFlags::REMOVEDIR)
                    .map_err(|error| map_unix_io(path, error))?;
            } else {
                // Unlink directory entries, including links/FIFOs, without
                // opening their contents or blocking on a writer.
                check_scope()?;
                fs::unlinkat(directory, name, AtFlags::empty())
                    .map_err(|error| map_unix_io(path, error))?;
            }
        }
        Ok(())
    }

    fn split(relative: &Path) -> Result<(Vec<OsString>, OsString), FsError> {
        validate_relative_path(relative)?;
        let mut parts: Vec<_> = relative
            .components()
            .filter_map(|component| match component {
                Component::Normal(value) => Some(value.to_os_string()),
                _ => None,
            })
            .collect();
        let file = parts
            .pop()
            .ok_or_else(|| FsError::OutsideWorkspace(relative.display().to_string()))?;
        Ok((parts, file))
    }

    fn open_parent(
        root: &Path,
        relative: &Path,
        create: bool,
        dir_mode: u32,
    ) -> Result<(OwnedFd, OsString), FsError> {
        open_parent_checked(root, relative, create, dir_mode, None)
    }

    fn open_parent_checked(
        root: &Path,
        relative: &Path,
        create: bool,
        dir_mode: u32,
        expected: Option<&RootIdentity>,
    ) -> Result<(OwnedFd, OsString), FsError> {
        let (parents, file) = split(relative)?;
        let mut directory = open_root_checked(root, expected)?;
        for component in parents {
            if create {
                match fs::mkdirat(&directory, &component, mode(dir_mode, relative)?) {
                    Ok(()) => {}
                    Err(error) if error == rustix::io::Errno::EXIST => {}
                    Err(error) => return Err(map_unix_io(relative, error)),
                }
            }
            directory = fs::openat(
                &directory,
                &component,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|error| map_unix_io(relative, error))?;
        }
        Ok((directory, file))
    }

    fn ensure_opened_regular(fd: &OwnedFd, relative: &Path) -> Result<(), FsError> {
        let stat = fs::fstat(fd).map_err(|error| map_unix_io(relative, error))?;
        if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile {
            Ok(())
        } else {
            Err(FsError::OutsideWorkspace(relative.display().to_string()))
        }
    }

    fn validate_optional_regular(
        parent: &OwnedFd,
        file: &OsStr,
        relative: &Path,
    ) -> Result<(), FsError> {
        match fs::statat(parent, file, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => Ok(()),
            Ok(_) => Err(FsError::OutsideWorkspace(relative.display().to_string())),
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(map_unix_io(relative, error)),
        }
    }

    pub(super) fn lock_exclusive(
        root: &Path,
        relative: &Path,
        dir_mode: u32,
        file_mode: u32,
    ) -> Result<RootedFileLock, FsError> {
        let (parent, file_name) = open_parent(root, relative, true, dir_mode)?;
        let fd = fs::openat(
            &parent,
            &file_name,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode(file_mode, relative)?,
        )
        .map_err(|error| map_unix_io(relative, error))?;
        ensure_opened_regular(&fd, relative)?;
        let file = std::fs::File::from(fd);
        file.lock_exclusive()
            .map_err(|error| map_io(relative, error))?;
        Ok(RootedFileLock {
            _file: Some(file),
            path: root.join(relative).display().to_string(),
            validation: None,
        })
    }

    pub(super) fn read_to_string(root: &Path, relative: &Path) -> Result<String, FsError> {
        let (parent, file_name) = open_parent(root, relative, false, PRIVATE_DIR_MODE)?;
        let fd = fs::openat(
            &parent,
            &file_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|error| map_unix_io(relative, error))?;
        ensure_opened_regular(&fd, relative)?;
        let mut file = std::fs::File::from(fd);
        let mut body = String::new();
        file.read_to_string(&mut body)
            .map_err(|error| map_io(relative, error))?;
        Ok(body)
    }

    pub(super) fn read_to_string_limited(
        root: &Path,
        relative: &Path,
        max_bytes: u64,
    ) -> Result<String, FsError> {
        let (parent, file_name) = open_parent(root, relative, false, PRIVATE_DIR_MODE)?;
        let fd = fs::openat(
            &parent,
            &file_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|error| map_unix_io(relative, error))?;
        ensure_opened_regular(&fd, relative)?;
        read_opened_to_string_limited(std::fs::File::from(fd), relative, max_bytes)
    }

    pub(super) fn read_tail_bytes(
        root: &Path,
        relative: &Path,
        max_bytes: u64,
    ) -> Result<Vec<u8>, FsError> {
        let (parent, file_name) = open_parent(root, relative, false, PRIVATE_DIR_MODE)?;
        let fd = fs::openat(
            &parent,
            &file_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|error| map_unix_io(relative, error))?;
        ensure_opened_regular(&fd, relative)?;
        read_opened_tail_bytes(std::fs::File::from(fd), relative, max_bytes)
    }

    pub(super) fn create_new_file(root: &Path, relative: &Path) -> Result<(), FsError> {
        create_new_file_pinned(root, relative, None)
    }

    pub(super) fn create_new_file_pinned(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
    ) -> Result<(), FsError> {
        drop(open_create_new_file_pinned(root, relative, expected)?);
        Ok(())
    }

    pub(super) fn read_byte_window_pinned(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
        offset: u64,
        limit: u64,
    ) -> Result<Vec<u8>, FsError> {
        let (parent, filename) =
            open_parent_checked(root, relative, false, PRIVATE_DIR_MODE, expected)?;
        let fd = fs::openat(
            &parent,
            &filename,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| map_unix_io(relative, e))?;
        ensure_opened_regular(&fd, relative)?;
        let mut file = std::fs::File::from(fd);
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| map_io(relative, e))?;
        let mut bytes = Vec::new();
        file.take(limit)
            .read_to_end(&mut bytes)
            .map_err(|e| map_io(relative, e))?;
        Ok(bytes)
    }

    pub(super) fn adopt_task_output_link(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
        target: &Path,
    ) -> Result<std::fs::File, FsError> {
        use std::os::unix::ffi::OsStrExt;
        let target_root = target
            .parent()
            .ok_or_else(|| FsError::Io("output has no parent".into()))?;
        let target_name = Path::new(
            target
                .file_name()
                .ok_or_else(|| FsError::Io("output has no name".into()))?,
        );
        let (source_parent, source_name) =
            open_parent(target_root, target_name, false, PRIVATE_DIR_MODE)?;
        let source = fs::openat(
            &source_parent,
            &source_name,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| map_unix_io(target, error))?;
        ensure_opened_regular(&source, target)?;
        let (parent, filename) =
            open_parent_checked(root, relative, false, PRIVATE_DIR_MODE, expected)?;
        match fs::symlinkat(target, &parent, &filename) {
            Ok(()) => {}
            Err(error) if error == rustix::io::Errno::EXIST => {
                let prior = fs::readlinkat(&parent, &filename, Vec::new())
                    .map_err(|error| map_unix_io(relative, error))?;
                if prior.as_bytes() != target.as_os_str().as_bytes() {
                    return Err(FsError::OutsideWorkspace(relative.display().to_string()));
                }
            }
            Err(error) => return Err(map_unix_io(relative, error)),
        }
        Ok(std::fs::File::from(source))
    }

    pub(super) fn link_task_transcript(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
        target: &Path,
    ) -> Result<std::fs::File, FsError> {
        let target_root = target
            .parent()
            .ok_or_else(|| FsError::Io("transcript has no parent".into()))?;
        let target_name = Path::new(
            target
                .file_name()
                .ok_or_else(|| FsError::Io("transcript has no name".into()))?,
        );
        let (source_parent, source_name) =
            open_parent(target_root, target_name, false, PRIVATE_DIR_MODE)?;
        let source = fs::openat(
            &source_parent,
            &source_name,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| map_unix_io(target, e))?;
        ensure_opened_regular(&source, target)?;
        let (parent, filename) =
            open_parent_checked(root, relative, false, PRIVATE_DIR_MODE, expected)?;
        let temporary = format!(".task-link-{}", uuid::Uuid::new_v4());
        fs::symlinkat(target, &parent, temporary.as_str()).map_err(|e| map_unix_io(relative, e))?;
        if let Err(error) = fs::renameat(&parent, temporary.as_str(), &parent, &filename) {
            let _ = fs::unlinkat(&parent, temporary.as_str(), AtFlags::empty());
            return Err(map_unix_io(relative, error));
        }
        Ok(std::fs::File::from(source))
    }

    pub(super) fn validate_task_output_link(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
        target: &Path,
        pinned: &std::fs::File,
    ) -> Result<(), FsError> {
        use std::os::unix::ffi::OsStrExt;
        let (parent, filename) =
            open_parent_checked(root, relative, false, PRIVATE_DIR_MODE, expected)?;
        let advertised = fs::readlinkat(&parent, &filename, Vec::new())
            .map_err(|error| map_unix_io(relative, error))?;
        let target_parent = target
            .parent()
            .ok_or_else(|| FsError::Io("transcript has no parent".into()))?;
        let target_name = target
            .file_name()
            .ok_or_else(|| FsError::Io("transcript has no name".into()))?;
        let source = open_read_file_pinned(target_parent, Path::new(target_name), None)?;
        if advertised.as_bytes() != target.as_os_str().as_bytes()
            || opened_file_identity(&source)? != opened_file_identity(pinned)?
        {
            return Err(FsError::OutsideWorkspace(
                "task output link identity changed".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn open_create_new_file_pinned(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
    ) -> Result<std::fs::File, FsError> {
        let (parent, file_name) =
            open_parent_checked(root, relative, false, PRIVATE_DIR_MODE, expected)?;
        let fd = fs::openat(
            &parent,
            &file_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode(PRIVATE_FILE_MODE, relative)?,
        )
        .map_err(|error| map_unix_io(relative, error))?;
        ensure_opened_regular(&fd, relative)?;
        fs::fchmod(&fd, mode(PRIVATE_FILE_MODE, relative)?)
            .map_err(|error| map_unix_io(relative, error))?;
        Ok(std::fs::File::from(fd))
    }

    pub(super) fn append_file(root: &Path, relative: &Path, content: &str) -> Result<(), FsError> {
        append_file_bytes_pinned(root, relative, content.as_bytes(), None)
    }

    pub(super) fn append_file_bytes(
        root: &Path,
        relative: &Path,
        content: &[u8],
    ) -> Result<(), FsError> {
        append_file_bytes_pinned(root, relative, content, None)
    }

    pub(super) fn append_file_pinned(
        root: &Path,
        relative: &Path,
        content: &str,
        expected: Option<&RootIdentity>,
    ) -> Result<(), FsError> {
        append_file_bytes_pinned(root, relative, content.as_bytes(), expected)
    }

    fn append_file_bytes_pinned(
        root: &Path,
        relative: &Path,
        content: &[u8],
        expected: Option<&RootIdentity>,
    ) -> Result<(), FsError> {
        let (parent, file_name) =
            open_parent_checked(root, relative, false, PRIVATE_DIR_MODE, expected)?;
        let fd = fs::openat(
            &parent,
            &file_name,
            OFlags::WRONLY | OFlags::APPEND | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode(PRIVATE_FILE_MODE, relative)?,
        )
        .map_err(|error| map_unix_io(relative, error))?;
        ensure_opened_regular(&fd, relative)?;
        let mut file = std::fs::File::from(fd);
        file.write_all(content)
            .map_err(|error| map_io(relative, error))?;
        file.flush().map_err(|error| map_io(relative, error))
    }

    pub(super) fn open_append_file_pinned(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
        require_single_link: bool,
    ) -> Result<std::fs::File, FsError> {
        let (parent, file_name) =
            open_parent_checked(root, relative, false, PRIVATE_DIR_MODE, expected)?;
        let fd = fs::openat(
            &parent,
            &file_name,
            OFlags::WRONLY | OFlags::APPEND | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode(PRIVATE_FILE_MODE, relative)?,
        )
        .map_err(|error| map_unix_io(relative, error))?;
        ensure_opened_regular(&fd, relative)?;
        let file = std::fs::File::from(fd);
        if require_single_link {
            validate_open_file_single_link(&file)?;
        }
        fs::fchmod(&file, mode(PRIVATE_FILE_MODE, relative)?)
            .map_err(|error| map_unix_io(relative, error))?;
        Ok(file)
    }

    pub(super) fn read_to_string_pinned(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
    ) -> Result<String, FsError> {
        let (parent, file_name) =
            open_parent_checked(root, relative, false, PRIVATE_DIR_MODE, expected)?;
        let fd = fs::openat(
            &parent,
            &file_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|error| map_unix_io(relative, error))?;
        ensure_opened_regular(&fd, relative)?;
        let mut file = std::fs::File::from(fd);
        let mut body = String::new();
        file.read_to_string(&mut body)
            .map_err(|error| map_io(relative, error))?;
        Ok(body)
    }

    fn temp_name(final_name: &OsStr) -> OsString {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let mut name = OsString::from(".");
        name.push(final_name);
        name.push(format!(".tmp-{}-{sequence}", std::process::id()));
        name
    }

    pub(super) fn open_recovery_file(
        root: &Path,
        relative: &Path,
        expected: &RootIdentity,
    ) -> Result<std::fs::File, FsError> {
        let (parent, name) =
            open_parent_checked(root, relative, false, PRIVATE_DIR_MODE, Some(expected))?;
        let fd = fs::openat(
            &parent,
            &name,
            OFlags::RDWR | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|e| map_unix_io(relative, e))?;
        ensure_opened_regular(&fd, relative)?;
        Ok(std::fs::File::from(fd))
    }
    pub(super) fn atomic_write(
        root: &Path,
        relative: &Path,
        bytes: &[u8],
        options: AtomicWriteOptions,
    ) -> Result<(), FsError> {
        atomic_write_checked(root, relative, bytes, options, None)
    }
    pub(super) fn atomic_write_pinned(
        root: &Path,
        relative: &Path,
        bytes: &[u8],
        options: AtomicWriteOptions,
        expected: &RootIdentity,
    ) -> Result<(), FsError> {
        atomic_write_checked(root, relative, bytes, options, Some(expected))
    }
    pub(super) fn atomic_write_stream_pinned<F>(
        root: &Path,
        relative: &Path,
        options: AtomicWriteOptions,
        expected: &RootIdentity,
        write_body: F,
    ) -> Result<(), FsError>
    where
        F: FnOnce(&mut std::fs::File) -> Result<(), FsError>,
    {
        atomic_write_stream_checked(
            root,
            relative,
            options,
            expected,
            write_body,
            || Ok(()),
            false,
        )
        .map_err(|error| error.error)
    }

    pub(super) fn atomic_write_stream_pinned_checked<F, G>(
        root: &Path,
        relative: &Path,
        options: AtomicWriteOptions,
        expected: &RootIdentity,
        write_body: F,
        before_publish: G,
    ) -> Result<(), AtomicPublishError>
    where
        F: FnOnce(&mut std::fs::File) -> Result<(), FsError>,
        G: FnOnce() -> Result<(), FsError>,
    {
        atomic_write_stream_checked(
            root,
            relative,
            options,
            expected,
            write_body,
            before_publish,
            false,
        )
    }

    #[cfg(test)]
    pub(super) fn atomic_write_stream_fail_parent_sync_for_test<F>(
        root: &Path,
        relative: &Path,
        options: AtomicWriteOptions,
        expected: &RootIdentity,
        write_body: F,
    ) -> Result<(), AtomicPublishError>
    where
        F: FnOnce(&mut std::fs::File) -> Result<(), FsError>,
    {
        atomic_write_stream_checked(
            root,
            relative,
            options,
            expected,
            write_body,
            || Ok(()),
            true,
        )
    }
    /// Move a fully written temporary file to `file_name` without replacing an
    /// existing entry.
    ///
    /// Order follows `tempfile::persist_noclobber`: `renameat2(RENAME_NOREPLACE)`
    /// first, because it is a single atomic step and works where hard links do
    /// not. Android refuses `link(2)` for app-private files (EACCES, by an
    /// SELinux neverallow for `untrusted_app`), which used to make the first
    /// write of every Host sidecar fail there. Where the kernel or filesystem
    /// lacks the flag (ENOSYS/EINVAL) a hard link is the atomic alternative,
    /// and only when that is refused too does an absence check plus plain
    /// rename remain. Callers hold the per-file advisory lock for every sidecar
    /// write, so that last window only exists against a process that ignores
    /// the lock.
    fn publish_without_replace(
        parent: &OwnedFd,
        temp_name: &OsStr,
        file_name: &OsStr,
        relative: &Path,
    ) -> Result<(), FsError> {
        use rustix::io::Errno;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::sync::atomic::AtomicBool;
            static NO_RENAME_FLAGS: AtomicBool = AtomicBool::new(false);
            if !NO_RENAME_FLAGS.load(Ordering::Relaxed) {
                match fs::renameat_with(
                    parent,
                    temp_name,
                    parent,
                    file_name,
                    fs::RenameFlags::NOREPLACE,
                ) {
                    Ok(()) => return Ok(()),
                    Err(Errno::NOSYS) => NO_RENAME_FLAGS.store(true, Ordering::Relaxed),
                    Err(Errno::INVAL | Errno::OPNOTSUPP | Errno::PERM | Errno::ACCESS) => {}
                    Err(error) => return Err(map_unix_io(relative, error)),
                }
            }
        }
        match fs::linkat(parent, temp_name, parent, file_name, AtFlags::empty()) {
            Ok(()) => {
                let _ = fs::unlinkat(parent, temp_name, AtFlags::empty());
                return Ok(());
            }
            Err(Errno::ACCESS | Errno::PERM | Errno::NOSYS | Errno::OPNOTSUPP | Errno::MLINK) => {}
            Err(error) => return Err(map_unix_io(relative, error)),
        }
        publish_after_absence_check(parent, temp_name, file_name, relative)
    }

    pub(super) fn publish_after_absence_check(
        parent: &OwnedFd,
        temp_name: &OsStr,
        file_name: &OsStr,
        relative: &Path,
    ) -> Result<(), FsError> {
        use rustix::io::Errno;
        match fs::statat(parent, file_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => return Err(FsError::AlreadyExists(relative.display().to_string())),
            Err(Errno::NOENT) => {}
            Err(error) => return Err(map_unix_io(relative, error)),
        }
        fs::renameat(parent, temp_name, parent, file_name)
            .map_err(|error| map_unix_io(relative, error))
    }

    fn atomic_write_checked(
        root: &Path,
        relative: &Path,
        bytes: &[u8],
        options: AtomicWriteOptions,
        expected: Option<&RootIdentity>,
    ) -> Result<(), FsError> {
        let (parent, file_name) = open_parent_checked(
            root,
            relative,
            options.create_parents,
            options.dir_mode,
            expected,
        )?;
        validate_optional_regular(&parent, &file_name, relative)?;
        let temp_name = temp_name(&file_name);
        let temp_fd = fs::openat(
            &parent,
            &temp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode(options.file_mode, relative)?,
        )
        .map_err(|error| map_unix_io(relative, error))?;
        let mut temp = std::fs::File::from(temp_fd);
        let result = (|| {
            temp.write_all(bytes)
                .map_err(|error| map_io(relative, error))?;
            temp.sync_all().map_err(|error| map_io(relative, error))?;
            validate_optional_regular(&parent, &file_name, relative)?;
            if options.overwrite {
                fs::renameat(&parent, &temp_name, &parent, &file_name)
                    .map_err(|error| map_unix_io(relative, error))?;
            } else {
                publish_without_replace(&parent, &temp_name, &file_name, relative)?;
            }
            fs::fsync(&parent).map_err(|error| map_unix_io(relative, error))?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::unlinkat(&parent, &temp_name, AtFlags::empty());
        }
        result
    }

    fn atomic_write_stream_checked<F, G>(
        root: &Path,
        relative: &Path,
        options: AtomicWriteOptions,
        expected: &RootIdentity,
        write_body: F,
        before_publish: G,
        fail_parent_sync: bool,
    ) -> Result<(), AtomicPublishError>
    where
        F: FnOnce(&mut std::fs::File) -> Result<(), FsError>,
        G: FnOnce() -> Result<(), FsError>,
    {
        let (parent, file_name) = open_parent_checked(
            root,
            relative,
            options.create_parents,
            options.dir_mode,
            Some(expected),
        )?;
        validate_optional_regular(&parent, &file_name, relative)?;
        let temp_name = temp_name(&file_name);
        let temp_fd = fs::openat(
            &parent,
            &temp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode(options.file_mode, relative)?,
        )
        .map_err(|error| map_unix_io(relative, error))?;
        let mut temp = std::fs::File::from(temp_fd);
        let temp_identity = opened_file_identity(&temp)?;
        let verify_temp = || -> Result<(), FsError> {
            let stat = fs::statat(&parent, &temp_name, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|error| map_unix_io(relative, error))?;
            let current = RootIdentity {
                volume: u64::try_from(stat.st_dev)
                    .map_err(|_| FsError::Io("invalid temp device".into()))?,
                file: u64::try_from(stat.st_ino)
                    .map_err(|_| FsError::Io("invalid temp inode".into()))?,
            };
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
                || stat.st_nlink != 1
                || current != temp_identity
            {
                return Err(FsError::OutsideWorkspace(relative.display().to_string()));
            }
            Ok(())
        };
        let result: Result<(), AtomicPublishError> = (|| {
            write_body(&mut temp)?;
            temp.sync_all().map_err(|error| map_io(relative, error))?;
            before_publish()?;
            verify_temp()?;
            validate_optional_regular(&parent, &file_name, relative)?;
            if options.overwrite {
                fs::renameat(&parent, &temp_name, &parent, &file_name)
                    .map_err(|error| map_unix_io(relative, error))?;
            } else {
                publish_without_replace(&parent, &temp_name, &file_name, relative)?;
            }
            if fail_parent_sync {
                return Err(AtomicPublishError {
                    published: true,
                    error: FsError::Io("injected parent sync failure".into()),
                });
            }
            fs::fsync(&parent).map_err(|error| AtomicPublishError {
                published: true,
                error: map_unix_io(relative, error),
            })?;
            Ok(())
        })();
        if result.is_err() && verify_temp().is_ok() {
            let _ = fs::unlinkat(&parent, &temp_name, AtFlags::empty());
        }
        result
    }

    fn read_file_after_permission_inner<F, R>(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        expected: Option<&FileMutationIdentity>,
        after_permission: F,
        read_body: R,
    ) -> Result<RootedFileSnapshot, RootedFsError>
    where
        F: FnOnce(),
        R: FnOnce(&mut std::fs::File) -> Result<Vec<u8>, RootedFsError>,
    {
        let target_exists = std::fs::symlink_metadata(requested).is_ok();
        if target_exists {
            verify_resolution(requested, approved)?;
        } else {
            verify_parent_resolution(requested, approved)?;
        }
        after_permission();
        // Re-check before resolving the fixed parent fd, then again after the
        // leaf fd is open. The latter closes the permission-check → read gap.
        if target_exists {
            verify_resolution(requested, approved)?;
        } else {
            verify_parent_resolution(requested, approved)?;
        }
        let (parent, file_name) = open_parent_checked(
            root,
            relative,
            false,
            PRIVATE_DIR_MODE,
            expected.map(|value| &value.root),
        )
        .map_err(RootedFsError::Fs)?;
        // Stat without following the final component before opening. Besides
        // rejecting non-regular files, this keeps a FIFO from blocking the
        // synchronous `openat(O_RDONLY)` below while waiting for a writer.
        ensure_read_regular(&parent, &file_name, relative)?;
        let fd = fs::openat(
            &parent,
            &file_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|error| RootedFsError::Fs(map_unix_io(relative, error)))?;
        ensure_opened_regular(&fd, relative).map_err(RootedFsError::Fs)?;
        if target_exists {
            verify_resolution(requested, approved)?;
        } else {
            verify_parent_resolution(requested, approved)?;
        }
        let file = std::fs::File::from(fd);
        if let Some(expected) = expected {
            validate_file_identity(&file, &expected.file).map_err(RootedFsError::Fs)?;
        }
        let metadata = file
            .metadata()
            .map_err(|error| RootedFsError::Fs(map_io(relative, error)))?;
        let mut reader = file;
        let bytes = read_body(&mut reader)?;
        Ok(RootedFileSnapshot {
            size: metadata.len(),
            modified: metadata.modified().ok(),
            mode: Some({
                use std::os::unix::fs::MetadataExt;
                metadata.mode()
            }),
            bytes,
        })
    }

    pub(super) fn read_file_after_permission(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
    ) -> Result<RootedFileSnapshot, RootedFsError> {
        read_file_after_permission_inner(
            root,
            relative,
            requested,
            approved,
            None,
            || {},
            |file| read_snapshot_bytes(file, relative),
        )
    }

    pub(super) fn read_file_after_permission_cancellable(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        should_cancel: impl FnMut() -> bool,
    ) -> Result<RootedFileSnapshot, RootedFsError> {
        read_file_after_permission_inner(
            root,
            relative,
            requested,
            approved,
            None,
            || {},
            |file| read_snapshot_bytes_cancellable(file, relative, should_cancel),
        )
    }

    pub(super) fn read_file_after_permission_pinned(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        expected: &FileMutationIdentity,
    ) -> Result<RootedFileSnapshot, RootedFsError> {
        read_file_after_permission_inner(
            root,
            relative,
            requested,
            approved,
            Some(expected),
            || {},
            |file| read_snapshot_bytes(file, relative),
        )
    }

    pub(super) fn metadata_file_after_permission(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
    ) -> Result<RootedFileMetadata, RootedFsError> {
        verify_resolution(requested, approved)?;
        let (parent, file_name) =
            open_parent(root, relative, false, PRIVATE_DIR_MODE).map_err(RootedFsError::Fs)?;
        let stat = fs::statat(&parent, &file_name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|error| RootedFsError::Fs(map_unix_io(relative, error)))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(RootedFsError::NotRegularFile);
        }
        verify_resolution(requested, approved)?;
        #[cfg(any(target_os = "aix", target_os = "hurd", target_os = "nto"))]
        let (seconds, nanos) = (stat.st_mtim.tv_sec, stat.st_mtim.tv_nsec);
        #[cfg(not(any(target_os = "aix", target_os = "hurd", target_os = "nto")))]
        let (seconds, nanos) = (stat.st_mtime, stat.st_mtime_nsec);
        let modified = u32::try_from(nanos)
            .ok()
            .filter(|nanos| *nanos < 1_000_000_000)
            .and_then(|nanos| {
                if seconds >= 0 {
                    SystemTime::UNIX_EPOCH
                        .checked_add(std::time::Duration::new(seconds.unsigned_abs(), nanos))
                } else {
                    SystemTime::UNIX_EPOCH
                        .checked_sub(std::time::Duration::from_secs(seconds.unsigned_abs()))?
                        .checked_add(std::time::Duration::from_nanos(u64::from(nanos)))
                }
            });
        Ok(RootedFileMetadata {
            size: u64::try_from(stat.st_size)
                .map_err(|_| RootedFsError::Fs(FsError::Io("invalid file size".into())))?,
            modified,
            mode: Some(u32::from(stat.st_mode)),
        })
    }

    fn open_file_after_permission_inner(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        expected: Option<&FileMutationIdentity>,
    ) -> Result<std::fs::File, RootedFsError> {
        let target_exists = std::fs::symlink_metadata(requested).is_ok();
        if target_exists {
            verify_resolution(requested, approved)?;
        } else {
            verify_parent_resolution(requested, approved)?;
        }
        let (parent, file_name) = open_parent_checked(
            root,
            relative,
            false,
            PRIVATE_DIR_MODE,
            expected.map(|identity| &identity.root),
        )
        .map_err(RootedFsError::Fs)?;
        ensure_read_regular(&parent, &file_name, relative)?;
        let fd = fs::openat(
            &parent,
            &file_name,
            // A regular leaf can be swapped for a FIFO after the pre-open
            // check. Nonblocking open lets the descriptor check reject it
            // without waiting for a FIFO writer; regular files are unchanged.
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|error| RootedFsError::Fs(map_unix_io(relative, error)))?;
        ensure_opened_regular(&fd, relative).map_err(RootedFsError::Fs)?;
        if target_exists {
            verify_resolution(requested, approved)?;
        } else {
            verify_parent_resolution(requested, approved)?;
        }
        let file = std::fs::File::from(fd);
        if let Some(expected) = expected {
            if matches!(expected.file, FileIdentity::Missing) {
                return Err(RootedFsError::ContentChanged);
            }
            validate_file_identity(&file, &expected.file).map_err(RootedFsError::Fs)?;
        }
        Ok(file)
    }

    pub(super) fn open_file_after_permission(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
    ) -> Result<std::fs::File, RootedFsError> {
        open_file_after_permission_inner(root, relative, requested, approved, None)
    }

    pub(super) fn open_file_after_permission_pinned(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        expected: &FileMutationIdentity,
    ) -> Result<std::fs::File, RootedFsError> {
        open_file_after_permission_inner(root, relative, requested, approved, Some(expected))
    }

    #[cfg(test)]
    pub(super) fn read_file_after_permission_for_test<F>(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        after_permission: F,
    ) -> Result<RootedFileSnapshot, RootedFsError>
    where
        F: FnOnce(),
    {
        read_file_after_permission_inner(
            root,
            relative,
            requested,
            approved,
            None,
            after_permission,
            |file| read_snapshot_bytes(file, relative),
        )
    }

    fn verify_leaf_at(
        parent: &OwnedFd,
        file_name: &OsStr,
        relative: &Path,
    ) -> Result<(), RootedFsError> {
        match fs::statat(parent, file_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink => {
                Err(RootedFsError::LeafSymlink)
            }
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => Ok(()),
            Ok(_) => Err(RootedFsError::NotRegularFile),
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(RootedFsError::Fs(map_unix_io(relative, error))),
        }
    }

    fn ensure_read_regular(
        parent: &OwnedFd,
        file_name: &OsStr,
        relative: &Path,
    ) -> Result<(), RootedFsError> {
        match fs::statat(parent, file_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => {
                #[cfg(test)]
                run_after_read_regular_check_hook();
                Ok(())
            }
            Ok(_) => Err(RootedFsError::NotRegularFile),
            Err(rustix::io::Errno::NOENT) => Err(RootedFsError::Fs(FsError::NotFound(
                relative.display().to_string(),
            ))),
            Err(error) => Err(RootedFsError::Fs(map_unix_io(relative, error))),
        }
    }

    fn write_file_after_permission_inner<F>(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        bytes: &[u8],
        expected: Option<&FileMutationIdentity>,
        expectation: Option<&RootedWriteExpectation>,
        after_permission: F,
    ) -> Result<RootedWriteResult, RootedFsError>
    where
        F: FnOnce(),
    {
        verify_write_admission(expected, expectation)?;
        let target_exists = std::fs::symlink_metadata(requested).is_ok();
        if target_exists {
            verify_resolution(requested, approved)?;
            verify_leaf_not_symlink(requested)?;
        } else {
            verify_parent_resolution(requested, approved)?;
        }
        after_permission();
        // Missing parents are materialized by the fixed no-follow directory
        // handle chain. Never create them through the requested pathname:
        // doing so would reopen a retargetable ancestor before rooted I/O.
        // `create_dir_all` used by FileWriteTool applies the process umask to
        // 0777, so retain that mode while changing only the resolution
        // primitive to rooted mkdirat.
        let (parent, file_name) = open_parent_checked(
            root,
            relative,
            true,
            0o777,
            expected.map(|value| &value.root),
        )
        .map_err(RootedFsError::Fs)?;
        verify_parent_resolution(requested, approved)?;
        verify_leaf_at(&parent, &file_name, relative)?;
        #[cfg(test)]
        run_after_write_regular_check_hook();
        let fd = fs::openat(
            &parent,
            &file_name,
            (if matches!(expectation, Some(RootedWriteExpectation::Existing { .. })) {
                OFlags::RDWR
            } else {
                OFlags::WRONLY
            }) | OFlags::NONBLOCK
                | OFlags::NOFOLLOW
                | OFlags::CLOEXEC
                | match expectation {
                    Some(RootedWriteExpectation::Missing) => OFlags::CREATE | OFlags::EXCL,
                    Some(RootedWriteExpectation::Existing { .. }) => OFlags::empty(),
                    None => match expected.map(|value| value.file) {
                        Some(FileIdentity::Missing) => OFlags::CREATE | OFlags::EXCL,
                        Some(FileIdentity::Existing(_)) => OFlags::empty(),
                        None => OFlags::CREATE | OFlags::TRUNC,
                    },
                },
            Mode::from_bits_retain(0o666),
        )
        .map_err(|error| {
            if error == rustix::io::Errno::LOOP {
                RootedFsError::LeafSymlink
            } else if expectation.is_some()
                && matches!(error, rustix::io::Errno::EXIST | rustix::io::Errno::NOENT)
            {
                RootedFsError::ContentChanged
            } else {
                RootedFsError::Fs(map_unix_io(relative, error))
            }
        })?;
        ensure_opened_regular(&fd, relative).map_err(RootedFsError::Fs)?;
        if target_exists {
            verify_resolution(requested, approved)?;
        } else {
            verify_parent_resolution(requested, approved)?;
        }
        let mut file = std::fs::File::from(fd);
        if let Some(expected) = expected {
            validate_open_file_single_link(&file).map_err(RootedFsError::Fs)?;
            if matches!(expected.file, FileIdentity::Existing(_)) {
                validate_file_identity(&file, &expected.file).map_err(RootedFsError::Fs)?;
            }
        }
        if let Some(expectation) = expectation {
            verify_write_expectation(&mut file, relative, expectation)?;
        }
        if expected.is_some() || expectation.is_some() {
            file.set_len(0)
                .map_err(|error| RootedFsError::Fs(map_io(relative, error)))?;
        }
        file.write_all(bytes)
            .map_err(|error| RootedFsError::Fs(map_io(relative, error)))?;
        // A parent swap after the fixed dirfd was opened cannot redirect this
        // write, but still fails closed so callers never report success for a
        // path whose approved resolution changed during the operation.
        verify_parent_resolution(requested, approved)?;
        if target_exists {
            verify_resolution(requested, approved)?;
        }
        Ok(RootedWriteResult {
            identity: opened_file_identity(&file).ok(),
            modified: file
                .metadata()
                .ok()
                .and_then(|metadata| metadata.modified().ok()),
            parent: identity_from_fd(&parent, relative)
                .ok()
                .map(|identity| RootedWriteParent {
                    directory: std::fs::File::from(parent),
                    identity,
                }),
        })
    }

    pub(super) fn write_file_after_permission(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        bytes: &[u8],
    ) -> Result<RootedWriteResult, RootedFsError> {
        write_file_after_permission_inner(
            root,
            relative,
            requested,
            approved,
            bytes,
            None,
            None,
            || {},
        )
    }

    pub(super) fn write_file_after_permission_pinned(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        bytes: &[u8],
        expected: &FileMutationIdentity,
    ) -> Result<RootedWriteResult, RootedFsError> {
        write_file_after_permission_inner(
            root,
            relative,
            requested,
            approved,
            bytes,
            Some(expected),
            None,
            || {},
        )
    }

    pub(super) fn write_file_after_permission_checked(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        bytes: &[u8],
        expectation: &RootedWriteExpectation,
    ) -> Result<RootedWriteResult, RootedFsError> {
        write_file_after_permission_inner(
            root,
            relative,
            requested,
            approved,
            bytes,
            None,
            Some(expectation),
            || {},
        )
    }

    pub(super) fn write_file_after_permission_pinned_checked(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        bytes: &[u8],
        expected: &FileMutationIdentity,
        expectation: &RootedWriteExpectation,
    ) -> Result<RootedWriteResult, RootedFsError> {
        write_file_after_permission_inner(
            root,
            relative,
            requested,
            approved,
            bytes,
            Some(expected),
            Some(expectation),
            || {},
        )
    }

    #[cfg(test)]
    pub(super) fn write_file_after_permission_for_test<F>(
        root: &Path,
        relative: &Path,
        requested: &Path,
        approved: &Path,
        bytes: &[u8],
        after_permission: F,
    ) -> Result<RootedWriteResult, RootedFsError>
    where
        F: FnOnce(),
    {
        write_file_after_permission_inner(
            root,
            relative,
            requested,
            approved,
            bytes,
            None,
            None,
            after_permission,
        )
    }

    pub(super) fn remove_file(root: &Path, relative: &Path) -> Result<(), FsError> {
        let (parent, file_name) = open_parent(root, relative, false, PRIVATE_DIR_MODE)?;
        fs::unlinkat(&parent, &file_name, AtFlags::empty())
            .map_err(|error| map_unix_io(relative, error))
    }

    pub(super) fn remove_file_pinned(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
    ) -> Result<(), FsError> {
        let (parent, file_name) =
            open_parent_checked(root, relative, false, PRIVATE_DIR_MODE, expected)?;
        let stat = fs::statat(&parent, &file_name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|error| map_unix_io(relative, error))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_nlink != 1 {
            return Err(FsError::OutsideWorkspace(relative.display().to_string()));
        }
        fs::unlinkat(&parent, &file_name, AtFlags::empty())
            .map_err(|error| map_unix_io(relative, error))
    }

    pub(super) fn prepare_lock_exclusive_pinned(
        root: &Path,
        relative: &Path,
        dir_mode: u32,
        file_mode: u32,
        expected: Option<&RootIdentity>,
    ) -> Result<RootedFileLockRequest, FsError> {
        let (parent, file_name) = open_parent_checked(root, relative, true, dir_mode, expected)?;
        let fd = fs::openat(
            &parent,
            &file_name,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode(file_mode, relative)?,
        )
        .map_err(|error| map_unix_io(relative, error))?;
        ensure_opened_regular(&fd, relative)?;
        let file = std::fs::File::from(fd);
        let guard = RootedFileLock {
            _file: Some(file),
            path: root.join(relative).display().to_string(),
            validation: expected
                .map(|identity| (root.to_path_buf(), relative.to_path_buf(), *identity)),
        };
        Ok(RootedFileLockRequest {
            guard,
            relative: relative.to_path_buf(),
        })
    }

    pub(super) fn try_lock_exclusive(
        root: &Path,
        relative: &Path,
        dir_mode: u32,
        file_mode: u32,
    ) -> Result<RootedFileLock, FsError> {
        let (parent, file_name) = open_parent(root, relative, true, dir_mode)?;
        let fd = fs::openat(
            &parent,
            &file_name,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode(file_mode, relative)?,
        )
        .map_err(|error| map_unix_io(relative, error))?;
        ensure_opened_regular(&fd, relative)?;
        let file = std::fs::File::from(fd);
        file.try_lock_exclusive().map_err(|error| {
            if error.kind() == std::io::ErrorKind::WouldBlock {
                FsError::AlreadyExists(relative.display().to_string())
            } else {
                map_io(relative, error)
            }
        })?;
        Ok(RootedFileLock {
            _file: Some(file),
            path: root.join(relative).display().to_string(),
            validation: None,
        })
    }

    pub(super) fn open_read_file_pinned(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
    ) -> Result<std::fs::File, FsError> {
        let (parent, file_name) =
            open_parent_checked(root, relative, false, PRIVATE_DIR_MODE, expected)?;
        let fd = fs::openat(
            &parent,
            &file_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|error| map_unix_io(relative, error))?;
        ensure_opened_regular(&fd, relative)?;
        Ok(std::fs::File::from(fd))
    }

    pub(super) fn validate_file_single_link(root: &Path, relative: &Path) -> Result<(), FsError> {
        let pin = root_identity(root)?;
        let (parent, file_name) =
            open_parent_checked(root, relative, false, PRIVATE_DIR_MODE, Some(&pin))?;
        // Native lstat accepts unreadable regular collisions. Query the leaf
        // relative to the confined parent, without data access or FIFO opens.
        let stat = fs::statat(&parent, &file_name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|error| map_unix_io(relative, error))?;
        if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile && stat.st_nlink == 1 {
            Ok(())
        } else {
            Err(FsError::OutsideWorkspace(relative.display().to_string()))
        }
    }

    pub(super) fn sync_parent_pinned(
        root: &Path,
        relative: &Path,
        expected: Option<&RootIdentity>,
    ) -> Result<(), FsError> {
        let (parent, _file_name) =
            open_parent_checked(root, relative, false, PRIVATE_DIR_MODE, expected)?;
        fs::fsync(&parent).map_err(|error| map_unix_io(relative, error))
    }

    pub(super) fn truncate_file_pinned(
        root: &Path,
        relative: &Path,
        length: u64,
        expected: Option<&RootIdentity>,
    ) -> Result<(), FsError> {
        let (parent, file_name) =
            open_parent_checked(root, relative, false, PRIVATE_DIR_MODE, expected)?;
        let fd = fs::openat(
            &parent,
            &file_name,
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| map_unix_io(relative, error))?;
        ensure_opened_regular(&fd, relative)?;
        let file = std::fs::File::from(fd);
        file.set_len(length)
            .map_err(|error| map_io(relative, error))?;
        file.sync_all().map_err(|error| map_io(relative, error))
    }
}

#[cfg(all(not(unix), not(windows)))]
mod imp {
    use super::*;

    fn unsupported() -> FsError {
        FsError::Io("root-confined filesystem operations are unsupported on this platform".into())
    }

    pub(super) fn root_identity(_root: &Path) -> Result<RootIdentity, FsError> {
        Err(unsupported())
    }

    pub(super) fn ensure_private_directory(
        _root: &Path,
        _relative: &Path,
        _dir_mode: u32,
    ) -> Result<RootIdentity, FsError> {
        Err(unsupported())
    }

    pub(super) fn ensure_directory_identity_pinned(
        _root: &Path,
        _relative: &Path,
        _expected: &RootIdentity,
    ) -> Result<RootIdentity, FsError> {
        Err(unsupported())
    }

    pub(super) fn create_directory_new_pinned(
        _root: &Path,
        _relative: &Path,
        _dir_mode: u32,
        _expected_root: &RootIdentity,
    ) -> Result<std::fs::File, FsError> {
        Err(unsupported())
    }

    pub(super) fn remove_tree_pinned(
        _root: &Path,
        _relative: &Path,
        _expected_root: &RootIdentity,
        _directory: &std::fs::File,
    ) -> Result<(), FsError> {
        Err(unsupported())
    }

    pub(super) fn lock_exclusive(
        _root: &Path,
        _relative: &Path,
        _dir_mode: u32,
        _file_mode: u32,
    ) -> Result<RootedFileLock, FsError> {
        Err(unsupported())
    }

    pub(super) fn read_file_after_permission(
        _root: &Path,
        _relative: &Path,
        _requested: &Path,
        _approved: &Path,
    ) -> Result<RootedFileSnapshot, RootedFsError> {
        Err(RootedFsError::Fs(unsupported()))
    }

    pub(super) fn read_file_after_permission_cancellable(
        _root: &Path,
        _relative: &Path,
        _requested: &Path,
        _approved: &Path,
        _should_cancel: impl FnMut() -> bool,
    ) -> Result<RootedFileSnapshot, RootedFsError> {
        Err(RootedFsError::Fs(unsupported()))
    }

    pub(super) fn open_file_after_permission(
        _root: &Path,
        _relative: &Path,
        _requested: &Path,
        _approved: &Path,
    ) -> Result<std::fs::File, RootedFsError> {
        Err(RootedFsError::Fs(unsupported()))
    }

    pub(super) fn open_file_after_permission_pinned(
        _root: &Path,
        _relative: &Path,
        _requested: &Path,
        _approved: &Path,
        _expected: &FileMutationIdentity,
    ) -> Result<std::fs::File, RootedFsError> {
        Err(RootedFsError::Fs(unsupported()))
    }

    pub(super) fn metadata_file_after_permission(
        _root: &Path,
        _relative: &Path,
        _requested: &Path,
        _approved: &Path,
    ) -> Result<RootedFileMetadata, RootedFsError> {
        Err(RootedFsError::Fs(unsupported()))
    }

    #[cfg(test)]
    pub(super) fn read_file_after_permission_for_test<F>(
        _root: &Path,
        _relative: &Path,
        _requested: &Path,
        _approved: &Path,
        _after_permission: F,
    ) -> Result<RootedFileSnapshot, RootedFsError>
    where
        F: FnOnce(),
    {
        Err(RootedFsError::Fs(unsupported()))
    }

    pub(super) fn read_to_string(_root: &Path, _relative: &Path) -> Result<String, FsError> {
        Err(unsupported())
    }

    pub(super) fn read_to_string_limited(
        _root: &Path,
        _relative: &Path,
        _max_bytes: u64,
    ) -> Result<String, FsError> {
        Err(unsupported())
    }

    pub(super) fn read_tail_bytes(
        _root: &Path,
        _relative: &Path,
        _max_bytes: u64,
    ) -> Result<Vec<u8>, FsError> {
        Err(unsupported())
    }

    pub(super) fn open_recovery_file(
        _root: &Path,
        _relative: &Path,
        _expected: &RootIdentity,
    ) -> Result<std::fs::File, FsError> {
        Err(unsupported())
    }
    pub(super) fn atomic_write_pinned(
        _root: &Path,
        _relative: &Path,
        _bytes: &[u8],
        _options: AtomicWriteOptions,
        _expected: &RootIdentity,
    ) -> Result<(), FsError> {
        Err(unsupported())
    }
    pub(super) fn atomic_write_stream_pinned<F>(
        _root: &Path,
        _relative: &Path,
        _options: AtomicWriteOptions,
        _expected: &RootIdentity,
        _write_body: F,
    ) -> Result<(), FsError>
    where
        F: FnOnce(&mut std::fs::File) -> Result<(), FsError>,
    {
        Err(unsupported())
    }

    pub(super) fn atomic_write_stream_pinned_checked<F, G>(
        _root: &Path,
        _relative: &Path,
        _options: AtomicWriteOptions,
        _expected: &RootIdentity,
        _write_body: F,
        _before_publish: G,
    ) -> Result<(), AtomicPublishError>
    where
        F: FnOnce(&mut std::fs::File) -> Result<(), FsError>,
        G: FnOnce() -> Result<(), FsError>,
    {
        Err(unsupported().into())
    }
    pub(super) fn atomic_write(
        _root: &Path,
        _relative: &Path,
        _bytes: &[u8],
        _options: AtomicWriteOptions,
    ) -> Result<(), FsError> {
        Err(unsupported())
    }

    pub(super) fn create_new_file(_root: &Path, _relative: &Path) -> Result<(), FsError> {
        Err(unsupported())
    }

    pub(super) fn create_new_file_pinned(
        _root: &Path,
        _relative: &Path,
        _expected: Option<&RootIdentity>,
    ) -> Result<(), FsError> {
        Err(unsupported())
    }

    pub(super) fn open_create_new_file_pinned(
        _root: &Path,
        _relative: &Path,
        _expected: Option<&RootIdentity>,
    ) -> Result<std::fs::File, FsError> {
        Err(unsupported())
    }

    pub(super) fn append_file(
        _root: &Path,
        _relative: &Path,
        _content: &str,
    ) -> Result<(), FsError> {
        Err(unsupported())
    }

    pub(super) fn append_file_bytes(
        _root: &Path,
        _relative: &Path,
        _content: &[u8],
    ) -> Result<(), FsError> {
        Err(unsupported())
    }

    pub(super) fn append_file_pinned(
        _root: &Path,
        _relative: &Path,
        _content: &str,
        _expected: Option<&RootIdentity>,
    ) -> Result<(), FsError> {
        Err(unsupported())
    }

    pub(super) fn open_append_file_pinned(
        _root: &Path,
        _relative: &Path,
        _expected: Option<&RootIdentity>,
        _require_single_link: bool,
    ) -> Result<std::fs::File, FsError> {
        Err(unsupported())
    }

    pub(super) fn read_to_string_pinned(
        _root: &Path,
        _relative: &Path,
        _expected: Option<&RootIdentity>,
    ) -> Result<String, FsError> {
        Err(unsupported())
    }

    pub(super) fn write_file_after_permission(
        _root: &Path,
        _relative: &Path,
        _requested: &Path,
        _approved: &Path,
        _bytes: &[u8],
    ) -> Result<RootedWriteResult, RootedFsError> {
        Err(RootedFsError::Fs(unsupported()))
    }

    #[cfg(test)]
    pub(super) fn write_file_after_permission_for_test<F>(
        _root: &Path,
        _relative: &Path,
        _requested: &Path,
        _approved: &Path,
        _bytes: &[u8],
        _after_permission: F,
    ) -> Result<RootedWriteResult, RootedFsError>
    where
        F: FnOnce(),
    {
        Err(RootedFsError::Fs(unsupported()))
    }

    pub(super) fn remove_file(_root: &Path, _relative: &Path) -> Result<(), FsError> {
        Err(unsupported())
    }

    pub(super) fn remove_file_pinned(
        _root: &Path,
        _relative: &Path,
        _expected: Option<&RootIdentity>,
    ) -> Result<(), FsError> {
        Err(unsupported())
    }

    pub(super) fn prepare_lock_exclusive_pinned(
        _root: &Path,
        _relative: &Path,
        _dir_mode: u32,
        _file_mode: u32,
        _expected: Option<&RootIdentity>,
    ) -> Result<RootedFileLockRequest, FsError> {
        Err(unsupported())
    }

    pub(super) fn try_lock_exclusive(
        _root: &Path,
        _relative: &Path,
        _dir_mode: u32,
        _file_mode: u32,
    ) -> Result<RootedFileLock, FsError> {
        Err(unsupported())
    }

    pub(super) fn open_read_file_pinned(
        _root: &Path,
        _relative: &Path,
        _expected: Option<&RootIdentity>,
    ) -> Result<std::fs::File, FsError> {
        Err(unsupported())
    }

    pub(super) fn sync_parent_pinned(
        _root: &Path,
        _relative: &Path,
        _expected: Option<&RootIdentity>,
    ) -> Result<(), FsError> {
        Err(unsupported())
    }

    pub(super) fn truncate_file_pinned(
        _root: &Path,
        _relative: &Path,
        _length: u64,
        _expected: Option<&RootIdentity>,
    ) -> Result<(), FsError> {
        Err(unsupported())
    }
}

#[cfg(test)]
mod tests {
    mod metadata_tests {
        use super::super::*;

        #[test]
        fn regular_file_metadata_matches_without_reading_contents() {
            let directory = tempfile::tempdir().unwrap();
            let root = directory.path().canonicalize().unwrap();
            let relative = Path::new("candidate.txt");
            let target = root.join(relative);
            std::fs::write(&target, b"metadata only").unwrap();
            let expected = std::fs::metadata(&target).unwrap();
            let actual = metadata_file_after_permission(&root, relative, &target, &target).unwrap();
            assert_eq!(actual.size, expected.len());
            assert_eq!(actual.modified, expected.modified().ok());
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                assert_eq!(actual.mode, Some(expected.mode()));
            }

            let subdirectory = root.join("directory");
            std::fs::create_dir(&subdirectory).unwrap();
            assert!(matches!(
                metadata_file_after_permission(
                    &root,
                    Path::new("directory"),
                    &subdirectory,
                    &subdirectory,
                ),
                Err(RootedFsError::NotRegularFile)
            ));
        }

        #[cfg(unix)]
        #[test]
        fn metadata_does_not_require_regular_file_read_bits() {
            use std::os::unix::fs::PermissionsExt;

            let directory = tempfile::tempdir().unwrap();
            let root = directory.path().canonicalize().unwrap();
            let relative = Path::new("unreadable.txt");
            let target = root.join(relative);
            std::fs::write(&target, b"not opened for content").unwrap();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o0)).unwrap();
            let actual = metadata_file_after_permission(&root, relative, &target, &target).unwrap();
            assert_eq!(actual.size, 22);
            assert_eq!(actual.mode.unwrap() & 0o777, 0);
            assert_eq!(
                actual.modified,
                std::fs::metadata(&target).unwrap().modified().ok()
            );
        }

        #[cfg(windows)]
        #[test]
        fn metadata_does_not_require_windows_file_read_data() {
            struct DenyGuard(PathBuf);
            impl Drop for DenyGuard {
                fn drop(&mut self) {
                    let _ = std::process::Command::new("icacls")
                        .arg(&self.0)
                        .args(["/remove:d", "*S-1-3-4"])
                        .output();
                }
            }

            let directory = tempfile::tempdir().unwrap();
            let root = directory.path().canonicalize().unwrap();
            let relative = Path::new("unreadable.txt");
            let target = root.join(relative);
            std::fs::write(&target, b"not opened for content").unwrap();
            // OWNER RIGHTS applies to this fixture's owner without relying on
            // the account's localized name. Deny read-data only, leaving
            // FILE_READ_ATTRIBUTES and SYNCHRONIZE available for metadata.
            let output = std::process::Command::new("icacls")
                .arg(&target)
                .args(["/deny", "*S-1-3-4:(RD)"])
                .output()
                .unwrap();
            let _guard = DenyGuard(target.clone());
            assert!(output.status.success(), "{output:?}");
            assert!(std::fs::File::open(&target).is_err());
            let actual = metadata_file_after_permission(&root, relative, &target, &target).unwrap();
            assert_eq!(actual.size, 22);
            assert_eq!(
                actual.modified,
                std::fs::metadata(&target).unwrap().modified().ok()
            );
        }

        #[cfg(windows)]
        #[test]
        fn metadata_rejects_junction_parents() {
            let directory = tempfile::tempdir().unwrap();
            let root = directory.path().canonicalize().unwrap();
            let real = root.join("real");
            std::fs::create_dir(&real).unwrap();
            let target = real.join("candidate.txt");
            std::fs::write(&target, b"approved").unwrap();
            let alias = root.join("alias");
            if !super::create_junction(&alias, &real) {
                return;
            }
            let result = metadata_file_after_permission(
                &root,
                Path::new("alias/candidate.txt"),
                &alias.join("candidate.txt"),
                &target,
            );
            std::fs::remove_dir(&alias).unwrap();
            assert!(result.is_err());
        }

        #[cfg(unix)]
        #[test]
        fn metadata_preserves_modification_times_before_the_epoch() {
            let directory = tempfile::tempdir().unwrap();
            let root = directory.path().canonicalize().unwrap();
            let relative = Path::new("old.txt");
            let target = root.join(relative);
            let file = std::fs::File::create(&target).unwrap();
            file.set_modified(SystemTime::UNIX_EPOCH - std::time::Duration::from_millis(750))
                .unwrap();
            let actual = metadata_file_after_permission(&root, relative, &target, &target).unwrap();
            assert_eq!(actual.modified, file.metadata().unwrap().modified().ok());
        }

        #[cfg(unix)]
        #[test]
        fn metadata_rejects_unresolved_leaf_and_parent_symlinks() {
            let directory = tempfile::tempdir().unwrap();
            let root = directory.path().canonicalize().unwrap();
            let real = root.join("real");
            std::fs::create_dir(&real).unwrap();
            let target = real.join("candidate.txt");
            std::fs::write(&target, b"approved").unwrap();
            let leaf = root.join("leaf.txt");
            std::os::unix::fs::symlink(&target, &leaf).unwrap();
            assert!(matches!(
                metadata_file_after_permission(&root, Path::new("leaf.txt"), &leaf, &target),
                Err(RootedFsError::NotRegularFile)
            ));
            let parent = root.join("alias");
            std::os::unix::fs::symlink(&real, &parent).unwrap();
            assert!(metadata_file_after_permission(
                &root,
                Path::new("alias/candidate.txt"),
                &parent.join("candidate.txt"),
                &target,
            )
            .is_err());
            // As for content reads, an already-approved lexical alias can be
            // queried using its canonical root-relative target.
            assert_eq!(
                metadata_file_after_permission(
                    &root,
                    Path::new("real/candidate.txt"),
                    &leaf,
                    &target,
                )
                .unwrap()
                .size,
                8
            );
            std::fs::remove_file(&leaf).unwrap();
            let outside = tempfile::tempdir().unwrap();
            let outside_file = outside.path().join("candidate.txt");
            std::fs::write(&outside_file, b"outside").unwrap();
            std::os::unix::fs::symlink(&outside_file, &leaf).unwrap();
            assert!(matches!(
                metadata_file_after_permission(
                    &root,
                    Path::new("real/candidate.txt"),
                    &leaf,
                    &target,
                ),
                Err(RootedFsError::SymlinkResolutionChanged)
            ));
        }

        #[cfg(unix)]
        #[test]
        fn metadata_rejects_nonregular_files_without_opening_them() {
            let directory = tempfile::tempdir().unwrap();
            let root = directory.path().canonicalize().unwrap();
            let relative = Path::new("s");
            let target = root.join(relative);
            let _socket = std::os::unix::net::UnixListener::bind(&target).unwrap();
            assert!(matches!(
                metadata_file_after_permission(&root, relative, &target, &target),
                Err(RootedFsError::NotRegularFile)
            ));
        }

        #[test]
        fn pinned_opener_rejects_stale_root_leaf_and_missing_admission() {
            let directory = tempfile::tempdir().unwrap();
            let root = directory.path().canonicalize().unwrap();
            let relative = Path::new("candidate.txt");
            let target = root.join(relative);
            std::fs::write(&target, b"admitted").unwrap();
            let root_pin = root_identity(&root).unwrap();
            let pin = FileMutationIdentity {
                root: root_pin,
                file: file_identity_pinned(&root, relative, &root_pin).unwrap(),
            };
            let mut file =
                open_file_after_permission_pinned(&root, relative, &target, &target, &pin).unwrap();
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, b"admitted");
            drop(file);

            std::fs::rename(&target, root.join("old.txt")).unwrap();
            std::fs::write(&target, b"replacement").unwrap();
            assert!(
                open_file_after_permission_pinned(&root, relative, &target, &target, &pin).is_err()
            );
            let other = tempfile::tempdir().unwrap();
            let wrong_root_pin = FileMutationIdentity {
                root: root_identity(other.path()).unwrap(),
                file: file_identity_pinned(&root, relative, &root_pin).unwrap(),
            };
            assert!(open_file_after_permission_pinned(
                &root,
                relative,
                &target,
                &target,
                &wrong_root_pin,
            )
            .is_err());

            let missing_pin = FileMutationIdentity {
                root: root_pin,
                file: FileIdentity::Missing,
            };
            assert!(matches!(
                open_file_after_permission_pinned(&root, relative, &target, &target, &missing_pin),
                Err(RootedFsError::ContentChanged)
            ));
            std::fs::remove_file(&target).unwrap();
            assert!(matches!(
                open_file_after_permission_pinned(&root, relative, &target, &target, &missing_pin),
                Err(RootedFsError::Fs(FsError::NotFound(_)))
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn memory_pinned_file_io_rejects_replaced_roots_and_new_hard_links() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("memory");
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let root_pin = super::root_identity(&root).unwrap();
        let pin = super::FileMutationIdentity {
            root: root_pin,
            file: super::FileIdentity::Missing,
        };
        let relative = std::path::Path::new("topic.md");
        let target = root.join(relative);
        let outside = temp.path().join("outside.md");
        std::fs::write(&outside, "preserve").unwrap();
        std::fs::hard_link(&outside, &target).unwrap();
        assert!(
            super::read_file_after_permission_pinned(&root, relative, &target, &target, &pin)
                .is_err()
        );
        assert!(super::write_file_after_permission_pinned(
            &root, relative, &target, &target, b"changed", &pin
        )
        .is_err());
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "preserve");
        std::fs::remove_file(&target).unwrap();
        std::fs::rename(&root, temp.path().join("old-memory")).unwrap();
        std::fs::create_dir(&root).unwrap();
        std::fs::write(&target, "replacement").unwrap();
        assert!(
            super::read_file_after_permission_pinned(&root, relative, &target, &target, &pin)
                .is_err()
        );
        assert!(super::write_file_after_permission_pinned(
            &root, relative, &target, &target, b"changed", &pin
        )
        .is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "replacement");
    }

    #[cfg(unix)]
    #[test]
    fn memory_pinned_file_write_creates_missing_parents_and_keeps_receipts() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let root_pin = super::root_identity(&root).unwrap();
        let pin = super::FileMutationIdentity {
            root: root_pin,
            file: super::FileIdentity::Missing,
        };
        let relative = std::path::Path::new("nested/topic.md");
        let target = root.join(relative);
        let result = super::write_file_after_permission_pinned(
            &root, relative, &target, &target, b"memory", &pin,
        )
        .unwrap();
        assert!(result.parent.is_some());
        let pin = super::FileMutationIdentity {
            root: root_pin,
            file: super::file_identity_pinned(&root, relative, &root_pin).unwrap(),
        };
        let read =
            super::read_file_after_permission_pinned(&root, relative, &target, &target, &pin)
                .unwrap();
        assert_eq!(read.bytes, b"memory");
    }

    #[cfg(unix)]
    #[test]
    fn dropping_lock_releases_it_when_a_duplicate_descriptor_is_open() {
        let directory = tempfile::tempdir().unwrap();
        let path = std::path::Path::new("lease.lock");
        let lock = super::try_lock_exclusive(directory.path(), path, 0o700, 0o600).unwrap();
        // A forked child can temporarily keep this same open-file description
        // even when the original descriptor has close-on-exec set.
        let duplicate = lock._file.as_ref().unwrap().try_clone().unwrap();
        assert!(matches!(
            super::try_lock_exclusive(directory.path(), path, 0o700, 0o600),
            Err(super::FsError::AlreadyExists(_))
        ));

        drop(lock);
        let replacement = super::try_lock_exclusive(directory.path(), path, 0o700, 0o600)
            .expect("dropping the lock must release it even while the duplicate is open");
        drop(duplicate);
        assert!(matches!(
            super::try_lock_exclusive(directory.path(), path, 0o700, 0o600),
            Err(super::FsError::AlreadyExists(_))
        ));
        drop(replacement);
        assert!(super::try_lock_exclusive(directory.path(), path, 0o700, 0o600).is_ok());
    }

    #[test]
    fn into_file_transfers_the_lock_until_the_new_owner_releases_it() {
        let directory = tempfile::tempdir().unwrap();
        let path = std::path::Path::new("lease.lock");
        let lock = super::try_lock_exclusive(directory.path(), path, 0o700, 0o600).unwrap();
        let file = lock.into_file();
        assert!(matches!(
            super::try_lock_exclusive(directory.path(), path, 0o700, 0o600),
            Err(super::FsError::AlreadyExists(_))
        ));
        fs2::FileExt::unlock(&file).unwrap();
        assert!(super::try_lock_exclusive(directory.path(), path, 0o700, 0o600).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn durable_append_rejects_hard_link_without_changing_target() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("business-data");
        let ledger = directory.path().join("ledger.jsonl");
        std::fs::write(&target, "preserve me\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::fs::hard_link(&target, &ledger).unwrap();
        let before = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert!(append_file_durable(directory.path(), Path::new("ledger.jsonl"), "bad\n").is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"preserve me\n");
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            before
        );
    }

    #[test]
    fn checked_ledger_requires_the_captured_file_even_when_replacement_bytes_match() {
        let dir = tempfile::tempdir().unwrap();
        let relative = Path::new("owners.jsonl");
        let missing = read_file_single_link_checked(dir.path(), relative).unwrap();
        assert!(missing.content.is_none());
        append_or_sync_file_durable_checked(dir.path(), relative, &missing, Some("owner\n"))
            .unwrap();
        let snapshot = read_file_single_link_checked(dir.path(), relative).unwrap();
        append_or_sync_file_durable_checked(dir.path(), relative, &snapshot, None).unwrap();
        std::fs::rename(dir.path().join(relative), dir.path().join("old")).unwrap();
        std::fs::write(dir.path().join(relative), "owner\n").unwrap();
        assert!(append_or_sync_file_durable_checked(
            dir.path(),
            relative,
            &snapshot,
            Some("other\n")
        )
        .is_err());
        assert_eq!(
            std::fs::read(dir.path().join(relative)).unwrap(),
            b"owner\n"
        );
        assert_eq!(std::fs::read(dir.path().join("old")).unwrap(), b"owner\n");
    }

    #[test]
    fn checked_ledger_missing_snapshot_cannot_create_in_replaced_root() {
        let container = tempfile::tempdir().unwrap();
        let root = container.path().join("scope");
        std::fs::create_dir(&root).unwrap();
        let leaf = Path::new("owners.jsonl");
        let missing = read_file_single_link_checked(&root, leaf).unwrap();
        assert!(missing.content.is_none());
        std::fs::rename(&root, container.path().join("previous")).unwrap();
        std::fs::create_dir(&root).unwrap();
        assert!(
            append_or_sync_file_durable_checked(&root, leaf, &missing, Some("owner\n")).is_err()
        );
        assert!(!root.join(leaf).exists());
        assert!(!container.path().join("previous").join(leaf).exists());
    }

    #[cfg(unix)]
    #[test]
    fn checked_ledger_rejects_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("owners.jsonl");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        let root = dir.path().to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = read_file_single_link_checked(&root, Path::new("owners.jsonl"));
            let transcript = open_read_file_pinned(&root, Path::new("owners.jsonl"), None);
            tx.send(result.is_err() && transcript.is_err()).unwrap();
        });
        assert!(rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap());
    }

    #[test]
    fn new_directory_handle_refuses_existing_entries_and_wrong_root() {
        let root = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let pin = root_identity(root.path()).unwrap();
        assert!(create_directory_new_pinned(
            root.path(),
            Path::new("scope"),
            0o700,
            &root_identity(other.path()).unwrap()
        )
        .is_err());
        assert!(!root.path().join("scope").exists());
        let directory =
            create_directory_new_pinned(root.path(), Path::new("scope"), 0o700, &pin).unwrap();
        assert!(directory.metadata().unwrap().is_dir());
        assert!(matches!(
            create_directory_new_pinned(root.path(), Path::new("scope"), 0o700, &pin),
            Err(FsError::AlreadyExists(_))
        ));
        std::fs::write(root.path().join("scope/data"), "owned").unwrap();
        remove_tree_pinned(root.path(), Path::new("scope"), &pin, &directory).unwrap();
        drop(directory); // Windows closes the retained handle to finish deletion.
        assert!(!root.path().join("scope").exists());
    }

    #[test]
    fn tree_replacement_is_not_mistaken_for_the_retained_directory() {
        let root = tempfile::tempdir().unwrap();
        let pin = root_identity(root.path()).unwrap();
        let directory =
            create_directory_new_pinned(root.path(), Path::new("scope"), 0o700, &pin).unwrap();
        std::fs::write(root.path().join("scope/owned"), "original").unwrap();
        std::fs::rename(root.path().join("scope"), root.path().join("moved")).unwrap();
        std::fs::create_dir(root.path().join("scope")).unwrap();
        std::fs::write(root.path().join("scope/user-data"), "preserve").unwrap();
        assert!(remove_tree_pinned(root.path(), Path::new("scope"), &pin, &directory).is_err());
        assert_eq!(
            std::fs::read(root.path().join("moved/owned")).unwrap(),
            b"original"
        );
        assert_eq!(
            std::fs::read(root.path().join("scope/user-data")).unwrap(),
            b"preserve"
        );
    }

    // Windows does not rename a folder while a handle below it is open.
    #[cfg(unix)]
    #[test]
    fn tree_removal_refuses_a_replaced_workspace_before_deleting_children() {
        let container = tempfile::tempdir().unwrap();
        let root = container.path().join("workspace");
        std::fs::create_dir(&root).unwrap();
        let pin = root_identity(&root).unwrap();
        let directory =
            create_directory_new_pinned(&root, Path::new("scope"), 0o700, &pin).unwrap();
        std::fs::write(root.join("scope/source"), "original").unwrap();
        std::fs::rename(&root, container.path().join("previous")).unwrap();
        std::fs::create_dir_all(root.join("scope")).unwrap();
        std::fs::write(root.join("scope/business"), "preserve").unwrap();
        assert!(remove_tree_pinned(&root, Path::new("scope"), &pin, &directory).is_err());
        assert_eq!(
            std::fs::read(root.join("scope/business")).unwrap(),
            b"preserve"
        );
        assert_eq!(
            std::fs::read(container.path().join("previous/scope/source")).unwrap(),
            b"original"
        );
    }

    #[cfg(unix)]
    #[test]
    fn tree_removal_unlinks_child_links_but_refuses_root_and_parent_links() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("business"), "preserve").unwrap();
        let pin = root_identity(root.path()).unwrap();
        symlink(outside.path(), root.path().join("scope")).unwrap();
        assert!(create_directory_new_pinned(root.path(), Path::new("scope"), 0o700, &pin).is_err());
        assert!(
            create_directory_new_pinned(root.path(), Path::new("scope/child"), 0o700, &pin)
                .is_err()
        );
        std::fs::remove_file(root.path().join("scope")).unwrap();
        let directory =
            create_directory_new_pinned(root.path(), Path::new("scope"), 0o700, &pin).unwrap();
        std::fs::create_dir(root.path().join("scope/cache")).unwrap();
        std::fs::write(root.path().join("scope/cache/module.pyc"), b"derived").unwrap();
        symlink(outside.path(), root.path().join("scope/outside")).unwrap();
        remove_tree_pinned(root.path(), Path::new("scope"), &pin, &directory).unwrap();
        assert_eq!(
            std::fs::read(outside.path().join("business")).unwrap(),
            b"preserve"
        );
    }

    #[cfg(unix)]
    #[test]
    fn handback_exclusive_handle_keeps_original_inode_after_leaf_replacement() {
        use std::io::Write;
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("tool-results");
        std::fs::create_dir(&root).unwrap();
        let leaf = Path::new("toolu-report.txt");
        let mut file = open_create_new_file_pinned(&root, leaf, None).unwrap();
        assert!(matches!(
            open_create_new_file_pinned(&root, leaf, None),
            Err(FsError::AlreadyExists(_))
        ));
        let allocated = root.join("allocated.txt");
        std::fs::rename(root.join(leaf), &allocated).unwrap();
        let outside = directory.path().join("outside.txt");
        std::fs::write(&outside, "unchanged").unwrap();
        symlink(&outside, root.join(leaf)).unwrap();
        file.write_all("full report 😀".as_bytes()).unwrap();
        file.flush().unwrap();
        assert_eq!(
            std::fs::read_to_string(allocated).unwrap(),
            "full report 😀"
        );
        assert_eq!(std::fs::read_to_string(outside).unwrap(), "unchanged");
        assert!(open_create_new_file_pinned(&root, leaf, None).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_transcript_symlink_creation_failure_preserves_plain_spool() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("tasks");
        std::fs::create_dir(&root).unwrap();
        let target = directory.path().join("agent.jsonl");
        std::fs::write(&target, "transcript").unwrap();
        let name = Path::new("afallback.output");
        std::fs::write(root.join(name), "ordinary spool").unwrap();
        let pin = root_identity(&root).unwrap();
        let mut attempted = false;
        let result =
            imp::link_task_transcript_with_create(&root, name, Some(&pin), &target, |_, _| {
                attempted = true;
                Err(std::io::Error::from_raw_os_error(1314))
            });
        assert!(attempted);
        assert!(result.is_err());
        assert!(std::fs::symlink_metadata(root.join(name))
            .unwrap()
            .file_type()
            .is_file());
        assert_eq!(
            std::fs::read_to_string(root.join(name)).unwrap(),
            "ordinary spool"
        );
        assert_eq!(
            std::fs::read_dir(&root).unwrap().count(),
            1,
            "failed creation leaves no temporary link"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_adopted_output_keeps_live_file_and_recovers_exact_link() {
        use std::io::{Read, Seek, SeekFrom, Write};
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("tasks");
        std::fs::create_dir(&root).unwrap();
        let target = directory.path().join("live.output");
        let mut writer = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&target)
            .unwrap();
        writer.write_all(b"before").unwrap();
        let pin = root_identity(&root).unwrap();
        let name = Path::new("blive.output");
        let mut held = adopt_task_output_link(&root, name, Some(&pin), &target).unwrap();
        assert!(!std::fs::symlink_metadata(root.join(name))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(file_link_count(&held).unwrap(), 2);
        writer.write_all(b" after").unwrap();
        writer.flush().unwrap();
        validate_task_output_link(&root, name, Some(&pin), &target, &held).unwrap();
        let mut text = String::new();
        held.read_to_string(&mut text).unwrap();
        assert_eq!(text, "before after");
        drop(held);
        let mut restored = adopt_task_output_link(&root, name, Some(&pin), &target).unwrap();
        restored.seek(SeekFrom::Start(0)).unwrap();
        text.clear();
        restored.read_to_string(&mut text).unwrap();
        assert_eq!(text, "before after");
        let other = directory.path().join("other.output");
        std::fs::write(&other, "other").unwrap();
        assert!(adopt_task_output_link(&root, name, Some(&pin), &other).is_err());
        let collision = Path::new("bcollision.output");
        std::fs::write(root.join(collision), "keep").unwrap();
        assert!(adopt_task_output_link(&root, collision, Some(&pin), &target).is_err());
        assert_eq!(
            std::fs::read_to_string(root.join(collision)).unwrap(),
            "keep"
        );
        std::fs::rename(&target, directory.path().join("old.output")).unwrap();
        std::fs::write(&target, "replacement").unwrap();
        assert!(validate_task_output_link(&root, name, Some(&pin), &target, &restored).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_transcript_link_replaces_spool_and_rejects_destination_swap() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("tasks");
        std::fs::create_dir(&root).unwrap();
        let target = directory.path().join("agent.jsonl");
        std::fs::write(&target, "transcript").unwrap();
        let name = Path::new("atranscript.output");
        std::fs::write(root.join(name), "spool").unwrap();
        let pin = root_identity(&root).unwrap();
        // Windows may intentionally deny symlink creation. Exercise the exact
        // failed-create preservation separately below; do not substitute a hard link.
        let probe = root.join("symlink-privilege-probe");
        if let Err(error) = std::os::windows::fs::symlink_file(&target, &probe) {
            assert_eq!(
                error.raw_os_error(),
                Some(1314),
                "unexpected symlink probe error: {error}"
            );
            assert!(link_task_transcript(&root, name, Some(&pin), &target).is_err());
            assert_eq!(std::fs::read_to_string(root.join(name)).unwrap(), "spool");
            eprintln!(
                "Windows symlink privilege unavailable: success branch requires Developer Mode or symlink privilege"
            );
            return;
        }
        std::fs::remove_file(probe).unwrap();
        let held = link_task_transcript(&root, name, Some(&pin), &target).unwrap();
        assert!(std::fs::symlink_metadata(root.join(name))
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(
            std::fs::read_to_string(root.join(name)).unwrap(),
            "transcript"
        );
        {
            use std::io::Write;
            let mut writer = std::fs::OpenOptions::new()
                .append(true)
                .open(&target)
                .unwrap();
            writer.write_all(b" later").unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(root.join(name)).unwrap(),
            "transcript later"
        );
        validate_task_output_link(&root, name, Some(&pin), &target, &held).unwrap();
        std::fs::remove_file(root.join(name)).unwrap();
        std::fs::write(root.join(name), "replacement").unwrap();
        assert!(validate_task_output_link(&root, name, Some(&pin), &target, &held).is_err());
        assert!(adopt_task_output_link(
            &root,
            Path::new("brelative.output"),
            Some(&pin),
            Path::new("relative.output")
        )
        .is_err());
        let wrong_pin = root_identity(directory.path()).unwrap();
        assert!(adopt_task_output_link(
            &root,
            Path::new("bwrongroot.output"),
            Some(&wrong_pin),
            &target
        )
        .is_err());
    }

    use super::*;

    #[cfg(unix)]
    #[test]
    fn task_transcript_link_requires_absolute_target_before_replacing_output() {
        use std::io::Read;
        // A real existing relative source makes removing the public guard
        // observable: the lower helper otherwise opens it via cwd and writes
        // a link whose relative target resolves somewhere else.
        let cwd = std::env::current_dir().unwrap();
        let source_dir = tempfile::tempdir_in(&cwd).unwrap();
        let target = source_dir.path().join("transcript.jsonl");
        std::fs::write(&target, "trusted transcript").unwrap();
        let relative_target = target.strip_prefix(&cwd).unwrap();
        assert!(relative_target.is_file());
        let root = tempfile::tempdir().unwrap();
        let output = root.path().join("atestlink.output");
        std::fs::write(&output, "allocated spool").unwrap();
        let identity = root_identity(root.path()).unwrap();
        let result = link_task_transcript(
            root.path(),
            Path::new("atestlink.output"),
            Some(&identity),
            relative_target,
        );
        assert!(matches!(result, Err(FsError::OutsideWorkspace(_))));
        assert!(!output.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_to_string(&output).unwrap(), "allocated spool");
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "trusted transcript"
        );

        let mut pinned = link_task_transcript(
            root.path(),
            Path::new("atestlink.output"),
            Some(&identity),
            &target,
        )
        .unwrap();
        assert_eq!(std::fs::read_link(&output).unwrap(), target);
        let mut content = String::new();
        pinned.read_to_string(&mut content).unwrap();
        assert_eq!(content, "trusted transcript");
    }

    #[cfg(unix)]
    #[test]
    fn adopted_output_install_is_crash_retryable_and_never_replaces_conflicts() {
        use std::io::Read;
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("tasks");
        std::fs::create_dir(&root).unwrap();
        let target = directory.path().join("source.output");
        let other = directory.path().join("other.output");
        std::fs::write(&target, "supervised bytes").unwrap();
        std::fs::write(&other, "unrelated bytes").unwrap();
        let pin = root_identity(&root).unwrap();
        let relative = Path::new("badopt001.output");
        drop(adopt_task_output_link(&root, relative, Some(&pin), &target).unwrap());
        // A killed destination process retains only the final authorized link.
        // A new process can authenticate and pin it without an empty spool.
        let mut restored = adopt_task_output_link(&root, relative, Some(&pin), &target).unwrap();
        let mut bytes = String::new();
        restored.read_to_string(&mut bytes).unwrap();
        assert_eq!(bytes, "supervised bytes");
        assert!(adopt_task_output_link(&root, relative, Some(&pin), &other).is_err());
        assert_eq!(std::fs::read_link(root.join(relative)).unwrap(), target);
        let collision = Path::new("bcollision.output");
        std::fs::write(root.join(collision), "preserve collision").unwrap();
        assert!(adopt_task_output_link(&root, collision, Some(&pin), &target).is_err());
        assert_eq!(
            std::fs::read_to_string(root.join(collision)).unwrap(),
            "preserve collision"
        );
        assert!(adopt_task_output_link(
            &root,
            Path::new("brelative.output"),
            Some(&pin),
            Path::new("source.output")
        )
        .is_err());
        assert!(!root.join("brelative.output").exists());
    }

    #[test]
    fn rejects_non_relative_paths() {
        assert!(validate_relative_path(Path::new("../escape")).is_err());
        assert!(validate_relative_path(Path::new("a/../escape")).is_err());
        assert!(validate_relative_path(Path::new("/absolute")).is_err());
        assert!(validate_relative_path(Path::new("a/b")).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_parent_and_does_not_touch_victim() {
        let root = tempfile::tempdir().unwrap();
        let victim = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(victim.path(), root.path().join(".state")).unwrap();
        assert!(atomic_write(
            root.path(),
            Path::new(".state/state.json"),
            b"owned",
            AtomicWriteOptions::default(),
        )
        .is_err());
        assert!(!victim.path().join("state.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn rooted_task_output_rejects_a_swapped_root_symlink() {
        let parent = tempfile::tempdir().unwrap();
        let victim = tempfile::tempdir().unwrap();
        let task_dir = parent.path().join("tasks");
        std::os::unix::fs::symlink(victim.path(), &task_dir).unwrap();

        let create = create_new_file(&task_dir, Path::new("task.output"));
        assert!(
            create.is_err(),
            "a symlinked task directory must be refused"
        );
        assert!(!victim.path().join("task.output").exists());

        let append = append_file(&task_dir, Path::new("task.output"), "must not escape");
        assert!(append.is_err(), "append must use the same root pin");
        assert!(!victim.path().join("task.output").exists());
    }

    #[cfg(unix)]
    #[test]
    fn rooted_task_output_walk_rejects_a_symlinked_ancestor() {
        let parent = tempfile::tempdir().unwrap();
        let victim = tempfile::tempdir().unwrap();
        let swapped_parent = parent.path().join("runtime");
        std::os::unix::fs::symlink(victim.path(), &swapped_parent).unwrap();
        let task_dir = swapped_parent.join("tasks");

        let result = create_new_file(&task_dir, Path::new("task.output"));
        assert!(result.is_err(), "a symlinked ancestor must be refused");
        assert!(!victim.path().join("tasks/task.output").exists());
    }

    #[cfg(unix)]
    #[test]
    fn direct_root_open_accepts_a_real_root_and_rejects_a_symlinked_ancestor() {
        let real = tempfile::tempdir().unwrap();
        let canonical_real = std::fs::canonicalize(real.path()).unwrap();
        drop(imp::open_direct_root_checked(&canonical_real, None).unwrap());
        let identity = root_identity(&canonical_real).unwrap();
        drop(imp::open_direct_root_checked(&canonical_real, Some(&identity)).unwrap());
        let wrong_identity = RootIdentity {
            volume: identity.volume,
            file: identity.file ^ 1,
        };
        assert!(matches!(
            imp::open_direct_root_checked(&canonical_real, Some(&wrong_identity)),
            Err(FsError::OutsideWorkspace(_))
        ));

        let parent = tempfile::tempdir().unwrap();
        let victim = tempfile::tempdir().unwrap();
        std::fs::create_dir(victim.path().join("nested")).unwrap();
        let linked_parent = parent.path().join("linked");
        std::os::unix::fs::symlink(victim.path(), &linked_parent).unwrap();
        let linked_root = linked_parent.join("nested");

        assert!(matches!(
            imp::open_direct_root_checked(&linked_root, None),
            Err(FsError::OutsideWorkspace(_))
        ));
    }

    #[test]
    fn pinned_root_rejects_same_path_directory_replacement() {
        let parent = tempfile::tempdir().unwrap();
        let task_dir = parent.path().join("tasks");
        std::fs::create_dir(&task_dir).unwrap();
        let identity = root_identity(&task_dir).unwrap();

        std::fs::rename(&task_dir, parent.path().join("tasks-old")).unwrap();
        std::fs::create_dir(&task_dir).unwrap();

        let result = create_new_file_pinned(&task_dir, Path::new("task.output"), Some(&identity));
        assert!(result.is_err(), "a replacement directory must fail the pin");
        assert!(!task_dir.join("task.output").exists());
    }

    #[test]
    fn private_directory_append_handle_rejects_root_replacement() {
        let parent = tempfile::tempdir().unwrap();
        let relative_dir = Path::new("tasks");
        let task_dir = parent.path().join(relative_dir);
        let identity =
            ensure_private_directory(parent.path(), relative_dir, PRIVATE_DIR_MODE).unwrap();
        let mut file =
            open_append_file_pinned(&task_dir, Path::new("task.output"), Some(&identity)).unwrap();
        file.write_all(b"first").unwrap();
        drop(file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::symlink_metadata(&task_dir)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                PRIVATE_DIR_MODE
            );
            assert_eq!(
                std::fs::symlink_metadata(task_dir.join("task.output"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                PRIVATE_FILE_MODE
            );
        }

        std::fs::rename(&task_dir, parent.path().join("tasks-old")).unwrap();
        std::fs::create_dir(&task_dir).unwrap();
        let result =
            open_append_file_pinned(&task_dir, Path::new("second.output"), Some(&identity));
        assert!(result.is_err(), "a replacement directory must fail the pin");
        assert!(!task_dir.join("second.output").exists());
    }

    #[test]
    fn folders_and_read_only_handles_can_be_flushed() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("nested/deeper")).unwrap();
        std::fs::write(root.path().join("nested/deeper/file"), b"content").unwrap();
        let pin = root_identity(root.path()).unwrap();
        for relative in ["nested", "nested/deeper", "nested/deeper/file"] {
            sync_parent_pinned(root.path(), Path::new(relative), Some(&pin)).unwrap();
        }
        sync_directory(root.path()).unwrap();
        sync_directory(&root.path().join("nested")).unwrap();
        let file = open_read_file_pinned(root.path(), Path::new("nested/deeper/file"), Some(&pin))
            .unwrap();
        sync_opened(&file).unwrap();
        append_file_durable(root.path(), Path::new("nested/deeper/file"), " more").unwrap();
        append_file_durable(root.path(), Path::new("nested/new"), "first").unwrap();
        assert_eq!(
            std::fs::read(root.path().join("nested/deeper/file")).unwrap(),
            b"content more"
        );
        assert!(sync_directory(&root.path().join("missing")).is_err());
    }

    #[test]
    fn a_file_that_somebody_has_open_can_be_replaced() {
        use std::io::Read;

        let root = tempfile::tempdir().unwrap();
        let name = Path::new("transcript");
        std::fs::write(root.path().join(name), b"old").unwrap();
        let pin = root_identity(root.path()).unwrap();
        let reader = open_read_file_pinned(root.path(), name, Some(&pin)).unwrap();
        let old = opened_file_identity(&reader).unwrap();
        let recovery = open_recovery_file(root.path(), name, &pin, &old).unwrap();
        let appender = open_append_file_pinned(root.path(), name, Some(&pin)).unwrap();
        for content in ["new", "newer"] {
            atomic_write_pinned(
                root.path(),
                name,
                content.as_bytes(),
                AtomicWriteOptions::default(),
                &pin,
            )
            .unwrap();
            assert_eq!(
                std::fs::read_to_string(root.path().join(name)).unwrap(),
                content
            );
        }
        for mut file in [reader, recovery] {
            let mut content = String::new();
            file.read_to_string(&mut content).unwrap();
            assert_eq!(content, "old");
        }
        assert_eq!(opened_file_identity(&appender).unwrap(), old);
        assert!(open_recovery_file(root.path(), name, &pin, &old).is_err());
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_failed_append_can_be_rolled_back() {
        use std::io::Write;

        let root = tempfile::tempdir().unwrap();
        let pin = root_identity(root.path()).unwrap();
        let mut file = open_append_file_pinned(root.path(), Path::new("log"), Some(&pin)).unwrap();
        file.write_all(b"complete\nhalf").unwrap();
        truncate_opened(&file, 9).unwrap();
        file.sync_all().unwrap();
        file.write_all(b"next\n").unwrap();
        assert_eq!(
            std::fs::read(root.path().join("log")).unwrap(),
            b"complete\nnext\n"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_pinned_append_handles_keep_append_and_metadata_access() {
        use std::io::Write;

        let root = tempfile::tempdir().unwrap();
        let path = Path::new("task.output");
        let pin = root_identity(root.path()).unwrap();
        let mut first = open_append_file_pinned(root.path(), path, Some(&pin)).unwrap();
        let mut second = open_append_file_pinned(root.path(), path, Some(&pin)).unwrap();
        first.write_all(b"first").unwrap();
        second.write_all(b" second").unwrap();
        first.write_all(b" third").unwrap();
        first.flush().unwrap();
        second.flush().unwrap();
        assert_eq!(first.metadata().unwrap().len(), 18);
        drop((first, second));
        assert_eq!(
            std::fs::read(root.path().join(path)).unwrap(),
            b"first second third"
        );
    }

    #[cfg(unix)]
    #[test]
    fn private_directory_creation_refuses_symlink_leaf() {
        let parent = tempfile::tempdir().unwrap();
        let victim = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(victim.path(), parent.path().join("tasks")).unwrap();

        let result = ensure_private_directory(parent.path(), Path::new("tasks"), PRIVATE_DIR_MODE);
        assert!(result.is_err(), "a symlinked output root must be refused");
        assert!(victim.path().read_dir().unwrap().next().is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn pinned_root_accepts_darwin_tmp_alias() {
        let task_dir = tempfile::tempdir_in("/tmp").unwrap();
        let identity = root_identity(task_dir.path()).unwrap();
        create_new_file_pinned(task_dir.path(), Path::new("task.output"), Some(&identity)).unwrap();
        assert!(task_dir.path().join("task.output").exists());
    }

    #[cfg(unix)]
    #[test]
    fn overwrite_rejects_final_symlink_without_touching_victim() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join(".state")).unwrap();
        let victim = root.path().join("victim.json");
        std::fs::write(&victim, "victim").unwrap();
        let target = root.path().join(".state/state.json");
        std::os::unix::fs::symlink(&victim, &target).unwrap();
        assert!(atomic_write(
            root.path(),
            Path::new(".state/state.json"),
            b"new",
            AtomicWriteOptions::default(),
        )
        .is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim");
        assert!(std::fs::symlink_metadata(&target)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[cfg(unix)]
    #[test]
    fn permission_checked_reads_reject_fifo_swaps_before_data_or_cancellation() {
        // Run the synchronous opens on disposable threads so a regression is
        // reported by a bounded receive rather than hanging the test runner.
        for operation in 0..4 {
            for initially_fifo in [false, true] {
                let (tx, rx) = std::sync::mpsc::channel();
                let worker = std::thread::spawn(move || {
                    let directory = tempfile::tempdir().unwrap();
                    let root = directory.path().canonicalize().unwrap();
                    let relative = Path::new("candidate.txt");
                    let requested = root.join(relative);
                    let make_fifo = |path: &Path| {
                        assert!(std::process::Command::new("mkfifo")
                            .arg(path)
                            .status()
                            .unwrap()
                            .success());
                    };
                    if initially_fifo {
                        make_fifo(&requested);
                    } else {
                        std::fs::write(&requested, b"regular before stat").unwrap();
                        let swapped = requested.clone();
                        AFTER_READ_REGULAR_CHECK_HOOK.with(|hook| {
                            *hook.borrow_mut() = Some(Box::new(move || {
                                std::fs::remove_file(&swapped).unwrap();
                                make_fifo(&swapped);
                            }));
                        });
                    }
                    let mut cancellation_polls = 0;
                    let result = match operation {
                        0 => read_file_after_permission(&root, relative, &requested, &requested)
                            .map(|_| ()),
                        1 => open_file_after_permission(&root, relative, &requested, &requested)
                            .map(|_| ()),
                        _ => read_file_after_permission_cancellable(
                            &root,
                            relative,
                            &requested,
                            &requested,
                            || {
                                cancellation_polls += 1;
                                operation == 2
                            },
                        )
                        .map(|_| ()),
                    };
                    assert_eq!(
                        cancellation_polls, 0,
                        "descriptor validation precedes data access"
                    );
                    if initially_fifo {
                        assert!(
                            matches!(result, Err(RootedFsError::NotRegularFile)),
                            "initial non-regular-file error is preserved: {result:?}"
                        );
                    } else {
                        assert!(
                            matches!(result,
                            Err(RootedFsError::Fs(FsError::OutsideWorkspace(ref path)))
                                if path == &relative.display().to_string()),
                            "the opened FIFO must fail descriptor validation: {result:?}"
                        );
                    }
                    tx.send(()).unwrap();
                });
                rx.recv_timeout(std::time::Duration::from_secs(5)).expect(
                    "snapshot, streaming, and cancellable opens must not wait for a FIFO writer",
                );
                worker.join().unwrap();
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn rooted_tail_and_pinned_text_reads_reject_fifo_without_a_writer() {
        let root = tempfile::tempdir().unwrap();
        let relative = Path::new("candidate.log");
        assert!(std::process::Command::new("mkfifo")
            .arg(root.path().join(relative))
            .status()
            .unwrap()
            .success());
        let root_path = root.path().to_owned();
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let pin = root_identity(&root_path).unwrap();
            assert!(matches!(
                read_tail_bytes(&root_path, relative, 16),
                Err(FsError::OutsideWorkspace(_))
            ));
            assert!(matches!(
                read_to_string_pinned(&root_path, relative, Some(&pin)),
                Err(FsError::OutsideWorkspace(_))
            ));
            tx.send(()).unwrap();
        });
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("bounded tails and pinned text reads must reject a FIFO before reading it");
        worker.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn stable_leaf_symlink_read_uses_approved_target() {
        let root = tempfile::tempdir().unwrap();
        let root_path = std::fs::canonicalize(root.path()).unwrap();
        let real = root.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let target = real.join("state.txt");
        std::fs::write(&target, "approved").unwrap();
        let requested = root.path().join("state-link.txt");
        std::os::unix::fs::symlink(&target, &requested).unwrap();
        let approved = std::fs::canonicalize(&requested).unwrap();
        let relative = approved.strip_prefix(&root_path).unwrap();

        let snapshot = read_file_after_permission(root.path(), relative, &requested, &approved)
            .expect("a stable, in-root leaf symlink remains readable");
        assert_eq!(snapshot.bytes, b"approved");
    }

    #[cfg(unix)]
    #[test]
    fn read_fails_closed_when_leaf_symlink_is_retargeted_after_permission() {
        let root = tempfile::tempdir().unwrap();
        let root_path = std::fs::canonicalize(root.path()).unwrap();
        let real = root.path().join("real");
        let victim = tempfile::tempdir().unwrap();
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("state.txt"), "approved").unwrap();
        std::fs::write(victim.path().join("state.txt"), "victim").unwrap();
        let requested = root.path().join("state-link.txt");
        std::os::unix::fs::symlink(real.join("state.txt"), &requested).unwrap();
        let approved = std::fs::canonicalize(&requested).unwrap();
        let relative = approved.strip_prefix(&root_path).unwrap();

        let result = read_file_after_permission_for_test(
            root.path(),
            relative,
            &requested,
            &approved,
            || {
                std::fs::remove_file(&requested).unwrap();
                std::os::unix::fs::symlink(victim.path().join("state.txt"), &requested).unwrap();
            },
        );
        assert!(matches!(
            result,
            Err(RootedFsError::SymlinkResolutionChanged)
        ));
        assert_eq!(
            std::fs::read_to_string(victim.path().join("state.txt")).unwrap(),
            "victim"
        );
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn checked_write_revalidates_then_truncates_the_same_handle() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let relative = Path::new("large.txt");
        let path = root.join(relative);
        let original = vec![b'a'; 196_625];
        std::fs::write(&path, &original).unwrap();
        let expected = RootedWriteExpectation::from_bytes(&original);
        let result =
            write_file_after_permission_checked(&root, relative, &path, &path, b"short", &expected)
                .unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"short",
            "hashing must rewind before write and remove the old suffix"
        );
        assert!(result.modified.is_some());
        assert!(result.parent.is_some());
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn checked_write_rejects_changed_bytes_even_when_length_and_mtime_match() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let relative = Path::new("state.txt");
        let path = root.join(relative);
        std::fs::write(&path, b"original").unwrap();
        let before = std::fs::metadata(&path).unwrap().modified().unwrap();
        let expected = RootedWriteExpectation::from_bytes(b"original");
        std::fs::write(&path, b"external").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(before))
            .unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            before
        );
        let result = write_file_after_permission_checked(
            &root,
            relative,
            &path,
            &path,
            b"tool output",
            &expected,
        );
        assert!(
            matches!(result, Err(RootedFsError::ContentChanged)),
            "{result:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"external");
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn checked_write_rejects_missing_and_newly_created_target_races() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let relative = Path::new("state.txt");
        let path = root.join(relative);
        let existing = RootedWriteExpectation::from_bytes(b"old");
        assert!(matches!(
            write_file_after_permission_checked(
                &root, relative, &path, &path, b"output", &existing
            ),
            Err(RootedFsError::ContentChanged)
        ));
        assert!(
            !path.exists(),
            "an expected existing target must never be recreated"
        );
        std::fs::write(&path, b"concurrent creator").unwrap();
        assert!(matches!(
            write_file_after_permission_checked(
                &root,
                relative,
                &path,
                &path,
                b"output",
                &RootedWriteExpectation::Missing
            ),
            Err(RootedFsError::ContentChanged)
        ));
        assert_eq!(std::fs::read(&path).unwrap(), b"concurrent creator");
        std::fs::remove_file(&path).unwrap();
        write_file_after_permission_checked(
            &root,
            relative,
            &path,
            &path,
            b"created",
            &RootedWriteExpectation::Missing,
        )
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"created");
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn checked_pinned_write_retains_root_leaf_and_missing_admission_guards() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let relative = Path::new("state.txt");
        let path = root.join(relative);
        std::fs::write(&path, b"same bytes").unwrap();
        let pin = root_identity(&root).unwrap();
        let admitted = FileMutationIdentity {
            root: pin,
            file: file_identity_pinned(&root, relative, &pin).unwrap(),
        };
        std::fs::rename(&path, root.join("original.txt")).unwrap();
        std::fs::write(&path, b"same bytes").unwrap();
        let expectation = RootedWriteExpectation::from_bytes(b"same bytes");
        assert!(write_file_after_permission_pinned_checked(
            &root,
            relative,
            &path,
            &path,
            b"output",
            &admitted,
            &expectation
        )
        .is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"same bytes");
        assert!(matches!(
            write_file_after_permission_pinned_checked(
                &root,
                relative,
                &path,
                &path,
                b"output",
                &admitted,
                &RootedWriteExpectation::Missing
            ),
            Err(RootedFsError::ContentChanged)
        ));
        std::fs::remove_file(&path).unwrap();
        let missing = FileMutationIdentity {
            root: pin,
            file: FileIdentity::Missing,
        };
        write_file_after_permission_pinned_checked(
            &root,
            relative,
            &path,
            &path,
            b"created",
            &missing,
            &RootedWriteExpectation::Missing,
        )
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"created");
    }

    #[cfg(unix)]
    #[test]
    fn permission_checked_writes_reject_fifo_swaps_without_a_reader() {
        for checked in [false, true] {
            let (tx, rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let directory = tempfile::tempdir().unwrap();
                let root = directory.path().canonicalize().unwrap();
                let relative = Path::new("candidate.txt");
                let requested = root.join(relative);
                std::fs::write(&requested, b"original").unwrap();
                let swapped = requested.clone();
                AFTER_WRITE_REGULAR_CHECK_HOOK.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || {
                        std::fs::remove_file(&swapped).unwrap();
                        assert!(std::process::Command::new("mkfifo")
                            .arg(&swapped)
                            .status()
                            .unwrap()
                            .success());
                    }));
                });
                let result = if checked {
                    write_file_after_permission_checked(
                        &root,
                        relative,
                        &requested,
                        &requested,
                        b"output",
                        &RootedWriteExpectation::from_bytes(b"original"),
                    )
                } else {
                    write_file_after_permission(&root, relative, &requested, &requested, b"output")
                };
                assert!(
                    result.is_err(),
                    "an opened FIFO must never reach truncation/write"
                );
                tx.send(()).unwrap();
            });
            rx.recv_timeout(std::time::Duration::from_secs(5))
                .expect("write open must not wait for a FIFO reader");
            worker.join().unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn write_fails_closed_when_parent_symlink_is_retargeted_after_permission() {
        let root = tempfile::tempdir().unwrap();
        let root_path = std::fs::canonicalize(root.path()).unwrap();
        let real = root.path().join("real");
        let victim = tempfile::tempdir().unwrap();
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("state.txt"), "approved").unwrap();
        let parent = root.path().join("active");
        std::os::unix::fs::symlink(&real, &parent).unwrap();
        let requested = parent.join("state.txt");
        let approved = std::fs::canonicalize(&requested).unwrap();
        let relative = approved.strip_prefix(&root_path).unwrap();

        let result = write_file_after_permission_for_test(
            root.path(),
            relative,
            &requested,
            &approved,
            b"attacker-controlled",
            || {
                std::fs::remove_file(&parent).unwrap();
                std::os::unix::fs::symlink(victim.path(), &parent).unwrap();
            },
        );
        assert!(matches!(
            result,
            Err(RootedFsError::ParentSymlinkResolutionChanged)
        ));
        assert_eq!(
            std::fs::read_to_string(real.join("state.txt")).unwrap(),
            "approved"
        );
        assert!(!victim.path().join("state.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn write_missing_parent_swap_is_refused_before_rooted_mkdir() {
        let root = tempfile::tempdir().unwrap();
        let root_path = std::fs::canonicalize(root.path()).unwrap();
        let approved_dir = root.path().join("approved");
        let victim = tempfile::tempdir().unwrap();
        std::fs::create_dir(&approved_dir).unwrap();
        let parent = root.path().join("active");
        std::os::unix::fs::symlink(&approved_dir, &parent).unwrap();
        let requested = parent.join("new").join("state.txt");
        let approved = std::fs::canonicalize(&approved_dir)
            .unwrap()
            .join("new")
            .join("state.txt");
        let relative = approved.strip_prefix(&root_path).unwrap();

        let result = write_file_after_permission_for_test(
            root.path(),
            relative,
            &requested,
            &approved,
            b"attacker-controlled",
            || {
                std::fs::remove_file(&parent).unwrap();
                std::os::unix::fs::symlink(victim.path(), &parent).unwrap();
            },
        );
        assert!(matches!(
            result,
            Err(RootedFsError::ParentSymlinkResolutionChanged)
        ));
        assert!(!victim.path().join("new").join("state.txt").exists());
        assert!(!approved_dir.join("new").join("state.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn write_missing_parent_through_stable_symlink_succeeds() {
        let root = tempfile::tempdir().unwrap();
        let root_path = std::fs::canonicalize(root.path()).unwrap();
        let approved_dir = root.path().join("approved");
        std::fs::create_dir(&approved_dir).unwrap();
        let parent = root.path().join("active");
        std::os::unix::fs::symlink(&approved_dir, &parent).unwrap();
        let requested = parent.join("new").join("state.txt");
        let approved = std::fs::canonicalize(&approved_dir)
            .unwrap()
            .join("new")
            .join("state.txt");
        let relative = approved.strip_prefix(&root_path).unwrap();

        write_file_after_permission(root.path(), relative, &requested, &approved, b"confined")
            .expect("stable parent symlink should preserve the approved target");
        assert_eq!(
            std::fs::read_to_string(approved_dir.join("new").join("state.txt")).unwrap(),
            "confined"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_rejects_stable_leaf_symlink_without_touching_victim() {
        let root = tempfile::tempdir().unwrap();
        let root_path = std::fs::canonicalize(root.path()).unwrap();
        let real = root.path().join("real.txt");
        let victim = root.path().join("victim.txt");
        std::fs::write(&real, "approved").unwrap();
        std::fs::write(&victim, "victim").unwrap();
        let requested = root.path().join("state-link.txt");
        std::os::unix::fs::symlink(&real, &requested).unwrap();
        let approved = std::fs::canonicalize(&requested).unwrap();
        let relative = approved.strip_prefix(&root_path).unwrap();

        let result =
            write_file_after_permission(root.path(), relative, &requested, &approved, b"new");
        assert!(matches!(result, Err(RootedFsError::LeafSymlink)));
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "approved");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim");
    }

    #[cfg(windows)]
    fn create_junction(link: &Path, target: &Path) -> bool {
        std::process::Command::new("cmd")
            .args(["/d", "/c", "mklink", "/j"])
            .arg(link)
            .arg(target)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    }

    #[cfg(windows)]
    #[test]
    fn windows_initial_root_walk_refuses_a_concurrent_junction_replacement() {
        let parent = tempfile::tempdir().unwrap();
        let active = parent.path().join("trusted");
        let saved = parent.path().join("trusted-original");
        std::fs::create_dir(&active).unwrap();
        std::fs::write(active.join("source.txt"), b"approved").unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("source.txt"), b"outside").unwrap();
        let root = std::fs::canonicalize(&active).unwrap();
        let requested = root.join("source.txt");
        let replaced = std::rc::Rc::new(std::cell::Cell::new(false));
        let did_replace = replaced.clone();
        let swap_active = active.clone();
        let swap_saved = saved.clone();
        let swap_outside = outside.path().to_path_buf();
        imp::install_root_open_hook_for_test(move || {
            std::fs::rename(&swap_active, &swap_saved).unwrap();
            if create_junction(&swap_active, &swap_outside) {
                did_replace.set(true);
            } else {
                std::fs::rename(&swap_saved, &swap_active).unwrap();
            }
        });
        let result =
            read_file_after_permission(&root, Path::new("source.txt"), &requested, &requested);
        if !replaced.get() {
            return;
        }
        std::fs::remove_dir(&active).unwrap();
        std::fs::rename(&saved, &active).unwrap();
        assert!(
            result.is_err(),
            "initial root replacement must not yield outside bytes"
        );
        assert_eq!(
            std::fs::read(active.join("source.txt")).unwrap(),
            b"approved"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_initial_root_walk_refuses_junctions_in_any_root_component() {
        let parent = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(outside.path().join("nested")).unwrap();
        std::fs::write(outside.path().join("source.txt"), b"outside").unwrap();
        std::fs::write(outside.path().join("nested/source.txt"), b"outside").unwrap();
        let linked = parent.path().join("linked");
        if !create_junction(&linked, outside.path()) {
            return;
        }
        for root in [linked.clone(), linked.join("nested")] {
            assert!(open_read_file_pinned(&root, Path::new("source.txt"), None).is_err());
        }
        std::fs::remove_dir(&linked).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn refuses_junction_parent_for_write_and_lock() {
        let root = tempfile::tempdir().unwrap();
        let victim = tempfile::tempdir().unwrap();
        let junction = root.path().join(".state");
        if !create_junction(&junction, victim.path()) {
            return;
        }
        assert!(atomic_write(
            root.path(),
            Path::new(".state/state.json"),
            b"owned",
            AtomicWriteOptions::default(),
        )
        .is_err());
        assert!(lock_exclusive(
            root.path(),
            Path::new(".state/state.lock"),
            PRIVATE_DIR_MODE,
            PRIVATE_FILE_MODE,
        )
        .is_err());
        assert!(!victim.path().join("state.json").exists());
        assert!(!victim.path().join("state.lock").exists());
    }

    #[cfg(windows)]
    #[test]
    fn parent_swap_cannot_redirect_handle_relative_atomic_write() {
        let root = tempfile::tempdir().unwrap();
        let victim = tempfile::tempdir().unwrap();
        let active = root.path().join(".state");
        let opened = root.path().join(".state-opened");
        std::fs::create_dir(&active).unwrap();
        let swapped = std::cell::Cell::new(false);
        let result = imp::atomic_write_after_parent_open_for_test(
            root.path(),
            Path::new(".state/state.json"),
            b"confined",
            AtomicWriteOptions::default(),
            || {
                std::fs::rename(&active, &opened).unwrap();
                if create_junction(&active, victim.path()) {
                    swapped.set(true);
                } else {
                    std::fs::rename(&opened, &active).unwrap();
                }
            },
        );
        result.unwrap();
        if !swapped.get() {
            return;
        }
        assert_eq!(
            std::fs::read(opened.join("state.json")).unwrap(),
            b"confined"
        );
        assert!(!victim.path().join("state.json").exists());
        std::fs::remove_dir(&active).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn live_lock_handle_pins_its_directory_entry() {
        let root = tempfile::tempdir().unwrap();
        let relative = Path::new(".state/state.lock");
        let guard =
            lock_exclusive(root.path(), relative, PRIVATE_DIR_MODE, PRIVATE_FILE_MODE).unwrap();
        let lock_path = root.path().join(relative);
        let moved_path = root.path().join(".state/moved.lock");

        assert!(
            std::fs::rename(&lock_path, &moved_path).is_err(),
            "a live lock must deny FILE_SHARE_DELETE so the path cannot be swapped"
        );
        drop(guard);
        std::fs::rename(&lock_path, &moved_path).unwrap();
    }

    #[test]
    fn atomic_write_replaces_complete_contents() {
        let root = tempfile::tempdir().unwrap();
        let relative = Path::new(".state/state.json");
        atomic_write(root.path(), relative, b"old", AtomicWriteOptions::default()).unwrap();
        atomic_write(root.path(), relative, b"new", AtomicWriteOptions::default()).unwrap();
        assert_eq!(read_to_string(root.path(), relative).unwrap(), "new");
    }

    #[test]
    fn atomic_stream_write_pins_root_and_preserves_old_file_on_callback_error() {
        let root = tempfile::tempdir().unwrap();
        let relative = Path::new(".state/transcript.jsonl");
        atomic_write(
            root.path(),
            relative,
            b"old transcript",
            AtomicWriteOptions::default(),
        )
        .unwrap();
        let identity = root_identity(root.path()).unwrap();

        atomic_write_stream_pinned(
            root.path(),
            relative,
            AtomicWriteOptions::default(),
            &identity,
            |temporary| {
                temporary
                    .write_all(b"new streamed transcript")
                    .map_err(|error| FsError::Io(error.to_string()))
            },
        )
        .unwrap();
        assert_eq!(
            read_to_string(root.path(), relative).unwrap(),
            "new streamed transcript"
        );

        let error = atomic_write_stream_pinned(
            root.path(),
            relative,
            AtomicWriteOptions::default(),
            &identity,
            |temporary| {
                temporary
                    .write_all(b"partial")
                    .map_err(|error| FsError::Io(error.to_string()))?;
                Err(FsError::Io("injected stream-copy failure".into()))
            },
        )
        .unwrap_err();
        assert!(error.to_string().contains("injected stream-copy failure"));
        assert_eq!(
            read_to_string(root.path(), relative).unwrap(),
            "new streamed transcript"
        );
    }

    #[cfg(unix)]
    #[test]
    fn checked_stream_rejects_replaced_staging_entry_without_touching_destination() {
        let root = tempfile::tempdir().unwrap();
        let relative = Path::new("source.jsonl");
        let target = root.path().join(relative);
        std::fs::write(&target, b"original").unwrap();
        let identity = root_identity(root.path()).unwrap();
        let mut replaced_temp = None;
        let result = atomic_write_stream_pinned_checked(
            root.path(),
            relative,
            AtomicWriteOptions::default(),
            &identity,
            |file| {
                file.write_all(b"staged")
                    .map_err(|error| FsError::Io(error.to_string()))
            },
            || {
                let temporary = std::fs::read_dir(root.path())
                    .unwrap()
                    .map(Result::unwrap)
                    .map(|entry| entry.path())
                    .find(|path| {
                        path.file_name()
                            .unwrap()
                            .to_string_lossy()
                            .starts_with(".source.jsonl.tmp-")
                    })
                    .unwrap();
                std::fs::rename(&temporary, root.path().join("detached-stage")).unwrap();
                std::fs::write(&temporary, b"foreign-stage").unwrap();
                replaced_temp = Some(temporary);
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
        assert_eq!(
            std::fs::read(replaced_temp.unwrap()).unwrap(),
            b"foreign-stage"
        );
        assert_eq!(
            std::fs::read(root.path().join("detached-stage")).unwrap(),
            b"staged"
        );
    }

    #[cfg(unix)]
    #[test]
    fn checked_stream_reports_uncertain_after_publish_sync_failure() {
        let root = tempfile::tempdir().unwrap();
        let relative = Path::new("source.jsonl");
        std::fs::write(root.path().join(relative), b"original").unwrap();
        let identity = root_identity(root.path()).unwrap();
        let error = imp::atomic_write_stream_fail_parent_sync_for_test(
            root.path(),
            relative,
            AtomicWriteOptions::default(),
            &identity,
            |file| {
                file.write_all(b"published")
                    .map_err(|error| FsError::Io(error.to_string()))
            },
        )
        .unwrap_err();
        assert!(error.published);
        assert_eq!(
            std::fs::read(root.path().join(relative)).unwrap(),
            b"published"
        );
    }

    #[test]
    fn tail_read_uses_the_metadata_snapshot_under_growth_and_truncation() {
        let root = tempfile::tempdir().unwrap();
        let relative = Path::new("growing.log");
        let path = root.path().join(relative);
        std::fs::write(&path, b"0123456789").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let length = file.metadata().unwrap().len();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"appended after metadata")
            .unwrap();
        assert_eq!(
            read_opened_tail_bytes_at_length(file, relative, 4, length).unwrap(),
            b"6789",
        );

        // A shrinking file returns only the still-readable snapshot suffix.
        std::fs::write(&path, b"0123456789").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let length = file.metadata().unwrap().len();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(8)
            .unwrap();
        assert_eq!(
            read_opened_tail_bytes_at_length(file, relative, 4, length).unwrap(),
            b"67",
        );
        assert_eq!(read_tail_bytes(root.path(), relative, 0).unwrap(), b"");
        assert_eq!(
            read_tail_bytes(root.path(), relative, 100).unwrap(),
            b"01234567"
        );

        // Even an append after a zero-sized snapshot window yields no bytes.
        let file = std::fs::File::open(&path).unwrap();
        let length = file.metadata().unwrap().len();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"more")
            .unwrap();
        assert!(read_opened_tail_bytes_at_length(file, relative, 0, length)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn cancellable_snapshot_keeps_permission_errors_and_stops_between_chunks() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let relative = Path::new("large.txt");
        let requested = root.join(relative);
        let body = vec![b'x'; 4 * 65_536];
        std::fs::write(&requested, &body).unwrap();
        let complete =
            read_file_after_permission_cancellable(&root, relative, &requested, &requested, || {
                false
            })
            .unwrap();
        let ordinary = read_file_after_permission(&root, relative, &requested, &requested).unwrap();
        assert_eq!(complete.bytes, ordinary.bytes);
        assert_eq!(complete.size, ordinary.size);
        assert_eq!(complete.modified, ordinary.modified);
        assert_eq!(complete.mode, ordinary.mode);
        let mut polls = 0;
        let result =
            read_file_after_permission_cancellable(&root, relative, &requested, &requested, || {
                polls += 1;
                polls == 3
            });
        assert!(matches!(result, Err(RootedFsError::Cancelled)));
        assert_eq!(polls, 3);

        let outside = root.join("unapproved.txt");
        assert!(matches!(
            read_file_after_permission_cancellable(&root, relative, &requested, &outside, || true),
            Err(RootedFsError::SymlinkResolutionChanged),
        ));
    }

    #[test]
    fn pending_pinned_lock_retries_the_same_handle_and_validates_after_acquisition() {
        let root = tempfile::tempdir().unwrap();
        let relative = Path::new("lease.lock");
        let pin = root_identity(root.path()).unwrap();
        let holder =
            lock_exclusive_pinned(root.path(), relative, 0o700, 0o600, Some(&pin)).unwrap();
        let request =
            prepare_lock_exclusive_pinned(root.path(), relative, 0o700, 0o600, Some(&pin)).unwrap();
        let file_identity = opened_file_identity(request.guard._file.as_ref().unwrap()).unwrap();
        let request = match request.try_acquire().unwrap() {
            RootedFileLockAttempt::Contended(pending) => pending,
            RootedFileLockAttempt::Acquired(_) => panic!("holder owns the lock"),
        };
        assert_eq!(
            opened_file_identity(request.guard._file.as_ref().unwrap()).unwrap(),
            file_identity
        );
        drop(holder);
        let guard = match request.try_acquire().unwrap() {
            RootedFileLockAttempt::Acquired(guard) => guard,
            RootedFileLockAttempt::Contended(_) => panic!("holder released the lock"),
        };
        assert_eq!(
            opened_file_identity(guard._file.as_ref().unwrap()).unwrap(),
            file_identity
        );
        guard.validate_current().unwrap();
        drop(guard);
        assert!(try_lock_exclusive(root.path(), relative, 0o700, 0o600).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn pending_pinned_lock_rejects_replaced_leaf_after_waiting() {
        let root = tempfile::tempdir().unwrap();
        let relative = Path::new("lease.lock");
        let pin = root_identity(root.path()).unwrap();
        let holder =
            lock_exclusive_pinned(root.path(), relative, 0o700, 0o600, Some(&pin)).unwrap();
        let request =
            prepare_lock_exclusive_pinned(root.path(), relative, 0o700, 0o600, Some(&pin)).unwrap();
        std::fs::rename(root.path().join(relative), root.path().join("old.lock")).unwrap();
        std::fs::write(root.path().join(relative), b"replacement").unwrap();
        drop(holder);
        assert!(matches!(
            request.try_acquire(),
            Err(FsError::OutsideWorkspace(_))
        ));
        assert!(try_lock_exclusive(root.path(), Path::new("old.lock"), 0o700, 0o600).is_ok());
    }

    #[test]
    fn limited_read_rejects_oversized_files_without_following_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let relative = Path::new(".state/state.json");
        atomic_write(
            root.path(),
            relative,
            b"12345",
            AtomicWriteOptions::default(),
        )
        .unwrap();
        assert_eq!(
            read_to_string_limited(root.path(), relative, 5).unwrap(),
            "12345"
        );
        assert!(matches!(
            read_to_string_limited(root.path(), relative, 4),
            Err(FsError::TooLarge {
                actual: 5,
                limit: 4
            })
        ));
    }

    #[test]
    fn no_clobber_is_atomic_and_preserves_existing_contents() {
        let root = tempfile::tempdir().unwrap();
        let relative = Path::new(".state/state.json");
        atomic_write(root.path(), relative, b"old", AtomicWriteOptions::default()).unwrap();
        let options = AtomicWriteOptions {
            overwrite: false,
            ..AtomicWriteOptions::default()
        };
        assert!(matches!(
            atomic_write(root.path(), relative, b"new", options),
            Err(FsError::AlreadyExists(_))
        ));
        assert_eq!(read_to_string(root.path(), relative).unwrap(), "old");
    }

    /// Android refuses `link(2)` for app-private files, so the no-replace
    /// publish must also work by rename; this drives that fallback directly.
    #[cfg(unix)]
    #[test]
    fn absence_check_fallback_publishes_without_replacing() {
        use std::ffi::OsStr;
        let root = tempfile::tempdir().unwrap();
        let parent = std::os::fd::OwnedFd::from(std::fs::File::open(root.path()).unwrap());
        let relative = Path::new("session.jsonl.message-identities");

        std::fs::write(root.path().join(".t1"), b"first").unwrap();
        imp::publish_after_absence_check(
            &parent,
            OsStr::new(".t1"),
            relative.as_os_str(),
            relative,
        )
        .unwrap();
        assert_eq!(std::fs::read(root.path().join(relative)).unwrap(), b"first");
        assert!(!root.path().join(".t1").exists());

        std::fs::write(root.path().join(".t2"), b"second").unwrap();
        assert!(matches!(
            imp::publish_after_absence_check(
                &parent,
                OsStr::new(".t2"),
                relative.as_os_str(),
                relative
            ),
            Err(FsError::AlreadyExists(_))
        ));
        assert_eq!(std::fs::read(root.path().join(relative)).unwrap(), b"first");
    }

    #[test]
    fn pinned_remove_refuses_replaced_root() {
        let outer = tempfile::tempdir().unwrap();
        let outer = outer.path().canonicalize().unwrap();
        let root = outer.join("scope");
        let retired = outer.join("retired");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("foo"), b"original").unwrap();
        let identity = root_identity(&root).unwrap();
        std::fs::rename(&root, &retired).unwrap();
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("foo"), b"replacement").unwrap();
        assert!(remove_file_pinned(&root, Path::new("foo"), &identity).is_err());
        assert_eq!(std::fs::read(root.join("foo")).unwrap(), b"replacement");
        assert_eq!(std::fs::read(retired.join("foo")).unwrap(), b"original");
    }

    #[test]
    fn exclusive_lock_serializes_contenders() {
        let root = tempfile::tempdir().unwrap();
        let relative = Path::new(".state/state.lock");
        let first =
            lock_exclusive(root.path(), relative, PRIVATE_DIR_MODE, PRIVATE_FILE_MODE).unwrap();
        let root_path = root.path().to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        let contender = std::thread::spawn(move || {
            let second =
                lock_exclusive(&root_path, relative, PRIVATE_DIR_MODE, PRIVATE_FILE_MODE).unwrap();
            tx.send(()).unwrap();
            drop(second);
        });
        assert!(rx
            .recv_timeout(std::time::Duration::from_millis(50))
            .is_err());
        drop(first);
        rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        contender.join().unwrap();
    }
}

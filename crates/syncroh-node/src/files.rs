// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! File helpers shared by the key, config and state-directory code, the CLI and the tray: who owns
//! a file, creating one for its owner alone, and syncing a directory after a create or rename in it.

use std::fs;
use std::io;
use std::path::Path;

/// Syncs the directory holding `path`, so a create or rename in it survives a crash.
#[cfg(unix)]
pub(crate) fn sync_parent(path: &Path) -> io::Result<()> {
    match path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        Some(dir) => fs::File::open(dir)?.sync_all(),
        None => Ok(()),
    }
}

/// Does nothing: Windows documents no way to sync a directory. NTFS and ReFS log creates and
/// renames in order, and callers sync a new file itself, which writes the log up to there, so
/// the file should survive a crash. A later rename or delete may be undone by one, but not left
/// half done.
#[cfg(windows)]
pub(crate) fn sync_parent(_: &Path) -> io::Result<()> {
    Ok(())
}

/// How the operating system names a user: a uid, or a SID on Windows.
#[cfg(unix)]
pub type UserId = u32;
#[cfg(windows)]
pub type UserId = syncroh_windows::security::Sid;

/// Creates `path` for writing, for its owner alone; fails when it exists.
#[cfg(unix)]
pub fn create_owner_only(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(windows)]
pub use syncroh_windows::security::create_file as create_owner_only;

/// Creates `path` and every missing directory above it, for their owner alone. An existing one
/// is left as it is.
#[cfg(unix)]
pub fn create_dir_owner_only(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

#[cfg(windows)]
pub use syncroh_windows::security::create_dir_all as create_dir_owner_only;

/// Removes the file `path`; one that is not there is fine.
pub fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// This process's effective user id.
#[cfg(unix)]
pub(crate) fn effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The owner's user id and the permission bits of `meta`.
#[cfg(unix)]
pub(crate) fn owner_and_mode(meta: &fs::Metadata) -> (u32, u32) {
    use std::os::unix::fs::MetadataExt;
    (meta.uid(), meta.mode() & 0o7777)
}

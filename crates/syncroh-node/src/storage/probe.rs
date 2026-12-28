// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a folder's filesystem can hold, found by trying it in `.syncroh/tmp` when the folder
//! opens: the operating system does not tell, since a disk may be FAT anywhere.

use syncroh_core::paths::Target;

use super::backend::{Backend, FsError};
use super::{EntryKind, FolderHandle, StorageError, TMP_DIR, display, join, unique_suffix};

/// Stays in `tmp`, so opening a folder on a full disk still works.
pub(crate) const CASE_PROBE: &[u8] = b"case-probe";

const LINK_TARGET: &[u8] = b"syncroh-probe-target";

/// Windows name rules apply only on Windows builds.
pub(super) fn probe(folder: &FolderHandle) -> Result<Target, StorageError> {
    Ok(Target {
        case_insensitive: folds_case(folder.backend())?,
        windows_names: cfg!(windows),
        no_exec_bit: !with_probe_name(folder, "exec", keeps_exec_bit),
        no_symlinks: !with_probe_name(folder, "link", holds_symlinks),
    })
}

fn folds_case(backend: &dyn Backend) -> Result<bool, StorageError> {
    let lower = join(TMP_DIR, CASE_PROBE);
    match backend.create_new(&lower) {
        Ok(_) | Err(FsError::Exists) => {}
        Err(error) => return Err(error.into_storage("create", &display(&lower))),
    }
    let upper = join(TMP_DIR, b"CASE-PROBE");
    let found = backend
        .lstat(&upper)
        .map_err(|error| error.into_storage("stat", &display(&upper)))?;
    Ok(found.is_some())
}

/// Runs `probe` with a fresh path in `tmp` and removes what it created there. A probe that
/// fails counts as a filesystem without the feature: relying on one that fails would publish
/// what it lost as this device's changes.
fn with_probe_name(
    folder: &FolderHandle,
    name: &str,
    probe: fn(&dyn Backend, &[u8]) -> Result<bool, FsError>,
) -> bool {
    let raw = join(
        TMP_DIR,
        format!("{name}-probe-{}", unique_suffix()).as_bytes(),
    );
    let backend = folder.backend();
    let found = probe(backend, &raw).unwrap_or_else(|error| {
        tracing::debug!(?error, name, "the filesystem probe failed");
        false
    });
    match backend.remove(&raw) {
        Ok(()) | Err(FsError::NotFound) => {}
        // Opening the folder removes old entries in `tmp`.
        Err(error) => tracing::debug!(?error, name, "removing a filesystem probe"),
    }
    found
}

/// Whether an exec bit set on a new file reads back, and is gone once cleared: some
/// filesystems accept the change and drop it, and some show every file as executable.
fn keeps_exec_bit(backend: &dyn Backend, raw: &[u8]) -> Result<bool, FsError> {
    if let Err(error) = backend.create_new(raw) {
        // A full disk, say, which tells nothing about exec bits; but Windows has none anywhere.
        tracing::debug!(?error, "no file to probe exec bits with");
        return Ok(!cfg!(windows));
    }
    for exec in [true, false] {
        backend.set_exec(raw, exec)?;
        if backend.lstat(raw)?.is_none_or(|meta| meta.exec != exec) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn holds_symlinks(backend: &dyn Backend, raw: &[u8]) -> Result<bool, FsError> {
    backend.symlink(LINK_TARGET, raw)?;
    let is_link = backend
        .lstat(raw)?
        .is_some_and(|meta| meta.kind == EntryKind::Symlink);
    Ok(is_link && backend.read_link(raw)? == LINK_TARGET)
}

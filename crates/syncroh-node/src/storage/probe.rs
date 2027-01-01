// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a folder's filesystem can hold, found by trying it in `.syncroh/tmp` when the folder
//! opens: the operating system does not tell, since a disk may be FAT anywhere.

use syncroh_core::paths::Target;

use super::backend::{Backend, FsError, read_all, write_new};
use super::{EntryKind, FolderHandle, StorageError, TMP_DIR, display, join, unique_suffix};

/// Stays in `tmp`, so opening a folder on a full disk still works.
pub(crate) const CASE_PROBE: &[u8] = b"case-probe";

/// What the last probes found, one `name=yes` or `name=no` a line.
const REMEMBERED: &[u8] = b".syncroh/limits";
const EXEC: &str = "exec";
const LINK: &str = "link";
const CHARS: &str = "chars";

const LINK_TARGET: &[u8] = b"syncroh-probe-target";

/// Windows name rules apply only on Windows builds.
///
/// A disk that is full or mounted read-only cannot be probed. Then the last answer counts, and
/// without one the features of an ordinary disk are assumed.
pub(super) fn probe(folder: &FolderHandle) -> Result<Target, StorageError> {
    let case_insensitive = folds_case(folder.backend())?;
    let before = remembered(folder);
    let recall = |name: &str| {
        before
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
    };
    let mut now = String::new();
    let mut has = |name, probe| {
        let found = with_probe_name(folder, name, probe)
            .or_else(|| recall(name).map(|answer| answer == "yes"));
        if let Some(found) = found {
            now += &format!("{name}={}\n", if found { "yes" } else { "no" });
        }
        found.unwrap_or(!cfg!(windows))
    };
    let target = Target {
        case_insensitive,
        windows_names: cfg!(windows),
        no_exec_bit: !has(EXEC, keeps_exec_bit),
        no_symlinks: !has(LINK, holds_symlinks),
        // On Windows `windows_names` covers them.
        no_special_chars: !cfg!(windows) && !has(CHARS, holds_special_chars),
    };
    if now != before {
        remember(folder, &now);
    }
    Ok(target)
}

fn remembered(folder: &FolderHandle) -> String {
    match read_all(folder.backend(), REMEMBERED) {
        Ok(text) => String::from_utf8_lossy(&text).into_owned(),
        Err(FsError::NotFound) => String::new(),
        Err(error) => {
            tracing::debug!(?error, "reading what the filesystem could hold before");
            String::new()
        }
    }
}

/// Only for a later probe that finds out nothing, so a failure does no harm now.
fn remember(folder: &FolderHandle, text: &str) {
    let backend = folder.backend();
    let written = match backend.remove(REMEMBERED) {
        Ok(()) | Err(FsError::NotFound) => write_new(backend, REMEMBERED, text.as_bytes()),
        Err(error) => Err(error),
    };
    if let Err(error) = written {
        tracing::debug!(?error, "remembering what the filesystem can hold");
    }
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

type Probe = fn(&dyn Backend, &[u8]) -> Result<bool, FsError>;

/// Runs `probe` with a fresh path in `tmp` and removes what it created there. `None` when it
/// found out nothing. A filesystem that refuses the operation does not have the feature.
fn with_probe_name(folder: &FolderHandle, name: &str, probe: Probe) -> Option<bool> {
    let raw = join(
        TMP_DIR,
        format!("{name}-probe-{}", unique_suffix()).as_bytes(),
    );
    let backend = folder.backend();
    let found = match probe(backend, &raw) {
        Ok(found) => Some(found),
        Err(error) => {
            tracing::debug!(?error, name, "the filesystem probe failed");
            refused(&error).then_some(false)
        }
    };
    match backend.remove(&raw) {
        Ok(()) | Err(FsError::NotFound) => {}
        // Opening the folder removes old entries in `tmp`.
        Err(error) => tracing::debug!(?error, name, "removing a filesystem probe"),
    }
    found
}

/// Whether the filesystem said no to the operation itself, and not to doing it now.
fn refused(error: &FsError) -> bool {
    use std::io::ErrorKind::{InvalidInput, PermissionDenied, Unsupported};
    match error {
        FsError::Unsupported => true,
        FsError::Io(error) => {
            matches!(error.kind(), Unsupported | PermissionDenied | InvalidInput)
        }
        _ => false,
    }
}

/// A file to probe with. That it cannot be created tells nothing about the feature, whatever the
/// reason.
fn create_plain(backend: &dyn Backend, raw: &[u8]) -> Result<(), FsError> {
    backend.create_new(raw).map(drop).map_err(|error| {
        let error = std::io::Error::other(format!("no file to probe with: {error:?}"));
        FsError::Io(error)
    })
}

/// Whether an exec bit set on a new file reads back, and is gone once cleared: some
/// filesystems accept the change and drop it, and some show every file as executable.
fn keeps_exec_bit(backend: &dyn Backend, raw: &[u8]) -> Result<bool, FsError> {
    create_plain(backend, raw)?;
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

/// Whether a name can have a character that FAT and Android's shared storage refuse.
fn holds_special_chars(backend: &dyn Backend, raw: &[u8]) -> Result<bool, FsError> {
    create_plain(backend, raw)?;
    let name = [raw, b"?"].concat();
    backend.create_new(&name)?;
    if let Err(error) = backend.remove(&name) {
        // Opening the folder removes old entries in `tmp`.
        tracing::debug!(?error, "removing a filesystem probe");
    }
    Ok(true)
}

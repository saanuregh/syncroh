// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! From an NFC index path to the spelling on disk (decision 38), refusing paths through
//! symlinks, non-directories, twins and differently spelled parents.

use syncroh_core::paths::NfcPath;

use super::{EntryKind, FolderHandle, FsError, Meta, Refusal, StorageError, join};

/// Where an index path is on disk.
#[derive(Debug)]
pub(crate) struct Found {
    /// The on-disk spelling of the components that exist, then the rest as given.
    pub raw: Vec<u8>,
    /// How many leading components exist.
    pub existing: usize,
    pub components: usize,
    /// The entry's metadata when it exists.
    pub meta: Option<Meta>,
    /// The entry exists only under another spelling, as on a case-insensitive filesystem.
    pub alias: bool,
}

enum Spelling {
    Found(Vec<u8>, Meta),
    /// Something answers to this name but is spelled differently.
    Alias(Meta),
    Missing,
}

pub(crate) fn refused(path: &NfcPath, reason: Refusal) -> StorageError {
    StorageError::Refused {
        path: path.to_string(),
        reason,
    }
}

pub(crate) fn lookup(folder: &FolderHandle, path: &NfcPath) -> Result<Found, StorageError> {
    let components: Vec<&str> = path.components().collect();
    let mut raw = Vec::new();
    for (index, component) in components.iter().enumerate() {
        let last = index + 1 == components.len();
        match spelling(folder, &raw, component, path)? {
            Spelling::Found(name, meta) => {
                raw = join(&raw, &name);
                if last {
                    return Ok(Found {
                        raw,
                        existing: index + 1,
                        components: components.len(),
                        meta: Some(meta),
                        alias: false,
                    });
                }
                match meta.kind {
                    EntryKind::Dir => {}
                    EntryKind::Symlink => return Err(refused(path, Refusal::SymlinkInPath)),
                    EntryKind::File | EntryKind::Other => {
                        return Err(refused(path, Refusal::ParentNotDirectory));
                    }
                }
            }
            Spelling::Alias(meta) => {
                if !last {
                    return Err(refused(path, Refusal::ParentSpelledDifferently));
                }
                return Ok(Found {
                    raw: join(&raw, component.as_bytes()),
                    existing: index,
                    components: components.len(),
                    meta: Some(meta),
                    alias: true,
                });
            }
            Spelling::Missing => {
                for rest in &components[index..] {
                    raw = join(&raw, rest.as_bytes());
                }
                return Ok(Found {
                    raw,
                    existing: index,
                    components: components.len(),
                    meta: None,
                    alias: false,
                });
            }
        }
    }
    unreachable!("an NfcPath has at least one component")
}

/// An exact hit on an ASCII name is enough on a case-sensitive filesystem. Otherwise the
/// directory is listed: a non-ASCII name may have a decomposed spelling, or two spellings
/// with one NFC form (refused as ambiguous), and a hit on a case-insensitive filesystem may
/// be spelled differently. ASCII names are not listed, so a compatibility character that NFC
/// maps to ASCII (such as the Kelvin sign) next to its ASCII twin is not detected here; the
/// scanner's full scans still find such twins.
fn spelling(
    folder: &FolderHandle,
    dir: &[u8],
    component: &str,
    path: &NfcPath,
) -> Result<Spelling, StorageError> {
    let exact = join(dir, component.as_bytes());
    let direct = folder
        .backend()
        .lstat(&exact)
        .map_err(|error| error.into_storage("stat", path.as_str()))?;
    match direct {
        Some(meta) if !folder.case_insensitive() && component.is_ascii() => {
            return Ok(Spelling::Found(component.as_bytes().to_vec(), meta));
        }
        None if component.is_ascii() => return Ok(Spelling::Missing),
        _ => {}
    }
    let wanted = |name: &[u8]| nfc_name(name).as_deref() == Some(component);
    let entries = match folder.backend().list_matching(dir, &wanted) {
        Ok(entries) => entries,
        Err(FsError::NotFound) => return Ok(Spelling::Missing),
        Err(error) => return Err(error.into_storage("list", path.as_str())),
    };
    let mut matches = entries.into_iter();
    match (matches.next(), matches.next()) {
        (Some((name, meta)), None) => Ok(Spelling::Found(name, meta)),
        (Some(_), Some(_)) => Err(refused(path, Refusal::AmbiguousName)),
        (None, _) => Ok(direct.map_or(Spelling::Missing, Spelling::Alias)),
    }
}

/// The NFC form of one on-disk name, when it is valid UTF-8 and a safe name.
fn nfc_name(name: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(name).ok()?;
    NfcPath::normalize(text).ok().map(String::from)
}

/// Creates the missing parents of a looked-up path. A parent that appears meanwhile must be a
/// directory. The parent of each directory created is synced, deepest first, so a step that
/// syncs only its own entry's directory leaves nothing it created to be lost in a crash
/// (decision 16).
pub(crate) fn ensure_parents(
    folder: &FolderHandle,
    found: &Found,
    path: &NfcPath,
) -> Result<(), StorageError> {
    let parts: Vec<&[u8]> = found.raw.split(|&b| b == b'/').collect();
    let mut created = Vec::new();
    for depth in found.existing..found.components.saturating_sub(1) {
        let dir = parts[..=depth].join(&b'/');
        match folder.backend().mkdir(&dir) {
            Ok(()) => created.push(dir),
            Err(FsError::Exists) => {
                let meta = folder
                    .backend()
                    .lstat(&dir)
                    .map_err(|error| error.into_storage("stat", path.as_str()))?;
                if !meta.is_some_and(|meta| meta.kind == EntryKind::Dir) {
                    return Err(refused(path, Refusal::ParentNotDirectory));
                }
            }
            Err(error) => return Err(error.into_storage("create directory", path.as_str())),
        }
    }
    for dir in created.iter().rev() {
        folder.sync_dir(parent_of(dir))?;
    }
    Ok(())
}

/// The directory part of a raw path; empty for the root.
pub(crate) fn parent_of(raw: &[u8]) -> &[u8] {
    split(raw).0
}

/// The directory part of a raw path, empty for the root, and the last component.
pub(super) fn split(raw: &[u8]) -> (&[u8], &[u8]) {
    match raw.iter().rposition(|&b| b == b'/') {
        Some(slash) => (&raw[..slash], &raw[slash + 1..]),
        None => (&raw[..0], raw),
    }
}

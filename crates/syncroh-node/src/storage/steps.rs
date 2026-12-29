// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The planner's disk steps (decisions 16, 36, 56).
//!
//! A replace of an existing entry, with atomic exchange:
//! 1. Check the entry against `expected` (stat only) and that a conflict copy name is free.
//! 2. Prepare the new entry in `.syncroh/tmp` (a private copy of the content file, whose hash
//!    is checked while copying, or a new directory or symlink) with the record's mtime and
//!    exec bit; then create missing parents. The content file stays for other steps that put
//!    the same content at other paths; the node removes it once no step wants it.
//! 3. Create an unfinished trash entry (see `trash.rs`) and move the new entry to its `data`.
//! 4. Exchange `data` with the path: the new entry is in place and the old one is in the
//!    trash in one step.
//! 5. Verify the old entry in full: stat, BLAKE3 for a file with a known hash, emptiness for a
//!    directory, the target of a symlink. If it differs and the path still holds the new
//!    entry, exchange back; whatever is not the new entry stays in the trash. Fail.
//! 6. Rewrite the trash metadata from what `data` holds. For a conflict copy, move the old
//!    entry to the copy name (never replacing; a fresh name beside it if taken meanwhile)
//!    and drop the trash entry. Sync the directories.
//!
//! Without exchange (decision 56), steps 3–5 become: create the trash entry, move the old
//! entry into it, verify it (moving it back if it differs), then move the new entry to the
//! path without replacing. A path re-created by someone else in between fails the step and
//! leaves the old entry in the trash; any other failure puts the old entry back, since an empty
//! path would be published as a delete.
//!
//! A replace of an absent path moves the prepared entry there without replacing.
//!
//! The new entry is told apart from anything a user puts in its place by its inode, so a
//! failed step never moves a user's file into `.syncroh/tmp` or deletes it as staging.

use std::io;

use syncroh_core::index::Kind;
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::{DiskState, MetadataPlan, OldFile, ReplacePlan, TrashPlan};

use super::backend::CopyError;
use super::check::stat_matches;
use super::content::content_name;
use super::names::{Found, ensure_parents, lookup, parent_of, refused};
use super::trash::{self, TrashReason, data_path};
use super::{
    EntryKind, FolderHandle, FsError, Refusal, Rename, StepOutcome, StorageError, TMP_DIR, display,
    io_error, join, unique_suffix,
};

const HASH_BUFFER: usize = 256 * 1024;

fn concurrent(path: &NfcPath) -> StorageError {
    StorageError::ConcurrentChange {
        path: path.to_string(),
    }
}

/// The BLAKE3 hash of a regular file.
pub(crate) fn hash_file(folder: &FolderHandle, raw: &[u8]) -> Result<[u8; 32], StorageError> {
    let reader = folder
        .backend()
        .open_read(raw)
        .map_err(|error| error.into_storage("open", &display(raw)))?;
    let mut hasher = blake3::Hasher::new();
    let mut buffer = vec![0u8; HASH_BUFFER];
    let mut offset = 0u64;
    loop {
        let read = reader
            .read_at(&mut buffer, offset)
            .map_err(|source| io_error("read", &display(raw), source))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        offset += read as u64;
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Whether the entry at `raw` is the `expected` one. `whole_tree` accepts a directory with
/// entries, for a directory that moves aside whole as a conflict copy.
fn verify(
    folder: &FolderHandle,
    raw: &[u8],
    expected: &DiskState,
    whole_tree: bool,
    full: bool,
) -> Result<bool, StorageError> {
    let backend = folder.backend();
    let meta = backend
        .lstat(raw)
        .map_err(|error| error.into_storage("stat", &display(raw)))?;
    if !stat_matches(folder, meta.as_ref(), expected) {
        return Ok(false);
    }
    match expected {
        DiskState::File {
            content: Some(content),
            ..
        } if full => Ok(hash_file(folder, raw)? == *content),
        DiskState::Dir if !whole_tree => {
            let entries = backend
                .list(raw)
                .map_err(|error| error.into_storage("list", &display(raw)))?;
            Ok(entries.is_empty())
        }
        DiskState::Symlink { target } => {
            let actual = backend
                .read_link(raw)
                .map_err(|error| error.into_storage("read link", &display(raw)))?;
            Ok(actual == target.as_bytes())
        }
        _ => Ok(true),
    }
}

/// Looks up `path` and checks it against `expected` without reading content.
fn precheck(
    folder: &FolderHandle,
    path: &NfcPath,
    expected: &DiskState,
    whole_tree: bool,
) -> Result<Found, StorageError> {
    folder.check_marker()?;
    let found = lookup(folder, path)?;
    if found.alias {
        return Err(concurrent(path));
    }
    let matches = match found.meta {
        None => *expected == DiskState::Absent,
        Some(_) => verify(folder, &found.raw, expected, whole_tree, false)?,
    };
    if !matches {
        return Err(concurrent(path));
    }
    Ok(found)
}

/// Where a conflict copy goes; its name must be free.
fn copy_target(
    folder: &FolderHandle,
    old: &OldFile,
) -> Result<Option<(NfcPath, Found)>, StorageError> {
    let OldFile::ConflictCopy(copy) = old else {
        return Ok(None);
    };
    let found = lookup(folder, copy)?;
    if found.meta.is_some() {
        return Err(refused(copy, Refusal::ConflictCopyExists));
    }
    Ok(Some((copy.clone(), found)))
}

/// The new entry, ready in `.syncroh/tmp`. Its inode tells it apart from anything a user
/// puts at the same place meanwhile; a rename keeps the inode (ctime changes on rename on
/// most filesystems, so it cannot be compared).
struct Prepared {
    raw: Vec<u8>,
    ino: u64,
    dev: u64,
}

/// Copies the verified content file `from` to a new private stage file, checking the copy's
/// size and hash, and syncs it. A copy that does not match is removed, as is a partial one.
fn stage_content(
    folder: &FolderHandle,
    from: &[u8],
    size: u64,
    content: &[u8; 32],
) -> Result<Vec<u8>, StorageError> {
    let backend = folder.backend();
    let raw = join(TMP_DIR, format!("stage-{}", unique_suffix()).as_bytes());
    let len = backend.copy_file(from, &raw).map_err(|error| match error {
        CopyError::Open(error) => error.into_storage("open", &display(from)),
        CopyError::Create(error) => error.into_storage("create", &display(&raw)),
        CopyError::Copy(source) => io_error("copy", &display(from), source),
    })?;
    let outcome = match hash_file(folder, &raw) {
        Ok(hash) if len == size && hash == *content => return Ok(raw),
        Ok(_) => StorageError::ContentMissing { content: *content },
        Err(error) => error,
    };
    let _ = backend.remove(&raw);
    Err(outcome)
}

fn prepare(folder: &FolderHandle, plan: &ReplacePlan) -> Result<Prepared, StorageError> {
    let record = &plan.record;
    let backend = folder.backend();
    let path = record.path.as_str();
    let raw = match record.kind {
        Kind::File => {
            let content = record.content.ok_or_else(|| {
                io_error(
                    "replace",
                    path,
                    io::Error::new(io::ErrorKind::InvalidInput, "file record without content"),
                )
            })?;
            let ready = content_name(&content);
            let meta = backend
                .lstat(&ready)
                .map_err(|error| error.into_storage("stat", &display(&ready)))?;
            if !meta.is_some_and(|meta| meta.kind == EntryKind::File && meta.size == record.size) {
                return Err(StorageError::ContentMissing { content });
            }
            // Anything can be written into `.syncroh/tmp`, so the copy's hash is checked.
            let raw = stage_content(folder, &ready, record.size, &content)?;
            if let Err(error) = folder
                .set_exec(&raw, record.exec)
                .and_then(|()| backend.set_mtime(&raw, record.mtime_ns))
            {
                let _ = backend.remove(&raw);
                return Err(error.into_storage("set metadata", path));
            }
            raw
        }
        Kind::Dir => {
            let raw = join(TMP_DIR, format!("stage-{}", unique_suffix()).as_bytes());
            backend
                .mkdir(&raw)
                .and_then(|()| backend.set_mtime(&raw, record.mtime_ns))
                .map_err(|error| error.into_storage("stage directory", path))?;
            raw
        }
        Kind::Symlink => {
            let target = record.symlink_target.as_deref().unwrap_or_default();
            let raw = join(TMP_DIR, format!("stage-{}", unique_suffix()).as_bytes());
            backend
                .symlink(target.as_bytes(), &raw)
                .map_err(|error| error.into_storage("stage symlink", path))?;
            raw
        }
    };
    let meta = backend
        .lstat(&raw)
        .map_err(|error| error.into_storage("stat", &display(&raw)))?
        .ok_or_else(|| io_error("stage", path, io::ErrorKind::NotFound.into()))?;
    Ok(Prepared {
        raw,
        ino: meta.ino,
        dev: meta.dev,
    })
}

/// Whether the entry at `raw` is the prepared one.
fn holds_prepared(
    folder: &FolderHandle,
    raw: &[u8],
    prepared: &Prepared,
) -> Result<bool, StorageError> {
    let meta = folder
        .backend()
        .lstat(raw)
        .map_err(|error| error.into_storage("stat", &display(raw)))?;
    Ok(meta.is_some_and(|meta| meta.ino == prepared.ino && meta.dev == prepared.dev))
}

/// Undoes [`prepare`] after a failed step, given where the prepared entry should be now: it
/// was staged for this step alone, so it is removed. Returns false, touching nothing, when
/// something else is there.
fn unprepare(
    folder: &FolderHandle,
    prepared: &Prepared,
    now_at: &[u8],
) -> Result<bool, StorageError> {
    if !holds_prepared(folder, now_at, prepared)? {
        return Ok(false);
    }
    folder
        .backend()
        .remove(now_at)
        .map_err(|error| error.into_storage("undo staging", &display(now_at)))?;
    Ok(true)
}

/// After a failed step with trash entry `id` holding the prepared entry in `data`: takes it
/// back and drops the entry, or, when `data` holds something else, keeps that in the trash.
fn undo_staged(
    folder: &FolderHandle,
    prepared: &Prepared,
    id: &trash::TrashId,
) -> Result<(), StorageError> {
    if unprepare(folder, prepared, &data_path(id))? {
        trash::abandon(folder, id)
    } else {
        trash::finalize(folder, id, None)
    }
}

pub(crate) fn replace(
    folder: &FolderHandle,
    plan: &ReplacePlan,
) -> Result<StepOutcome, StorageError> {
    let path = &plan.record.path;
    let whole_tree = matches!(plan.old, OldFile::ConflictCopy(_));
    let found = precheck(folder, path, &plan.expected, whole_tree)?;
    let copy = copy_target(folder, &plan.old)?;
    let prepared = prepare(folder, plan)?;
    if let Err(error) = ensure_parents(folder, &found, path) {
        unprepare(folder, &prepared, &prepared.raw)?;
        return Err(error);
    }
    let backend = folder.backend();

    if plan.expected == DiskState::Absent {
        return match backend.rename(&prepared.raw, &found.raw, Rename::NoReplace) {
            Ok(()) => {
                folder.sync_dir(parent_of(&found.raw))?;
                Ok(StepOutcome {
                    trashed: None,
                    conflict_copy: None,
                })
            }
            Err(error) => {
                unprepare(folder, &prepared, &prepared.raw)?;
                Err(match error {
                    FsError::Exists => concurrent(path),
                    error => error.into_storage("rename into place", path.as_str()),
                })
            }
        };
    }

    let id = trash::begin(
        folder,
        path,
        &plan.expected,
        TrashReason::Replaced,
        Some(prepared.ino),
    )?;
    let data = data_path(&id);
    let staged = backend.may_exchange();
    if staged && let Err(error) = backend.rename(&prepared.raw, &data, Rename::NoReplace) {
        unprepare(folder, &prepared, &prepared.raw)?;
        trash::abandon(folder, &id)?;
        return Err(error.into_storage("stage in trash", path.as_str()));
    }
    let exchanged = if staged {
        backend.rename(&data, &found.raw, Rename::Exchange)
    } else {
        Err(FsError::Unsupported)
    };
    match exchanged {
        Ok(()) => {
            if !verify(folder, &data, &plan.expected, whole_tree, true)? {
                // Exchange back only while the path still holds the new entry; one saved
                // over it meanwhile stays, and the old entry stays in the trash.
                if holds_prepared(folder, &found.raw, &prepared)? {
                    backend
                        .rename(&data, &found.raw, Rename::Exchange)
                        .map_err(|error| error.into_storage("exchange back", path.as_str()))?;
                    undo_staged(folder, &prepared, &id)?;
                } else {
                    trash::finalize(folder, &id, None)?;
                }
                return Err(concurrent(path));
            }
            trash::finalize(folder, &id, verified_content(&plan.expected))?;
        }
        Err(FsError::Unsupported) => {
            if staged {
                backend
                    .rename(&data, &prepared.raw, Rename::Replace)
                    .map_err(|error| error.into_storage("unstage", path.as_str()))?;
            }
            let moved =
                move_old_to_trash(folder, path, &found.raw, &plan.expected, whole_tree, &id);
            if let Err(error) = moved {
                unprepare(folder, &prepared, &prepared.raw)?;
                return Err(error);
            }
            match backend.rename(&prepared.raw, &found.raw, Rename::NoReplace) {
                // Only now, so that a crash in between is undone when the folder opens. The step
                // itself is done; opening the folder settles an entry that stays unfinished.
                Ok(()) => {
                    let content = verified_content(&plan.expected);
                    if let Err(error) = trash::finalize(folder, &id, content) {
                        tracing::warn!(%path, trash = %id, %error, "an unfinished trash entry");
                    }
                }
                // The old entry stays in the trash; the rescan finds the new one at the path.
                Err(FsError::Exists) => {
                    trash::finalize(folder, &id, verified_content(&plan.expected))?;
                    unprepare(folder, &prepared, &prepared.raw)?;
                    return Err(concurrent(path));
                }
                Err(error) => {
                    put_back_after_error(folder, path, &found.raw, &id);
                    if let Err(undo) = unprepare(folder, &prepared, &prepared.raw) {
                        tracing::warn!(%path, error = %undo, "a staged entry stays in .syncroh/tmp");
                    }
                    return Err(error.into_storage("rename into place", path.as_str()));
                }
            }
        }
        Err(error) => {
            undo_staged(folder, &prepared, &id)?;
            return Err(match error {
                FsError::NotFound => concurrent(path),
                error => error.into_storage("exchange", path.as_str()),
            });
        }
    }
    finish_old(folder, &found.raw, copy, id)
}

/// The hash a successful full verify has confirmed.
fn verified_content(expected: &DiskState) -> Option<[u8; 32]> {
    match expected {
        DiskState::File { content, .. } => *content,
        _ => None,
    }
}

/// Moves the old entry in trash entry `id` back to its path `raw`, or keeps it in the trash when
/// the path was taken meanwhile.
fn put_back(
    folder: &FolderHandle,
    path: &NfcPath,
    raw: &[u8],
    id: &trash::TrashId,
) -> Result<(), StorageError> {
    match folder
        .backend()
        .rename(&data_path(id), raw, Rename::NoReplace)
    {
        Ok(()) => trash::abandon(folder, id),
        Err(FsError::Exists) => trash::finalize(folder, id, None),
        Err(error) => Err(error.into_storage("move back", path.as_str())),
    }
}

/// [`put_back`] after an error that ends the step: without it the path would stay empty, which
/// the next scan publishes as this device's delete. Only logs its own failure, so the caller
/// returns the error that ended the step; the old entry is then still in the trash.
fn put_back_after_error(folder: &FolderHandle, path: &NfcPath, raw: &[u8], id: &trash::TrashId) {
    if let Err(error) = put_back(folder, path, raw, id) {
        tracing::warn!(%path, trash = %id, %error, "the old entry stays in the trash");
    }
}

/// Moves the old entry at `raw` into trash entry `id` and verifies it there; moves it back
/// when it differs from `expected` or that cannot be told, or keeps it in the trash when the
/// path was taken. The caller finalizes the entry.
fn move_old_to_trash(
    folder: &FolderHandle,
    path: &NfcPath,
    raw: &[u8],
    expected: &DiskState,
    whole_tree: bool,
    id: &trash::TrashId,
) -> Result<(), StorageError> {
    let backend = folder.backend();
    let data = data_path(id);
    if let Err(error) = backend.rename(raw, &data, Rename::NoReplace) {
        trash::abandon(folder, id)?;
        return Err(match error {
            FsError::NotFound => concurrent(path),
            error => error.into_storage("move to trash", path.as_str()),
        });
    }
    match verify(folder, &data, expected, whole_tree, true) {
        Ok(true) => Ok(()),
        Ok(false) => {
            put_back(folder, path, raw, id)?;
            Err(concurrent(path))
        }
        Err(error) => {
            put_back_after_error(folder, path, raw, id);
            Err(error)
        }
    }
}

/// Up to this many names beside a taken conflict copy name are tried.
const FRESH_COPY_NAMES: u32 = 20;

/// `dir/name-2.ext`, `dir/name-3.ext`, …: the names tried when a conflict copy name is taken.
fn fresh_copy_names(copy: &NfcPath) -> impl Iterator<Item = NfcPath> + '_ {
    let text = copy.as_str();
    let (dir, name) = match text.rsplit_once('/') {
        Some((dir, name)) => (Some(dir), name),
        None => (None, text),
    };
    let (stem, ext) = match name.rfind('.') {
        Some(dot) if dot > 0 => name.split_at(dot),
        _ => (name, ""),
    };
    (2..=FRESH_COPY_NAMES).filter_map(move |n| {
        let name = format!("{stem}-{n}{ext}");
        let full = dir.map_or_else(|| name.clone(), |dir| format!("{dir}/{name}"));
        NfcPath::parse(&full).ok()
    })
}

/// The old entry is in trash entry `id`: keep it there, or move it to the conflict copy name,
/// or a fresh one beside it when that was taken meanwhile. The new entry is already in place,
/// so a copy that cannot be made leaves the old entry in the trash and is reported in the
/// outcome rather than failing the step.
fn finish_old(
    folder: &FolderHandle,
    raw: &[u8],
    copy: Option<(NfcPath, Found)>,
    id: trash::TrashId,
) -> Result<StepOutcome, StorageError> {
    folder.sync_dir(parent_of(raw))?;
    folder.sync_dir(super::TRASH_DIR)?;
    let Some((planned, found)) = copy else {
        return Ok(StepOutcome {
            trashed: Some(id),
            conflict_copy: None,
        });
    };
    let kept = StepOutcome {
        trashed: Some(id.clone()),
        conflict_copy: None,
    };
    let mut candidate = Some((planned.clone(), found));
    let mut fresh = fresh_copy_names(&planned);
    while let Some((copy, found)) = candidate.take() {
        let moved = ensure_parents(folder, &found, &copy).and_then(|()| {
            match folder
                .backend()
                .rename(&data_path(&id), &found.raw, Rename::NoReplace)
            {
                Ok(()) => Ok(true),
                Err(FsError::Exists) => Ok(false),
                Err(error) => Err(error.into_storage("move to conflict copy", copy.as_str())),
            }
        });
        match moved {
            Ok(true) => {
                folder.sync_dir(parent_of(&found.raw))?;
                trash::abandon(folder, &id)?;
                return Ok(StepOutcome {
                    trashed: None,
                    conflict_copy: Some(copy),
                });
            }
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(%copy, %error, "conflict copy kept in the trash");
                return Ok(kept);
            }
        }
        for next in fresh.by_ref() {
            match lookup(folder, &next) {
                Ok(found) if found.meta.is_none() => {
                    candidate = Some((next, found));
                    break;
                }
                Ok(_) => {}
                Err(_) => return Ok(kept),
            }
        }
    }
    Ok(kept)
}

pub(crate) fn trash(folder: &FolderHandle, plan: &TrashPlan) -> Result<StepOutcome, StorageError> {
    let path = &plan.path;
    if plan.expected == DiskState::Absent {
        return Err(concurrent(path));
    }
    let found = precheck(folder, path, &plan.expected, false)?;
    let copy = copy_target(folder, &plan.old)?;
    let id = trash::begin(folder, path, &plan.expected, TrashReason::Deleted, None)?;
    move_old_to_trash(folder, path, &found.raw, &plan.expected, false, &id)?;
    if let Err(error) = trash::finalize(folder, &id, verified_content(&plan.expected)) {
        put_back_after_error(folder, path, &found.raw, &id);
        return Err(error);
    }
    finish_old(folder, &found.raw, copy, id)
}

pub(crate) fn set_metadata(folder: &FolderHandle, plan: &MetadataPlan) -> Result<(), StorageError> {
    let path = &plan.path;
    let found = precheck(folder, path, &plan.expected, false)?;
    if found.meta.is_none_or(|meta| meta.kind != EntryKind::File) {
        return Err(refused(path, Refusal::NotARegularFile));
    }
    if !verify(folder, &found.raw, &plan.expected, false, true)? {
        return Err(concurrent(path));
    }
    folder
        .set_exec(&found.raw, plan.exec)
        .and_then(|()| folder.backend().set_mtime(&found.raw, plan.mtime_ns))
        .map_err(|error| error.into_storage("set metadata", path.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_copy_names_keep_the_extension() {
        let copy = NfcPath::parse("docs/report.sync-conflict.txt").unwrap();
        let names: Vec<String> = fresh_copy_names(&copy).take(2).map(String::from).collect();
        assert_eq!(
            names,
            [
                "docs/report.sync-conflict-2.txt",
                "docs/report.sync-conflict-3.txt"
            ]
        );
        let dotfile = NfcPath::parse(".env").unwrap();
        assert_eq!(
            fresh_copy_names(&dotfile).next().unwrap().as_str(),
            ".env-2"
        );
    }
}

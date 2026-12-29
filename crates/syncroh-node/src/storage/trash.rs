// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The trash, `.syncroh/trash/<id>/` (decision 15). Each entry holds `data`, the moved file,
//! directory or symlink, and `meta`, a text file written before the entry moves:
//!
//! ```text
//! syncroh-trash 1
//! path=<NFC path, with %, CR and LF percent-encoded>
//! trashed_at_s=<unix seconds>
//! reason=replaced|deleted
//! kind=file|dir|symlink
//! size=<bytes>
//! mtime_ns=<nanoseconds>
//! content=<BLAKE3 hex, or empty>
//! target=<symlink target, percent-encoded like path; symlinks only>
//! state=pending            (only while unfinished)
//! staged_ino=<inode>       (only while unfinished: the new entry waiting in `data`)
//! ```
//!
//! An unfinished entry is written before anything moves and describes the entry expected
//! there; once `data` holds the old entry, the metadata is rewritten from what `data` really
//! is. Unfinished entries are never listed, and are settled when the folder opens.
//!
//! The id is `<trashed_at_s>-<pid>-<nanoseconds>-<counter>`.

use std::collections::HashMap;
use std::fmt;

use syncroh_core::index::Kind;
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::DiskState;

use super::backend::{read_all, write_new};
use super::names::{ensure_parents, lookup, parent_of, refused};
use super::{
    EntryKind, FolderHandle, FsError, Refusal, Rename, StorageError, TRASH_DIR, display, hex, join,
    now_unix_s, parse_hex32, unique_suffix,
};

const HEADER: &str = "syncroh-trash 1";
const SECONDS_PER_DAY: u64 = 86_400;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TrashId(String);

impl TrashId {
    /// Accepts only names storage could have made, so an id never escapes the trash.
    pub fn parse(text: &str) -> Option<TrashId> {
        let valid = !text.is_empty()
            && text.len() <= 80
            && text.bytes().all(|b| b.is_ascii_digit() || b == b'-')
            && text.as_bytes()[0].is_ascii_digit();
        valid.then(|| TrashId(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TrashId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrashReason {
    Replaced,
    Deleted,
}

/// What a trash entry held when it moved there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrashEntry {
    pub id: TrashId,
    pub path: NfcPath,
    pub trashed_at_s: u64,
    pub reason: TrashReason,
    pub kind: Kind,
    pub size: u64,
    pub mtime_ns: i64,
    pub content: Option<[u8; 32]>,
    pub symlink_target: Option<String>,
}

fn entry_dir(id: &TrashId) -> Vec<u8> {
    join(TRASH_DIR, id.0.as_bytes())
}

pub(crate) fn data_path(id: &TrashId) -> Vec<u8> {
    join(&entry_dir(id), b"data")
}

fn meta_path(id: &TrashId) -> Vec<u8> {
    join(&entry_dir(id), b"meta")
}

/// An entry whose `data` is not settled yet: written before anything moves, rewritten as a
/// final entry once `data` holds the old entry. `staged_ino` is the inode of a new entry that
/// waits in `data` for an exchange; finding it there after a crash means the exchange never
/// happened.
struct Pending {
    staged_ino: Option<u64>,
}

/// Creates an unfinished entry for the entry at `path`, before anything moves into it. The
/// metadata says so until [`finalize`] describes what `data` really holds, so a crash in
/// between never leaves an entry labelled with content it does not have.
pub(crate) fn begin(
    folder: &FolderHandle,
    path: &NfcPath,
    expected: &DiskState,
    reason: TrashReason,
    staged_ino: Option<u64>,
) -> Result<TrashId, StorageError> {
    let (kind, size, mtime_ns, content, symlink_target) = match expected {
        DiskState::File {
            content,
            size,
            mtime_ns,
            ..
        } => (Kind::File, *size, *mtime_ns, *content, None),
        DiskState::Dir => (Kind::Dir, 0, 0, None, None),
        DiskState::Symlink { target } => (Kind::Symlink, 0, 0, None, Some(target.clone())),
        DiskState::Absent => unreachable!("nothing to move to the trash"),
    };
    let trashed_at_s = now_unix_s();
    let id = loop {
        let id = TrashId(format!("{trashed_at_s}-{}", unique_suffix()));
        match folder.backend().mkdir(&entry_dir(&id)) {
            Ok(()) => break id,
            Err(FsError::Exists) => continue,
            Err(error) => return Err(error.into_storage("create trash entry", id.as_str())),
        }
    };
    let entry = TrashEntry {
        id: id.clone(),
        path: path.clone(),
        trashed_at_s,
        reason,
        kind,
        size,
        mtime_ns,
        content,
        symlink_target,
    };
    let text = encode(&entry, Some(&Pending { staged_ino }));
    write_new(folder.backend(), &meta_path(&id), text.as_bytes())
        .map_err(|error| error.into_storage("write trash metadata", id.as_str()))?;
    folder.sync_dir(&entry_dir(&id))?;
    folder.sync_dir(TRASH_DIR)?;
    Ok(id)
}

/// Describes what `data` holds now and marks the entry final. `content` is the hash already
/// verified for a file; without it the file is hashed here.
pub(crate) fn finalize(
    folder: &FolderHandle,
    id: &TrashId,
    content: Option<[u8; 32]>,
) -> Result<(), StorageError> {
    let (mut entry, _) = read_any(folder, id)?;
    let data = data_path(id);
    let backend = folder.backend();
    let meta = backend
        .lstat(&data)
        .map_err(|error| error.into_storage("stat", id.as_str()))?
        .ok_or_else(|| StorageError::TrashEntryMissing(id.clone()))?;
    entry.size = meta.size;
    entry.mtime_ns = meta.mtime_ns;
    entry.content = None;
    entry.symlink_target = None;
    match meta.kind {
        EntryKind::Dir => {
            entry.kind = Kind::Dir;
            entry.size = 0;
        }
        EntryKind::Symlink => {
            entry.kind = Kind::Symlink;
            let target = backend
                .read_link(&data)
                .map_err(|error| error.into_storage("read link", id.as_str()))?;
            entry.symlink_target = Some(String::from_utf8_lossy(&target).into_owned());
        }
        EntryKind::File | EntryKind::Other => {
            entry.kind = Kind::File;
            entry.content = match content {
                Some(content) => Some(content),
                None => Some(super::steps::hash_file(folder, &data)?),
            };
        }
    }
    let staging = join(&entry_dir(id), b"meta.new");
    let _ = backend.remove(&staging);
    write_new(backend, &staging, encode(&entry, None).as_bytes())
        .map_err(|error| error.into_storage("write trash metadata", id.as_str()))?;
    backend
        .rename(&staging, &meta_path(id), Rename::Replace)
        .map_err(|error| error.into_storage("write trash metadata", id.as_str()))?;
    folder.sync_dir(&entry_dir(id))
}

/// Settles entries a crash left unfinished: one whose `data` is missing or still holds the
/// staged new entry is dropped, and a replace that never put the new entry in place is undone,
/// since the empty path would read as this device's delete. Any other becomes a final entry
/// describing its `data`.
/// Entries it cannot settle are kept as they are.
pub(crate) fn recover(folder: &FolderHandle) -> Result<(), StorageError> {
    for id in entry_ids(folder)? {
        let Ok((entry, Some(pending))) = read_any(folder, &id) else {
            continue;
        };
        let data = folder
            .backend()
            .lstat(&data_path(&id))
            .map_err(|error| error.into_storage("stat", id.as_str()))?;
        let settled = match data {
            None => abandon(folder, &id),
            Some(meta) if pending.staged_ino == Some(meta.ino) => abandon(folder, &id),
            Some(_) => match entry.reason {
                TrashReason::Replaced => put_back_if_empty(folder, &entry),
                TrashReason::Deleted => finalize(folder, &id, None),
            },
        };
        if let Err(error) = settled {
            tracing::warn!(%id, %error, "could not settle an unfinished trash entry");
        }
    }
    Ok(())
}

fn put_back_if_empty(folder: &FolderHandle, entry: &TrashEntry) -> Result<(), StorageError> {
    let found = lookup(folder, &entry.path)?;
    if found.meta.is_some() {
        return finalize(folder, &entry.id, None);
    }
    ensure_parents(folder, &found, &entry.path)?;
    match folder
        .backend()
        .rename(&data_path(&entry.id), &found.raw, Rename::NoReplace)
    {
        Ok(()) => {
            tracing::info!(path = %entry.path, "undid a replace that was cut off");
            folder.sync_dir(parent_of(&found.raw))?;
            abandon(folder, &entry.id)
        }
        Err(FsError::Exists) => finalize(folder, &entry.id, None),
        Err(error) => Err(error.into_storage("move back", entry.path.as_str())),
    }
}

/// Removes an entry whose `data` was moved back out or never arrived.
pub(crate) fn abandon(folder: &FolderHandle, id: &TrashId) -> Result<(), StorageError> {
    remove_tree(folder, &entry_dir(id))
}

fn entry_ids(folder: &FolderHandle) -> Result<Vec<TrashId>, StorageError> {
    let names = folder
        .backend()
        .list(TRASH_DIR)
        .map_err(|error| error.into_storage("list", ".syncroh/trash"))?;
    Ok(names
        .into_iter()
        .filter(|(_, meta)| meta.kind == EntryKind::Dir)
        .filter_map(|(name, _)| TrashId::parse(std::str::from_utf8(&name).ok()?))
        .collect())
}

/// Final entries only; unfinished ones are settled when the folder opens.
pub(crate) fn list(folder: &FolderHandle) -> Result<Vec<TrashEntry>, StorageError> {
    let mut entries: Vec<TrashEntry> = entry_ids(folder)?
        .into_iter()
        .filter_map(|id| read_entry(folder, &id).ok())
        .collect();
    entries.sort_by(|a, b| (a.trashed_at_s, &a.id).cmp(&(b.trashed_at_s, &b.id)));
    Ok(entries)
}

/// Which trash entries name which content, kept between lookups
/// ([`FolderHandle::trash_holding`]) so that one in an unchanged trash reads only the trash
/// directory's metadata, and one after a change reads only the new entries.
#[derive(Default)]
pub(crate) struct TrashContents {
    /// The trash directory's inode and ctime when the entries below were listed, kept only
    /// when the listing saw no unfinished entry and came more than [`SETTLED_NS`] after the
    /// directory's last change, so a later change cannot share its timestamp.
    listed: Option<(u64, i64)>,
    /// Finished entries and the file content their metadata names; their metadata never
    /// changes.
    finished: HashMap<TrashId, Option<[u8; 32]>>,
}

const SETTLED_NS: i64 = 1_000_000_000;

impl FolderHandle {
    /// Trash entries whose metadata says they hold the file `content`, newest first,
    /// unfinished ones included: a trash step that just moved the file may not have finished
    /// its entry yet. The metadata is only a hint; whoever uses the data checks its hash.
    pub(crate) fn trash_holding(
        &self,
        contents: &mut TrashContents,
        content: &[u8; 32],
    ) -> Result<Vec<TrashId>, StorageError> {
        let Some(dir) = self
            .backend()
            .lstat(TRASH_DIR)
            .map_err(|error| error.into_storage("stat", ".syncroh/trash"))?
        else {
            return Ok(Vec::new());
        };
        let stamp = (dir.ino, dir.ctime_ns);
        let mut found: Vec<TrashId> = Vec::new();
        if contents.listed != Some(stamp) {
            let listed_ns = now_unix_ns();
            let mut finished = HashMap::new();
            let mut settled = listed_ns.saturating_sub(dir.ctime_ns) > SETTLED_NS;
            for id in entry_ids(self)? {
                if let Some(known) = contents.finished.remove(&id) {
                    finished.insert(id, known);
                    continue;
                }
                let Ok((entry, pending)) = read_any(self, &id) else {
                    settled = false;
                    continue;
                };
                let held = entry.content.filter(|_| entry.kind == Kind::File);
                if pending.is_none() {
                    finished.insert(id, held);
                } else {
                    settled = false;
                    if held.as_ref() == Some(content) {
                        found.push(id);
                    }
                }
            }
            contents.finished = finished;
            contents.listed = settled.then_some(stamp);
        }
        found.extend(
            contents
                .finished
                .iter()
                .filter(|(_, held)| held.as_ref() == Some(content))
                .map(|(id, _)| id.clone()),
        );
        found.sort_by(|a, b| b.cmp(a));
        Ok(found)
    }
}

fn now_unix_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_nanos()).unwrap_or(i64::MAX)
        })
}

/// What a purge did; an entry that could not be removed does not stop the others.
#[derive(Debug, Default)]
pub struct PurgeOutcome {
    pub purged: usize,
    pub failed: Vec<(TrashId, StorageError)>,
}

pub(crate) fn purge(
    folder: &FolderHandle,
    now_unix_s: u64,
    keep_days: u32,
) -> Result<PurgeOutcome, StorageError> {
    folder.check_marker()?;
    let keep_s = u64::from(keep_days) * SECONDS_PER_DAY;
    let mut outcome = PurgeOutcome::default();
    for entry in list(folder)? {
        if entry.trashed_at_s.saturating_add(keep_s) <= now_unix_s {
            // The data first: an entry interrupted midway still has its metadata.
            let removed = remove_tree(folder, &data_path(&entry.id))
                .and_then(|()| remove_tree(folder, &entry_dir(&entry.id)));
            match removed {
                Ok(()) => outcome.purged += 1,
                Err(error) => outcome.failed.push((entry.id, error)),
            }
        }
    }
    Ok(outcome)
}

pub(crate) fn restore(folder: &FolderHandle, id: &TrashId) -> Result<NfcPath, StorageError> {
    folder.check_marker()?;
    let entry = read_entry(folder, id)?;
    let path = entry.path;
    let found = lookup(folder, &path)?;
    if found.meta.is_some() {
        return Err(refused(&path, Refusal::Occupied));
    }
    ensure_parents(folder, &found, &path)?;
    match folder
        .backend()
        .rename(&data_path(id), &found.raw, Rename::NoReplace)
    {
        Ok(()) => {}
        Err(FsError::Exists) => return Err(refused(&path, Refusal::Occupied)),
        Err(error) => return Err(error.into_storage("restore", path.as_str())),
    }
    folder.sync_dir(parent_of(&found.raw))?;
    abandon(folder, id)?;
    Ok(path)
}

/// A final entry; an unfinished one is reported as corrupt until it is settled.
fn read_entry(folder: &FolderHandle, id: &TrashId) -> Result<TrashEntry, StorageError> {
    match read_any(folder, id)? {
        (entry, None) => Ok(entry),
        (_, Some(_)) => Err(StorageError::TrashEntryCorrupt {
            id: id.clone(),
            reason: "unfinished".to_owned(),
        }),
    }
}

fn read_any(
    folder: &FolderHandle,
    id: &TrashId,
) -> Result<(TrashEntry, Option<Pending>), StorageError> {
    let text = match read_all(folder.backend(), &meta_path(id)) {
        Ok(text) => text,
        Err(FsError::NotFound) => return Err(StorageError::TrashEntryMissing(id.clone())),
        Err(error) => return Err(error.into_storage("read trash metadata", id.as_str())),
    };
    decode(id, &text).map_err(|reason| StorageError::TrashEntryCorrupt {
        id: id.clone(),
        reason,
    })
}

/// Removes an entry and everything below it, never following a symlink.
pub(crate) fn remove_tree(folder: &FolderHandle, raw: &[u8]) -> Result<(), StorageError> {
    let backend = folder.backend();
    let meta = match backend.lstat(raw) {
        Ok(Some(meta)) => meta,
        Ok(None) => return Ok(()),
        Err(error) => return Err(error.into_storage("stat", &display(raw))),
    };
    if meta.kind == EntryKind::Dir {
        let children = backend
            .list(raw)
            .map_err(|error| error.into_storage("list", &display(raw)))?;
        for (name, _) in children {
            remove_tree(folder, &join(raw, &name))?;
        }
    }
    match backend.remove(raw) {
        Ok(()) | Err(FsError::NotFound) => Ok(()),
        Err(error) => Err(error.into_storage("remove", &display(raw))),
    }
}

fn escape(text: &str) -> String {
    text.replace('%', "%25")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

fn unescape(text: &str) -> String {
    text.replace("%0A", "\n")
        .replace("%0D", "\r")
        .replace("%25", "%")
}

fn encode(entry: &TrashEntry, pending: Option<&Pending>) -> String {
    let kind = match entry.kind {
        Kind::File => "file",
        Kind::Dir => "dir",
        Kind::Symlink => "symlink",
    };
    let reason = match entry.reason {
        TrashReason::Replaced => "replaced",
        TrashReason::Deleted => "deleted",
    };
    let mut text = format!(
        "{HEADER}\npath={}\ntrashed_at_s={}\nreason={reason}\nkind={kind}\nsize={}\nmtime_ns={}\ncontent={}\n",
        escape(entry.path.as_str()),
        entry.trashed_at_s,
        entry.size,
        entry.mtime_ns,
        entry.content.as_ref().map(|c| hex(c)).unwrap_or_default(),
    );
    if let Some(target) = &entry.symlink_target {
        text.push_str(&format!("target={}\n", escape(target)));
    }
    if let Some(pending) = pending {
        text.push_str("state=pending\n");
        if let Some(ino) = pending.staged_ino {
            text.push_str(&format!("staged_ino={ino}\n"));
        }
    }
    text
}

fn decode(id: &TrashId, bytes: &[u8]) -> Result<(TrashEntry, Option<Pending>), String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "not UTF-8".to_owned())?;
    let mut lines = text.lines();
    if lines.next() != Some(HEADER) {
        return Err("unknown format version".to_owned());
    }
    let fields: Vec<(&str, &str)> = lines.filter_map(|line| line.split_once('=')).collect();
    let field = |key: &str| {
        fields
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| *value)
            .ok_or_else(|| format!("missing {key}"))
    };
    let number = |key: &str| field(key)?.parse::<u64>().map_err(|_| format!("bad {key}"));
    let path = NfcPath::parse(&unescape(field("path")?)).map_err(|error| error.to_string())?;
    let reason = match field("reason")? {
        "replaced" => TrashReason::Replaced,
        "deleted" => TrashReason::Deleted,
        other => return Err(format!("unknown reason {other}")),
    };
    let kind = match field("kind")? {
        "file" => Kind::File,
        "dir" => Kind::Dir,
        "symlink" => Kind::Symlink,
        other => return Err(format!("unknown kind {other}")),
    };
    let content = match field("content")? {
        "" => None,
        hex => Some(parse_hex32(hex).ok_or("bad content")?),
    };
    let mtime_ns = field("mtime_ns")?
        .parse::<i64>()
        .map_err(|_| "bad mtime_ns".to_owned())?;
    let pending = match field("state") {
        Ok("pending") => Some(Pending {
            staged_ino: field("staged_ino").ok().and_then(|ino| ino.parse().ok()),
        }),
        Ok(other) => return Err(format!("unknown state {other}")),
        Err(_) => None,
    };
    let entry = TrashEntry {
        id: id.clone(),
        path,
        trashed_at_s: number("trashed_at_s")?,
        reason,
        kind,
        size: number("size")?,
        mtime_ns,
        content,
        symlink_target: field("target").ok().map(unescape),
    };
    Ok((entry, pending))
}

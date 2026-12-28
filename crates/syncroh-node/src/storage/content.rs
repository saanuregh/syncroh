// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Content waiting in `.syncroh/tmp` for a replace, and stored bao outboards.

use std::fmt;

use syncroh_core::paths::NfcPath;

use super::backend::{self, FileRead, FileWrite, FsError, Rename};
use super::{
    CASE_PROBE, EntryKind, FolderHandle, OUTBOARD_DIR, StorageError, TMP_DIR, TrashId, display,
    hex, io_error, join, parse_hex32, steps, trash, unique_suffix,
};

/// Temp entries unchanged for this long belong to transfers and steps that will not finish.
const TEMP_MAX_AGE_S: u64 = 86_400;

/// A temp file in `.syncroh/tmp`, written at any offset so a transfer can resume.
pub struct TempFile {
    name: String,
    file: Box<dyn FileWrite>,
}

impl fmt::Debug for TempFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TempFile")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl TempFile {
    /// The name to reopen it with after a restart ([`FolderHandle::open_temp`]).
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<(), StorageError> {
        self.file
            .write_at(offset, data)
            .map_err(|source| io_error("write temp file", &self.name, source))
    }

    pub fn len(&self) -> Result<u64, StorageError> {
        self.file
            .len()
            .map_err(|source| io_error("stat temp file", &self.name, source))
    }

    pub fn is_empty(&self) -> Result<bool, StorageError> {
        Ok(self.len()? == 0)
    }
}

pub(crate) fn content_name(content: &[u8; 32]) -> Vec<u8> {
    join(TMP_DIR, format!("content-{}", hex(content)).as_bytes())
}

fn outboard_name(content: &[u8; 32]) -> Vec<u8> {
    join(OUTBOARD_DIR, hex(content).as_bytes())
}

fn valid_temp_name(name: &str) -> bool {
    name.strip_prefix("part-").is_some_and(|rest| {
        !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit() || b == b'-')
    })
}

impl FolderHandle {
    /// A new, empty temp file in `.syncroh/tmp`.
    pub fn create_temp(&self) -> Result<TempFile, StorageError> {
        self.check_marker()?;
        let name = format!("part-{}", unique_suffix());
        let raw = join(TMP_DIR, name.as_bytes());
        let file = self
            .backend
            .create_new(&raw)
            .map_err(|error| error.into_storage("create temp file", &name))?;
        Ok(TempFile { name, file })
    }

    /// Reopens a temp file from [`TempFile::name`], as when resuming a transfer.
    pub fn open_temp(&self, name: &str) -> Result<TempFile, StorageError> {
        if !valid_temp_name(name) {
            return Err(StorageError::InvalidTempName(name.to_owned()));
        }
        self.check_marker()?;
        let file = self
            .backend
            .open_write(&join(TMP_DIR, name.as_bytes()))
            .map_err(|error| error.into_storage("open temp file", name))?;
        Ok(TempFile {
            name: name.to_owned(),
            file,
        })
    }

    /// Removes the verified content for `content` from `.syncroh/tmp`, once no step wants it.
    pub fn discard_content(&self, content: &[u8; 32]) -> Result<(), StorageError> {
        let raw = content_name(content);
        match self.backend.remove(&raw) {
            Ok(()) | Err(FsError::NotFound) => Ok(()),
            Err(error) => Err(error.into_storage("remove", &display(&raw))),
        }
    }

    pub fn discard_temp(&self, temp: TempFile) -> Result<(), StorageError> {
        let raw = join(TMP_DIR, temp.name.as_bytes());
        drop(temp.file);
        match self.backend.remove(&raw) {
            Ok(()) | Err(FsError::NotFound) => Ok(()),
            Err(error) => Err(error.into_storage("remove temp file", &display(&raw))),
        }
    }

    /// Checks that the temp file holds `content`, syncs it and keeps it as the prepared
    /// content a replace of a file with that hash takes. A file that mismatches, or that could
    /// not be synced, read or renamed, is removed.
    pub fn finish_temp(&self, mut temp: TempFile, content: &[u8; 32]) -> Result<(), StorageError> {
        let raw = join(TMP_DIR, temp.name.as_bytes());
        let synced = temp
            .file
            .sync()
            .map_err(|source| io_error("sync temp file", &temp.name, source));
        drop(temp.file);
        let kept = synced
            .and_then(|()| steps::hash_file(self, &raw))
            .and_then(|actual| {
                if actual == *content {
                    Ok(())
                } else {
                    Err(StorageError::ContentMismatch {
                        expected: *content,
                        actual,
                    })
                }
            })
            .and_then(|()| {
                self.backend
                    .rename(&raw, &content_name(content), Rename::Replace)
                    .map_err(|error| error.into_storage("rename temp file", &temp.name))
            });
        if let Err(error) = kept {
            match self.backend.remove(&raw) {
                Ok(()) | Err(FsError::NotFound) => {}
                Err(remove) => tracing::debug!(?remove, "removing a temp file that was not kept"),
            }
            return Err(error);
        }
        self.sync_dir(TMP_DIR)
    }

    /// Copies the file at `path` in `from` (this folder or another) into a new part file here
    /// and keeps it as the prepared content `content` through [`FolderHandle::finish_temp`]'s
    /// hash check, so a replace can use it without a fetch (M4 decision 3). Returns `false`,
    /// keeping nothing, when no regular file of `size` bytes is there or its bytes are not
    /// `content`.
    pub(crate) fn copy_content_from_path(
        &self,
        from: &FolderHandle,
        path: &NfcPath,
        content: &[u8; 32],
        size: u64,
    ) -> Result<bool, StorageError> {
        match from.file_disk_entry(path)? {
            Some((raw, _)) => self.copy_content(from, &raw, content, size),
            None => Ok(false),
        }
    }

    /// [`FolderHandle::copy_content_from_path`] from the data of a trash entry in `from`.
    pub(crate) fn copy_content_from_trash(
        &self,
        from: &FolderHandle,
        id: &TrashId,
        content: &[u8; 32],
        size: u64,
    ) -> Result<bool, StorageError> {
        self.copy_content(from, &trash::data_path(id), content, size)
    }

    fn copy_content(
        &self,
        from: &FolderHandle,
        raw: &[u8],
        content: &[u8; 32],
        size: u64,
    ) -> Result<bool, StorageError> {
        let source = match from.backend.open_read(raw) {
            Ok(source) => source,
            Err(FsError::NotFound) => return Ok(false),
            Err(error) => return Err(error.into_storage("open", &display(raw))),
        };
        let meta = source
            .meta()
            .map_err(|error| io_error("stat", &display(raw), error))?;
        if meta.kind != EntryKind::File || meta.size != size {
            return Ok(false);
        }
        let mut temp = self.create_temp()?;
        // One byte more than expected shows a file that grew since the check.
        let copied = backend::copy_into(&*source, &mut *temp.file, size.saturating_add(1));
        drop(source);
        match copied {
            Ok(len) if len == size => match self.finish_temp(temp, content) {
                Ok(()) => Ok(true),
                Err(StorageError::ContentMismatch { .. }) => Ok(false),
                Err(error) => Err(error),
            },
            Ok(_) => self.discard_temp(temp).map(|()| false),
            Err(error) => {
                let error = io_error("copy", &display(raw), error);
                if let Err(discard) = self.discard_temp(temp) {
                    tracing::debug!(%discard, "removing a failed copy's part file");
                }
                Err(error)
            }
        }
    }

    /// Opens a fetch's bytes while its file is not in place: the part file `temp`, or once
    /// that was finished the prepared content `content`.
    pub(crate) fn open_fetched(
        &self,
        temp: &str,
        content: &[u8; 32],
    ) -> Result<Box<dyn FileRead>, StorageError> {
        match self.backend.open_read(&join(TMP_DIR, temp.as_bytes())) {
            Err(FsError::NotFound) => {
                let raw = content_name(content);
                self.backend
                    .open_read(&raw)
                    .map_err(|error| error.into_storage("open", &display(&raw)))
            }
            opened => opened.map_err(|error| error.into_storage("open temp file", temp)),
        }
    }

    /// Whether verified content with this hash waits in `.syncroh/tmp`.
    pub fn has_content(&self, content: &[u8; 32]) -> Result<bool, StorageError> {
        let raw = content_name(content);
        let found = self
            .backend
            .lstat(&raw)
            .map_err(|error| error.into_storage("stat", &display(&raw)))?;
        Ok(found.is_some_and(|meta| meta.kind == EntryKind::File))
    }

    /// Stores a bao outboard under the content hash it belongs to.
    pub fn save_outboard(&self, content: &[u8; 32], data: &[u8]) -> Result<(), StorageError> {
        let staging = join(TMP_DIR, format!("ob-{}", unique_suffix()).as_bytes());
        backend::write_new(self.backend(), &staging, data)
            .map_err(|error| error.into_storage("write outboard", &display(&staging)))?;
        self.backend
            .rename(&staging, &outboard_name(content), Rename::Replace)
            .map_err(|error| error.into_storage("store outboard", &hex(content)))
    }

    /// The stored outboard for `content`, if any.
    pub fn load_outboard(&self, content: &[u8; 32]) -> Result<Option<Vec<u8>>, StorageError> {
        match backend::read_all(self.backend(), &outboard_name(content)) {
            Ok(data) => Ok(Some(data)),
            Err(FsError::NotFound) => Ok(None),
            Err(error) => Err(error.into_storage("read outboard", &hex(content))),
        }
    }

    pub(crate) fn has_outboard(&self, content: &[u8; 32]) -> Result<bool, StorageError> {
        let raw = outboard_name(content);
        self.backend
            .lstat(&raw)
            .map(|found| found.is_some())
            .map_err(|error| error.into_storage("stat outboard", &hex(content)))
    }

    /// Removes entries in `.syncroh/tmp` whose last change (ctime, which nothing can set
    /// back) is more than a day before `now_unix_s`: partial transfers, prepared content and
    /// staged entries of steps that never ran. Returns how many it removed. The folder runs
    /// this when it opens; no user data lives in `tmp`, since old entries go to the trash.
    pub fn clean_temp(&self, now_unix_s: u64) -> Result<usize, StorageError> {
        let cutoff_s = now_unix_s.saturating_sub(TEMP_MAX_AGE_S);
        let cutoff_ns = i64::try_from(cutoff_s)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000_000_000);
        let entries = self
            .backend
            .list(TMP_DIR)
            .map_err(|error| error.into_storage("list", ".syncroh/tmp"))?;
        let mut removed = 0;
        for (name, meta) in entries {
            if name != CASE_PROBE && meta.ctime_ns < cutoff_ns {
                trash::remove_tree(self, &join(TMP_DIR, &name))?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Removes stored outboards that `keep`, given the content and the outboard's mtime,
    /// rejects.
    pub(crate) fn retain_outboards(
        &self,
        keep: impl Fn(&[u8; 32], i64) -> bool,
    ) -> Result<(), StorageError> {
        let entries = self
            .backend
            .list(OUTBOARD_DIR)
            .map_err(|error| error.into_storage("list", ".syncroh/outboard"))?;
        for (name, meta) in entries {
            let content = std::str::from_utf8(&name).ok().and_then(parse_hex32);
            if content.is_some_and(|content| !keep(&content, meta.mtime_ns)) {
                let raw = join(OUTBOARD_DIR, &name);
                match self.backend.remove(&raw) {
                    Ok(()) | Err(FsError::NotFound) => {}
                    Err(error) => return Err(error.into_storage("remove outboard", &display(&raw))),
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use syncroh_core::planner::{DiskState, OldFile, TrashPlan};

    use super::*;
    use crate::storage::{FolderSettings, LocalFs, Storage, TrashContents};

    fn local_folder(root: &Path) -> FolderHandle {
        LocalFs::create_marker(root).unwrap();
        LocalFs::new()
            .open_folder(root, FolderSettings::default())
            .unwrap()
    }

    fn path(text: &str) -> NfcPath {
        NfcPath::parse(text).unwrap()
    }

    /// Moves the file at `text` to the trash and returns its entry.
    fn trash(folder: &FolderHandle, text: &str, content: [u8; 32]) -> TrashId {
        let (_, meta) = folder.file_disk_entry(&path(text)).unwrap().unwrap();
        let plan = TrashPlan {
            path: path(text),
            expected: DiskState::File {
                content: Some(content),
                size: meta.size,
                mtime_ns: meta.mtime_ns,
                exec: false,
            },
            old: OldFile::Trash,
        };
        folder.trash(&plan).unwrap().trashed.unwrap()
    }

    fn tmp_names(root: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(root.join(".syncroh/tmp"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name != "case-probe")
            .collect();
        names.sort();
        names
    }

    #[test]
    fn copies_content_from_another_folder_and_checks_it() {
        let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (source, target) = (local_folder(one.path()), local_folder(two.path()));
        let bytes: Vec<u8> = (0..200_000u32).map(|n| (n % 253) as u8).collect();
        let content = *blake3::hash(&bytes).as_bytes();
        std::fs::write(one.path().join("a.bin"), &bytes).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("a.bin", one.path().join("link.bin")).unwrap();
            std::os::unix::fs::symlink(".", one.path().join("dir")).unwrap();
        }
        let size = bytes.len() as u64;

        let other = *blake3::hash(b"other").as_bytes();
        let copy = |text: &str, content: &[u8; 32], size: u64| {
            target.copy_content_from_path(&source, &path(text), content, size)
        };
        assert!(!copy("a.bin", &other, size).unwrap(), "wrong content");
        assert!(!copy("a.bin", &content, size - 1).unwrap(), "wrong size");
        assert!(!copy("missing.bin", &content, size).unwrap());
        for link in ["link.bin", "dir/a.bin"] {
            let result = copy(link, &content, size);
            assert!(!matches!(result, Ok(true)), "{link}: {result:?}");
        }
        assert!(
            tmp_names(two.path()).is_empty(),
            "{:?}",
            tmp_names(two.path())
        );

        assert!(copy("a.bin", &content, size).unwrap());
        assert_eq!(
            tmp_names(two.path()),
            [format!("content-{}", hex(&content))]
        );
        assert_eq!(
            std::fs::read(
                two.path()
                    .join(".syncroh/tmp")
                    .join(&tmp_names(two.path())[0])
            )
            .unwrap(),
            bytes
        );
    }

    #[test]
    fn finds_trash_entries_by_content_as_they_come_and_go() {
        let root = tempfile::tempdir().unwrap();
        let folder = local_folder(root.path());
        let content = *blake3::hash(b"kept bytes").as_bytes();
        let mut contents = TrashContents::default();
        assert!(
            folder
                .trash_holding(&mut contents, &content)
                .unwrap()
                .is_empty()
        );

        std::fs::write(root.path().join("a.txt"), b"kept bytes").unwrap();
        let first = trash(&folder, "a.txt", content);
        assert_eq!(
            folder.trash_holding(&mut contents, &content).unwrap(),
            std::slice::from_ref(&first)
        );
        std::fs::write(root.path().join("b.txt"), b"kept bytes").unwrap();
        let second = trash(&folder, "b.txt", content);
        let mut both = vec![first.clone(), second.clone()];
        both.sort_by(|a, b| b.cmp(a));
        assert_eq!(folder.trash_holding(&mut contents, &content).unwrap(), both);

        // A trash entry whose bytes changed is not taken; the other one is.
        let data = |id: &TrashId| {
            root.path()
                .join(".syncroh/trash")
                .join(id.as_str())
                .join("data")
        };
        std::fs::write(data(&first), b"KEPT BYTES").unwrap();
        assert!(
            !folder
                .copy_content_from_trash(&folder, &first, &content, 10)
                .unwrap()
        );
        assert!(
            folder
                .copy_content_from_trash(&folder, &second, &content, 10)
                .unwrap()
        );
        assert!(folder.has_content(&content).unwrap());

        folder.restore(&second).unwrap();
        assert_eq!(
            folder.trash_holding(&mut contents, &content).unwrap(),
            [first]
        );
    }
}

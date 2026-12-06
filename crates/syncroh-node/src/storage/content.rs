// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Content waiting in `.syncroh/tmp` for a replace, and stored bao outboards.

use std::fmt;

use super::backend::{self, FileWrite, FsError, Rename};
use super::{
    CASE_PROBE, EntryKind, FolderHandle, OUTBOARD_DIR, StorageError, TMP_DIR, display, hex,
    io_error, join, parse_hex32, steps, trash, unique_suffix,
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
    /// content a replace of a file with that hash takes. A mismatching file is removed.
    pub fn finish_temp(&self, mut temp: TempFile, content: &[u8; 32]) -> Result<(), StorageError> {
        temp.file
            .sync()
            .map_err(|source| io_error("sync temp file", &temp.name, source))?;
        let raw = join(TMP_DIR, temp.name.as_bytes());
        drop(temp.file);
        let actual = steps::hash_file(self, &raw)?;
        if actual != *content {
            self.backend
                .remove(&raw)
                .map_err(|error| error.into_storage("remove temp file", &temp.name))?;
            return Err(StorageError::ContentMismatch {
                expected: *content,
                actual,
            });
        }
        let ready = content_name(content);
        self.backend
            .rename(&raw, &ready, Rename::Replace)
            .map_err(|error| error.into_storage("rename temp file", &temp.name))?;
        self.sync_dir(TMP_DIR)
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

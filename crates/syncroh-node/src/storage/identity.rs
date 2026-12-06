// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `.syncroh/identity`: which folder of which index store the marker belongs to. A marker
//! alone proves only that some folder was set up here; a folder with saved state opens only
//! where the identity matches, so pointing it at another folder's marker, or at an empty
//! directory someone made a marker in, never reads as every file deleted.

use super::backend::{self, FsError, Rename};
use super::{FolderHandle, MARKER, StorageError, TMP_DIR, display, join, unique_suffix};

pub(crate) const IDENTITY_FILE: &[u8] = b".syncroh/identity";

impl FolderHandle {
    /// The identity file's contents; `None` when it is missing.
    pub fn read_identity(&self) -> Result<Option<Vec<u8>>, StorageError> {
        self.check_marker()?;
        match backend::read_all(self.backend(), IDENTITY_FILE) {
            Ok(data) => Ok(Some(data)),
            Err(FsError::NotFound) => Ok(None),
            Err(error) => Err(error.into_storage("read", &display(IDENTITY_FILE))),
        }
    }

    /// Writes the identity file through a synced temp file, replacing any old one.
    pub fn write_identity(&self, identity: &[u8]) -> Result<(), StorageError> {
        self.check_marker()?;
        let staging = join(TMP_DIR, format!("identity-{}", unique_suffix()).as_bytes());
        backend::write_new(self.backend(), &staging, identity)
            .map_err(|error| error.into_storage("write", &display(&staging)))?;
        if let Err(error) = self
            .backend()
            .rename(&staging, IDENTITY_FILE, Rename::Replace)
        {
            let _ = self.backend().remove(&staging);
            return Err(error.into_storage("rename", &display(IDENTITY_FILE)));
        }
        self.sync_dir(MARKER)
    }
}

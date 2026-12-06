// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Local storage on platforms without `openat`: compiles (decision 22) but refuses to open a
//! folder until a safe resolver exists for them.

use std::path::Path;

use super::{FolderHandle, FolderSettings, Storage, StorageError};

#[derive(Clone, Copy, Debug, Default)]
pub struct LocalFs;

impl LocalFs {
    pub fn new() -> LocalFs {
        LocalFs
    }

    pub fn without_exchange() -> LocalFs {
        LocalFs
    }

    pub fn create_marker(_root: &Path) -> Result<(), StorageError> {
        Err(StorageError::Unsupported(
            "local folders are not supported on this platform yet",
        ))
    }
}

impl Storage for LocalFs {
    fn open_folder(
        &self,
        _root: &Path,
        _settings: FolderSettings,
    ) -> Result<FolderHandle, StorageError> {
        Err(StorageError::Unsupported(
            "local folders are not supported on this platform yet",
        ))
    }
}

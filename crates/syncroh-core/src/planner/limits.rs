// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Filesystems that cannot store everything that syncs ([`Target`](crate::paths::Target)).
//! Such a device must not turn what it cannot store into a change for the others.
//!
//! - No exec bits: a file's bit lives only in the index. A scan never changes it, a local edit
//!   keeps it, and a remote change of it is recorded without a disk step. A file new here has
//!   it cleared; one written again over a tombstone keeps the tombstone's, since programs save
//!   by deleting and creating.
//! - No symlinks: an incoming symlink is indexed as [`InvalidReason::NoSymlinks`], like a name
//!   this device cannot create (decision 18), and what it replaces here goes to the trash or to
//!   its conflict copy. The reason belongs to the record, not the path: the next record that is
//!   not a symlink applies as at any path with nothing on disk.

use super::{Planner, ScanResult, ScannedFile};
use crate::index::{FileRecord, Kind, LocalState};
use crate::paths::InvalidReason;

impl Planner {
    /// Clears the exec bits of a scan where the filesystem has none: some report every file as
    /// executable.
    pub(super) fn clear_unstored_exec(&self, scan: &mut ScanResult) {
        if self.config.target.no_exec_bit {
            for file in &mut scan.found {
                file.exec = false;
            }
        }
    }

    /// Whether `exec`, read from disk or believed to be there, is a change from `record`'s bit.
    pub(super) fn exec_differs(&self, record: &FileRecord, exec: bool) -> bool {
        let unstored = self.config.target.no_exec_bit && record.kind == Kind::File;
        !unstored && record.exec != exec
    }

    /// Whether `file`, found on disk where `record` was, keeps the record's exec bit because
    /// the filesystem has none.
    pub(super) fn inherits_exec(&self, record: &FileRecord, file: &ScannedFile) -> bool {
        self.config.target.no_exec_bit && record.kind == Kind::File && file.kind == Kind::File
    }

    /// Why this device cannot hold `record`'s entry under any name, if so.
    pub(super) fn refused_kind(&self, record: &FileRecord) -> Option<InvalidReason> {
        let refused =
            self.config.target.no_symlinks && record.kind == Kind::Symlink && !record.deleted;
        refused.then_some(InvalidReason::NoSymlinks)
    }
}

/// Whether this device lacks the entry only because of its kind.
pub(super) fn lacks_kind(local: LocalState) -> bool {
    local == LocalState::Invalid(InvalidReason::NoSymlinks)
}

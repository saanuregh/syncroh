// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! How an entry on disk compares with the planner's `expected` state (decision 36).

use syncroh_core::planner::DiskState;

use super::{EntryKind, FolderHandle, Meta};

/// Kind, size, exec bit and mtime (within the folder's tolerance) match; content, directory
/// emptiness and symlink targets need a read and are checked by the caller. A directory's mtime
/// is never compared, nor an exec bit the filesystem does not store: the planner expects the
/// index's.
pub(crate) fn stat_matches(
    folder: &FolderHandle,
    found: Option<&Meta>,
    expected: &DiskState,
) -> bool {
    match (found, expected) {
        (None, DiskState::Absent) => true,
        (
            Some(meta),
            DiskState::File {
                size,
                mtime_ns,
                exec,
                ..
            },
        ) => {
            meta.kind == EntryKind::File
                && meta.size == *size
                && (meta.exec == *exec || folder.target().no_exec_bit)
                && meta.mtime_ns.abs_diff(*mtime_ns) <= folder.tolerance().unsigned_abs()
        }
        (Some(meta), DiskState::Dir) => meta.kind == EntryKind::Dir,
        (Some(meta), DiskState::Symlink { .. }) => meta.kind == EntryKind::Symlink,
        _ => false,
    }
}

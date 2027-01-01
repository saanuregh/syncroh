// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ignored-state transitions (decision 52). Pattern matching is passed in as a function that
//! answers whether a path is ignored.

use crate::index::{FileRecord, LocalState};
use crate::paths::NfcPath;

/// The local state after the patterns change. A newly ignored path keeps its record, so other
/// devices keep the file; a path that stops being ignored waits for the next scan, so a missing
/// file is pulled rather than deleted, after the name check where this device could not hold it
/// before. Not-stored paths keep their state either way.
pub fn reevaluate(
    path: &NfcPath,
    state: LocalState,
    is_ignored: impl Fn(&NfcPath) -> bool,
) -> LocalState {
    match (is_ignored(path), state) {
        (true, LocalState::Present | LocalState::NeedsScan | LocalState::Invalid(_)) => {
            LocalState::Ignored
        }
        (false, LocalState::Ignored) => LocalState::NeedsScan,
        (_, other) => other,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncomingRoute {
    /// Apply the record to the index and the disk.
    Apply,
    /// Keep the record in the index as [`LocalState::Ignored`] and never write it to disk, so a
    /// later un-ignore can pull it.
    RecordOnly,
}

pub fn route_incoming(record: &FileRecord, is_ignored: impl Fn(&NfcPath) -> bool) -> IncomingRoute {
    if is_ignored(&record.path) {
        IncomingRoute::RecordOnly
    } else {
        IncomingRoute::Apply
    }
}

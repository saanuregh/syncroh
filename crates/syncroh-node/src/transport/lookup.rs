// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the transport asks the folders' index to serve block requests: where content is, and
//! which record a path holds. Both are called on the async runtime, so they must answer from
//! memory.

use std::sync::Arc;

use syncroh_core::index::DeviceShort;
use syncroh_core::paths::NfcPath;

/// Where verified content is inside a folder, to serve block requests. The transport reads the
/// paths only in the folder registered under the same id
/// ([`Transport::add_folder`](super::Transport::add_folder)).
pub type ContentLocator = Arc<dyn Fn(&str, &[u8; 32]) -> Option<Located> + Send + Sync>;

/// The record the folder's index holds at a path, for path requests (plan M5 decision 3).
pub type RecordLocator = Arc<dyn Fn(&str, &NfcPath) -> Option<PathRecord> + Send + Sync>;

/// Both lookups a transport serves from.
#[derive(Clone)]
pub struct Locators {
    pub content: ContentLocator,
    pub records: RecordLocator,
}

/// A [`ContentLocator`]'s answer for content the folder knows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Located {
    /// Every path in the folder holding it; never empty.
    At(Vec<ContentPlace>),
    /// The device is fetching it itself; a peer asking hears
    /// [`BlocksRefusal::Fetching`](crate::protocol::BlocksRefusal::Fetching).
    Fetching,
}

/// A file the index holds with some content: its path, and the size and mtime its record
/// gives, so a server can tell a file that changed since from one whose outboard is only
/// missing.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ContentPlace {
    pub path: NfcPath,
    pub size: u64,
    pub mtime_ns: i64,
}

/// What the index holds at a path: the content its record names, if any, and the record's
/// author ([`FileRecord::modified_by`](syncroh_core::index::FileRecord::modified_by)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathRecord {
    pub content: Option<[u8; 32]>,
    pub author: DeviceShort,
}

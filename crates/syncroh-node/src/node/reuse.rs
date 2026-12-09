// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Whole-file reuse (M4 decision 3): before a fetch goes to the network, it looks for the
//! content on this device and copies it into the fetching folder's `.syncroh/tmp`.
//!
//! The sources, in order: the paths the locator knows for the content in the fetching folder,
//! then in each other running folder; then trash entries whose metadata names the content,
//! in the same folder order (a rename's delete may have moved the file there already). A
//! source path, or a trash entry's original path, is used only when the author of the record
//! the fetch will write may read it (plan M5 decision 7), in the fetching folder too: the copy
//! is served to the readers of the record's path, so it must not launder content its author
//! could not read. With no such record or author known, nothing is copied. Sources are only
//! hints: every copy is hashed whole by `finish_temp`, and one that does not hold the content
//! is dropped for the next source. A copy that worked answers the planner as a network fetch
//! does (`Internal::Fetched`, naming the source the content was obtained for); when none does,
//! the fetch goes to the network (`Internal::NotLocal`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use syncroh_core::index::DeviceShort;
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::BlockRequest;
use tracing::debug;

use super::fetches::ObtainedFor;
use super::run::{Engine, Internal};
use crate::storage::{FolderHandle, TrashContents};
use crate::transport::{Transport, blocking};

/// Local copies running at once, like the block streams a peer serves: thousands of small
/// fetches at once would crowd out the scans and steps on the blocking threads.
pub(super) const MAX_LOCAL_FILLS: usize = 4;

/// One folder to look in.
struct Source {
    folder: String,
    handle: FolderHandle,
    /// Where the locator has the content in this folder.
    paths: Vec<NfcPath>,
    trash: Arc<Mutex<TrashContents>>,
}

/// What one local fill looks through, and for which folder.
struct Search {
    folder: String,
    target: FolderHandle,
    transport: Transport,
    sources: Vec<Source>,
    content: [u8; 32],
    size: u64,
    /// The author of the record the fetch will write, if this device knows it.
    author: Option<DeviceShort>,
}

impl Engine {
    /// Looks for the content of the fetch `id` into `folder` on this device and copies it
    /// there; reports `Internal::Fetched` or `Internal::NotLocal`. Returns false, starting
    /// nothing, when the folder has no open handle.
    pub(super) fn fill_locally(&self, folder: &str, request: &BlockRequest, id: u64) -> bool {
        let Some(runtime) = self.folders.get(folder) else {
            return false;
        };
        let Some(target) = runtime.handle.clone() else {
            return false;
        };
        let generation = runtime.generation;
        let author = runtime.planner.as_ref().and_then(|planner| {
            let committed = || planner.entry(&request.path).map(|entry| &entry.record);
            let record = planner.fetching_record(&request.path).or_else(committed)?;
            (record.content == Some(request.content)).then_some(record.modified_by)
        });
        let mut paths: HashMap<String, Vec<NfcPath>> = HashMap::new();
        for (folder, place) in self.locator.places_of(&request.content) {
            paths.entry(folder).or_default().push(place.path);
        }
        let mut sources: Vec<Source> = self
            .folders
            .iter()
            .filter(|(_, runtime)| runtime.takes_work())
            .filter_map(|(other, runtime)| {
                Some(Source {
                    folder: other.clone(),
                    handle: runtime.handle.clone()?,
                    paths: paths.remove(other).unwrap_or_default(),
                    trash: runtime.trash_contents.clone(),
                })
            })
            .collect();
        sources.sort_by_key(|source| source.folder != folder);
        let search = Search {
            folder: folder.to_owned(),
            target,
            transport: self.transport.clone(),
            sources,
            content: request.content,
            size: request.size,
            author,
        };
        let (internal, limit) = (self.internal.clone(), self.local_fills.clone());
        tokio::spawn(async move {
            let permit = limit.acquire_owned().await;
            let (folder, content) = (search.folder.clone(), search.content);
            let filled = blocking(move || search.copy()).await;
            drop(permit);
            let message = match filled {
                Some(obtained_for) => Internal::Fetched {
                    folder,
                    generation,
                    content,
                    fetch: id,
                    obtained_for,
                },
                None => Internal::NotLocal {
                    folder,
                    generation,
                    content,
                    fetch: id,
                },
            };
            let _ = internal.send(message);
        });
        true
    }
}

impl Search {
    /// Tries each source in turn; returns the source of the copy the target's tmp now holds.
    fn copy(&self) -> Option<ObtainedFor> {
        let (content, size) = (&self.content, self.size);
        for source in &self.sources {
            for path in &source.paths {
                if !self.may_copy_from(source, path) {
                    continue;
                }
                match self
                    .target
                    .copy_content_from_path(&source.handle, path, content, size)
                {
                    Ok(true) => return Some(source.obtained_for(path)),
                    Ok(false) => debug!(folder = source.folder, %path, "local copy does not match"),
                    Err(error) => {
                        debug!(folder = source.folder, %path, %error, "local copy failed");
                    }
                }
            }
        }
        for source in &self.sources {
            let entries = {
                let mut contents = source.trash.lock().unwrap_or_else(PoisonError::into_inner);
                source.handle.trash_holding(&mut contents, content)
            };
            let entries = match entries {
                Ok(entries) => entries,
                Err(error) => {
                    debug!(folder = source.folder, %error, "looking in the trash failed");
                    continue;
                }
            };
            for id in entries {
                let path = match source.handle.trash_entry_path(&id) {
                    Ok(path) => path,
                    Err(error) => {
                        debug!(folder = source.folder, %id, %error, "reading a trash entry failed");
                        continue;
                    }
                };
                if !self.may_copy_from(source, &path) {
                    continue;
                }
                match self
                    .target
                    .copy_content_from_trash(&source.handle, &id, content, size)
                {
                    Ok(true) => return Some(source.obtained_for(&path)),
                    Ok(false) => debug!(folder = source.folder, %id, "trash copy does not match"),
                    Err(error) => debug!(folder = source.folder, %id, %error, "trash copy failed"),
                }
            }
        }
        None
    }

    /// Whether the author of the record the fetch will write may read `path` in `source`.
    fn may_copy_from(&self, source: &Source, path: &NfcPath) -> bool {
        self.author
            .is_some_and(|author| self.transport.author_may_read(author, &source.folder, path))
    }
}

impl Source {
    fn obtained_for(&self, path: &NfcPath) -> ObtainedFor {
        ObtainedFor {
            folder: self.folder.clone(),
            path: path.clone(),
        }
    }
}

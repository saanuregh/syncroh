// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Whole-file reuse (M4 decision 3): before a fetch goes to the network, it looks for the
//! content on this device and copies it into the fetching folder's `.syncroh/tmp`.
//!
//! The sources, in order: the path the locator knows for the content in the fetching folder,
//! then in each other running folder; then trash entries whose metadata names the content,
//! in the same folder order (a rename's delete may have moved the file there already). A
//! folder other than the fetching one is a source only when every device that may read the
//! fetching folder may also read it, because the copy is served to the fetching folder's
//! readers. Sources are only hints: every copy is hashed whole by `finish_temp`, and one that
//! does not hold the content is dropped for the next source. A copy that worked answers the
//! planner as a network fetch does (`Internal::Fetched`); when none does, the fetch goes to
//! the network (`Internal::NotLocal`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use syncroh_core::paths::NfcPath;
use syncroh_core::planner::BlockRequest;
use tracing::debug;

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
    path: Option<NfcPath>,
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
        let mut paths: HashMap<String, NfcPath> = self
            .locator
            .places_of(&request.content)
            .into_iter()
            .map(|(folder, place)| (folder, place.path))
            .collect();
        let mut sources: Vec<Source> = self
            .folders
            .iter()
            .filter(|(_, runtime)| runtime.takes_work())
            .filter_map(|(other, runtime)| {
                Some(Source {
                    folder: other.clone(),
                    handle: runtime.handle.clone()?,
                    path: paths.remove(other),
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
        };
        let (internal, limit) = (self.internal.clone(), self.local_fills.clone());
        tokio::spawn(async move {
            let permit = limit.acquire_owned().await;
            let (folder, content) = (search.folder.clone(), search.content);
            let filled = blocking(move || search.copy()).await;
            drop(permit);
            let message = if filled {
                Internal::Fetched {
                    folder,
                    generation,
                    content,
                    fetch: id,
                }
            } else {
                Internal::NotLocal {
                    folder,
                    generation,
                    content,
                    fetch: id,
                }
            };
            let _ = internal.send(message);
        });
        true
    }
}

impl Search {
    /// Tries each source in turn; returns whether one now holds the content in the target's
    /// tmp.
    fn copy(&self) -> bool {
        let (content, size) = (&self.content, self.size);
        for source in &self.sources {
            let Some(path) = &source.path else {
                continue;
            };
            if !self.may_copy_from(source) {
                continue;
            }
            match self
                .target
                .copy_content_from_path(&source.handle, path, content, size)
            {
                Ok(true) => return true,
                Ok(false) => debug!(folder = source.folder, %path, "local copy does not match"),
                Err(error) => debug!(folder = source.folder, %path, %error, "local copy failed"),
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
            if entries.is_empty() || !self.may_copy_from(source) {
                continue;
            }
            for id in entries {
                match self
                    .target
                    .copy_content_from_trash(&source.handle, &id, content, size)
                {
                    Ok(true) => return true,
                    Ok(false) => debug!(folder = source.folder, %id, "trash copy does not match"),
                    Err(error) => debug!(folder = source.folder, %id, %error, "trash copy failed"),
                }
            }
        }
        false
    }

    /// Whether every device that may read the fetching folder may read `source` too, as the
    /// copy is served to them; checked only for a source that has a candidate.
    fn may_copy_from(&self, source: &Source) -> bool {
        source.folder == self.folder
            || self
                .transport
                .readers_may_read(&self.folder, &source.folder)
    }
}

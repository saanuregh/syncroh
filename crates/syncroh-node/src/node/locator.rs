// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the transport's [`ContentLocator`] and [`RecordLocator`] answer from: per folder,
//! every path holding each content hash and the record at every path, rebuilt from the planner
//! whenever a folder's state is saved and added to as replace steps complete; and which
//! contents the folder is fetching itself, so a peer asking for one hears that it is on its way
//! rather than that this device does not hold it. Content stays marked from the fetch until a
//! step puts it in place, which covers the time between the transfer finishing and the replace
//! step completing, or until the fetch is cancelled.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use syncroh_core::index::{FileRecord, IndexEntry};
use syncroh_core::paths::NfcPath;
use syncroh_core::planner::Planner;

use crate::transport::{
    ContentLocator, ContentPlace, Located, Locators, PathRecord, RecordLocator,
};

#[derive(Clone, Default)]
pub(super) struct Locator(Arc<RwLock<Folders>>);

#[derive(Default)]
struct Folders {
    places: HashMap<String, HashMap<[u8; 32], Vec<ContentPlace>>>,
    records: HashMap<String, HashMap<NfcPath, PathRecord>>,
    fetching: HashMap<String, HashSet<[u8; 32]>>,
}

impl Locator {
    pub(super) fn lookups(&self) -> Locators {
        Locators {
            content: self.content_lookup(),
            records: self.record_lookup(),
        }
    }

    fn content_lookup(&self) -> ContentLocator {
        let map = self.0.clone();
        Arc::new(move |folder, content| {
            let folders = map.read().ok()?;
            if let Some(places) = folders
                .places
                .get(folder)
                .and_then(|paths| paths.get(content))
                .filter(|places| !places.is_empty())
            {
                return Some(Located::At(places.clone()));
            }
            folders
                .fetching
                .get(folder)
                .is_some_and(|fetching| fetching.contains(content))
                .then_some(Located::Fetching)
        })
    }

    fn record_lookup(&self) -> RecordLocator {
        let map = self.0.clone();
        Arc::new(move |folder, path| {
            let folders = map.read().ok()?;
            folders.records.get(folder)?.get(path).copied()
        })
    }

    /// Every folder's paths holding `content` (whole-file reuse, M4 decision 3).
    pub(super) fn places_of(&self, content: &[u8; 32]) -> Vec<(String, ContentPlace)> {
        let Ok(folders) = self.0.read() else {
            return Vec::new();
        };
        folders
            .places
            .iter()
            .flat_map(|(folder, paths)| {
                let places = paths.get(content).into_iter().flatten();
                places.map(|place| (folder.clone(), place.clone()))
            })
            .collect()
    }

    /// Replaces the folder's paths with `Planner::content_paths`, with each record's size and
    /// mtime, and its records with those of `entries`, every entry of the planner's index.
    pub(super) fn set(&self, folder: &str, planner: &Planner, entries: &[IndexEntry]) {
        let mut paths: HashMap<[u8; 32], Vec<ContentPlace>> = HashMap::new();
        for (content, path) in planner.content_paths() {
            if let Some(entry) = planner.entry(path) {
                let place = content_place(path, &entry.record);
                paths.entry(content).or_default().push(place);
            }
        }
        let records: HashMap<NfcPath, PathRecord> = entries
            .iter()
            .map(|entry| (entry.record.path.clone(), path_record(&entry.record)))
            .collect();
        if let Ok(mut folders) = self.0.write() {
            if let Some(fetching) = folders.fetching.get_mut(folder) {
                fetching.retain(|content| !paths.contains_key(content));
            }
            folders.places.insert(folder.to_owned(), paths);
            folders.records.insert(folder.to_owned(), records);
        }
    }

    /// Adds content a step just put in place from `record`, so it can be served before the
    /// next save rebuilds the folder's paths.
    pub(super) fn insert(
        &self,
        folder: &str,
        content: [u8; 32],
        place: ContentPlace,
        record: PathRecord,
    ) {
        if let Ok(mut folders) = self.0.write() {
            if let Some(fetching) = folders.fetching.get_mut(folder) {
                fetching.remove(&content);
            }
            if let Some(records) = folders.records.get_mut(folder) {
                records.insert(place.path.clone(), record);
            }
            if let Some(paths) = folders.places.get_mut(folder) {
                let places = paths.entry(content).or_default();
                places.retain(|held| held.path != place.path);
                places.push(place);
            }
        }
    }

    /// Marks content the folder is fetching, until a step puts it in place.
    pub(super) fn mark_fetching(&self, folder: &str, content: [u8; 32]) {
        if let Ok(mut folders) = self.0.write() {
            folders
                .fetching
                .entry(folder.to_owned())
                .or_default()
                .insert(content);
        }
    }

    /// The folder no longer fetches `content` (`Command::CancelFetch`).
    pub(super) fn unmark_fetching(&self, folder: &str, content: &[u8; 32]) {
        if let Ok(mut folders) = self.0.write()
            && let Some(fetching) = folders.fetching.get_mut(folder)
        {
            fetching.remove(content);
        }
    }

    /// The folder fetches nothing any more.
    pub(super) fn clear_fetching(&self, folder: &str) {
        if let Ok(mut folders) = self.0.write() {
            folders.fetching.remove(folder);
        }
    }

    pub(super) fn remove(&self, folder: &str) {
        if let Ok(mut folders) = self.0.write() {
            folders.places.remove(folder);
            folders.records.remove(folder);
            folders.fetching.remove(folder);
        }
    }
}

/// Where `record`'s content is served from: `path`, with the record's size and mtime.
pub(super) fn content_place(path: &NfcPath, record: &FileRecord) -> ContentPlace {
    ContentPlace {
        path: path.clone(),
        size: record.size,
        mtime_ns: record.mtime_ns,
    }
}

/// What the transport learns of `record` ([`PathRecord`]).
pub(super) fn path_record(record: &FileRecord) -> PathRecord {
    PathRecord {
        content: record.content,
        author: record.modified_by,
    }
}

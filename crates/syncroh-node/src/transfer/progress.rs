// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What interrupted fetches keep for the next attempt, and what unfinished ones serve.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use bao_tree::{BaoTree, ChunkNum, ChunkRanges};
use syncroh_core::crypto::Fingerprint;
use tracing::debug;

use super::holding::{Holding, shares_unfinished};
use super::queue::whole_pieces;
use super::{ContentKey, TransferError};
use crate::range_channel::{RangeReceiver, RangeSender, range_channel};
use crate::storage::FolderHandle;

/// Peers whose announcements wait for one running attempt at most.
const MAX_NEWS_PEERS: usize = 256;
/// The most hash pairs kept in memory for all unfinished fetches: enough for 256 GiB of files.
/// A fetch started beyond it is not shared until its file is in place.
const MAX_PAIR_BYTES: u64 = 256 * 1024 * 1024;

/// Fetches by (folder id, content).
#[derive(Default)]
pub(crate) struct Transfers {
    /// Running and interrupted ones.
    partial: Mutex<HashMap<ContentKey, Partial>>,
    /// What peers may take of those, and of finished ones whose content is not in place yet
    /// ([`Transfers::release`]).
    holdings: Mutex<Holdings>,
}

#[derive(Default)]
struct Holdings {
    by_key: HashMap<ContentKey, Arc<Holding>>,
    /// What the hash pairs of all of them take once complete.
    pair_bytes: u64,
}

/// How far the in-place delta of a fetch came (`delta.rs`); once done, later attempts skip it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DeltaDone {
    No,
    /// With no outboard that verified, but a wrong one.
    WithoutOutboard,
    WithOutboard,
}

struct Partial {
    /// The file's size in chunks.
    chunks: ChunkNum,
    temp: Option<String>,
    verified: ChunkRanges,
    delta_done: DeltaDone,
    /// Attempts that ended to wait for an outboard.
    outboard_waits: u32,
    running: bool,
    /// Cancelled while an attempt ran: the attempt drops its progress and part file when it
    /// ends, whatever its outcome.
    cancelled: bool,
    /// Hands the running attempt what peers announce.
    news: Option<RangeSender<Fingerprint>>,
}

/// What an earlier attempt left: its part file, the ranges verified there, whether the in-place
/// delta ran and how many attempts waited for its outboard; and where this one hears what peers
/// announce.
pub(super) struct Earlier {
    pub(super) news: RangeReceiver<Fingerprint>,
    pub(super) temp: Option<String>,
    pub(super) verified: ChunkRanges,
    pub(super) delta_done: DeltaDone,
    pub(super) outboard_waits: u32,
}

impl Transfers {
    /// Marks the fetch as running and returns what an earlier attempt left.
    pub(super) fn begin(
        &self,
        key: &ContentKey,
        chunks: ChunkNum,
    ) -> Result<Earlier, TransferError> {
        let mut partial = self.partial.lock().expect("transfer state lock poisoned");
        let entry = partial.entry(key.clone()).or_insert_with(|| Partial {
            chunks,
            temp: None,
            verified: ChunkRanges::empty(),
            delta_done: DeltaDone::No,
            outboard_waits: 0,
            running: false,
            cancelled: false,
            news: None,
        });
        if entry.running {
            return Err(TransferError::Busy);
        }
        entry.running = true;
        let (sender, news) = range_channel(MAX_NEWS_PEERS);
        entry.news = Some(sender);
        Ok(Earlier {
            news,
            temp: entry.temp.clone(),
            verified: entry.verified.clone(),
            delta_done: entry.delta_done,
            outboard_waits: entry.outboard_waits,
        })
    }

    /// Forgets the progress of the fetch of `content` into `folder_id` and returns the name
    /// of its part file to remove. A running attempt drops both itself when it ends.
    pub(crate) fn cancel(&self, folder_id: &str, content: [u8; 32]) -> Option<String> {
        self.release(folder_id, content);
        let mut partial = self.partial.lock().expect("transfer state lock poisoned");
        let key = (folder_id.to_owned(), content);
        let entry = partial.get_mut(&key)?;
        if entry.running {
            entry.cancelled = true;
            return None;
        }
        partial.remove(&key).and_then(|entry| entry.temp)
    }

    /// What peers may take of the content while it is fetched into `folder`, of which
    /// `verified` is there already; one an earlier attempt filled is kept. `None` when the
    /// file, or all that is fetched at once, is too large to share unfinished.
    pub(super) fn share(
        &self,
        key: &ContentKey,
        folder: &FolderHandle,
        tree: BaoTree,
        verified: &ChunkRanges,
    ) -> Option<Arc<Holding>> {
        let mut holdings = self.holdings();
        if let Some(holding) = holdings.by_key.get(key) {
            // A record may give the content another size, which then never verifies.
            return (holding.tree == tree).then(|| holding.clone());
        }
        let pair_bytes = holdings.pair_bytes.saturating_add(tree.outboard_size());
        if !shares_unfinished(tree.chunks()) || pair_bytes > MAX_PAIR_BYTES {
            return None;
        }
        holdings.pair_bytes = pair_bytes;
        let holding = Arc::new(Holding::new(folder, key.1, tree, verified.clone()));
        holdings.by_key.insert(key.clone(), holding.clone());
        Some(holding)
    }

    pub(super) fn holding(&self, folder_id: &str, content: [u8; 32]) -> Option<Arc<Holding>> {
        self.holdings()
            .by_key
            .get(&(folder_id.to_owned(), content))
            .cloned()
    }

    /// The fetched content is in place, or nobody wants it any more: the holding of its fetch
    /// serves nobody from now on.
    pub(crate) fn release(&self, folder_id: &str, content: [u8; 32]) {
        let mut holdings = self.holdings();
        let key = (folder_id.to_owned(), content);
        if let Some(holding) = holdings.by_key.remove(&key) {
            holding.release();
            holdings.pair_bytes -= holding.tree.outboard_size();
        }
    }

    /// [`Transfers::release`] for everything fetched into the folder.
    pub(crate) fn release_folder(&self, folder_id: &str) {
        let mut holdings = self.holdings();
        let Holdings { by_key, pair_bytes } = &mut *holdings;
        by_key.retain(|(folder, _), holding| {
            let keep = folder != folder_id;
            if !keep {
                holding.release();
                *pair_bytes -= holding.tree.outboard_size();
            }
            keep
        });
    }

    /// Passes on that `peer` holds `ranges` of the content, if an attempt to fetch it runs.
    /// Returns whether they hold a piece of content fetched here, now or after a pause.
    pub(crate) fn note_held(
        &self,
        peer: Fingerprint,
        folder_id: String,
        content: [u8; 32],
        ranges: ChunkRanges,
    ) -> bool {
        let partial = self.partial.lock().expect("transfer state lock poisoned");
        let Some(entry) = partial.get(&(folder_id, content)) else {
            return false;
        };
        // Clipped to the file, so a peer cannot make more wait than the file has pieces.
        let pieces = whole_pieces(&ranges, entry.chunks);
        if pieces.is_empty() || !shares_unfinished(entry.chunks) {
            return false;
        }
        if let Some(news) = &entry.news {
            news.add(peer, &pieces);
        }
        true
    }

    fn holdings(&self) -> MutexGuard<'_, Holdings> {
        self.holdings.lock().expect("holdings lock poisoned")
    }
}

/// Records progress and clears `running` when a fetch ends, however it ends, including when
/// its future is dropped.
pub(super) struct Attempt<'a> {
    pub(super) transfers: &'a Transfers,
    pub(super) folder: FolderHandle,
    pub(super) key: ContentKey,
    pub(super) chunks: ChunkNum,
    pub(super) temp: Option<String>,
    pub(super) verified: ChunkRanges,
    pub(super) delta_done: DeltaDone,
    pub(super) outboard_waits: u32,
    pub(super) finished: bool,
    pub(super) news: RangeReceiver<Fingerprint>,
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        let mut partial = self
            .transfers
            .partial
            .lock()
            .expect("transfer state lock poisoned");
        let cancelled = partial.get(&self.key).is_some_and(|entry| entry.cancelled);
        if self.finished || self.temp.is_none() || cancelled {
            partial.remove(&self.key);
        } else {
            partial.insert(
                self.key.clone(),
                Partial {
                    chunks: self.chunks,
                    temp: self.temp.take(),
                    verified: std::mem::take(&mut self.verified),
                    delta_done: self.delta_done,
                    outboard_waits: self.outboard_waits,
                    running: false,
                    cancelled: false,
                    news: None,
                },
            );
        }
        if cancelled {
            // Before a new fetch of the content can begin, which holds it anew.
            self.transfers.release(&self.key.0, self.key.1);
        }
        drop(partial);
        if cancelled
            && !self.finished
            && let Some(name) = self.temp.take()
        {
            discard_part_file(self.folder.clone(), name);
        }
    }
}

/// Removes a cancelled fetch's part file on a blocking thread; one left behind goes with the
/// next `clean_temp`.
pub(crate) fn discard_part_file(folder: FolderHandle, name: String) {
    let remove = move || {
        if let Err(error) = folder
            .open_temp(&name)
            .and_then(|temp| folder.discard_temp(temp))
        {
            debug!(name, %error, "removing a cancelled fetch's part file failed");
        }
    };
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => drop(runtime.spawn_blocking(remove)),
        Err(_) => remove(),
    }
}

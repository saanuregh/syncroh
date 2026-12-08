// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What interrupted fetches keep for the next attempt.

use std::collections::HashMap;
use std::sync::Mutex;

use bao_tree::ChunkRanges;
use tracing::debug;

use super::{ContentKey, TransferError};
use crate::storage::FolderHandle;

/// Interrupted fetches by (folder id, content).
#[derive(Default)]
pub(crate) struct Transfers {
    partial: Mutex<HashMap<ContentKey, Partial>>,
}

struct Partial {
    temp: Option<String>,
    verified: ChunkRanges,
    /// The in-place delta ran against a verified outboard (`delta.rs`); later attempts skip it.
    delta_done: bool,
    running: bool,
    /// Cancelled while an attempt ran: the attempt drops its progress and part file when it
    /// ends, whatever its outcome.
    cancelled: bool,
}

/// What an earlier attempt left: its part file, the ranges verified there, and whether the
/// in-place delta ran.
pub(super) struct Earlier {
    pub(super) temp: Option<String>,
    pub(super) verified: ChunkRanges,
    pub(super) delta_done: bool,
}

impl Transfers {
    /// Marks the fetch as running and returns what an earlier attempt left.
    pub(super) fn begin(&self, key: &ContentKey) -> Result<Earlier, TransferError> {
        let mut partial = self.partial.lock().expect("transfer state lock poisoned");
        let entry = partial.entry(key.clone()).or_insert_with(|| Partial {
            temp: None,
            verified: ChunkRanges::empty(),
            delta_done: false,
            running: false,
            cancelled: false,
        });
        if entry.running {
            return Err(TransferError::Busy);
        }
        entry.running = true;
        Ok(Earlier {
            temp: entry.temp.clone(),
            verified: entry.verified.clone(),
            delta_done: entry.delta_done,
        })
    }

    /// Forgets the progress of the fetch of `content` into `folder_id` and returns the name
    /// of its part file to remove. A running attempt drops both itself when it ends.
    pub(crate) fn cancel(&self, folder_id: &str, content: [u8; 32]) -> Option<String> {
        let mut partial = self.partial.lock().expect("transfer state lock poisoned");
        let key = (folder_id.to_owned(), content);
        let entry = partial.get_mut(&key)?;
        if entry.running {
            entry.cancelled = true;
            return None;
        }
        partial.remove(&key).and_then(|entry| entry.temp)
    }
}

/// Records progress and clears `running` when a fetch ends, however it ends, including when
/// its future is dropped.
pub(super) struct Attempt<'a> {
    pub(super) transfers: &'a Transfers,
    pub(super) folder: FolderHandle,
    pub(super) key: ContentKey,
    pub(super) temp: Option<String>,
    pub(super) verified: ChunkRanges,
    pub(super) delta_done: bool,
    pub(super) finished: bool,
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
                    temp: self.temp.take(),
                    verified: std::mem::take(&mut self.verified),
                    delta_done: self.delta_done,
                    running: false,
                    cancelled: false,
                },
            );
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

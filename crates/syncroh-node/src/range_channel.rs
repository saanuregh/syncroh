// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A channel for chunk ranges by key that merges what waits: a slow receiver gets fewer, larger
//! messages, and what waits is bounded by the keys and the ranges they can have, not by how
//! much is sent.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use bao_tree::ChunkRanges;
use tokio::sync::mpsc;

use crate::sync_util::lock;

type Waiting<K> = Arc<Mutex<BTreeMap<K, ChunkRanges>>>;

pub(crate) struct RangeSender<K> {
    waiting: Waiting<K>,
    capacity: usize,
    wake: mpsc::Sender<()>,
}

pub(crate) struct RangeReceiver<K> {
    waiting: Waiting<K>,
    wake: mpsc::Receiver<()>,
}

/// A channel in which at most `capacity` keys wait; ranges for further keys are dropped.
pub(crate) fn range_channel<K>(capacity: usize) -> (RangeSender<K>, RangeReceiver<K>) {
    let waiting = Waiting::<K>::default();
    let (wake, woken) = mpsc::channel(1);
    let sender = RangeSender {
        waiting: waiting.clone(),
        capacity,
        wake,
    };
    let receiver = RangeReceiver {
        waiting,
        wake: woken,
    };
    (sender, receiver)
}

impl<K: Ord> RangeSender<K> {
    /// Adds `ranges` to those that wait for `key`.
    pub(crate) fn add(&self, key: K, ranges: &ChunkRanges) {
        let mut waiting = lock(&self.waiting);
        if let Some(earlier) = waiting.get_mut(&key) {
            *earlier |= ranges.clone();
        } else if waiting.len() < self.capacity {
            waiting.insert(key, ranges.clone());
        }
        drop(waiting);
        // Full means the receiver is woken already.
        let _ = self.wake.try_send(());
    }
}

impl<K> RangeReceiver<K> {
    /// Waits until something waits and takes all of it; `None` once the sender is gone.
    pub(crate) async fn next(&mut self) -> Option<BTreeMap<K, ChunkRanges>> {
        self.wake.recv().await?;
        Some(std::mem::take(&mut *lock(&self.waiting)))
    }
}

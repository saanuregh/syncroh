// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Telling peers which pieces of unfinished fetches this device serves already
//! ([`Message::Held`]).
//!
//! Each session has a queue of its own for them, which the writer empties after this side's
//! messages and relays. What waits is merged per content (`range_channel`), so a slow session
//! never holds up a fetch; when too many contents wait, further ones are skipped, which costs
//! only speed.

use bao_tree::ChunkRanges;
use syncroh_core::crypto::Fingerprint;

use super::{Shared, Transport};
use crate::protocol::Message;
use crate::range_channel::{RangeReceiver, RangeSender, range_channel};
use crate::transfer::held_messages;

/// Contents one session's queue holds at most.
const MAX_WAITING: usize = 4096;

/// Ranges to announce go by folder id and content.
type HeldKey = (String, [u8; 32]);

/// The sending end, in the session's link.
pub(super) type Announcer = RangeSender<HeldKey>;

/// The writer's end.
pub(super) struct Announcements(RangeReceiver<HeldKey>);

pub(super) fn announcements() -> (Announcer, Announcements) {
    let (announcer, waiting) = range_channel(MAX_WAITING);
    (announcer, Announcements(waiting))
}

impl Announcements {
    /// Waits for something to announce and takes all of it; `None` once the session is gone.
    pub(super) async fn next(&mut self) -> Option<Vec<Message>> {
        let waiting = self.0.next().await?;
        let messages = waiting
            .into_iter()
            .flat_map(|((folder, content), ranges)| held_messages(&folder, content, &ranges));
        Some(messages.collect())
    }
}

impl Shared {
    /// Tells every connected device that may read the folder, except the one `ranges` came
    /// from, that this device holds them of `content` and serves them, though it still fetches
    /// the rest.
    pub(crate) fn announce_held(
        &self,
        folder: &str,
        content: [u8; 32],
        ranges: &ChunkRanges,
        from: Option<&Fingerprint>,
    ) {
        if ranges.is_empty() {
            return;
        }
        let trust = self.trust();
        for link in self.links() {
            if link.version.shares_unfinished()
                && Some(&link.peer) != from
                && trust.may_read(&link.peer, folder)
            {
                link.held.add((folder.to_owned(), content), ranges);
            }
        }
    }
}

impl Transport {
    /// Drops what an interrupted fetch of `content` into folder `id` kept: its verified ranges
    /// and its part file. A fetch still running drops both when it ends.
    pub fn cancel_fetch(&self, id: &str, content: [u8; 32]) {
        if let Some(name) = self.shared.transfers.cancel(id, content)
            && let Some(folder) = self.shared.folder(id)
        {
            crate::transfer::discard_part_file(folder, name);
        }
    }

    /// No step wants the fetched copy of `content` in `.syncroh/tmp` any more: peers get it from
    /// its place in the folder, if anywhere.
    pub(crate) fn release_fetched(&self, id: &str, content: [u8; 32]) {
        self.shared.transfers.release(id, content);
    }
}

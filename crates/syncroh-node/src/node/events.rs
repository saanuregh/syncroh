// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Sending [`Event`]s, the coarse change notices for live clients (M3 decision 9).

use std::collections::BTreeMap;
use std::time::Duration;

use tokio::sync::broadcast;
use tokio::time::Instant;

use crate::api::Event;

/// How many events a subscriber may fall behind before it gets [`Event::Lagged`].
pub(crate) const CHANNEL_CAPACITY: usize = 64;
/// The shortest gap between two [`Event::Folder`] for one folder; changes inside it are sent
/// by [`Events::flush`] once the gap is over.
const FOLDER_EVENT_GAP: Duration = Duration::from_millis(250);

/// The node loop's sending side, with the per-folder pacing.
pub(super) struct Events {
    sender: broadcast::Sender<Event>,
    folders: BTreeMap<String, FolderPace>,
}

struct FolderPace {
    last_sent: Instant,
    owed: bool,
}

impl Events {
    pub(super) fn new(sender: broadcast::Sender<Event>) -> Events {
        Events {
            sender,
            folders: BTreeMap::new(),
        }
    }

    pub(super) fn cluster(&self) {
        self.send(Event::Cluster);
    }

    pub(super) fn peers(&self) {
        self.send(Event::Peers);
    }

    pub(super) fn paused(&self) {
        self.send(Event::Paused);
    }

    /// Sends [`Event::Folder`] now, or once [`FOLDER_EVENT_GAP`] after the last one.
    pub(super) fn folder(&mut self, id: &str) {
        let now = Instant::now();
        match self.folders.get_mut(id) {
            Some(pace) if now.duration_since(pace.last_sent) < FOLDER_EVENT_GAP => {
                pace.owed = true;
            }
            Some(pace) => {
                pace.last_sent = now;
                pace.owed = false;
                self.send(Event::Folder(id.to_owned()));
            }
            None => {
                self.folders.insert(
                    id.to_owned(),
                    FolderPace {
                        last_sent: now,
                        owed: false,
                    },
                );
                self.send(Event::Folder(id.to_owned()));
            }
        }
    }

    /// The folder was removed: tells subscribers at once and drops its pacing.
    pub(super) fn folder_removed(&mut self, id: &str) {
        self.folders.remove(id);
        self.send(Event::Folder(id.to_owned()));
    }

    /// Sends the folder events held back by the gap whose gap is over.
    pub(super) fn flush(&mut self) {
        let now = Instant::now();
        for (id, pace) in &mut self.folders {
            if pace.owed && now.duration_since(pace.last_sent) >= FOLDER_EVENT_GAP {
                pace.owed = false;
                pace.last_sent = now;
                let _ = self.sender.send(Event::Folder(id.clone()));
            }
        }
    }

    /// No subscriber is not an error.
    fn send(&self, event: Event) {
        let _ = self.sender.send(event);
    }
}

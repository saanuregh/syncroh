// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The state in a title, a line and an icon, for the home screen, a notification or a tile.

use crate::overview::{Health, Overview};
use crate::phone::EngineState;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub title: String,
    pub detail: Option<String>,
    pub look: Look,
}

/// An icon with its colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Look {
    Synced,
    Syncing,
    Paused,
    Off,
    NeedsYou,
    Broken,
}

impl Look {
    pub fn of(health: Health) -> Look {
        match health {
            Health::Failed | Health::Stopped => Look::Broken,
            Health::NeedsYou | Health::NotInCluster => Look::NeedsYou,
            Health::Paused => Look::Paused,
            Health::WaitingToJoin | Health::Offline => Look::Off,
            Health::Fetching | Health::Syncing => Look::Syncing,
            Health::Synced => Look::Synced,
        }
    }
}

impl Status {
    pub fn of(state: &EngineState, overview: Option<&Overview>) -> Status {
        let status = |title: &str, detail: Option<&str>, look| Status {
            title: title.to_owned(),
            detail: detail.map(str::to_owned),
            look,
        };
        match (state, overview) {
            (EngineState::Waiting(text), _) => {
                status(text.trim_end_matches('.'), None, Look::Paused)
            }
            (EngineState::NoFilesAccess, _) => status(
                "No access to files",
                Some("Allow it in the app to sync."),
                Look::NeedsYou,
            ),
            (EngineState::Failed(error), _) => status("Could not start", Some(error), Look::Broken),
            (EngineState::Running(_), Some(overview)) => running(overview),
            (EngineState::Starting | EngineState::Running(_), _) => {
                status("Starting", None, Look::Syncing)
            }
        }
    }
}

fn running(overview: &Overview) -> Status {
    let detail = if overview.others == 0 {
        overview.state.detail.clone()
    } else {
        format!(
            "{} of {} devices online",
            overview.others_online, overview.others
        )
    };
    Status {
        title: capitalized(&overview.state.label),
        detail: Some(detail),
        look: Look::of(overview.state.health),
    }
}

/// `text` with a capital first letter, as the engine's words for a state start a line.
pub fn capitalized(text: &str) -> String {
    let mut letters = text.chars();
    letters
        .next()
        .map(|first| first.to_uppercase().chain(letters).collect())
        .unwrap_or_default()
}

// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the cluster holds and this device cannot store (decision 18), in words.

use serde::{Deserialize, Serialize};
use syncroh_core::paths::InvalidReason;

use super::{FolderRow, PathSample};
use crate::node::NotStored;
use crate::text::{count, names_or};

/// How many names a sentence lists.
const NAMED: usize = 3;

/// Paths this device cannot store, for one reason.
#[derive(Debug, Serialize, Deserialize)]
pub struct NotStoredRow {
    pub why: WhyNotStored,
    pub paths: PathSample,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WhyNotStored {
    /// Another name there differs only in case.
    Clash,
    /// The system or the disk does not allow the name.
    Name,
    /// The disk has no symbolic links. Only listed: no user can help it.
    Symlink,
    /// Storing it failed with this error.
    Failed(String),
}

impl From<&NotStored> for WhyNotStored {
    fn from(why: &NotStored) -> WhyNotStored {
        match why {
            NotStored::Skipped(InvalidReason::CaseClash) => WhyNotStored::Clash,
            NotStored::Skipped(InvalidReason::NoSymlinks) => WhyNotStored::Symlink,
            NotStored::Skipped(
                InvalidReason::WindowsName
                | InvalidReason::NotUtf8
                | InvalidReason::NormalizationTwin
                | InvalidReason::Unsafe(_),
            ) => WhyNotStored::Name,
            NotStored::Failed(error) => WhyNotStored::Failed(error.clone()),
        }
    }
}

impl WhyNotStored {
    /// The reason and what helps, for a list of the paths.
    pub fn note(&self) -> String {
        match self {
            WhyNotStored::Clash => {
                "names differ only in upper and lower case; rename one on another device".to_owned()
            }
            WhyNotStored::Name => {
                "name not allowed here, as with a : or a ?; rename it on another device".to_owned()
            }
            WhyNotStored::Symlink => "this disk has no symbolic links".to_owned(),
            WhyNotStored::Failed(error) => format!("{error}; tried again at every full scan"),
        }
    }
}

impl NotStoredRow {
    /// What is wrong with these paths.
    fn sentence(&self) -> String {
        let mut names: Vec<String> = self.paths.sample.iter().take(NAMED).cloned().collect();
        if self.paths.count > names.len() {
            names.push(format!("{} more", self.paths.count - names.len()));
        }
        let (names, one) = (names_or(&names, "Files"), self.paths.count == 1);
        match &self.why {
            WhyNotStored::Clash if one => {
                format!("{names} differs from another name only in upper and lower case.")
            }
            WhyNotStored::Clash => {
                format!("{names} differ from other names only in upper and lower case.")
            }
            WhyNotStored::Name if one => format!("{names} has a name not allowed here."),
            WhyNotStored::Name => format!("{names} have names not allowed here."),
            WhyNotStored::Symlink => format!("{names}: this disk has no symbolic links."),
            WhyNotStored::Failed(error) => format!("{names} could not be stored: {error}."),
        }
    }
}

impl FolderRow {
    pub fn not_stored_count(&self) -> usize {
        self.not_stored.iter().map(|row| row.paths.count).sum()
    }

    /// How many files this device cannot store until the user does something, and what to say.
    pub(crate) fn not_stored_need(&self) -> Option<(usize, String)> {
        let rows = || {
            self.not_stored
                .iter()
                .filter(|row| row.why != WhyNotStored::Symlink)
        };
        let files: usize = rows().map(|row| row.paths.count).sum();
        if files == 0 {
            return None;
        }
        let mut text = format!("{} not stored here.", count(files, "file"));
        for row in rows() {
            text += " ";
            text += &row.sentence();
        }
        let renames: usize = rows()
            .filter(|row| matches!(row.why, WhyNotStored::Clash | WhyNotStored::Name))
            .map(|row| row.paths.count)
            .sum();
        match renames {
            0 => {}
            1 => text += " Rename it on another device.",
            _ => text += " Rename them on another device.",
        }
        Some((files, text))
    }
}

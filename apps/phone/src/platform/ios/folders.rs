// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The folders of the app, which the Files app shows under its name.

use std::path::PathBuf;
use std::sync::OnceLock;

use objc2_foundation::NSHomeDirectory;

use super::folder_names::refusal_of;

/// iOS lets an app into another app's folder only through objects the engine does not know.
pub(crate) const CAN_CHOOSE_FOLDER: bool = false;

/// The directory of the app; an update moves it.
pub(super) fn container() -> PathBuf {
    PathBuf::from(NSHomeDirectory().to_string())
}

pub(super) fn documents() -> PathBuf {
    container().join("Documents")
}

pub(crate) fn folder_for(id: &str) -> String {
    id.to_owned()
}

pub(crate) fn files_at(folder: &str) -> PathBuf {
    documents().join(folder)
}

pub(crate) fn refusal(folder: &str) -> Option<String> {
    refusal_of(folder)
}

/// `path` without the part that every folder of the app shares.
pub(crate) fn short_path(path: &str) -> &str {
    static SHARED: OnceLock<String> = OnceLock::new();
    let shared = SHARED.get_or_init(|| format!("{}/", documents().display()));
    // The same directory by its other name.
    let below = path.strip_prefix("/private").unwrap_or(path);
    below.strip_prefix(shared.as_str()).unwrap_or(path)
}

pub(crate) async fn choose_folder() -> Result<Option<String>, String> {
    Err("iOS lets syncroh use only its own folder.".to_owned())
}

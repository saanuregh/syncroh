// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The folders of the phone.

use std::path::PathBuf;
use std::sync::LazyLock;

use nsh::activity::ActivityError;

use super::java::java;
use super::picker::pick;
use super::storage_paths::{path_of_document, refusal_of};
use super::{INTENT, STRING};

pub(crate) const CAN_CHOOSE_FOLDER: bool = true;

fn storage() -> &'static str {
    static STORAGE: LazyLock<String> = LazyLock::new(|| {
        java(|java| {
            let path = java.get("Access", "storage", "", STRING, &[])?;
            java.text(path)
        })
        .ok()
        .flatten()
        .unwrap_or_else(|| "/storage/emulated/0".to_owned())
    });
    &STORAGE
}

pub(crate) fn folder_for(id: &str) -> String {
    format!("{}/{id}", storage())
}

pub(crate) fn files_at(folder: &str) -> PathBuf {
    PathBuf::from(folder)
}

pub(crate) fn refusal(path: &str) -> Option<String> {
    refusal_of(path, storage())
}

/// `path` without the part that every folder of the phone shares.
pub(crate) fn short_path(path: &str) -> &str {
    path.strip_prefix(storage())
        .and_then(|below| below.strip_prefix('/'))
        .unwrap_or(path)
}

/// Lets the user pick a folder in the system's picker.
pub(crate) async fn choose_folder() -> Result<Option<String>, String> {
    let picked = match pick("folderPicker").await {
        Ok(Some(picked)) => picked,
        Ok(None) => return Ok(None),
        Err(ActivityError::NotFound) => {
            return Err("This phone has no folder picker; type the path.".to_owned());
        }
        Err(error) => return Err(error.to_string()),
    };
    let id = java(|java| {
        let id = java.get(
            "Access",
            "pickedFolder",
            INTENT,
            STRING,
            &[picked.as_obj().into()],
        )?;
        java.text(id)
    })?;
    id.and_then(|id| path_of_document(&id, storage()))
        .map(Some)
        .ok_or_else(|| {
            "Choose a folder in the phone’s own storage or on its memory card.".to_owned()
        })
}

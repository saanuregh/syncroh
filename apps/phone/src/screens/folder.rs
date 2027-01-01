// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One folder on this phone.

use std::path::Path;
use std::sync::Arc;

use nsh_base::alert_dialog;
use nsh_core::element::NavPage;
use nsh_core::prelude::*;
use syncroh_phone::phone::{Look, Phone, capitalized};
use syncroh_phone::{FolderOverview, Overview, folder_page};

use crate::parts::{block, danger_button, line, on_ios, opening, page, quiet, state_icon};
use crate::platform::short_path;
use crate::root::Route;

pub(crate) fn screen(
    phone: &'static Arc<Phone>,
    id: String,
    overview: Signal<Option<Overview>>,
    routes: Signal<Vec<Route>>,
    open: impl Fn(Route) + Copy + 'static,
) -> NavPage {
    let folder = computed({
        let id = id.clone();
        move || {
            overview.with(|now| {
                let folders = &now.as_ref()?.folders;
                folders.iter().find(|folder| folder.id == id).cloned()
            })
        }
    });
    // It is gone once it was removed, here or in the web UI.
    let gone = Route::Folder(id.clone());
    effect(move || {
        if folder.with(Option::is_none) {
            routes.update(|routes| routes.retain(|route| *route != gone));
        }
    });
    let read = move |read: fn(&FolderOverview) -> String| {
        move || folder.with(|folder| folder.as_ref().map(read).unwrap_or_default())
    };
    let look = move || {
        folder.with(|folder| {
            folder
                .as_ref()
                .map_or(Look::Off, |folder| Look::of(folder.state.health))
        })
    };
    let content = view()
        .gap_3()
        .child(block().child(line(
            Some(state_icon(look, 26.0).into_element()),
            read(|folder| capitalized(&folder.state.label)),
            Some(quiet(read(|folder| folder.state.detail.clone()))),
            None,
        )))
        .child(block().child(line(
            None,
            if on_ios() {
                "Folder in the Files app"
            } else {
                "Folder on this phone"
            },
            Some(quiet(read(|folder| whole_path(&folder.path)))),
            None,
        )))
        .child(block().child(opening(
            "Conflicts, trash and history",
            "Opens this phone’s web page",
            {
                let id = id.clone();
                move || open(Route::Manage(folder_page(&id)))
            },
        )))
        .child(danger_button("Stop syncing on this phone").on_press({
            let id = id.clone();
            move || ask_to_remove(phone, id.clone())
        }));
    page(id, content, view())
}

/// Where the user finds `path`: iOS shows the app's folder under its name, and not the real path.
fn whole_path(path: &Path) -> String {
    let path = path.to_string_lossy();
    if on_ios() {
        format!("syncroh/{}", short_path(&path))
    } else {
        path.into_owned()
    }
}

fn ask_to_remove(phone: &'static Arc<Phone>, id: String) {
    let answer = alert_dialog()
        .title(format!("Stop syncing {id}?"))
        .description(
            "Its files stay on this phone and on your other devices. Changes no longer sync here.",
        )
        .cancel("cancel", "Cancel")
        .destructive("stop", "Stop syncing")
        .close_on_escape(true)
        .close_on_backdrop_press(true)
        .show();
    spawn(async move {
        if answer
            .await
            .is_ok_and(|answer| answer.action.as_deref() == Some("stop"))
        {
            phone.act(move |app| async move { app.remove_folder(id).await });
        }
    });
}

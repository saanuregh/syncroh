// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Where to keep a folder of the cluster on this phone.

use std::fs;
use std::sync::Arc;

use nsh_base::{input, theme};
use nsh_core::element::{AutoCapitalize, NavPage};
use nsh_core::prelude::*;
use syncroh_phone::phone::Phone;

use crate::parts::{main_button, on_ios, outline_button, page, quiet, token};
use crate::platform::{CAN_CHOOSE_FOLDER, choose_folder, files_at, folder_for, refusal};
use crate::root::Route;

pub(crate) fn screen(
    phone: &'static Arc<Phone>,
    id: String,
    routes: Signal<Vec<Route>>,
) -> NavPage {
    let path = signal(folder_for(&id));
    let picking = signal(None::<String>);
    let refused = computed(move || path.with(|path| refusal(path.trim())));
    let wrong = computed(move || picking.get().or_else(|| refused.get()));
    let hint = move || {
        wrong.get().unwrap_or_else(|| {
            if path.with(|path| has_files(path.trim())) {
                "The files already there are merged with the cluster’s.".to_owned()
            } else {
                "It is created if needed.".to_owned()
            }
        })
    };
    let choose = move || {
        spawn(async move {
            match choose_folder().await {
                Ok(Some(chosen)) => {
                    picking.set(None);
                    path.set(chosen);
                }
                Ok(None) => {}
                Err(why) => picking.set(Some(why)),
            }
        });
    };
    let label = if on_ios() {
        "Folder in the Files app, below syncroh"
    } else {
        "Folder on this phone"
    };
    let content = view()
        .gap_2()
        .child(quiet(label).px_1())
        .child(
            input()
                .label(label)
                .h(px(56.0))
                .px_4()
                .rounded(px(12.0))
                .border_1()
                .border_color(move || {
                    if wrong.with(Option::is_some) {
                        token("bad")()
                    } else {
                        theme().input
                    }
                })
                .text_size(px(16.0))
                .text_color(move || theme().foreground)
                .auto_capitalize(AutoCapitalize::None)
                .auto_correct(false)
                .value(move || path.get())
                .on_change(move |value: &str| {
                    picking.set(None);
                    path.set(value.to_owned());
                }),
        )
        .child(quiet(hint).px_1().min_h(px(40.0)).text_color(move || {
            if wrong.with(Option::is_some) {
                token("bad")()
            } else {
                theme().muted_foreground
            }
        }))
        .children(CAN_CHOOSE_FOLDER.then(|| outline_button("Choose a folder").on_press(choose)));
    let title = format!("Add {id}");
    let button = main_button("Add folder")
        .disabled(move || refused.with(Option::is_some))
        .on_press(move || {
            dismiss_keyboard();
            let path = path.get_untracked().trim().trim_end_matches('/').to_owned();
            let folder = id.clone();
            routes.update(|routes| {
                routes.pop();
            });
            phone.act(move |app| async move { app.add_folder(folder, path).await });
        });
    page(title, content, button)
}

/// Whether a folder has files of the user already.
fn has_files(path: &str) -> bool {
    fs::read_dir(files_at(path)).is_ok_and(|entries| {
        entries
            .flatten()
            .any(|entry| entry.file_name() != ".syncroh")
    })
}

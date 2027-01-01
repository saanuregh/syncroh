// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The state of this phone and its folders.

use std::sync::Arc;

use nsh_base::button;
use nsh_core::element::{NavPage, View};
use nsh_core::prelude::*;
use syncroh_phone::phone::{Look, Phone};
use syncroh_phone::{FolderOverview, Need, Overview};

use crate::parts::{
    block, body, forward, heading, line, main_button, outline_button, page, pressed, quiet,
    settings_icon, state_icon, text_button, token,
};
use crate::platform::{short_path, to_the_end};
use crate::root::{Route, Shown};

pub(crate) fn screen(
    phone: &'static Arc<Phone>,
    state: Signal<Shown>,
    overview: Signal<Option<Overview>>,
    open: impl Fn(Route) + Copy + 'static,
) -> NavPage {
    let paused = computed(read(overview, |now| now.paused));
    let content = view()
        .gap_3()
        .child(state_card(state))
        .child(each(
            read(overview, |now| now.needs.clone()),
            |need: &Need| need.id.clone(),
            move |need, _| need_card(need, open),
        ))
        .child(when(
            read(overview, |now| !now.folders.is_empty()),
            move || {
                view().child(heading("Folders")).child(block().child(each(
                    read(overview, |now| now.folders.clone()),
                    |folder: &FolderOverview| folder.id.clone(),
                    move |folder, _| folder_line(folder, open),
                )))
            },
        ))
        .child(when(
            read(overview, |now| !now.offered.is_empty()),
            move || {
                view()
                    .child(heading("Shared with this phone"))
                    .child(block().child(each(
                        read(overview, |now| now.offered.clone()),
                        Clone::clone,
                        move |id, _| offered_line(id, open),
                    )))
            },
        ))
        .child(when(
            read(overview, |now| {
                now.folders.is_empty() && now.offered.is_empty()
            }),
            move || no_folders(overview),
        ));
    let buttons = view()
        .gap_1()
        .child(main_button("Sync now").disabled(paused).on_press(move || {
            phone.act(|app| to_the_end(async move { app.sync_once().await }));
        }))
        .child(
            text_button(move || {
                if paused.get() {
                    "Continue syncing"
                } else {
                    "Pause syncing"
                }
            })
            .disabled(move || state.with(|state| !state.running))
            .on_press(move || {
                let pause = !paused.get_untracked();
                phone.act(move |app| async move { app.set_paused(pause).await });
            }),
        );
    page("syncroh", content, buttons).header_right(
        button()
            .accessibility_label("Settings")
            .p_3()
            .active(|s| s.opacity(0.6))
            .on_press(move || open(Route::Settings))
            .child(settings_icon()),
    )
}

/// Something of the overview, or its default before there is one.
fn read<T: Default + 'static>(
    overview: Signal<Option<Overview>>,
    read: fn(&Overview) -> T,
) -> impl Fn() -> T + Copy + 'static {
    move || overview.with(|now| now.as_ref().map(read).unwrap_or_default())
}

fn state_card(state: Signal<Shown>) -> View {
    let look = move || state.with(|state| state.status.look);
    line(
        Some(state_icon(look, 26.0).into_element()),
        move || state.with(|state| state.status.title.clone()),
        // The same height with and without a second line, so that nothing below it jumps.
        Some(quiet(move || {
            let detail = state.with(|state| state.status.detail.clone());
            detail.unwrap_or_else(|| " ".to_owned())
        })),
        None,
    )
    .rounded(px(16.0))
    .bg(move || match look() {
        Look::NeedsYou => token("warn-background")(),
        Look::Broken => token("bad-background")(),
        _ => token("card")(),
    })
}

fn need_card(need: ReadSignal<Need>, open: impl Fn(Route) + Copy + 'static) -> View {
    let subject = move || need.with(|need| need.subject.clone());
    let what = move || need.with(|need| need.text.clone());
    block().bg(token("warn-background")).child(pressed(
        line(None, subject, Some(quiet(what)), Some(forward())),
        move || format!("{}: {}", subject(), what()),
        move || open(Route::Manage(need.with_untracked(Need::page))),
    ))
}

fn folder_line(
    folder: ReadSignal<FolderOverview>,
    open: impl Fn(Route) + Copy + 'static,
) -> impl IntoElement {
    let id = move || folder.with(|folder| folder.id.clone());
    let label = move || folder.with(|folder| folder.state.label.clone());
    let look = move || Look::of(folder.with(|folder| folder.state.health));
    let path =
        quiet(move || folder.with(|folder| short_path(&folder.path.to_string_lossy()).to_owned()))
            .number_of_lines(1);
    pressed(
        line(
            Some(state_icon(look, 20.0).into_element()),
            id,
            Some(path),
            Some(quiet(label).into_element()),
        ),
        move || format!("{}, {}", id(), label()),
        move || {
            open(Route::Folder(
                folder.with_untracked(|folder| folder.id.clone()),
            ))
        },
    )
}

fn offered_line(id: ReadSignal<String>, open: impl Fn(Route) + Copy + 'static) -> View {
    let add = outline_button("Add")
        .accessibility_label(move || Some(format!("Add {}", id.get()).into()))
        .h(px(40.0))
        .on_press(move || open(Route::AddFolder(id.get_untracked())));
    line(None, move || id.get(), None, Some(add.into_element()))
}

fn no_folders(overview: Signal<Option<Overview>>) -> View {
    let device = read(overview, |now| now.device.clone());
    block()
        .p_4()
        .gap(px(2.0))
        .child(body("No folder is shared with this phone yet"))
        .child(quiet(move || {
            format!(
                "On a computer in the cluster, share one with “{}”, in its web UI or with “syncroh \
                 folder share”. It appears here by itself.",
                device()
            )
        }))
}

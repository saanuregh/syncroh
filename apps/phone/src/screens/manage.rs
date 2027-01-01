// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The engine's web UI, signed in with a link that works once.

use std::sync::Arc;

use nsh_base::theme;
use nsh_core::element::{Lifecycle, NavPage, WebNavigation};
use nsh_core::prelude::*;
use syncroh_phone::SyncApp;
use syncroh_phone::phone::{Phone, capitalized};

use crate::parts::{header, problem, text_button};
use crate::platform::{web_page_closed, web_page_opened};
use crate::root::keep_engine;

/// Opens `page` first, and everything else from there.
pub(crate) fn screen(
    phone: &'static Arc<Phone>,
    page: String,
    close: impl Fn() + 'static,
) -> NavPage {
    // A page works until its engine stops.
    let engine = stored(None::<Arc<SyncApp>>);
    let url = signal(None::<String>);
    let failed = signal(None::<String>);
    let can_go_back = signal(false);
    let web = element_ref();
    // The page needs the engine for as long as it is on the screen, and not when the user leaves
    // the app with it open.
    keep_engine(phone, || true);
    let on_screen = computed(|| lifecycle() != Lifecycle::Background);
    // The system may take the memory of a page that is not on the screen.
    let lost = signal(0);
    effect(move || {
        lost.get();
        if !on_screen.get() {
            return;
        }
        failed.set(None);
        let page = page.clone();
        spawn(async move {
            let link = phone
                .with_engine(|app| async move {
                    let same = engine.with(|before| {
                        before
                            .as_ref()
                            .is_some_and(|before| Arc::ptr_eq(before, &app))
                    });
                    if same {
                        return Ok(None);
                    }
                    let link = app.web_ui_url(page).await?;
                    engine.replace(Some(app));
                    Ok(Some(link))
                })
                .await;
            match link {
                Ok(Some(link)) => {
                    can_go_back.set(false);
                    url.set(Some(link));
                }
                Ok(None) => {}
                Err(error) => {
                    engine.replace(None);
                    url.set(None);
                    failed.set(Some(capitalized(&error.to_string())));
                }
            }
        });
    });
    cleanup(web_page_closed);
    header("Manage")
        .pop_on_back(move || !can_go_back.get())
        .on_back_press(move || web.go_back())
        .header_right(text_button("Done").on_press(close))
        .child(
            view()
                .flex_1()
                .bg(move || theme().background)
                .child(when(
                    move || failed.with(Option::is_some),
                    move || {
                        view().p_4().child(problem(move || {
                            format!(
                                "The page could not be opened. {}",
                                failed.get().unwrap_or_default()
                            )
                        }))
                    },
                ))
                .child(each(
                    // A new view for each link: what the one before visited is gone.
                    move || url.get().into_iter().collect::<Vec<_>>(),
                    Clone::clone,
                    move |link, _| {
                        let link = link.get_untracked();
                        web_view(link.clone())
                            .incognito(true)
                            // This phone's engine, and no other port or host.
                            .allow_origin(origin_of(&link).to_owned())
                            .on_process_terminated(move |_: &str| {
                                engine.replace(None);
                                lost.update(|lost| *lost += 1);
                            })
                            .element_ref(&web)
                            .on_navigation_state_change(move |now: &WebNavigation| {
                                can_go_back.set(now.can_go_back);
                                web_page_opened();
                            })
                            .flex_1()
                    },
                )),
        )
}

/// `http://127.0.0.1:1234` of `http://127.0.0.1:1234/login?t=...`.
fn origin_of(link: &str) -> &str {
    let host = link.find("://").map_or(0, |at| at + 3);
    let end = link[host..].find('/').map_or(link.len(), |at| host + at);
    &link[..end]
}

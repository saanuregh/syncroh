// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the user allows, once, before anything syncs.

use std::sync::Arc;

use nsh_core::element::NavPage;
use nsh_core::prelude::*;
use syncroh_phone::phone::{Allowed, Look, Phone};

use crate::parts::{block, line, main_button, on_ios, outline_button, page, quiet, state_icon};
use crate::platform::{Permission, allow};

pub(crate) fn screen(phone: &'static Arc<Phone>, allowed: Signal<Allowed>) -> NavPage {
    let ask = move |permission| {
        spawn(async move {
            allow(permission).await;
            phone.check();
        });
    };
    let row = move |title: &'static str,
                    why: &'static str,
                    permission: Permission,
                    given: fn(&Allowed) -> bool| {
        let given = computed(move || given(&allowed.get()));
        let end = view()
            .child(when(
                move || given.get(),
                || state_icon(|| Look::Synced, 24.0).label("Allowed"),
            ))
            .child(when(
                move || !given.get(),
                move || {
                    outline_button("Allow")
                        .accessibility_label(format!("Allow {}", title.to_lowercase()))
                        .h(px(40.0))
                        .on_press(move || ask(permission))
                },
            ));
        line(None, title, Some(quiet(why)), Some(end.into_element()))
    };
    let content = if on_ios() {
        view()
            .gap_4()
            .child(
                quiet(
                    "iOS lets syncroh sync while it is open, for some seconds after you leave it, \
                     and now and then while it is closed. Keep one of your other devices on, and \
                     open syncroh when you need the newest files.",
                )
                .px_1(),
            )
            .child(
                block()
                    .child(row(
                        "Notifications",
                        "To tell you when something needs a decision, or did not sync for a day.",
                        Permission::Notifications,
                        |allowed| allowed.notifications,
                    ))
                    .child(row(
                        "Background App Refresh",
                        "To sync while syncroh is closed. By default it does so on Wi-Fi only.",
                        Permission::Battery,
                        |allowed| allowed.battery,
                    )),
            )
    } else {
        block()
            .child(row(
                "Files",
                "Needed. To sync the folders you choose, and nothing else.",
                Permission::Files,
                |allowed| allowed.files,
            ))
            .child(row(
                "Notifications",
                "To show what syncs, and to tell you when something needs a decision.",
                Permission::Notifications,
                |allowed| allowed.notifications,
            ))
            .child(row(
                "Your local network",
                "To sync directly with devices on the same Wi-Fi. Without it everything goes the \
                 long way, through a relay.",
                Permission::LocalNetwork,
                |allowed| allowed.local_network,
            ))
            .child(row(
                "No battery limits",
                "To sync while the phone sleeps. By default syncroh runs on Wi-Fi only.",
                Permission::Battery,
                |allowed| allowed.battery,
            ))
    };
    let ready = computed(move || allowed.get().files);
    let button = main_button(move || {
        if ready.get() {
            "Continue"
        } else {
            "Allow files to continue"
        }
    })
    .disabled(move || !ready.get())
    .on_press(move || {
        phone.change(|choices| choices.set_up = true);
        phone.check();
    });
    page("Welcome to syncroh", content, button)
}

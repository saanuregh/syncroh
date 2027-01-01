// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! When this phone syncs, and what is about the app.

use std::sync::Arc;

use nsh_core::element::NavPage;
use nsh_core::prelude::*;
use syncroh_phone::RunSettings;
use syncroh_phone::phone::{Allowed, Choices, Phone, capitalized};

use crate::parts::{
    block, forward, heading, line, on_ios, opening, page, pressed, quiet, switch_line,
};
use crate::platform::{open_battery_limits, save_log};
use crate::root::Route;

pub(crate) fn screen(
    phone: &'static Arc<Phone>,
    choices: Signal<Choices>,
    allowed: Signal<Allowed>,
    open: impl Fn(Route) + Copy + 'static,
) -> NavPage {
    let on = move || choices.get().switched_on;
    let run = move |title: &'static str,
                    detail: Option<&'static str>,
                    read: fn(&RunSettings) -> bool,
                    write: fn(&mut RunSettings, bool)| {
        switch_line(
            title,
            detail,
            move || read(&choices.get().run),
            on,
            move |value| phone.change(|choices| write(&mut choices.run, value)),
        )
    };
    let saved = signal(None::<String>);
    let save = move || {
        spawn(async move {
            match save_log().await {
                Ok(true) => saved.set(Some("Saved".to_owned())),
                Ok(false) => {}
                Err(why) => saved.set(Some(format!("Not saved: {}", capitalized(&why)))),
            }
        });
    };
    let ios = on_ios();
    let (limits, unlimited, limited) = if ios {
        (
            "Background App Refresh",
            "iOS gives syncroh some time while it is closed",
            "iOS gives syncroh no time while it is closed; tap to allow it",
        )
    } else {
        (
            "Battery limits",
            "Android lets syncroh sync while the phone sleeps",
            "Android stops syncroh while the phone sleeps; tap to allow it",
        )
    };
    let battery = move || {
        if allowed.get().battery {
            unlimited
        } else {
            limited
        }
    };
    let content = view()
        .gap_1()
        .child(block().child(switch_line(
            "Sync in the background",
            Some(if ios {
                "Now and then, when iOS allows it. Off: only while syncroh is open"
            } else {
                "Off: only while you use “Sync now”"
            }),
            on,
            || true,
            move |value| {
                phone.change(|choices| choices.switched_on = value);
                phone.check();
            },
        )))
        .child(heading("When to sync"))
        .child(
            block()
                .child(run(
                    "Only on Wi-Fi",
                    // On iOS nothing runs all day.
                    (!ios).then_some(
                        "Mobile data costs about 1.4 GB a month even when nothing changes",
                    ),
                    |run| run.only_wifi,
                    |run, value| run.only_wifi = value,
                ))
                .child(run(
                    "Also on metered networks",
                    Some(if ios {
                        "Such as another phone’s hotspot, mobile data, and Low Data Mode"
                    } else {
                        "Such as another phone’s hotspot, and most mobile data"
                    }),
                    |run| run.allow_metered,
                    |run, value| run.allow_metered = value,
                ))
                .child(run(
                    "Only while charging",
                    None,
                    |run| run.only_charging,
                    |run, value| run.only_charging = value,
                ))
                .child(run(
                    if ios {
                        "Stop in Low Power Mode"
                    } else {
                        "Stop in battery saver"
                    },
                    None,
                    |run| run.stop_in_battery_saver,
                    |run, value| run.stop_in_battery_saver = value,
                ))
                .child(pressed(
                    line(None, limits, Some(quiet(battery)), Some(forward())),
                    move || format!("{limits}. {}", battery()),
                    open_battery_limits,
                )),
        )
        .child(heading("This device"))
        .child(
            block()
                .child(opening(
                    "Manage devices, conflicts and trash",
                    "Opens this phone’s web page",
                    move || open(Route::Manage("/".to_owned())),
                ))
                .child(opening(
                    "Save the log",
                    move || {
                        saved.get().unwrap_or_else(|| {
                            "It names your files; look before you share it".to_owned()
                        })
                    },
                    save,
                ))
                .child(line(
                    None,
                    "Version",
                    Some(quiet(env!("CARGO_PKG_VERSION"))),
                    None,
                )),
        );
    page("Settings", content, view())
}

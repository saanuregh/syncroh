// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! iOS, and iPadOS with it. It stops the app's threads soon after the app leaves the screen, so
//! the engine runs only in the turns it gives (`turns`).

mod conditions;
mod folder_names;
mod folders;
mod log_file;
mod main_thread;
mod notifications;
mod permissions;
pub(crate) mod scanner;
mod system;
mod turns;
mod vault;

use nsh_platform_ios::{ApplicationEvent, on_application_event};
use objc2::MainThreadMarker;

pub(crate) use folders::{
    CAN_CHOOSE_FOLDER, choose_folder, files_at, folder_for, refusal, short_path,
};
pub(crate) use log_file::save_log;
pub(crate) use permissions::{allow, open_battery_limits};
pub(crate) use system::start;
pub(crate) use turns::to_the_end;

pub(crate) fn prepare(open: fn(&str)) {
    notifications::hear(open);
    on_application_event(|event| {
        if let ApplicationEvent::Launched { .. } = event {
            let main = MainThreadMarker::new().expect("iOS launches an app on its main thread");
            // First, because what follows may start the app, which asks for turns.
            turns::register();
            system::read_name(main);
            conditions::watch(main);
            permissions::watch(main);
        }
    });
}

/// Nothing remains of a page that is `incognito`, and it draws without help.
pub(crate) fn web_page_opened() {}
pub(crate) fn web_page_closed() {}
/// A field says that itself.
pub(crate) fn never_fill_in() {}

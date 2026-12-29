// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The app's own notifications, which `Notes.java` shows.

use nsh::notifications::{ForeignNotification, ForeignNotificationHandler, set_foreign_handler};

/// Tells which screen a pressed notification asks for.
pub(crate) fn hear_notifications(open: fn(&str)) {
    struct Pressed(fn(&str));
    impl ForeignNotificationHandler for Pressed {
        fn pressed(&self, pressed: &ForeignNotification) {
            if let Some(screen) = pressed.extras["screen"].as_str() {
                self.0(screen);
            }
        }
    }
    set_foreign_handler(Pressed(open));
}

// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The app's own notifications.

use nsh_platform_apple::notifications::{
    ForeignNotification, ForeignNotificationHandler, set_foreign_handler,
};
use objc2_foundation::{NSArray, NSDictionary, NSString, ns_string};
use objc2_user_notifications::{
    UNMutableNotificationContent, UNNotificationRequest, UNNotificationSound,
    UNTimeIntervalNotificationTrigger, UNUserNotificationCenter,
};

const NEEDS_YOU: &str = "needs-you";
const NOT_SYNCED: &str = "not-synced";
const DAY_S: f64 = 24.0 * 60.0 * 60.0;

/// Tells which screen a pressed notification asks for.
pub(super) fn hear(open: fn(&str)) {
    struct Pressed(fn(&str));
    impl ForeignNotificationHandler for Pressed {
        fn pressed(&self, pressed: &ForeignNotification) {
            if let Some(screen) = pressed.user_info["screen"].as_str() {
                self.0(screen);
            }
        }
    }
    set_foreign_handler(Pressed(open));
}

pub(super) fn needs_you(title: &str, text: &str) {
    show(NEEDS_YOU, title, text, "manage", None);
}

pub(super) fn nothing_needs_you() {
    remove(NEEDS_YOU);
}

/// After a sync: tells the user in a day, unless there is another one before.
pub(super) fn remind_in_a_day() {
    show(
        NOT_SYNCED,
        "syncroh has not synced for a day",
        "Open it to sync. iOS gives it little time while it is closed.",
        "home",
        Some(DAY_S),
    );
}

pub(super) fn never_remind() {
    remove(NOT_SYNCED);
}

/// Shows a notification, now or after `delay` seconds, in place of the one called the same.
fn show(name: &str, title: &str, text: &str, screen: &str, delay: Option<f64>) {
    let content = UNMutableNotificationContent::new();
    content.setTitle(&NSString::from_str(title));
    content.setBody(&NSString::from_str(text));
    content.setSound(Some(&UNNotificationSound::defaultSound()));
    let extras =
        NSDictionary::from_slices(&[ns_string!("screen")], &[&*NSString::from_str(screen)]);
    // SAFETY: strings are what a notification may carry; only the types' names differ.
    unsafe { content.setUserInfo(extras.cast_unchecked()) };
    let trigger = delay.map(|delay| {
        UNTimeIntervalNotificationTrigger::triggerWithTimeInterval_repeats(delay, false)
    });
    let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
        &NSString::from_str(name),
        &content,
        trigger.as_deref().map(|trigger| &**trigger),
    );
    // Without the user's permission iOS shows none, which is what they chose.
    UNUserNotificationCenter::currentNotificationCenter()
        .addNotificationRequest_withCompletionHandler(&request, None);
}

fn remove(name: &str) {
    let names = NSArray::from_retained_slice(&[NSString::from_str(name)]);
    let center = UNUserNotificationCenter::currentNotificationCenter();
    center.removePendingNotificationRequestsWithIdentifiers(&names);
    center.removeDeliveredNotificationsWithIdentifiers(&names);
}

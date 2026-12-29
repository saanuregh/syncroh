// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Desktop notifications: only for what waits for the user, and for an action of the menu that
//! failed. Never for ordinary syncing.

use std::thread;

use syncroh_node::news::Note;
use syncroh_node::text::capitalized;

/// Says that an action the user chose failed, with the reason.
pub fn failure(title: &str, reason: &str) {
    eprintln!("{title}: {reason}");
    show(Note {
        title: title.to_owned(),
        body: capitalized(reason),
    });
}

/// Hands the note to the desktop, from a thread of its own because that can take a while.
pub fn show(note: Note) {
    thread::spawn(move || {
        if let Err(error) = show_and_wait(&note) {
            eprintln!("showing the notification {:?}: {error}", note.title);
        }
    });
}

/// For a program about to exit, which would take the thread of [`show`] with it.
pub fn show_and_wait(note: &Note) -> Result<(), notify_rust::error::Error> {
    let mut notification = notify_rust::Notification::new();
    notification.appname("syncroh").summary(&note.title);
    #[cfg(target_os = "linux")]
    {
        // Some servers read the body as markup and some show it as it is; only they know.
        let markup = notify_rust::get_capabilities()?
            .iter()
            .any(|capability| capability == "body-markup");
        let body = if markup {
            escaped(&note.body)
        } else {
            note.body.clone()
        };
        notification
            .body(&body)
            .icon(crate::APP_ID)
            .hint(notify_rust::Hint::DesktopEntry(crate::APP_ID.to_owned()));
    }
    #[cfg(not(target_os = "linux"))]
    notification.body(&note.body);
    notification.show().map(drop)
}

#[cfg(target_os = "linux")]
fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

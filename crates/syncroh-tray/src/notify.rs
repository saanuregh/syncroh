// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Desktop notifications: only for what waits for the user, and for an action of the menu that
//! failed. Never for ordinary syncing.

use std::collections::HashMap;
use std::thread;
use std::time::{Duration, Instant};

use syncroh_node::api::{Need, NeedKind};

use crate::model::{capitalized, one_line};

/// A need that comes back this soon is the same one: folders open one after the other when the
/// daemon starts, so a need can be missing from the first answers.
const SAME_NEED: Duration = Duration::from_secs(60);
const MAX_LINES: usize = 4;
const MAX_LINE_CHARS: usize = 160;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub title: String,
    pub body: String,
}

/// The needs the user was told about, and since when each has been gone, if it is.
#[derive(Default)]
pub struct Told(HashMap<String, Option<Instant>>);

impl Told {
    /// One note for all the needs that are new. The first answer after the start counts as new
    /// too, so the user learns in one note what piled up meanwhile.
    pub fn news(&mut self, needs: &[Need], now: Instant) -> Option<Note> {
        self.0.retain(|_, gone| {
            gone.is_none_or(|gone| now.saturating_duration_since(gone) < SAME_NEED)
        });
        let new: Vec<&Need> = needs
            .iter()
            .filter(|need| !self.0.contains_key(&need.id))
            .collect();
        for (id, gone) in &mut self.0 {
            if needs.iter().any(|need| need.id == *id) {
                *gone = None;
            } else {
                gone.get_or_insert(now);
            }
        }
        self.0
            .extend(new.iter().map(|need| (need.id.clone(), None)));
        match new.as_slice() {
            [] => None,
            [need] => Some(Note {
                title: title(need),
                body: one_line(&need.text, MAX_LINE_CHARS),
            }),
            many => Some(Note {
                title: format!("{} things need you", many.len()),
                body: lines(many),
            }),
        }
    }
}

fn title(need: &Need) -> String {
    match need.kind {
        NeedKind::BrokenFolder => format!("{} stopped syncing", need.subject),
        NeedKind::Folder => format!("{} needs you", need.subject),
        NeedKind::Cluster => "The cluster needs you".to_owned(),
        NeedKind::Conflicts => "Conflicts need you".to_owned(),
        NeedKind::Proposal => "A proposal needs you".to_owned(),
    }
}

fn lines(needs: &[&Need]) -> String {
    let mut lines: Vec<String> = needs
        .iter()
        .take(MAX_LINES)
        .map(|need| one_line(&format!("{}: {}", need.subject, need.text), MAX_LINE_CHARS))
        .collect();
    if needs.len() > MAX_LINES {
        lines.push(format!("and {} more", needs.len() - MAX_LINES));
    }
    lines.join("\n")
}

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

#[cfg(test)]
mod tests {
    use super::*;

    fn need(id: &str, kind: NeedKind, subject: &str) -> Need {
        Need {
            id: id.to_owned(),
            kind,
            subject: subject.to_owned(),
            text: format!("About {subject}."),
        }
    }

    #[test]
    fn each_need_is_told_once() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let photos = need("folder-photos", NeedKind::Folder, "photos");
        let notes = need("folder-broken-notes", NeedKind::BrokenFolder, "notes");
        let mut told = Told::default();
        assert_eq!(told.news(&[], at(0)), None);
        // What waited before the tray started comes in one note.
        assert_eq!(
            told.news(&[notes.clone(), photos.clone()], at(1)),
            Some(Note {
                title: "2 things need you".to_owned(),
                body: "notes: About notes.\nphotos: About photos.".to_owned(),
            })
        );
        // The same needs several refreshes later are no news.
        for second in [2, 61, 122, 150] {
            assert_eq!(
                told.news(&[notes.clone(), photos.clone()], at(second)),
                None
            );
        }
        // Gone and back within the daemon's start is the same need; later it is a new one.
        assert_eq!(told.news(std::slice::from_ref(&photos), at(160)), None);
        assert_eq!(told.news(&[notes.clone(), photos.clone()], at(170)), None);
        assert_eq!(told.news(std::slice::from_ref(&photos), at(180)), None);
        assert_eq!(told.news(std::slice::from_ref(&photos), at(235)), None);
        assert_eq!(
            told.news(&[notes, photos], at(240)),
            Some(Note {
                title: "notes stopped syncing".to_owned(),
                body: "About notes.".to_owned(),
            })
        );
    }

    #[test]
    fn a_long_list_is_cut() {
        let needs: Vec<Need> = (0..7)
            .map(|n| need(&n.to_string(), NeedKind::Folder, &format!("f{n}")))
            .collect();
        let note = Told::default().news(&needs, Instant::now()).unwrap();
        assert_eq!(note.title, "7 things need you");
        assert_eq!(note.body.lines().count(), 5);
        assert!(note.body.ends_with("f3: About f3.\nand 3 more"));
    }
}

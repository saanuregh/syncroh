// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which folders of an Android phone may be synced, and their paths.

// Used on Android only, and tested everywhere.
#![cfg_attr(not(target_os = "android"), allow(dead_code))]

/// The path of a folder picked in the system's picker, from its document id in the provider of
/// the phone's own storage: `primary:DCIM/Camera`, or `1A2B-3C4D:Music` on a memory card.
pub(super) fn path_of_document(id: &str, primary: &str) -> Option<String> {
    let (volume, below) = id.split_once(':')?;
    let below = below.trim_matches('/');
    let root = match volume {
        "primary" => primary.to_owned(),
        card if is_card(card) => format!("/storage/{card}"),
        _ => return None,
    };
    Some(if below.is_empty() {
        root
    } else {
        format!("{root}/{below}")
    })
}

/// Why the engine must not sync `path`, if it must not.
pub(super) fn refusal_of(path: &str, primary: &str) -> Option<String> {
    let Some(below) = below_storage(path, primary) else {
        return Some(format!("Choose a folder below {primary}."));
    };
    let parts: Vec<&str> = below.split('/').filter(|part| !part.is_empty()).collect();
    let refusal = match parts.first() {
        None => "Choose a folder inside the storage, not all of it.",
        Some(_) if parts.contains(&".") || parts.contains(&"..") => {
            "Write the whole path, without “.” or “..”."
        }
        Some(&"Android") => "Android keeps this folder for apps.",
        Some(_) => return None,
    };
    Some(refusal.to_owned())
}

/// The part of `path` below the phone's own storage or a memory card.
fn below_storage<'a>(path: &'a str, primary: &str) -> Option<&'a str> {
    let below = path.strip_prefix(primary).or_else(|| {
        let card = path.strip_prefix("/storage/")?;
        let (name, _) = card.split_at_checked(CARD_LENGTH)?;
        is_card(name).then(|| &card[CARD_LENGTH..])
    })?;
    (below.is_empty() || below.starts_with('/')).then_some(below)
}

const CARD_LENGTH: usize = "1A2B-3C4D".len();

/// Whether Android names a memory card like this.
fn is_card(name: &str) -> bool {
    name.len() == CARD_LENGTH
        && name.bytes().enumerate().all(|(at, byte)| {
            if at == 4 {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIMARY: &str = "/storage/emulated/0";

    #[test]
    fn a_picked_folder_becomes_a_path() {
        let path = |id| path_of_document(id, PRIMARY);
        assert_eq!(
            path("primary:DCIM/Camera").as_deref(),
            Some("/storage/emulated/0/DCIM/Camera")
        );
        assert_eq!(path("primary:").as_deref(), Some(PRIMARY));
        assert_eq!(
            path("1A2B-3C4D:Music").as_deref(),
            Some("/storage/1A2B-3C4D/Music")
        );
        for other in ["home:notes", "raw:/data/x", "nothing", "../..:x"] {
            assert_eq!(path(other), None, "{other}");
        }
    }

    #[test]
    fn only_folders_inside_the_storage_are_synced() {
        for good in [
            "/storage/emulated/0/Music",
            "/storage/emulated/0/a/Android",
            "/storage/1A2B-3C4D/DCIM/",
        ] {
            assert_eq!(refusal_of(good, PRIMARY), None, "{good}");
        }
        for bad in [
            "",
            "Music",
            "/data/data/x",
            "/storage/emulated/0",
            "/storage/emulated/0/",
            "/storage/emulated/01/Music",
            "/storage/emulated/0/Android/data",
            "/storage/emulated/0/a/../../b",
            "/storage/1A2B-3C4D",
            "/storage/1A2B-3C4DX/Music",
            "/storage/é",
        ] {
            assert!(refusal_of(bad, PRIMARY).is_some(), "{bad}");
        }
    }
}

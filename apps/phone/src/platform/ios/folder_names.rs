// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which folders below the app's own one may be synced.

/// Why the engine must not sync the folder `name`, if it must not.
pub(super) fn refusal_of(name: &str) -> Option<String> {
    let parts: Vec<&str> = name.split('/').collect();
    let refusal = if name.is_empty() {
        "Write a name for the folder."
    } else if parts.iter().any(|part| part.is_empty()) {
        "Write a name, such as “Notes” or “Work/Notes”."
    } else if parts.iter().any(|part| part.starts_with('.')) {
        "A name must not start with a dot; Files hides those."
    } else {
        return None;
    };
    Some(refusal.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_folders_that_files_shows_are_synced() {
        for good in ["Notes", "Work/Notes", "my notes", "a.b"] {
            assert_eq!(refusal_of(good), None, "{good}");
        }
        for bad in [
            "",
            "/",
            "/etc",
            "a//b",
            "a/",
            "..",
            "../a",
            "a/../../b",
            ".Trash",
            "a/.b",
        ] {
            assert!(refusal_of(bad).is_some(), "{bad}");
        }
    }
}

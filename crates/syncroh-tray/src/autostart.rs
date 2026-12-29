// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! "Start at login" for the tray itself. The daemon has its own way to start at login, `syncroh
//! service`.

#[cfg(any(unix, test))]
mod login_file;
#[cfg(windows)]
mod run_key;

use std::path::Path;

use anyhow::Result;
use syncroh_node::paths::{Given, short_lived};
use syncroh_node::text::path_text;

#[cfg(unix)]
use login_file::LoginFile as Entry;
#[cfg(windows)]
use run_key::RunKey as Entry;

pub struct Autostart(Entry);

impl Autostart {
    /// `None` when this program cannot start itself at login.
    pub fn new(program: &Path, given: &Given) -> Option<Autostart> {
        if short_lived(program).is_some() {
            return None;
        }
        Entry::new(&command(program, given)?).map(Autostart)
    }

    /// Whether the tray starts at login; `None` when someone else decides that.
    pub fn state(&self) -> Option<bool> {
        self.0.state()
    }

    pub fn set(&self, on: bool) -> Result<()> {
        self.0.set(on)
    }
}

/// This program with its paths, or `None` when one of them cannot be written to a text file.
fn command(program: &Path, given: &Given) -> Option<Vec<String>> {
    let mut command = vec![path_text(program)?.to_owned()];
    for (flag, path) in given.flags() {
        command.extend([flag, path_text(path)?].map(str::to_owned));
    }
    Some(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_whose_path_will_not_last_offers_no_autostart() {
        for program in [
            "/nix/store/abc-syncroh-tray-0.1.0/bin/syncroh-tray",
            "/private/var/folders/x/T/AppTranslocation/1-2/d/Syncroh.app/Contents/MacOS/syncroh-tray",
        ] {
            assert!(Autostart::new(Path::new(program), &Given::default()).is_none());
        }
    }
}

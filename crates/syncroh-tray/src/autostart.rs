// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! "Start at login" for the tray itself. The daemon has its own way to start at login, `syncroh
//! service`.

#[cfg(any(unix, test))]
mod login_file;
#[cfg(windows)]
mod run_key;

use std::fs;
use std::path::Path;

use anyhow::Result;
use syncroh_node::paths::Given;

#[cfg(unix)]
use login_file::LoginFile as Entry;
#[cfg(windows)]
use run_key::RunKey as Entry;

const NIX_STORE: &str = "/nix/store";
/// macOS runs a downloaded app that was never moved from a random path below a directory of
/// this name, which is gone after a restart.
const TRANSLOCATED: &str = "AppTranslocation";

pub struct Autostart(Entry);

impl Autostart {
    /// `None` when this program cannot start itself at login.
    pub fn new(program: &Path, given: &Given) -> Option<Autostart> {
        // A store path names one build, which garbage collection deletes after an upgrade.
        let target = fs::canonicalize(program).unwrap_or_else(|_| program.to_owned());
        if target.starts_with(NIX_STORE) || target.iter().any(|part| part == TRANSLOCATED) {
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
    let text = |path: &Path| {
        path.to_str()
            .filter(|text| !text.contains(char::is_control))
            .map(str::to_owned)
    };
    let mut command = vec![text(program)?];
    for (flag, path) in crate::given_flags(given) {
        command.extend([flag.to_owned(), text(path)?]);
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

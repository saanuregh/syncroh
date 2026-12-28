// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! "Start at login" for the tray itself: an autostart file on Linux, a launch agent on macOS.
//! The daemon has its own way to start at login, `syncroh service`.
//!
//! The file carries [`MARKER`]. One without it, or behind a link, belongs to someone else, such
//! as Home Manager, and is left alone.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use syncroh_node::paths::Given;

/// Never change it: files with the old text would stop counting as the tray's. It has no `--`,
/// which XML forbids in a comment.
const MARKER: &str = "Written by the syncroh tray icon, which overwrites changes made here.";

const NIX_STORE: &str = "/nix/store";

pub struct Autostart {
    file: PathBuf,
    /// The file that starts this program with the paths it got.
    text: String,
}

impl Autostart {
    /// `None` when this program cannot start itself at login.
    pub fn new(program: &Path, given: &Given) -> Option<Autostart> {
        // A store path names one build, which garbage collection deletes after an upgrade.
        let target = fs::canonicalize(program).unwrap_or_else(|_| program.to_owned());
        if target.starts_with(NIX_STORE) {
            return None;
        }
        let command = command(program, given)?;
        let (file, text) = definition(&command)?;
        Some(Autostart { file, text })
    }

    /// Whether the tray starts at login; `None` when someone else decides that.
    pub fn state(&self) -> Option<bool> {
        match fs::symlink_metadata(&self.file) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Some(false),
            Ok(meta) if meta.is_file() => {
                let text = fs::read_to_string(&self.file).ok()?;
                text.contains(MARKER).then(|| !switched_off(&text))
            }
            _ => None,
        }
    }

    pub fn set(&self, on: bool) -> Result<()> {
        let file = self.file.display();
        if self.state().is_none() {
            bail!("{file} was not written by this program; change it there");
        }
        if !on {
            return match fs::remove_file(&self.file) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    Err(error).with_context(|| format!("removing {file}"))
                }
                _ => Ok(()),
            };
        }
        if let Some(dir) = self.file.parent() {
            fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        fs::write(&self.file, &self.text).with_context(|| format!("writing {file}"))
    }
}

/// Desktop settings switch an autostart file off with one of these lines and keep the file.
fn switched_off(text: &str) -> bool {
    text.lines()
        .any(|line| matches!(line, "Hidden=true" | "X-GNOME-Autostart-enabled=false"))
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

#[cfg(target_os = "linux")]
fn definition(command: &[String]) -> Option<(PathBuf, String)> {
    let dirs = directories::BaseDirs::new()?;
    let file = format!("autostart/{}.tray.desktop", crate::APP_ID);
    Some((dirs.config_dir().join(file), desktop_entry(command)))
}

#[cfg(target_os = "macos")]
fn definition(command: &[String]) -> Option<(PathBuf, String)> {
    let dirs = directories::BaseDirs::new()?;
    let file = format!("Library/LaunchAgents/{}.tray.plist", crate::APP_ID);
    Some((dirs.home_dir().join(file), launch_agent(command)))
}

/// Not supported yet on Windows, where it is a value under the `Run` registry key (plan task
/// 22); the menu leaves the line out until then.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn definition(_: &[String]) -> Option<(PathBuf, String)> {
    None
}

#[cfg(any(target_os = "linux", test))]
fn desktop_entry(command: &[String]) -> String {
    let command: Vec<String> = command.iter().map(|arg| desktop_quoted(arg)).collect();
    format!(
        "# {MARKER}\n[Desktop Entry]\nType=Application\nName=syncroh tray icon\n\
         Icon={}\nExec={}\n",
        crate::APP_ID,
        command.join(" ")
    )
}

/// One argument of an `Exec=` line: quoted with its special characters escaped, then every
/// backslash doubled again because the whole value is an escaped string, and `%`, which starts
/// a field code, doubled.
#[cfg(any(target_os = "linux", test))]
fn desktop_quoted(arg: &str) -> String {
    let mut quoted = String::from("\"");
    for c in arg.chars() {
        match c {
            '"' | '`' | '$' => quoted.extend(["\\\\", c.encode_utf8(&mut [0; 4])]),
            '\\' => quoted.push_str("\\\\\\\\"),
            '%' => quoted.push_str("%%"),
            _ => quoted.push(c),
        }
    }
    quoted.push('"');
    quoted
}

#[cfg(any(target_os = "macos", test))]
fn launch_agent(command: &[String]) -> String {
    let escaped = |text: &str| {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let arguments: String = command
        .iter()
        .map(|arg| format!("\t\t<string>{}</string>\n", escaped(arg)))
        .collect();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- {MARKER} -->
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{}.tray</string>
	<key>ProgramArguments</key>
	<array>
{arguments}	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
</dict>
</plist>
"#,
        crate::APP_ID
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_changes_only_its_own_file() {
        let dir = std::env::temp_dir().join(format!("syncroh-tray-login-{}", std::process::id()));
        let file = dir.join("autostart/it.desktop");
        let autostart = Autostart {
            file: file.clone(),
            text: desktop_entry(&["/opt/syncroh-tray".to_owned()]),
        };
        assert_eq!(autostart.state(), Some(false));
        autostart.set(true).unwrap();
        assert_eq!(autostart.state(), Some(true));
        // The desktop's own settings can switch it off, and the menu on again.
        fs::write(&file, format!("{}Hidden=true\n", autostart.text)).unwrap();
        assert_eq!(autostart.state(), Some(false));
        autostart.set(true).unwrap();
        assert_eq!(autostart.state(), Some(true));
        autostart.set(false).unwrap();
        assert!(!file.exists());

        fs::write(&file, "[Desktop Entry]\nExec=other\n").unwrap();
        assert_eq!(autostart.state(), None);
        autostart.set(true).unwrap_err();
        autostart.set(false).unwrap_err();
        assert!(fs::read_to_string(&file).unwrap().contains("other"));
        #[cfg(unix)]
        {
            let managed = dir.join("managed");
            fs::write(&managed, &autostart.text).unwrap();
            fs::remove_file(&file).unwrap();
            std::os::unix::fs::symlink(&managed, &file).unwrap();
            assert_eq!(autostart.state(), None);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_program_in_the_nix_store_offers_no_autostart() {
        let program = Path::new("/nix/store/abc-syncroh-tray-0.1.0/bin/syncroh-tray");
        assert!(Autostart::new(program, &Given::default()).is_none());
    }

    #[test]
    fn both_files_quote_every_argument() {
        let command = [r#"/a b/50% $X\n"q"/`t`"#, "--config", "/x/<R&D>"].map(str::to_owned);
        let entry = desktop_entry(&command);
        assert!(entry.starts_with(&format!("# {MARKER}\n[Desktop Entry]\n")));
        assert!(
            entry.contains(
                r#"
Exec="/a b/50%% \\$X\\\\n\\"q\\"/\\`t\\`" "--config" "/x/<R&D>"
"#
            ),
            "{entry}"
        );
        let agent = launch_agent(&command);
        assert!(!MARKER.contains("--"));
        assert!(
            agent.contains("<string>/x/&lt;R&amp;D&gt;</string>\n\t</array>"),
            "{agent}"
        );
    }
}

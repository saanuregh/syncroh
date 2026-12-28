// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! macOS: a launchd agent in the user's graphical session, which the login keychain and the
//! folder permission prompts belong to.

use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use directories::BaseDirs;

use super::{Loaded, MARKER, Manager, path_text, tool, tool_failure, tool_output};

const LABEL: &str = "io.github.saanuregh.syncroh.daemon";
/// launchd kills a daemon that has not stopped 20 seconds after it was asked to.
const STOP_LIMIT: Duration = Duration::from_secs(30);
/// `launchctl print`: no such service.
const NOT_LOADED: i32 = 113;
/// `launchctl bootout`: the daemon is still stopping.
const IN_PROGRESS: i32 = 36;

pub struct Launchd {
    plist: PathBuf,
    /// launchd keeps no log of its own.
    log_dir: PathBuf,
    /// The user's graphical session, `gui/<uid>`.
    domain: String,
}

impl Launchd {
    pub fn new(state_dir: &Path) -> Result<Launchd> {
        let dirs = BaseDirs::new().context("no home directory to put the launchd agent in")?;
        Ok(Launchd {
            plist: dirs
                .home_dir()
                .join("Library/LaunchAgents")
                .join(format!("{LABEL}.plist")),
            log_dir: state_dir.join("logs"),
            domain: format!("gui/{}", tool("id", &["-u"])?.trim()),
        })
    }

    fn target(&self) -> String {
        format!("{}/{LABEL}", self.domain)
    }

    fn bootstrap(&self) -> Result<()> {
        tool(
            "launchctl",
            &["bootstrap", &self.domain, &path_text(&self.plist)?],
        )
        .map(drop)
    }

    /// Stops the daemon and unloads the agent, and waits for both: `bootout` can return
    /// earlier, and loading the agent again before then fails.
    fn bootout(&self) -> Result<()> {
        if self.loaded()?.is_none() {
            return Ok(());
        }
        let target = self.target();
        let args = ["bootout", target.as_str()];
        let output = tool_output("launchctl", &args)?;
        if !output.status.success() && output.status.code() != Some(IN_PROGRESS) {
            bail!(tool_failure("launchctl", &args, &output));
        }
        let deadline = Instant::now() + STOP_LIMIT;
        while self.loaded()?.is_some() {
            if Instant::now() > deadline {
                bail!(
                    "launchd still has {target} loaded {} seconds after it was asked to stop it",
                    STOP_LIMIT.as_secs()
                );
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }
}

impl Manager for Launchd {
    fn definition(&self) -> &Path {
        &self.plist
    }

    fn text(&self, command: &[String]) -> Result<String> {
        let mut command = command.to_vec();
        command.extend(["--log-dir".to_owned(), path_text(&self.log_dir)?]);
        Ok(plist_text(&command))
    }

    fn loaded(&self) -> Result<Option<Loaded>> {
        let target = self.target();
        let args = ["print", target.as_str()];
        let output = tool_output("launchctl", &args)?;
        if output.status.success() {
            return Ok(Some(parse_print(&String::from_utf8_lossy(&output.stdout))));
        }
        if output.status.code() == Some(NOT_LOADED) {
            return Ok(None);
        }
        bail!(tool_failure("launchctl", &args, &output));
    }

    fn register(&self, _: Option<&Loaded>) -> Result<()> {
        // launchd reads a plist only when it loads it.
        self.bootout()?;
        self.bootstrap()
    }

    fn unregister(&self) -> Result<()> {
        self.bootout()?;
        fs::remove_file(&self.plist).with_context(|| format!("removing {}", self.plist.display()))
    }

    fn start(&self) -> Result<()> {
        match self.loaded()? {
            None => self.bootstrap(),
            Some(Loaded { pid: Some(_), .. }) => Ok(()),
            Some(_) => tool("launchctl", &["kickstart", &self.target()]).map(drop),
        }
    }

    /// Unloads the agent; launchd loads it again at the next login.
    fn stop(&self) -> Result<()> {
        self.bootout()
    }

    fn restart(&self) -> Result<()> {
        match self.loaded()? {
            None => self.bootstrap(),
            Some(_) => tool("launchctl", &["kickstart", "-k", &self.target()]).map(drop),
        }
    }
}

/// Reads the service's own lines of `launchctl print`, indented once; its nested sections,
/// indented further, repeat some keys. Apple does not promise this format, so a missing line
/// is not an error.
fn parse_print(text: &str) -> Loaded {
    let value = |key: &str| {
        text.lines().find_map(|line| {
            line.strip_prefix('\t')?
                .strip_prefix(key)?
                .strip_prefix(" = ")
        })
    };
    Loaded {
        file: value("path").map(PathBuf::from),
        state: value("state").unwrap_or("unknown").to_owned(),
        pid: value("pid").and_then(|pid| pid.parse().ok()),
    }
}

/// The agent that runs `command`: at login, and again unless it exits with success, which it
/// does when asked to stop. `Umask` is decimal for 077, as in the systemd unit.
fn plist_text(command: &[String]) -> String {
    let mut arguments = String::new();
    for arg in command {
        let _ = writeln!(arguments, "\t\t<string>{}</string>", escape(arg));
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- {MARKER} -->
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{LABEL}</string>
	<key>ProgramArguments</key>
	<array>
{arguments}	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ProcessType</key>
	<string>Background</string>
	<key>Umask</key>
	<integer>63</integer>
</dict>
</plist>
"#
    )
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_plist_escapes_every_argument() {
        let command = ["/Users/a b/syncroh", "run", "--config", "/x/<R&D> \"q\" ü"];
        let text = plist_text(&command.map(str::to_owned));
        assert!(!MARKER.contains("--"));
        assert_eq!(text.lines().nth(1), Some(&*format!("<!-- {MARKER} -->")));
        assert!(
            text.contains(
                "\t<array>\n\t\t<string>/Users/a b/syncroh</string>\n\t\t<string>run</string>\n\
                 \t\t<string>--config</string>\n\
                 \t\t<string>/x/&lt;R&amp;D&gt; \"q\" ü</string>\n\t</array>\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn print_output_is_read_from_the_services_own_lines() {
        let running = parse_print(
            "gui/501/it = {\n\tactive count = 1\n\tpath = /a b/it.plist\n\tstate = running\n\
             \n\tendpoints = {\n\t\tstate = active\n\t\tpid = 7\n\t}\n\tpid = 42\n}\n",
        );
        assert_eq!(running.file.as_deref(), Some(Path::new("/a b/it.plist")));
        assert_eq!((running.state.as_str(), running.pid), ("running", Some(42)));
        let waiting = parse_print("gui/501/it = {\n\tstate = not running\n\t\tpid = 7\n}\n");
        assert_eq!((waiting.state.as_str(), waiting.pid), ("not running", None));
    }
}

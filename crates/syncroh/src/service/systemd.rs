// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Linux: a systemd user unit, with the settings of the Home Manager module
//! (`nix/hm-module.nix`).

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use directories::BaseDirs;
use syncroh_node::paths::remove_if_exists;

use super::{Loaded, MARKER, Manager, tool};

const UNIT: &str = "syncroh.service";

pub struct Systemd {
    unit: PathBuf,
}

impl Systemd {
    pub fn new() -> Result<Systemd> {
        let dirs = BaseDirs::new().context("no home directory to put the systemd unit in")?;
        Ok(Systemd {
            unit: dirs.config_dir().join("systemd/user").join(UNIT),
        })
    }
}

impl Manager for Systemd {
    fn definition(&self) -> &Path {
        &self.unit
    }

    fn text(&self, command: &[String]) -> Result<String> {
        unit_text(command)
    }

    fn loaded(&self) -> Result<Option<Loaded>> {
        let text = systemctl(&[
            "show",
            "--property=LoadState,ActiveState,FragmentPath,MainPID",
            UNIT,
        ])?;
        Ok(parse_show(&text))
    }

    fn register(&self, was: Option<&Loaded>) -> Result<()> {
        systemctl(&["daemon-reload"])?;
        systemctl(&["enable", "--now", UNIT])?;
        // `--now` leaves a running daemon as it is, with the old program and arguments.
        if was.is_some_and(|was| was.pid.is_some()) {
            systemctl(&["restart", UNIT])?;
        }
        Ok(())
    }

    fn unregister(&self) -> Result<()> {
        if self.unit.exists() {
            // Before the file goes: systemd reads its [Install] section to disable it.
            systemctl(&["disable", "--now", UNIT])?;
        } else {
            systemctl(&["stop", UNIT])?;
            let wanted = self.unit.with_file_name("default.target.wants").join(UNIT);
            remove_if_exists(&wanted).with_context(|| format!("removing {}", wanted.display()))?;
        }
        remove_if_exists(&self.unit)
            .with_context(|| format!("removing {}", self.unit.display()))?;
        systemctl(&["daemon-reload"])?;
        Ok(())
    }

    fn start(&self) -> Result<()> {
        systemctl(&["start", UNIT]).map(drop)
    }

    fn stop(&self) -> Result<()> {
        systemctl(&["stop", UNIT]).map(drop)
    }

    fn restart(&self) -> Result<()> {
        systemctl(&["restart", UNIT]).map(drop)
    }
}

fn systemctl(args: &[&str]) -> Result<String> {
    tool("systemctl", &[&["--user"], args].concat())
}

/// Reads the `Key=value` lines of `systemctl show`, which succeeds for unknown units too.
fn parse_show(text: &str) -> Option<Loaded> {
    let value = |key: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
            .filter(|value| !value.is_empty())
    };
    let pid = value("MainPID")
        .and_then(|pid| pid.parse().ok())
        .filter(|&pid| pid != 0);
    // A daemon goes on running after its unit file is gone.
    if value("LoadState") == Some("not-found") && pid.is_none() {
        return None;
    }
    Some(Loaded {
        file: value("FragmentPath").map(PathBuf::from),
        state: value("ActiveState").unwrap_or("unknown").to_owned(),
        pid,
        other_paths: false,
    })
}

/// The unit that runs `command`.
///
/// - `ExecStart=:` turns off variable substitution (systemd 244 and later), so a `$` in a path
///   stays as it is, in the program's path too, where `$$` is not turned back into `$`.
/// - `ExecReload=` goes through `/bin/sh`, because `kill` has no path common to all
///   distributions.
fn unit_text(command: &[String]) -> Result<String> {
    if let Some(program) = command.first()
        && program.contains(['"', '\'', '\\'])
    {
        bail!(
            "systemd runs no program with quotes or backslashes in its path; move syncroh out \
             of {program}"
        );
    }
    let command: Vec<_> = command.iter().map(|arg| quote(arg)).collect();
    Ok(format!(
        "# {MARKER}
[Unit]
Description=syncroh file sync

[Service]
Type=notify
NotifyAccess=main
ExecStart=:{}
ExecReload=/bin/sh -c \"kill -HUP ${{MAINPID}}\"
Restart=on-failure
RestartSec=5
UMask=0077

[Install]
WantedBy=default.target
",
        command.join(" ")
    ))
}

/// One word of a command line: quoted, with C escapes undone by systemd, and `%`, which starts
/// a specifier, doubled.
fn quote(arg: &str) -> String {
    let escaped = arg
        .replace('\\', r"\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    format!("\"{escaped}\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unit_quotes_every_path() {
        let command = [
            "/home/a b/50% $HOME/syncroh",
            "run",
            "--config",
            r#"/x/"q" 'r' \n ${A} %h ü;"#,
        ]
        .map(str::to_owned);
        let text = unit_text(&command).unwrap();
        assert!(text.starts_with(&format!("# {MARKER}\n")), "{text}");
        assert!(
            text.contains(
                "\nExecStart=:\"/home/a b/50%% $HOME/syncroh\" \"run\" \"--config\" \
                 \"/x/\\\"q\\\" 'r' \\\\n ${A} %%h ü;\"\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("\nExecReload=/bin/sh -c \"kill -HUP ${MAINPID}\"\n"),
            "{text}"
        );
        unit_text(&["/home/o'brien/syncroh".to_owned()]).unwrap_err();
    }
}

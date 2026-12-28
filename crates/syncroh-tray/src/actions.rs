// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the lines of the menu do. Each action runs in a thread of its own, so the menu never
//! waits for one, and says why when it fails.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use syncroh_node::api;
use syncroh_node::paths::Given;

use crate::daemon::Refresh;
use crate::model::Action;
use crate::notify;

/// Some openers stay until the program they started is closed; a failure after this long is
/// that program's, not theirs.
const OPENER_LIMIT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct Actions {
    cli: Cli,
    socket: PathBuf,
    refresh: Refresh,
    /// The actions under way, by name: a second click on one does nothing.
    running: Arc<Mutex<HashSet<&'static str>>>,
}

impl Actions {
    pub fn new(cli: Cli, socket: PathBuf, refresh: Refresh) -> Actions {
        Actions {
            cli,
            socket,
            refresh,
            running: Arc::default(),
        }
    }

    /// Starts `action`; the tray itself does [`Action::SetAutostart`] and [`Action::Quit`].
    pub fn run(&self, action: Action) {
        match action {
            Action::OpenUi => {
                let cli = self.cli.clone();
                thread::spawn(move || report("Could not open syncroh", cli.open_ui()));
            }
            Action::OpenFolder { id, path } => {
                thread::spawn(move || {
                    report(&format!("Could not open {id}"), open_folder(&path));
                });
            }
            Action::Sync => self.once("sync", "Could not sync", |actions| {
                api::call(&actions.socket, api::Command::Sync)?;
                Ok(())
            }),
            Action::SetPaused(paused) => {
                let title = if paused {
                    "Could not pause syncing"
                } else {
                    "Could not continue syncing"
                };
                self.once("pause", title, move |actions| {
                    api::call(&actions.socket, api::Command::SetPaused { paused })?;
                    Ok(())
                });
            }
            Action::StartDaemon => self.once("service", "Could not start syncroh", |actions| {
                actions.cli.start_daemon()
            }),
            Action::RestartDaemon => {
                self.once("service", "Could not restart syncroh", |actions| {
                    actions.cli.run(&["service", "restart"]).map(drop)
                });
            }
            Action::SetAutostart(_) | Action::Quit => {}
        }
    }

    fn once(
        &self,
        name: &'static str,
        title: &'static str,
        action: impl FnOnce(&Actions) -> Result<()> + Send + 'static,
    ) {
        if !self.running().insert(name) {
            return;
        }
        let actions = self.clone();
        thread::spawn(move || {
            report(title, action(&actions));
            actions.running().remove(name);
            actions.refresh.now();
        });
    }

    fn running(&self) -> MutexGuard<'_, HashSet<&'static str>> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn report(title: &str, result: Result<()>) {
    if let Err(error) = result {
        notify::failure(title, &format!("{error:#}"));
    }
}

/// The `syncroh` program, which owns everything the local API does not offer.
#[derive(Clone)]
pub struct Cli {
    program: PathBuf,
    given: Given,
}

impl Cli {
    /// The `syncroh` beside this program belongs to the same installation; without one, the
    /// first in `PATH`.
    pub fn new(tray: &Path, given: Given) -> Cli {
        let name = format!("syncroh{}", std::env::consts::EXE_SUFFIX);
        let beside = tray.with_file_name(&name);
        Cli {
            program: if beside.is_file() {
                beside
            } else {
                name.into()
            },
            given,
        }
    }

    pub fn open_ui(&self) -> Result<()> {
        let started = Instant::now();
        match self.run(&["ui"]) {
            Err(_) if started.elapsed() > OPENER_LIMIT => Ok(()),
            result => result.map(drop),
        }
    }

    fn start_daemon(&self) -> Result<()> {
        let Err(error) = self.run(&["service", "start"]) else {
            return Ok(());
        };
        let status = self.run(&["service", "status"]);
        if status.is_ok_and(|status| status.starts_with("installed: no")) {
            return self.run(&["service", "install"]).map(drop);
        }
        Err(error)
    }

    /// Runs `syncroh` with the paths this program got, and returns what it printed.
    fn run(&self, args: &[&str]) -> Result<String> {
        let mut command = Command::new(&self.program);
        for (flag, path) in crate::given_flags(&self.given) {
            command.arg(flag).arg(path);
        }
        command.args(args).stdin(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            /// Without it a console window flashes up for each command.
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let output = command.output().with_context(|| {
            format!(
                "could not run {}; install the syncroh command",
                self.program.display()
            )
        })?;
        if !output.status.success() {
            bail!(reason(&output));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// What a failed `syncroh` said, or how it ended when it said nothing.
fn reason(output: &Output) -> String {
    let said = String::from_utf8_lossy(&output.stderr);
    let said = said.trim();
    let said = said.strip_prefix("error: ").unwrap_or(said);
    if said.is_empty() {
        return format!("syncroh failed ({})", output.status);
    }
    said.to_owned()
}

fn open_folder(path: &Path) -> Result<()> {
    if !path.is_dir() {
        bail!("{} is not there; is its disk mounted?", path.display());
    }
    let opener = if cfg!(windows) {
        "explorer.exe"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let started = Instant::now();
    // The opener's output would stay connected to this program for as long as the file manager
    // it starts runs, so it gets none.
    let status = Command::new(opener)
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| format!("could not run {opener}"))?;
    // Explorer reports failure even when it opened the folder.
    if status.success() || cfg!(windows) || started.elapsed() > OPENER_LIMIT {
        return Ok(());
    }
    bail!("{opener} failed ({status}) for {}", path.display())
}

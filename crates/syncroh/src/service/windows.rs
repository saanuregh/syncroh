// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Windows: a task of the Task Scheduler that runs at the user's login, in the user's session. A
//! Windows service would run outside it, where it cannot reach the user's Credential Manager.
//!
//! The task is asked about through `schtasks`, whose messages are translated, so only its exit
//! codes and the task's XML are looked at. Whether the daemon runs is asked of the daemon itself.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use syncroh_node::api::{self, ClientError, Command};
use syncroh_node::node::create_state_dir;
use syncroh_node::paths::remove_if_exists;
use syncroh_windows::pipe::ServerProcess;
use syncroh_windows::security::Sid;

use super::{Loaded, Manager, Owner, logon_task, path_text, tool, tool_failure, tool_output};
use crate::paths::Paths;

const TOOL: &str = "schtasks";
/// `syncroh` without a console window; the packages install it beside `syncroh`.
const PROGRAM: &str = "syncroh-background.exe";
const STOP_LIMIT: Duration = Duration::from_secs(30);
/// How long the daemon may take to answer before the task is asked to run again: a task that
/// ended a moment ago can still count as running, and is then not started.
const START_LIMIT: Duration = Duration::from_secs(10);
const START_ATTEMPTS: usize = 3;
const PAUSE: Duration = Duration::from_millis(100);

pub struct LogonTask {
    /// All users of a computer share one list of tasks, so the name holds the user's SID.
    name: String,
    sid: Sid,
    /// What the task was made from. The Task Scheduler keeps its own copy.
    definition: PathBuf,
    state_dir: PathBuf,
    socket: PathBuf,
}

impl LogonTask {
    pub fn new(paths: &Paths) -> Result<LogonTask> {
        let sid = Sid::current_user().context("finding out who the current user is")?;
        Ok(LogonTask {
            name: format!("syncroh-{sid}"),
            sid,
            definition: paths.state_dir.join("logon-task.xml"),
            state_dir: paths.state_dir.clone(),
            socket: paths.socket.clone(),
        })
    }

    fn log_dir(&self) -> PathBuf {
        self.state_dir.join("logs")
    }

    /// The process of the daemon, when one runs.
    fn daemon(&self) -> Result<Option<ServerProcess>> {
        match api::daemon_process(&self.socket) {
            Ok(process) => Ok(Some(process)),
            Err(ClientError::NotRunning { .. }) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Whether the daemon answers within `limit`. It takes requests only once it started fully.
    fn answers_within(&self, limit: Duration) -> Result<bool> {
        let deadline = Instant::now() + limit;
        loop {
            match api::call(&self.socket, Command::DeviceKey) {
                Ok(_) => return Ok(true),
                // Not there yet, or it ended while it started.
                Err(ClientError::NotRunning { .. } | ClientError::Io { .. }) => {}
                Err(error) => return Err(error.into()),
            }
            if Instant::now() > deadline {
                return Ok(false);
            }
            std::thread::sleep(PAUSE);
        }
    }
}

impl Manager for LogonTask {
    fn definition(&self) -> &Path {
        &self.definition
    }

    fn text(&self, command: &[String]) -> Result<String> {
        let mut command = command.to_vec();
        if let Some(program) = command.first_mut() {
            let background = Path::new(program).with_file_name(PROGRAM);
            if !background.is_file() {
                bail!(
                    "{} is missing; it comes with syncroh and runs the daemon without a window",
                    background.display()
                );
            }
            *program = path_text(&background)?;
        }
        command.extend(["--log-dir".to_owned(), path_text(&self.log_dir())?]);
        Ok(logon_task::xml(&self.sid.to_string(), &command))
    }

    fn write(&self, text: &str) -> Result<()> {
        create_state_dir(&self.state_dir)?;
        fs::write(&self.definition, logon_task::file_bytes(text))
            .with_context(|| format!("writing {}", self.definition.display()))
    }

    /// Goes by the task itself: the definition file can be there without it.
    fn owner(&self, loaded: Option<&Loaded>) -> Result<Owner> {
        Ok(match loaded.and_then(|loaded| loaded.file.as_deref()) {
            None => Owner::Nobody,
            Some(file) if file == self.definition => Owner::Syncroh,
            Some(other) => Owner::Other(other.to_owned()),
        })
    }

    fn loaded(&self) -> Result<Option<Loaded>> {
        let args = ["/Query", "/TN", self.name.as_str(), "/XML"];
        let output = tool_output(TOOL, &args)?;
        if !output.status.success() {
            // The exit code is the same for every failure, so a missing task is one that the
            // list of all tasks does not have.
            let all = tool(TOOL, &["/Query", "/FO", "CSV", "/NH"])?;
            if all.contains(&self.name) {
                bail!(tool_failure(TOOL, &args, &output));
            }
            return Ok(None);
        }
        let ours = logon_task::is_ours(&output.stdout);
        let file = if ours {
            self.definition.clone()
        } else {
            PathBuf::from(format!(r"\{}", self.name))
        };
        let log_dir = path_text(&self.log_dir())?;
        Ok(Some(Loaded {
            file: Some(file),
            state: "the daemon does not answer".to_owned(),
            pid: self.daemon()?.map(|process| process.id()),
            other_paths: ours && !logon_task::names(&output.stdout, &log_dir),
        }))
    }

    fn register(&self, was: Option<&Loaded>) -> Result<()> {
        match was {
            Some(_) => self.stop()?,
            // Its lock on the state directory would keep the task's daemon from starting.
            None => {
                if let Some(running) = self.daemon()? {
                    bail!(
                        "a daemon that was started another way runs already (pid {}); stop it \
                         first",
                        running.id()
                    );
                }
            }
        }
        let file = path_text(&self.definition)?;
        tool(TOOL, &["/Create", "/TN", &self.name, "/XML", &file, "/F"])?;
        self.start()
    }

    fn unregister(&self) -> Result<()> {
        self.stop()?;
        tool(TOOL, &["/Delete", "/TN", &self.name, "/F"])?;
        remove_if_exists(&self.definition)
            .with_context(|| format!("removing {}", self.definition.display()))
    }

    /// `schtasks /Run` only passes the wish on, so this waits until the daemon answers.
    fn start(&self) -> Result<()> {
        if self.daemon()?.is_some() {
            return Ok(());
        }
        for _ in 0..START_ATTEMPTS {
            tool(TOOL, &["/Run", "/TN", &self.name])?;
            if self.answers_within(START_LIMIT)? {
                return Ok(());
            }
        }
        bail!(
            "the daemon does not answer; the reason should be in {}",
            self.log_dir().display()
        )
    }

    /// Asks the daemon to stop, since the Task Scheduler can only kill it. That is the way out
    /// when it does not listen.
    fn stop(&self) -> Result<()> {
        let daemon = self.daemon()?;
        if let Some(daemon) = &daemon {
            match api::call(&self.socket, Command::Shutdown) {
                Ok(_) if daemon.wait(STOP_LIMIT)? => return Ok(()),
                Ok(_) => eprintln!(
                    "the daemon still runs {} seconds after it was asked to stop; ending it",
                    STOP_LIMIT.as_secs()
                ),
                Err(error) => {
                    let error = anyhow::Error::from(error);
                    eprintln!("the daemon cannot be asked to stop ({error:#}); ending it");
                }
            }
        }
        let args = ["/End", "/TN", self.name.as_str()];
        let output = tool_output(TOOL, &args)?;
        let failure = (!output.status.success()).then(|| tool_failure(TOOL, &args, &output));
        match (daemon, failure) {
            (Some(_), Some(failure)) => bail!(failure),
            (Some(daemon), None) if !daemon.wait(STOP_LIMIT)? => bail!(
                "the daemon (pid {}) still runs; it was not started by the task",
                daemon.id()
            ),
            // Nothing answered, so most likely nothing ran either.
            (None, Some(failure)) => {
                eprintln!("note: {failure}");
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn restart(&self) -> Result<()> {
        self.stop()?;
        self.start()
    }
}

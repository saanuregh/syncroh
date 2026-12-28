// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::fs;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use anyhow::{Result, bail};
use rustix::termios::{
    LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
};
use tokio::signal::unix::{SignalKind, signal};
use tracing::warn;

use super::Signal;

/// Creates `path` for this user alone; fails when it exists.
pub fn create_private_file(path: &Path) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Whether `dir` is a directory, not a link, that belongs to the user who made `file` in it and
/// that nobody else can open.
pub fn is_private_dir(dir: &Path, file: &fs::File) -> io::Result<bool> {
    let folder = fs::symlink_metadata(dir)?;
    Ok(folder.is_dir() && folder.uid() == file.metadata()?.uid() && folder.mode() & 0o077 == 0)
}

/// Opens `file` with the desktop's opener, `xdg-open`, or `open` on macOS.
pub fn open_in_browser(file: &Path) -> Result<()> {
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let opened = std::process::Command::new(opener)
        .arg(file)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    match opened {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => bail!(
            "{opener} failed ({status}); run `syncroh ui --print` and open the link within 2 \
             minutes"
        ),
        Err(error) => bail!(
            "could not run {opener}: {error}; run `syncroh ui --print` and open the link within \
             2 minutes"
        ),
    }
}

/// The host name as the system has it, or nothing.
pub fn host_name() -> String {
    ["/proc/sys/kernel/hostname", "/etc/hostname"]
        .iter()
        .find_map(|path| fs::read_to_string(path).ok())
        .unwrap_or_default()
}

/// Terminals act on escape codes without being asked.
pub fn enable_escape_codes() -> io::Result<()> {
    Ok(())
}

/// How the terminal on stdin treats what is typed.
#[derive(Clone)]
pub struct InputMode(Termios);

impl InputMode {
    pub fn current() -> io::Result<InputMode> {
        Ok(InputMode(tcgetattr(io::stdin())?))
    }

    /// This mode with echo, line editing and signal keys off.
    pub fn hidden(&self) -> InputMode {
        let mut hidden = self.0.clone();
        hidden
            .local_modes
            .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG);
        hidden.special_codes[SpecialCodeIndex::VMIN] = 1;
        hidden.special_codes[SpecialCodeIndex::VTIME] = 0;
        InputMode(hidden)
    }

    pub fn set(&self) -> io::Result<()> {
        Ok(tcsetattr(io::stdin(), OptionalActions::Now, &self.0)?)
    }
}

/// The bytes typed at the terminal.
pub struct Keys;

impl Keys {
    pub fn new() -> Keys {
        Keys
    }

    /// The next byte; `None` when the terminal closed.
    pub fn next(&mut self) -> io::Result<Option<u8>> {
        let mut byte = [0u8; 1];
        loop {
            match rustix::io::read(io::stdin(), &mut byte) {
                Ok(0) => return Ok(None),
                Ok(_) => return Ok(Some(byte[0])),
                Err(rustix::io::Errno::INTR) => {}
                Err(errno) => return Err(errno.into()),
            }
        }
    }
}

/// SIGTERM, SIGHUP and SIGINT, caught so a prompt can clean up first.
pub struct EndSignals {
    terminate: tokio::signal::unix::Signal,
    hangup: tokio::signal::unix::Signal,
    interrupt: tokio::signal::unix::Signal,
}

impl EndSignals {
    /// Catches them from now on. Needs a tokio runtime.
    pub fn new() -> io::Result<EndSignals> {
        Ok(EndSignals {
            terminate: signal(SignalKind::terminate())?,
            hangup: signal(SignalKind::hangup())?,
            interrupt: signal(SignalKind::interrupt())?,
        })
    }

    /// Waits for one; returns the exit code for it, 128 plus the signal's number, as a shell
    /// reports a program the signal ended.
    pub async fn received(&mut self) -> i32 {
        tokio::select! {
            _ = self.terminate.recv() => 143,
            _ = self.hangup.recv() => 129,
            _ = self.interrupt.recv() => 130,
        }
    }
}

/// The signals of a running daemon.
pub struct DaemonSignals {
    terminate: tokio::signal::unix::Signal,
    interrupt: tokio::signal::unix::Signal,
    hangup: tokio::signal::unix::Signal,
}

impl DaemonSignals {
    pub fn new() -> io::Result<DaemonSignals> {
        Ok(DaemonSignals {
            terminate: signal(SignalKind::terminate())?,
            interrupt: signal(SignalKind::interrupt())?,
            hangup: signal(SignalKind::hangup())?,
        })
    }

    /// Waits for the next one. Cancel safe.
    pub async fn next(&mut self) -> Signal {
        tokio::select! {
            _ = self.terminate.recv() => Signal::Stop,
            _ = self.interrupt.recv() => Signal::Stop,
            _ = self.hangup.recv() => Signal::Reload,
        }
    }
}

/// How to apply a changed `syncroh.toml` when nothing watches it.
pub const RELOAD_BY_HAND: &str = "reload with SIGHUP";

/// Whether `JOURNAL_STREAM` (`<device>:<inode>`) is stderr, as systemd's documentation asks
/// services to check.
pub fn stderr_is_journal() -> bool {
    let Some(stream) = std::env::var("JOURNAL_STREAM").ok() else {
        return false;
    };
    let Some((device, inode)) = stream.split_once(':') else {
        return false;
    };
    let stderr = std::io::stderr()
        .as_fd()
        .try_clone_to_owned()
        .map(std::fs::File::from)
        .and_then(|file| file.metadata());
    stderr.is_ok_and(|meta| device.parse() == Ok(meta.dev()) && inode.parse() == Ok(meta.ino()))
}

/// Tells systemd the daemon is ready, at start or after a reload.
pub fn notify_ready() {
    notify(&[sd_notify::NotifyState::Ready]);
}

pub fn notify_reloading() {
    let mut reloading = vec![sd_notify::NotifyState::Reloading];
    if let Ok(now) = sd_notify::NotifyState::monotonic_usec_now() {
        reloading.push(now);
    }
    notify(&reloading);
}

pub fn notify_stopping() {
    notify(&[sd_notify::NotifyState::Stopping]);
}

fn notify(states: &[sd_notify::NotifyState]) {
    if let Err(error) = sd_notify::notify(states) {
        warn!(%error, "notifying systemd");
    }
}

// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::fs;
use std::io;
use std::path::Path;

use anyhow::{Context, Result};
use syncroh_windows::security::{create_file, exposure, open_dir};
use syncroh_windows::{console, shell};
use tokio::signal::windows::{
    CtrlBreak, CtrlC, CtrlClose, CtrlLogoff, CtrlShutdown, ctrl_break, ctrl_c, ctrl_close,
    ctrl_logoff, ctrl_shutdown,
};
use zeroize::Zeroize;

use super::Signal;

/// Creates `path` for this user alone; fails when it exists.
pub fn create_private_file(path: &Path) -> io::Result<fs::File> {
    create_file(path)
}

/// Whether `dir` is a directory, not a link or junction, that nobody but this user, SYSTEM and
/// administrators can open. The file made in it says nothing more here.
pub fn is_private_dir(dir: &Path, _: &fs::File) -> io::Result<bool> {
    Ok(fs::symlink_metadata(dir)?.is_dir() && exposure(&open_dir(dir)?)?.is_none())
}

/// Opens `file` with the user's program for it.
pub fn open_in_browser(file: &Path) -> Result<()> {
    shell::open(file).context(
        "could not open the browser; run `syncroh ui --print` and open the link within 2 minutes",
    )
}

/// The computer's name, or nothing. Windows sets the variable for every program.
pub fn host_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

/// Makes the console act on escape codes instead of printing them.
pub fn enable_escape_codes() -> io::Result<()> {
    console::enable_escape_codes()
}

/// How the console on stdin treats what is typed.
#[derive(Clone)]
pub struct InputMode(console::InputMode);

impl InputMode {
    pub fn current() -> io::Result<InputMode> {
        console::InputMode::current().map(InputMode)
    }

    /// This mode with echo, line editing and Ctrl-C handling off.
    pub fn hidden(&self) -> InputMode {
        InputMode(self.0.hidden())
    }

    pub fn set(&self) -> io::Result<()> {
        self.0.set()
    }
}

/// What is typed at the console, as UTF-8. The console gives UTF-16, where a character outside
/// the first 65536 takes two units.
pub struct Keys {
    /// The bytes of one character, and how many of them were not given out yet.
    bytes: [u8; 4],
    left: std::ops::Range<usize>,
}

impl Keys {
    pub fn new() -> Keys {
        Keys {
            bytes: [0; 4],
            left: 0..0,
        }
    }

    /// The next byte; `None` when the console closed.
    pub fn next(&mut self) -> io::Result<Option<u8>> {
        if self.left.is_empty() {
            let mut units = [0u16; 2];
            let mut len = 0;
            let character = loop {
                let Some(unit) = console::read_unit()? else {
                    return Ok(None);
                };
                units[len] = unit;
                len += 1;
                match char::decode_utf16(units[..len].iter().copied()).next() {
                    Some(Ok(character)) => break character,
                    // The first of two units.
                    Some(Err(_)) if len == 1 && (0xd800..0xdc00).contains(&unit) => {}
                    _ => break char::REPLACEMENT_CHARACTER,
                }
            };
            units.zeroize();
            self.left = 0..character.encode_utf8(&mut self.bytes).len();
        }
        Ok(self.left.next().map(|index| self.bytes[index]))
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// The console's events that end a program. A program without a console window, such as
/// `syncroh-background`, gets none of them; Windows just ends it at logoff.
struct ConsoleEvents {
    ctrl_c: CtrlC,
    ctrl_break: CtrlBreak,
    close: CtrlClose,
    logoff: CtrlLogoff,
    shutdown: CtrlShutdown,
}

impl ConsoleEvents {
    fn new() -> io::Result<ConsoleEvents> {
        Ok(ConsoleEvents {
            ctrl_c: ctrl_c()?,
            ctrl_break: ctrl_break()?,
            close: ctrl_close()?,
            logoff: ctrl_logoff()?,
            shutdown: ctrl_shutdown()?,
        })
    }

    /// After a close, logoff or shutdown Windows ends the program within seconds, whether it
    /// finished or not.
    async fn next(&mut self) {
        tokio::select! {
            _ = self.ctrl_c.recv() => {}
            _ = self.ctrl_break.recv() => {}
            _ = self.close.recv() => {}
            _ = self.logoff.recv() => {}
            _ = self.shutdown.recv() => {}
        }
    }
}

/// The events that end a program, caught so a prompt can clean up first.
pub struct EndSignals(ConsoleEvents);

/// `STATUS_CONTROL_C_EXIT`, with which Windows ends a program that handles no such event.
const CONTROL_C_EXIT: i32 = 0xc000_013a_u32 as i32;

impl EndSignals {
    /// Catches them from now on. Needs a tokio runtime.
    pub fn new() -> io::Result<EndSignals> {
        ConsoleEvents::new().map(EndSignals)
    }

    /// Waits for one; returns the exit code for it.
    pub async fn received(&mut self) -> i32 {
        self.0.next().await;
        CONTROL_C_EXIT
    }
}

/// The signals of a running daemon.
pub struct DaemonSignals(ConsoleEvents);

impl DaemonSignals {
    pub fn new() -> io::Result<DaemonSignals> {
        ConsoleEvents::new().map(DaemonSignals)
    }

    /// Waits for the next one. Cancel safe.
    pub async fn next(&mut self) -> Signal {
        self.0.next().await;
        Signal::Stop
    }
}

/// How to apply a changed `syncroh.toml` when nothing watches it.
pub const RELOAD_BY_HAND: &str = "restart the daemon to apply them";

/// Windows has no journal.
pub fn stderr_is_journal() -> bool {
    false
}

// The Task Scheduler does not ask how the daemon is doing.
pub fn notify_ready() {}
pub fn notify_reloading() {}
pub fn notify_stopping() {}

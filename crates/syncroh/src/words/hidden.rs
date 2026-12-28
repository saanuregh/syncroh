// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Reading a line from the terminal without showing it. However the program ends, short of being
//! killed, the terminal shows typing again and no recovery words stay on the screen.

use std::io::{self, Write};
use std::sync::{Mutex, MutexGuard, OnceLock};

use anyhow::{Context, Result, bail};
use zeroize::{Zeroize, Zeroizing};

use crate::system::{EndSignals, InputMode, Keys};

/// The longest line [`read_hidden_line`] takes; 24 words need well under a quarter of it.
const MAX_HIDDEN_INPUT: usize = 1024;

/// Reads one line from the terminal with echo off. Backspace and Ctrl-U edit, Enter ends,
/// and Ctrl-C (or Ctrl-D on an empty line) cancels. The terminal is restored on every way out.
pub fn read_hidden_line() -> Result<Zeroizing<String>> {
    let hidden = HiddenInput::start()?;
    let mut keys = Keys::new();
    // Allocated once and never grown, so no unwiped copy is left behind by a reallocation.
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_HIDDEN_INPUT));
    let mut byte;
    let cancelled = loop {
        byte = match keys.next().context("reading from the terminal")? {
            Some(byte) => byte,
            None => bail!("the terminal closed"),
        };
        match byte {
            b'\r' | b'\n' => break false,
            0x03 => break true,
            0x04 if line.is_empty() => break true,
            0x7f | 0x08 => {
                // Drop one UTF-8 character: its continuation bytes, then its first byte.
                while line.last().is_some_and(|b| b & 0xc0 == 0x80) {
                    line.pop();
                }
                line.pop();
            }
            0x15 => line.zeroize(),
            _ if line.len() == MAX_HIDDEN_INPUT => {
                bail!("the input is longer than {MAX_HIDDEN_INPUT} bytes; nothing was used")
            }
            other => line.push(other),
        }
    };
    byte.zeroize();
    drop(hidden);
    eprintln!();
    if cancelled {
        bail!("cancelled");
    }
    let text = std::str::from_utf8(&line).context("the typed words are not valid UTF-8")?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// The terminal with echo, line editing and signal keys off; restored when dropped, including
/// on an error or a panic. Ctrl-C arrives as a byte, and a signal that ends the program (SIGTERM,
/// SIGHUP or SIGINT from another process; on Windows Ctrl-Break or a closed window) restores the
/// terminal before the process exits ([`watch_signals`]).
struct HiddenInput {
    saved: InputMode,
}

impl HiddenInput {
    fn start() -> Result<HiddenInput> {
        watch_signals()?;
        let saved = InputMode::current().context("reading the terminal settings")?;
        let hidden = saved.hidden();
        pending().saved = Some(saved.clone());
        if let Err(error) = hidden.set() {
            pending().saved = None;
            return Err(error).context("turning off terminal echo");
        }
        Ok(HiddenInput { saved })
    }
}

impl Drop for HiddenInput {
    fn drop(&mut self) {
        let _ = self.saved.set();
        pending().saved = None;
    }
}

/// Recovery words are on the screen (`init`'s confirmation), from before the first is printed
/// until [`WordsOnScreen::clear`].
pub struct WordsOnScreen;

impl WordsOnScreen {
    pub fn start() -> Result<WordsOnScreen> {
        watch_signals()?;
        pending().words_on_screen = true;
        Ok(WordsOnScreen)
    }

    pub fn clear(self) -> Result<()> {
        clear_screen()?;
        pending().words_on_screen = false;
        Ok(())
    }
}

/// What a terminating signal must undo before the process exits.
struct Pending {
    /// Terminal settings to restore while a hidden prompt runs.
    saved: Option<InputMode>,
    words_on_screen: bool,
}

static PENDING: Mutex<Pending> = Mutex::new(Pending {
    saved: None,
    words_on_screen: false,
});

fn pending() -> MutexGuard<'static, Pending> {
    PENDING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// From the first hidden prompt on, a signal that ends the program restores the terminal, clears
/// recovery words from the screen, and exits with the code the default action would have given.
/// The handlers are registered before echo goes off, so no signal can slip in between.
fn watch_signals() -> Result<()> {
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.get().is_some() {
        return Ok(());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("starting the signal watcher")?;
    let mut signals = {
        let _context = runtime.enter();
        EndSignals::new()?
    };
    std::thread::spawn(move || {
        let code = runtime.block_on(signals.received());
        let mut pending = pending();
        if let Some(saved) = pending.saved.take() {
            let _ = saved.set();
            eprintln!();
        }
        if pending.words_on_screen {
            let _ = clear_screen();
        }
        std::process::exit(code);
    });
    let _ = STARTED.set(());
    Ok(())
}

/// Clears the screen and its scrollback, so the words do not stay visible.
fn clear_screen() -> Result<()> {
    print!("\x1b[H\x1b[2J\x1b[3J");
    io::stdout().flush()?;
    Ok(())
}

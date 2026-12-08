// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The 24 recovery words (decision 10): shown once by `init` and by `root rotate` for the new
//! root, typed back when the root key is needed. They are only ever on the terminal or in a `--words-file` the user controls; the
//! seed they encode is wiped after use and never stored. Typed words are never echoed.
//!
//! Also the hidden prompt for the 12 invite words of `device join --words`.

use std::io::{self, IsTerminal, Write};
use std::path::Path;
#[cfg(unix)]
use std::sync::OnceLock;
use std::sync::{Mutex, MutexGuard};

use anyhow::{Context, Result, bail};
#[cfg(unix)]
use rustix::termios::{
    LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
};
use syncroh_node::keys;
use syncroh_node::syncroh_core::crypto::{Seed, WORD_COUNT, seed_to_words, words_to_seed};
#[cfg(unix)]
use syncroh_node::syncroh_core::invite::INVITE_WORD_COUNT;
#[cfg(unix)]
use zeroize::Zeroize;
use zeroize::Zeroizing;

/// How many words `init` asks the user to type back.
const CONFIRM_COUNT: usize = 3;

/// The most a words file may hold: 24 words of at most 8 letters, with generous spacing.
const MAX_WORDS_FILE: u64 = 4096;

/// Reads 24 words separated by whitespace from a regular file owned by this user (or root)
/// that only its owner may read ([`keys::read_owner_only_file`]).
pub fn read_words_file(path: &Path) -> Result<Seed> {
    let context = || format!("reading the recovery words from {}", path.display());
    let data = keys::read_owner_only_file(path, MAX_WORDS_FILE + 1).with_context(context)?;
    if data.len() as u64 > MAX_WORDS_FILE {
        bail!("{} is too large to hold recovery words", path.display());
    }
    let text = std::str::from_utf8(&data).with_context(context)?;
    parse_words(text).with_context(|| format!("{} holds no valid recovery words", path.display()))
}

fn parse_words(text: &str) -> Result<Seed> {
    let lower = Zeroizing::new(text.to_lowercase());
    let words: Vec<&str> = lower.split_whitespace().collect();
    if words.len() != WORD_COUNT {
        bail!("expected {WORD_COUNT} words, found {}", words.len());
    }
    Ok(words_to_seed(&words)?)
}

/// The words from `--words-file`, or typed at the terminal; `why` says what they are for.
pub fn recovery_seed(words_file: Option<&Path>, why: &str) -> Result<Seed> {
    if let Some(path) = words_file {
        return read_words_file(path);
    }
    if !io::stdin().is_terminal() {
        bail!(
            "{why} needs the recovery words: pass --words-file, or run in a terminal to type them"
        );
    }
    eprintln!("{why} needs the recovery words.");
    eprint!("Type the {WORD_COUNT} words, separated by spaces (not shown): ");
    io::stderr().flush()?;
    let line = read_hidden_line()?;
    parse_words(&line)
}

/// The invite words of `syncroh device join --words`, typed at the terminal and not shown.
#[cfg(unix)]
pub fn read_invite_words() -> Result<Zeroizing<String>> {
    if !io::stdin().is_terminal() {
        bail!("type the invite words in a terminal (they are not shown), or join with the link");
    }
    eprint!("Type the {INVITE_WORD_COUNT} invite words, separated by spaces (not shown): ");
    io::stderr().flush()?;
    read_hidden_line()
}

/// Without a hidden prompt, `device join` takes the link only; it has no words file.
#[cfg(not(unix))]
pub fn read_invite_words() -> Result<Zeroizing<String>> {
    bail!(
        "typing the invite words without showing them is not supported on this platform yet; \
         join with the invite link"
    )
}

/// Reads one line from the terminal with echo off. Backspace and Ctrl-U edit, Enter ends,
/// and Ctrl-C (or Ctrl-D on an empty line) cancels. The terminal is restored on every way out.
#[cfg(unix)]
fn read_hidden_line() -> Result<Zeroizing<String>> {
    let hidden = HiddenInput::start()?;
    // Allocated once and never grown, so no unwiped copy is left behind by a reallocation.
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_HIDDEN_INPUT));
    let mut byte = [0u8; 1];
    let cancelled = loop {
        match rustix::io::read(io::stdin(), &mut byte) {
            Ok(0) => bail!("the terminal closed"),
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(errno) => return Err(io::Error::from(errno)).context("reading from the terminal"),
        }
        match byte[0] {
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

#[cfg(not(unix))]
fn read_hidden_line() -> Result<Zeroizing<String>> {
    bail!("{HIDDEN_INPUT_UNSUPPORTED}; pass --words-file")
}

#[cfg(not(unix))]
const HIDDEN_INPUT_UNSUPPORTED: &str =
    "typing the recovery words without showing them is not supported on this platform yet";

/// The longest line [`read_hidden_line`] takes; 24 words need well under a quarter of it.
#[cfg(unix)]
const MAX_HIDDEN_INPUT: usize = 1024;

/// The terminal with echo, line editing and signal keys off; restored when dropped, including
/// on an error or a panic. Ctrl-C arrives as a byte, and SIGTERM, SIGHUP or SIGINT sent by
/// another process restore the terminal before the process exits ([`watch_signals`]).
#[cfg(unix)]
struct HiddenInput {
    saved: Termios,
}

#[cfg(unix)]
impl HiddenInput {
    fn start() -> Result<HiddenInput> {
        watch_signals()?;
        let saved = tcgetattr(io::stdin()).context("reading the terminal settings")?;
        let mut hidden = saved.clone();
        hidden
            .local_modes
            .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG);
        hidden.special_codes[SpecialCodeIndex::VMIN] = 1;
        hidden.special_codes[SpecialCodeIndex::VTIME] = 0;
        pending().saved = Some(saved.clone());
        if let Err(error) = tcsetattr(io::stdin(), OptionalActions::Now, &hidden) {
            pending().saved = None;
            return Err(error).context("turning off terminal echo");
        }
        Ok(HiddenInput { saved })
    }
}

#[cfg(unix)]
impl Drop for HiddenInput {
    fn drop(&mut self) {
        let _ = tcsetattr(io::stdin(), OptionalActions::Now, &self.saved);
        pending().saved = None;
    }
}

/// What a terminating signal must undo before the process exits.
struct Pending {
    /// Terminal settings to restore while a hidden prompt runs.
    #[cfg(unix)]
    saved: Option<Termios>,
    /// The recovery words are on the screen (`init`'s confirmation).
    words_on_screen: bool,
}

static PENDING: Mutex<Pending> = Mutex::new(Pending {
    #[cfg(unix)]
    saved: None,
    words_on_screen: false,
});

fn pending() -> MutexGuard<'static, Pending> {
    PENDING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// From the first hidden prompt on, SIGTERM, SIGHUP and SIGINT restore the terminal, clear
/// recovery words from the screen, and exit with 128 plus the signal number, as the default
/// action would have ended the process. The handlers are registered before echo goes off, so
/// no signal can slip in between.
#[cfg(unix)]
fn watch_signals() -> Result<()> {
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.get().is_some() {
        return Ok(());
    }
    use tokio::signal::unix::{SignalKind, signal};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("starting the signal watcher")?;
    let (mut terminate, mut hangup, mut interrupt) = {
        let _context = runtime.enter();
        (
            signal(SignalKind::terminate())?,
            signal(SignalKind::hangup())?,
            signal(SignalKind::interrupt())?,
        )
    };
    std::thread::spawn(move || {
        let code = runtime.block_on(async {
            tokio::select! {
                _ = terminate.recv() => 143,
                _ = hangup.recv() => 129,
                _ = interrupt.recv() => 130,
            }
        });
        let mut pending = pending();
        if let Some(saved) = pending.saved.take() {
            let _ = tcsetattr(io::stdin(), OptionalActions::Now, &saved);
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

/// Without unix signals only Ctrl-C is caught, and [`check_terminal`] refuses before any words
/// are shown, so there is nothing to undo.
#[cfg(not(unix))]
fn watch_signals() -> Result<()> {
    Ok(())
}

/// Which command shows new recovery words, for the text around them.
#[derive(Clone, Copy, Debug)]
pub enum NewWords {
    /// `init`, for a new cluster's root.
    Cluster,
    /// `root rotate`, for the root that replaces the current one.
    Rotation,
}

impl NewWords {
    fn key(self) -> &'static str {
        match self {
            NewWords::Cluster => "the new cluster's root key",
            NewWords::Rotation => "the cluster's new root key",
        }
    }

    fn command(self) -> &'static str {
        match self {
            NewWords::Cluster => "init",
            NewWords::Rotation => "root rotate",
        }
    }

    fn flag(self) -> &'static str {
        match self {
            NewWords::Cluster => "--words-file",
            NewWords::Rotation => "--new-words-file",
        }
    }

    fn unchanged(self) -> &'static str {
        match self {
            NewWords::Cluster => "no cluster was created",
            NewWords::Rotation => "the root was not rotated",
        }
    }
}

/// Shows a new seed's words once and has the user type some of them back. Only on a terminal,
/// so the words never land in a pipe or a log.
pub fn show_and_confirm(seed: &Seed, purpose: NewWords) -> Result<()> {
    check_terminal(purpose)?;
    watch_signals()?;
    pending().words_on_screen = true;
    let words = seed_to_words(seed);
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "Recovery words for {}. Write them down and keep them offline.\n\
         They are shown only now, and syncroh never stores them; adding an admin or replacing\n\
         lost admins needs them.\n",
        purpose.key()
    )?;
    for row in 0..WORD_COUNT / 4 {
        let line: Vec<String> = (0..4)
            .map(|column| {
                let index = row + column * (WORD_COUNT / 4);
                format!("{:>2}. {:<10}", index + 1, words[index])
            })
            .collect();
        writeln!(out, "  {}", line.join("  ").trim_end())?;
    }
    writeln!(out)?;
    drop(out);
    // The screen is cleared however the confirmation ends, so the words do not stay visible.
    let confirmed = confirm(&words, purpose);
    clear_screen()?;
    pending().words_on_screen = false;
    confirmed
}

fn confirm(words: &[&str; WORD_COUNT], purpose: NewWords) -> Result<()> {
    for position in confirm_positions()? {
        let mut attempts = 0;
        loop {
            print!("Type word {} (not shown): ", position + 1);
            io::stdout().flush()?;
            let typed = read_hidden_line()?;
            if typed.trim().eq_ignore_ascii_case(words[position]) {
                break;
            }
            attempts += 1;
            if attempts == 3 {
                bail!("the words did not match; {}", purpose.unchanged());
            }
            out!("That is not word {}; try again.", position + 1);
        }
    }
    Ok(())
}

/// Fails unless [`show_and_confirm`] can run, so a command can refuse before it changes
/// anything.
pub fn check_terminal(purpose: NewWords) -> Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!(
            "{} shows the recovery words only on a terminal; run it in one, or pass {}",
            purpose.command(),
            purpose.flag()
        );
    }
    #[cfg(not(unix))]
    bail!(
        "{} needs the recovery words typed back without showing them, which is not supported \
         on this platform yet; pass {}",
        purpose.command(),
        purpose.flag()
    );
    #[cfg(unix)]
    Ok(())
}

/// Distinct word positions in random order, from fresh random bytes.
fn confirm_positions() -> Result<Vec<usize>> {
    let random = Seed::generate()?;
    let mut positions = Vec::with_capacity(CONFIRM_COUNT);
    for byte in random.as_bytes() {
        let position = usize::from(*byte) % WORD_COUNT;
        if !positions.contains(&position) {
            positions.push(position);
        }
        if positions.len() == CONFIRM_COUNT {
            break;
        }
    }
    positions.sort_unstable();
    Ok(positions)
}

/// Clears the screen and its scrollback, so the words do not stay visible.
fn clear_screen() -> Result<()> {
    print!("\x1b[H\x1b[2J\x1b[3J");
    io::stdout().flush()?;
    Ok(())
}

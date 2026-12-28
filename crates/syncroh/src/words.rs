// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The 24 recovery words (decision 10): shown once by `init` and by `root rotate` for the new
//! root, typed back when the root key is needed. They are only ever on the terminal or in a `--words-file` the user controls; the
//! seed they encode is wiped after use and never stored. Typed words are never echoed.
//!
//! Also the hidden prompt for the 12 invite words of `device join --words`.

mod hidden;

use std::io::{self, IsTerminal, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use syncroh_node::keys;
use syncroh_node::syncroh_core::crypto::{Seed, WORD_COUNT, seed_to_words, words_to_seed};
use syncroh_node::syncroh_core::invite::INVITE_WORD_COUNT;
use zeroize::Zeroizing;

use hidden::read_hidden_line;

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
pub fn read_invite_words() -> Result<Zeroizing<String>> {
    if !io::stdin().is_terminal() {
        bail!("type the invite words in a terminal (they are not shown), or join with the link");
    }
    eprint!("Type the {INVITE_WORD_COUNT} invite words, separated by spaces (not shown): ");
    io::stderr().flush()?;
    read_hidden_line()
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
    let on_screen = hidden::WordsOnScreen::start()?;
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
    on_screen.clear()?;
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
    // Without escape codes the words could not be cleared from the window afterwards.
    crate::system::enable_escape_codes().with_context(|| {
        format!(
            "{} cannot clear the recovery words from this window; run it in another terminal, or \
             pass {}",
            purpose.command(),
            purpose.flag()
        )
    })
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

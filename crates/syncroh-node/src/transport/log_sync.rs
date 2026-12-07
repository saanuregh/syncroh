// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The membership log exchange: step 4 of setup, and the same messages for the life of a
//! session whenever a side's log gains entries.
//!
//! In setup each side sends its heads, reads the peer's, then sends a [`Message::LogRequest`]
//! listing every entry hash it holds if it lacks a peer head. It answers the peer's request on
//! a separate task, so both sides keep reading while both send, and reads its own answer.
//! Setup finishes only after its answer is written, so every index message follows the log
//! entries the peer asked for.
//!
//! A request names every entry the side holds plus, for a log that starts from a snapshot, the
//! head that snapshot replaced; the answer leaves out the named entries and their ancestors.
//! So a peer that holds a snapshot's head is never sent what the snapshot pruned, and a peer
//! behind a snapshot receives the snapshot and the entries after it.
//!
//! Received entries are decoded, verified through the log and stored one frame at a time, so
//! at most one frame of unverified entries is held. An exchange may bring at most
//! [`MAX_LOG_ENTRIES`] entries, each at most [`MAX_LOG_ENTRY_BYTES`] and together at most
//! [`MAX_LOG_EXCHANGE_BYTES`].

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use iroh::endpoint::RecvStream;
use syncroh_core::log::{
    Entry, Log, LogHash, MAX_EXEMPT_ENTRIES, MAX_LOG_ENTRIES, MAX_SIDE_ENTRIES,
};
use tokio::task::JoinHandle;

use super::session::{Link, close_with};
use super::{SessionError, Shared, blocking};
use crate::protocol::{Message, read_frame};

/// A log has at most one head per side entry, revocations included, plus this device's.
pub(crate) const MAX_HEADS: usize = MAX_SIDE_ENTRIES + MAX_EXEMPT_ENTRIES + 1;
pub const MAX_LOG_ENTRY_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_LOG_EXCHANGE_BYTES: usize = 64 * 1024 * 1024;
/// Encoded entry bytes per [`Message::LogEntries`] frame, well under the frame limit.
const ENTRIES_FRAME_BUDGET: usize = 4 * 1024 * 1024;

pub(super) async fn exchange(
    shared: &Arc<Shared>,
    link: &Arc<Link>,
    recv: &mut RecvStream,
) -> Result<(), SessionError> {
    let trust = shared.trust();
    let heads = trust.heads.clone();
    link.answer(Message::LogHeads { heads }).await?;
    let peer_heads = read_heads(recv).await?;
    shared.note_peer_heads(link.peer, &peer_heads);
    let lacking = peer_heads.iter().any(|head| !trust.hashes.contains(head));
    let have = lacking.then(|| trust.hashes.iter().copied().collect());
    link.answer(Message::LogRequest { have }).await?;
    let Some(Message::LogRequest { have: peer_have }) = read_frame(recv).await? else {
        return Err(SessionError::Unexpected("expected a log request"));
    };
    let answer = match peer_have {
        Some(have) => Some(start_answer(shared, link, have)?),
        None => None,
    };

    if lacking {
        let mut intake = Intake::default();
        loop {
            match read_frame(recv).await? {
                Some(Message::LogEntries { entries }) => intake.apply(shared, entries).await?,
                Some(Message::LogEnd) => break,
                _ => return Err(SessionError::Unexpected("expected log entries")),
            }
        }
    }
    if let Some(answer) = answer
        && let Err(error) = answer.await
    {
        std::panic::resume_unwind(error.into_panic());
    }
    Ok(())
}

/// The peer's [`Message::LogHeads`], within [`MAX_HEADS`].
pub(super) async fn read_heads(recv: &mut RecvStream) -> Result<Vec<LogHash>, SessionError> {
    let Some(Message::LogHeads { heads }) = read_frame(recv).await? else {
        return Err(SessionError::Unexpected("expected log heads"));
    };
    if heads.len() > MAX_HEADS {
        return Err(SessionError::Unexpected("too many log heads"));
    }
    Ok(heads)
}

/// Starts answering a log request on its own task: every entry not in `have`, parents first,
/// then [`Message::LogEnd`]. A second request while one is answered is a protocol violation.
pub(super) fn start_answer(
    shared: &Arc<Shared>,
    link: &Arc<Link>,
    have: Vec<LogHash>,
) -> Result<JoinHandle<()>, SessionError> {
    if have.len() > MAX_LOG_ENTRIES + 1 {
        return Err(SessionError::Unexpected(
            "log request lists too many entries",
        ));
    }
    if link.serving_log.swap(true, Ordering::AcqRel) {
        return Err(SessionError::Unexpected(
            "a second log request while one is answered",
        ));
    }
    let (shared, link) = (shared.clone(), link.clone());
    Ok(tokio::spawn(async move {
        let result = answer(&shared, &link, have).await;
        link.serving_log.store(false, Ordering::Release);
        if let Err(error) = result {
            close_with(&link.conn, &error);
        }
    }))
}

async fn answer(shared: &Arc<Shared>, link: &Link, have: Vec<LogHash>) -> Result<(), SessionError> {
    let worker = shared.clone();
    let frames = blocking(move || {
        let log = worker.log.blocking_lock();
        match log.as_ref() {
            Some(log) => missing_entries(log, have),
            None => Ok(Vec::new()),
        }
    })
    .await?;
    for entries in frames {
        link.answer(Message::LogEntries { entries }).await?;
    }
    link.answer(Message::LogEnd).await
}

/// Every entry the peer lacks ([`Log::missing_from`]), in arrival order (parents first),
/// grouped into frames.
fn missing_entries(log: &Log, have: Vec<LogHash>) -> Result<Vec<Vec<Vec<u8>>>, SessionError> {
    let have: BTreeSet<LogHash> = have.into_iter().collect();
    let mut frames = Vec::new();
    let mut frame: Vec<Vec<u8>> = Vec::new();
    let mut frame_bytes = 0;
    for entry in log.missing_from(&have) {
        let bytes = entry.to_bytes()?;
        if !frame.is_empty() && frame_bytes + bytes.len() > ENTRIES_FRAME_BUDGET {
            frames.push(std::mem::take(&mut frame));
            frame_bytes = 0;
        }
        frame_bytes += bytes.len();
        frame.push(bytes);
    }
    if !frame.is_empty() {
        frames.push(frame);
    }
    Ok(frames)
}

/// One incoming answer to a log request, applied frame by frame within the exchange limits.
#[derive(Default)]
pub(crate) struct Intake {
    entries: usize,
    bytes: usize,
    /// Whether the log placed any entry of this answer, stored now or before; it ignores
    /// late entries it cannot check.
    placed: bool,
}

impl Intake {
    /// Decodes, verifies and stores one frame of entries, then pushes new heads and closes
    /// sessions with devices the spec dropped.
    pub(crate) async fn apply(
        &mut self,
        shared: &Arc<Shared>,
        raw: Vec<Vec<u8>>,
    ) -> Result<(), SessionError> {
        let entries = self.admit(&raw)?;
        let worker = shared.clone();
        let (update, result) = blocking(move || worker.apply_entries(entries)).await;
        self.placed |= update.placed;
        shared.log_updated(update, true).await;
        result
    }

    /// Whether this answer brought entries the log placed.
    pub(crate) fn brought_entries(&self) -> bool {
        self.placed
    }

    /// Counts one frame against the exchange limits and decodes it; nothing is verified yet.
    pub(crate) fn admit(&mut self, raw: &[Vec<u8>]) -> Result<Vec<Entry>, SessionError> {
        self.entries += raw.len();
        self.bytes += raw.iter().map(Vec::len).sum::<usize>();
        if self.entries > MAX_LOG_ENTRIES || self.bytes > MAX_LOG_EXCHANGE_BYTES {
            return Err(SessionError::Unexpected(
                "more log entries than a log holds",
            ));
        }
        if raw.iter().any(|bytes| bytes.len() > MAX_LOG_ENTRY_BYTES) {
            return Err(SessionError::Unexpected("log entry over the size limit"));
        }
        Ok(raw
            .iter()
            .map(|bytes| Entry::from_bytes(bytes))
            .collect::<Result<Vec<_>, _>>()?)
    }
}

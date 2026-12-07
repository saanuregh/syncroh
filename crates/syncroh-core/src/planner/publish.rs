// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Signing and storing this device's own records: local changes and resolutions.

use std::time::Duration;

use super::{Command, Phase, Planner, StatusEvent};
use crate::index::{
    DeviceShort, FileRecord, IndexEntry, LocalState, MAX_BATCH_RECORDS, SignedBatch, VersionVector,
};
use crate::paths::NfcPath;

/// A local change and the on-disk spelling of its path.
pub(super) type Change = (FileRecord, Option<Vec<u8>>);

impl Planner {
    pub(super) fn keep_unsent(&mut self, record: FileRecord, out: &mut Vec<Command>) {
        let path = record.path.clone();
        if self.unsent.insert(path.clone(), record).is_none() {
            out.push(Command::Report(StatusEvent::LocalChangeNotAllowed { path }));
        }
    }

    /// Signs this device's own records, then stores them. Changes the policy refuses stay
    /// local and unsent; if signing fails nothing is stored, so the next scan tries again
    /// without leaving a gap in the sequence.
    pub(super) fn commit_local(&mut self, changes: Vec<Change>, out: &mut Vec<Command>) {
        let mut entries = Vec::new();
        for (record, disk_name) in changes {
            if self.allowed(&self.me, &record.path, record.deleted) {
                entries.push(IndexEntry {
                    record,
                    local: LocalState::Present,
                    disk_name,
                });
            } else {
                self.keep_unsent(record, out);
            }
        }
        if self.sign(&mut entries, out) {
            for entry in entries {
                self.commit(entry);
            }
        }
    }

    /// Publishes the merged records queued during this event (decision 64): each is signed by
    /// this device with the merged version plus its own bump, so it supersedes every version it
    /// merged, and keeps its content author in `modified_by`. Skipped when a later step already
    /// replaced the merged record, on a device that may not write the path (it keeps the
    /// merged record unsigned), and when the content's author may no longer write the path, so
    /// a resolution never brings back a removed device's content (decision 50). If signing
    /// fails the merged record stays, and a later merge publishes again.
    pub(super) fn publish_resolutions(&mut self, now: Duration, out: &mut Vec<Command>) {
        let queued = std::mem::take(&mut self.resolutions);
        if self.phase == Phase::Stopped {
            return;
        }
        let mut entries = Vec::new();
        for entry in queued {
            let record = &entry.record;
            let current = self.synced_record(&record.path);
            if current != Some(record)
                || !self.allowed(&self.me, &record.path, record.deleted)
                || !self.content_author_allowed(record)
            {
                continue;
            }
            let Some(version) = self.bumped(now, &record.version, &record.path, out) else {
                continue;
            };
            // `modified_by` stays the content's author; the signature names this device.
            let record = FileRecord {
                version,
                sequence: 0,
                ..entry.record
            };
            entries.push(IndexEntry { record, ..entry });
        }
        if self.sign(&mut entries, out) {
            for entry in entries {
                self.index.insert(entry.record.path.clone(), entry);
            }
        }
    }

    /// Gives `entries` the next sequence numbers, signs them in batches and queues the sends.
    /// On failure nothing is queued and the sequence does not move.
    fn sign(&mut self, entries: &mut [IndexEntry], out: &mut Vec<Command>) -> bool {
        let exhausted = |out: &mut Vec<Command>| {
            out.push(Command::Report(StatusEvent::SigningFailed {
                message: "sequence numbers exhausted".to_owned(),
            }));
            false
        };
        if entries.is_empty() {
            return true;
        }
        let count = u64::try_from(entries.len()).unwrap_or(u64::MAX);
        let Some(next_seq) = self.next_seq.checked_add(count) else {
            return exhausted(out);
        };
        for (offset, entry) in (0u64..).zip(entries.iter_mut()) {
            entry.record.sequence = self.next_seq + offset;
        }
        let records: Vec<FileRecord> = entries.iter().map(|entry| entry.record.clone()).collect();
        let mut batches = Vec::new();
        for chunk in records.chunks(MAX_BATCH_RECORDS) {
            let signed = SignedBatch::sign(
                &self.key,
                &self.config.cluster_id,
                self.config.folder.clone(),
                self.config.epoch,
                chunk[0].sequence,
                chunk.to_vec(),
            );
            match signed {
                Ok(batch) => batches.push(batch),
                Err(error) => {
                    out.push(Command::Report(StatusEvent::SigningFailed {
                        message: error.to_string(),
                    }));
                    return false;
                }
            }
        }
        self.next_seq = next_seq;
        for record in &records {
            self.remember_issued(record);
        }
        self.note_own(self.config.epoch, &records);
        self.note_sources(self.me, self.config.epoch, &records);
        out.extend(batches.into_iter().map(Command::SendBatch));
        true
    }

    pub(super) fn me_short(&self) -> DeviceShort {
        DeviceShort::of(&self.me)
    }

    /// Bumps `vector` with this device's counter, reporting an overflow for `path`.
    pub(super) fn bumped(
        &self,
        now: Duration,
        vector: &VersionVector,
        path: &NfcPath,
        out: &mut Vec<Command>,
    ) -> Option<VersionVector> {
        let mut vector = vector.clone();
        match vector.bump(self.me_short(), now.as_secs()) {
            Ok(()) => Some(vector),
            Err(_) => {
                out.push(Command::Report(StatusEvent::CounterOverflow {
                    path: path.clone(),
                }));
                None
            }
        }
    }

    pub(super) fn tombstone(
        &self,
        now: Duration,
        record: &FileRecord,
        out: &mut Vec<Command>,
    ) -> Option<FileRecord> {
        let version = self.bumped(now, &record.version, &record.path, out)?;
        let mtime_ns = i64::try_from(now.as_nanos()).unwrap_or(i64::MAX);
        Some(FileRecord {
            deleted: true,
            size: 0,
            mtime_ns,
            symlink_target: None,
            content: None,
            content_version: version.clone(),
            version,
            modified_by: self.me_short(),
            ..record.clone()
        })
    }
}

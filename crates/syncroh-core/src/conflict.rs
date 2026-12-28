// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Conflict detection, the winner rule and conflict copy names.

use std::cmp::Ordering;

use crate::crypto::sha384;
use crate::index::{FileRecord, Kind, VectorOrder, VersionVector};
use crate::paths::NfcPath;

pub const DEFAULT_MTIME_TOLERANCE_NS: i64 = 2_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Local,
    Remote,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolution {
    InSync,
    /// The local record already includes the remote change.
    KeepLocal,
    /// The remote record includes the local change.
    TakeRemote,
    /// Concurrent changes resolved without a copy, with the merged version vectors. Two records
    /// merge to the same result on both sides, but with three or more the result can depend on
    /// the order they arrive in, so the planner publishes a resolution (decision 64).
    Merged(FileRecord),
    /// Both sides changed content. `winner` keeps the path; the loser's content is kept under
    /// `copy_name`, which every device computes the same way.
    Conflict {
        winner: FileRecord,
        loser: Side,
        copy_name: NfcPath,
    },
}

impl Resolution {
    /// The record a device holds after merging `remote` this way, or `None` when it keeps its
    /// own.
    pub fn record(self, remote: FileRecord) -> Option<FileRecord> {
        match self {
            Resolution::InSync | Resolution::KeepLocal => None,
            Resolution::TakeRemote => Some(remote),
            Resolution::Merged(record) | Resolution::Conflict { winner: record, .. } => {
                Some(record)
            }
        }
    }
}

/// Resolves two records for the same path. The result does not depend on which side is local.
/// Merging several concurrent records can give different records in different orders; the
/// planner settles that by publishing the result (decision 64). Records with the same payload
/// ([`same_payload`]) merge in any order to the same record, so concurrent resolutions of one
/// conflict converge without another one.
///
/// A record has two parts with their own vectors: the content part (kind, deletion, bytes,
/// size, mtime, `modified_by`) under `content_version`, and the exec bit under `mode_version`.
/// For each part, the side whose vector includes the other's wins; when the vectors are
/// concurrent, content goes to the larger [`content_order`] and the exec bit to `true`.
pub fn resolve(local: &FileRecord, remote: &FileRecord, mtime_tolerance_ns: i64) -> Resolution {
    debug_assert_eq!(local.path, remote.path);
    match local.version.compare(&remote.version) {
        VectorOrder::Equal if same_ignoring_sequence(local, remote) => return Resolution::InSync,
        VectorOrder::Greater => return Resolution::KeepLocal,
        VectorOrder::Lesser => return Resolution::TakeRemote,
        // Equal vectors with different records only happen when a device ID was reused; merge
        // them like concurrent ones so both sides still converge.
        VectorOrder::Equal | VectorOrder::Concurrent => {}
    }
    let version = local.version.merge(&remote.version);
    if same_payload(local, remote) {
        // Only the vectors differ, as for two resolutions of one conflict, so the result is
        // the same in any order.
        return Resolution::Merged(FileRecord {
            content_version: local.content_version.merge(&remote.content_version),
            mode_version: local.mode_version.merge(&remote.mode_version),
            version,
            sequence: 0,
            ..local.clone()
        });
    }

    let (content_side, other) = match local.content_version.compare(&remote.content_version) {
        VectorOrder::Greater => (Side::Local, None),
        VectorOrder::Lesser => (Side::Remote, None),
        VectorOrder::Equal | VectorOrder::Concurrent => {
            if content_order(local, remote, mtime_tolerance_ns) == Ordering::Less {
                (Side::Remote, Some(local))
            } else {
                (Side::Local, Some(remote))
            }
        }
    };
    let content_winner = match content_side {
        Side::Local => local,
        Side::Remote => remote,
    };

    // A merged record was signed by nobody, so it carries no author sequence.
    let mut merged = content_winner.clone();
    merged.sequence = 0;
    merged.version = version;
    merged.content_version = local.content_version.merge(&remote.content_version);
    (merged.exec, merged.mode_version) = merge_mode(
        (local.exec, &local.mode_version),
        (remote.exec, &remote.mode_version),
    );

    // The order puts live records above deletes and directories above files, so a loser is
    // never a directory and a delete never needs a copy: an edit beats a delete.
    match other {
        Some(loser) if !loser.deleted && !content_winner.same_content(loser) => {
            Resolution::Conflict {
                winner: merged,
                loser: match content_side {
                    Side::Local => Side::Remote,
                    Side::Remote => Side::Local,
                },
                copy_name: conflict_copy_name(loser),
            }
        }
        _ => Resolution::Merged(merged),
    }
}

/// Merges two exec bits with their mode vectors: the newer bit, or `true` when neither includes
/// the other.
pub(crate) fn merge_mode(
    a: (bool, &VersionVector),
    b: (bool, &VersionVector),
) -> (bool, VersionVector) {
    let exec = match a.1.compare(b.1) {
        VectorOrder::Greater => a.0,
        VectorOrder::Lesser => b.0,
        VectorOrder::Equal | VectorOrder::Concurrent => a.0 || b.0,
    };
    (exec, a.1.merge(b.1))
}

/// Whether two records describe the same entry: the content part (with its author) and the exec
/// bit, ignoring versions and sequence.
pub fn same_payload(a: &FileRecord, b: &FileRecord) -> bool {
    a.path == b.path
        && a.modified_by == b.modified_by
        && a.kind == b.kind
        && a.deleted == b.deleted
        && a.size == b.size
        && a.mtime_ns == b.mtime_ns
        && a.exec == b.exec
        && a.symlink_target == b.symlink_target
        && a.content == b.content
}

fn same_ignoring_sequence(a: &FileRecord, b: &FileRecord) -> bool {
    FileRecord {
        sequence: b.sequence,
        ..a.clone()
    } == *b
}

/// A total order over the content part: live before deleted, directory before anything else,
/// then mtime in tolerance-sized buckets, device, exact mtime, size, content key and kind.
/// Buckets instead of "within tolerance" keep the order transitive, which three or more devices
/// need to converge.
fn content_order(a: &FileRecord, b: &FileRecord, tolerance_ns: i64) -> Ordering {
    let key = |record: &FileRecord| {
        (
            !record.deleted,
            record.kind == Kind::Dir,
            record.mtime_ns.div_euclid(tolerance_ns.max(1)),
            record.modified_by,
            record.mtime_ns,
            record.size,
            content_key(record),
            kind_rank(record.kind),
        )
    };
    key(a).cmp(&key(b))
}

fn kind_rank(kind: Kind) -> u8 {
    match kind {
        Kind::File => 0,
        Kind::Dir => 1,
        Kind::Symlink => 2,
    }
}

/// The content hash, a hash of the link target, or for a file without a known hash a hash of
/// its size, so a copy name never carries an all-zero suffix.
fn content_key(record: &FileRecord) -> [u8; 32] {
    let digest = match (&record.content, &record.symlink_target) {
        (Some(hash), _) => return *hash,
        (None, Some(target)) => sha384(&[b"symlink\0", target.as_bytes()]),
        (None, None) => sha384(&[b"size\0", &record.size.to_be_bytes()]),
    };
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest[..32]);
    key
}

/// Decision 58: `name.syncroh-conflict-YYYYMMDD-HHMMSS-<device>-<hash>.ext`, with the loser's
/// mtime in UTC, the first 4 bytes of its device fingerprint and of its content hash.
pub fn conflict_copy_name(loser: &FileRecord) -> NfcPath {
    let path = loser.path.as_str();
    let (dir, name) = match path.rfind('/') {
        Some(slash) => path.split_at(slash + 1),
        None => ("", path),
    };
    let (stem, extension) = match name.rfind('.') {
        Some(dot) if dot > 0 => name.split_at(dot),
        _ => (name, ""),
    };
    let device = &format!("{:016x}", loser.modified_by.0)[..8];
    let hash: String = content_key(loser)[..4]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let copy = format!(
        "{dir}{stem}.syncroh-conflict-{}-{device}-{hash}{extension}",
        utc_stamp(loser.mtime_ns)
    );
    NfcPath::parse(&copy).expect("an ASCII infix keeps a valid NFC path valid")
}

fn utc_stamp(mtime_ns: i64) -> String {
    let seconds = mtime_ns.div_euclid(1_000_000_000);
    let days = seconds.div_euclid(86_400);
    let second_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}{month:02}{day:02}-{:02}{:02}{:02}",
        second_of_day / 3600,
        second_of_day % 3600 / 60,
        second_of_day % 60
    )
}

/// Days since 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

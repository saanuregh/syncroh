// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The invariants, each returning every break it finds.

use crate::fs::Node;
use crate::limits::{behind_unfillable_gap, symlink_below_a_file, unpublishable_result};
use crate::planner_support::*;
use crate::sim::Sim;
use syncroh_core::conflict::{conflict_copy_name, resolve};
use syncroh_core::index::{IndexEntry, LocalState, VectorOrder};
use syncroh_core::paths::unrepresentable;

/// After draining: every node holds the same record for every path, nothing is left pending,
/// and each disk matches its index for live paths. A record waiting for content no node
/// serves can never land; it must be content a user destroyed. The node stopped asking for it
/// once every member answered that the content is gone, and the records behind it at that
/// path, or at a directory above it that waits for its children, wait for it (decision for
/// C5). So all of them stand for what the node would hold once merged: merged with its index
/// record, as devices that could never hold the content (such as one where its name clashes)
/// store it, in an order that does not depend on which arrived first ([`merge_in_any_order`]).
/// The same holds for records a node holds unmerged at a name it cannot create (decision 68,
/// [`cannot_create`]): they merge into its record and do not count as pending. Paths where an author that lost write access published are left out
/// ([`Sim::revoked_at`]).
///
/// Three known limits are left out too, each defined in [`crate::limits`]: a device that cannot
/// publish its merged result (plan decisions 67 and 68, [`unpublishable_result`]), vectors
/// behind a batch gap no live store can fill (plan decision 69, [`behind_unfillable_gap`]), and
/// a symlink waiting below a file ([`symlink_below_a_file`]).
///
/// A send-only node (M2 decision 19) keeps its own record at every path where it holds
/// incoming records out of sync, so its record there is left out, and the other nodes must
/// still agree. The run ends with an override on each send-only node ([`crate::ops::run`]),
/// after which only records published after the override can be held there. Elsewhere its
/// record may differ in mtime alone: it adopts records with its own content but keeps its
/// disk's mtime. A node that is not send-only must hold nothing out of sync. Records that
/// differ only in their sequence are the same record ([`same_but_sequence`]).
pub fn converged(sim: &Sim) -> Vec<String> {
    let mut broken = Vec::new();
    let states: Vec<PlannerState> = sim.nodes.iter().map(|node| node.planner.state()).collect();
    let send_only =
        |node: &crate::sim::Node| sim.spec_settings.send_only.contains(&node.planner_me());
    let held_back: Vec<BTreeSet<&NfcPath>> = sim
        .nodes
        .iter()
        .zip(&states)
        .map(|(node, state)| {
            let held: BTreeSet<&NfcPath> = state
                .out_of_sync
                .iter()
                .map(|record| &record.path)
                .collect();
            if !held.is_empty() && !send_only(node) {
                broken.push(format!(
                    "{}: out of sync but not send-only: {held:?}",
                    node.name
                ));
            }
            held
        })
        .collect();
    let unavailable = |record: &FileRecord| {
        !record.deleted
            && record.kind == Kind::File
            && record
                .content
                .is_some_and(|content| !sim.nodes.iter().any(|node| node.serves(&content)))
    };
    let user_destroyed = |record: &FileRecord| {
        record.content.is_some_and(|content| {
            sim.nodes
                .iter()
                .any(|node| node.fs.user_lost.contains(&content))
        })
    };
    let mut paths = BTreeSet::new();
    for state in &states {
        paths.extend(state.entries.iter().map(|entry| entry.record.path.clone()));
        paths.extend(
            state
                .pending
                .iter()
                .filter(|record| unavailable(record))
                .map(|record| record.path.clone()),
        );
    }
    for path in paths.iter().filter(|path| !sim.revoked_at(path)) {
        let records: Vec<Option<FileRecord>> = states
            .iter()
            .map(|state| {
                let entry = state
                    .entries
                    .iter()
                    .find(|entry| &entry.record.path == path);
                let indexed = entry.map(|entry| &entry.record);
                let blocked = state
                    .pending
                    .iter()
                    .any(|record| within(&record.path, path) && unavailable(record));
                if !blocked && !entry.is_some_and(cannot_create) {
                    return indexed.cloned();
                }
                let stuck = state.pending.iter().filter(|record| &record.path == path);
                merge_in_any_order(indexed.into_iter().chain(stuck).collect())
            })
            .collect();
        // Send-only nodes last, so the first record compared is one a node applied.
        let mut compared: Vec<(bool, &Option<FileRecord>)> = records
            .iter()
            .zip(&held_back)
            .zip(&sim.nodes)
            .filter(|((_, held), _)| !held.contains(path))
            .map(|((record, _), node)| (send_only(node), record))
            .collect();
        // A node that pruned a tombstone (M2 decision 5), or never got one compaction left
        // out, agrees with the nodes that still hold it.
        let held: Vec<&FileRecord> = compared.iter().filter_map(|(_, r)| r.as_ref()).collect();
        if held.first().is_some_and(|first| {
            held.iter()
                .all(|record| record.deleted && same_but_sequence(record, first))
        }) {
            compared.retain(|(_, record)| record.is_some());
        }
        compared.sort_by_key(|(send_only, _)| *send_only);
        let differs = compared.iter().any(|(send_only, record)| {
            let agreed = compared[0].1;
            match (send_only, record, agreed) {
                (true, Some(record), Some(agreed)) => !same_but_mtime(record, agreed),
                (_, Some(record), Some(agreed)) => !same_but_sequence(record, agreed),
                _ => *record != agreed,
            }
        });
        let held_here: Vec<bool> = held_back.iter().map(|held| held.contains(path)).collect();
        if differs
            && !unpublishable_result(sim, &states, path, &records, &held_here)
            && !behind_unfillable_gap(sim, &records)
        {
            let summary: Vec<String> = sim
                .nodes
                .iter()
                .zip(&records)
                .map(|(node, record)| format!("{}: {}", node.name, describe(record.as_ref())))
                .collect();
            broken.push(format!("{path} differs: {}", summary.join("; ")));
        }
    }
    for (index, (node, state)) in sim.nodes.iter().zip(&states).enumerate() {
        let lost: Vec<&NfcPath> = state
            .pending
            .iter()
            .filter(|record| unavailable(record) && user_destroyed(record))
            .map(|record| &record.path)
            .collect();
        let held: BTreeSet<&NfcPath> = state
            .entries
            .iter()
            .filter(|entry| cannot_create(entry))
            .map(|entry| &entry.record.path)
            .collect();
        let pending: Vec<&FileRecord> = state
            .pending
            .iter()
            .filter(|record| !lost.iter().any(|path| within(path, &record.path)))
            .filter(|record| !held.contains(&record.path))
            .filter(|record| !sim.revoked_at(&record.path))
            .filter(|record| !symlink_below_a_file(sim, index, record))
            .collect();
        if !pending.is_empty() {
            let pending: Vec<String> = pending.iter().map(|r| describe(Some(r))).collect();
            broken.push(format!("{}: records still pending: {pending:?}", node.name));
        }
        if let Some(reason) = node.paused {
            broken.push(format!("{}: folder still paused: {reason:?}", node.name));
        }
        broken.extend(disk_matches_index(sim, node.name, &node.fs, state));
        if !send_only(node) {
            let takeable =
                |record: &FileRecord| !sim.revoked_at(&record.path) && !unavailable(record);
            broken.extend(skipped_for_nothing(node.name, &node.fs, state, takeable));
        }
    }
    broken
}

/// A name skipped for a clash must still clash with one on disk or another skipped one.
fn skipped_for_nothing(
    name: &str,
    fs: &crate::fs::FakeFs,
    state: &PlannerState,
    takeable: impl Fn(&FileRecord) -> bool,
) -> Vec<String> {
    let skipped: Vec<&FileRecord> = state
        .entries
        .iter()
        .filter(|entry| entry.local == LocalState::Invalid(InvalidReason::CaseClash))
        .map(|entry| &entry.record)
        .filter(|record| !record.deleted)
        .collect();
    let mut names: Vec<NfcPath> = fs.entries().into_iter().map(|(path, _)| path).collect();
    names.extend(skipped.iter().map(|record| record.path.clone()));
    let clashes = unrepresentable(&names, fs.target());
    skipped
        .into_iter()
        .filter(|record| takeable(record) && !clashes.contains_key(&record.path))
        .map(|record| format!("{name}: {} is skipped for nothing", describe(Some(record))))
        .collect()
}

fn same_but_mtime(a: &FileRecord, b: &FileRecord) -> bool {
    same_but_sequence(
        &FileRecord {
            mtime_ns: b.mtime_ns,
            ..a.clone()
        },
        b,
    )
}

/// A base re-signs its author's records under new sequences (M2 decision 2): a device that
/// got a record from the base holds the same record as one that got it before, but for the
/// sequence.
pub(crate) fn same_but_sequence(a: &FileRecord, b: &FileRecord) -> bool {
    FileRecord {
        sequence: b.sequence,
        ..a.clone()
    } == *b
}

/// The record a node holds once `records` merged, whatever order they arrived in: records
/// another one supersedes drop out, and the rest merge in a fixed order.
fn merge_in_any_order(records: Vec<&FileRecord>) -> Option<FileRecord> {
    let mut latest: Vec<&FileRecord> = records
        .iter()
        .filter(|record| {
            !records
                .iter()
                .any(|other| record.version.compare(&other.version) == VectorOrder::Lesser)
        })
        .copied()
        .collect();
    latest.sort_by_cached_key(|record| format!("{record:?}"));
    latest.dedup();
    let mut latest = latest.into_iter();
    let first = latest.next()?.clone();
    Some(latest.fold(first, |current, next| {
        resolve(&current, next, DEFAULT_MTIME_TOLERANCE_NS)
            .record(next.clone())
            .unwrap_or(current)
    }))
}

/// A name this device cannot create: the records it holds unmerged there wait for a record
/// that supersedes them (decision 68), so they stand for what it would hold once merged.
fn cannot_create(entry: &IndexEntry) -> bool {
    matches!(entry.local, LocalState::Invalid(_))
}

/// `path` is `dir` or inside it.
fn within(path: &NfcPath, dir: &NfcPath) -> bool {
    path.as_str()
        .strip_prefix(dir.as_str())
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Paths where an author that lost write access published are left out, as above: the
/// device that merged under the revoking spec may hold a record of another kind than its disk.
fn disk_matches_index(
    sim: &Sim,
    name: &str,
    fs: &crate::fs::FakeFs,
    state: &PlannerState,
) -> Vec<String> {
    let mut broken = Vec::new();
    let unsent: BTreeSet<&NfcPath> = state.unsent.iter().map(|record| &record.path).collect();
    let unmerged: BTreeSet<&NfcPath> = state.pending.iter().map(|record| &record.path).collect();
    for entry in &state.entries {
        let record = &entry.record;
        let path = &record.path;
        // The reason goes with the symlink; what replaced it must have applied.
        let refused = entry.local == LocalState::Invalid(InvalidReason::NoSymlinks);
        if refused && record.kind != Kind::Symlink && !unmerged.contains(path) {
            broken.push(format!(
                "{name}: {path} is not a symlink but was refused as one: {}",
                describe(Some(record))
            ));
        }
        if record.deleted
            || entry.local != LocalState::Present
            || unsent.contains(path)
            || sim.revoked_at(path)
        {
            continue;
        }
        let ok = match (fs.file(path.as_str()), record.kind) {
            (
                Some(Node::File {
                    content,
                    exec,
                    mtime_ns,
                    ..
                }),
                Kind::File,
            ) => {
                Some(*content) == record.content
                    && (fs.mode.no_exec_bit || *exec == record.exec)
                    && mtime_ns.abs_diff(record.mtime_ns) <= (2 * SECOND).unsigned_abs()
            }
            (Some(Node::Dir { .. }), Kind::Dir) => true,
            (Some(Node::Symlink(target)), Kind::Symlink) => {
                Some(target) == record.symlink_target.as_ref()
            }
            _ => false,
        };
        if !ok {
            broken.push(format!(
                "{name}: disk at {path} is {:?}, index says {}",
                fs.file(path.as_str()),
                describe(Some(record))
            ));
        }
    }
    for (path, node) in fs.entries() {
        let live = state.entries.iter().any(|entry| {
            entry.record.path == path && !entry.record.deleted && entry.local == LocalState::Present
        });
        if !live && !unsent.contains(&path) && !sim.revoked_at(&path) {
            broken.push(format!(
                "{name}: {path} on disk ({node:?}) has no live record"
            ));
        }
    }
    broken
}

/// Every live file version a device published is still in some folder, unless a later
/// published content change for its path, or for its conflict copy's path, includes its
/// content change, or that of another record with the same bytes at that path (it was seen
/// and replaced or deleted). A content
/// change is a user's edit or delete, whose content vector is its whole vector; a resolution
/// (decision 64) merges concurrent records and so includes the loser's vector without
/// replacing it, since the loser must survive as a conflict copy. The content vector of the
/// published record, not its full one, since a metadata-only change loses to a concurrent
/// delete by design (decision 53).
///
/// Content a user destroyed is exempt when no trash holds it under the record's path or its
/// conflict copy name. The fake folder loses content only to a user or to a trash, so content
/// that is in no folder and in no such trash went to a user, or to a trash under another path
/// whose own record is checked on its own. Content in a trash counts as lost unless a later
/// record supersedes it. A version its user renamed counts as replaced once its bytes are
/// replaced at the new name. Paths where an author that lost write access during the run
/// published are left out ([`Sim::revoked_at`]).
///
/// Weak spot: once a user edits a path after a conflict, the edit includes the loser's
/// vector, so a loser that was dropped instead of copied counts as replaced.
///
/// Send-only nodes need one exception. Their edits are concurrent with every version they did
/// not apply, so peers keep both. An override is a content change (its content vector is its
/// whole vector) over every version the node held back, so what it replaces at a path counts
/// as replaced, as for any user's edit or delete. It also deletes the paths the node does not
/// have, conflict copies included (decision 20), so content whose conflict copy an override
/// replaced counts as replaced too ([`overridden`]). Only the override's own records count,
/// at the record's path or its copy's.
pub fn no_content_lost(sim: &Sim) -> Vec<String> {
    let mut broken = Vec::new();
    for (published_at, record) in sim.published.iter().enumerate() {
        if record.deleted || record.kind != Kind::File {
            continue;
        }
        let Some(content) = record.content else {
            continue;
        };
        let in_a_folder = sim.nodes.iter().any(|node| node.fs.holds(&content));
        let copy_name = conflict_copy_name(record);
        let in_trash = sim.nodes.iter().any(|node| {
            node.fs.trash.iter().any(|(name, old)| {
                let named = node.fs.same_name(name, record.path.as_str())
                    || node.fs.same_name(name, copy_name.as_str());
                named && matches!(old, Node::File { content: c, .. } if *c == content)
            })
        });
        let user_destroyed = !in_trash
            && sim
                .nodes
                .iter()
                .any(|node| node.fs.user_lost.contains(&content));
        if user_destroyed {
            continue;
        }
        if sim.revoked_at(&record.path) {
            continue;
        }
        // The same bytes at the same path are one version (decision 13), however many
        // devices published them. Its conflict copy is the content too, so a user's later
        // change at the copy's path replaces it as well.
        let superseded_at = |path: &NfcPath| {
            let same_bytes: Vec<&FileRecord> = sim
                .published
                .iter()
                .filter(|other| &other.path == path && other.content == record.content)
                .collect();
            sim.published.iter().any(|later| {
                &later.path == path
                    && later.content_version == later.version
                    && same_bytes.iter().any(|same| {
                        same.content_version.compare(&later.version) == VectorOrder::Lesser
                    })
            })
        };
        let superseded = superseded_at(&record.path) || superseded_at(&copy_name);
        // A version its user renamed moved with its bytes: what replaced them at the new name
        // replaced it too. Only a version published before the move can have moved.
        let replaced_after_move = sim.nodes.iter().any(|node| {
            node.fs.user_moved.iter().any(|moved| {
                let at_new_name = FileRecord {
                    path: moved.to.clone(),
                    ..record.clone()
                };
                moved.content == content
                    && published_at < moved.published_before
                    && node.fs.same_name(moved.from.as_str(), record.path.as_str())
                    && (superseded_at(&moved.to) || overridden(sim, &at_new_name))
            })
        });
        if !in_a_folder && !superseded && !replaced_after_move && !overridden(sim, record) {
            broken.push(format!(
                "content {:02x} of {} ({:?}) is in no folder and nothing replaced it",
                content[0], record.path, record.version
            ));
        }
    }
    broken
}

/// Whether an override replaced a published record with `record`'s bytes at its path or at a
/// conflict copy's name. The same bytes at one path are one version (decision 13), so the copy
/// may carry the name of an earlier record there with these bytes.
fn overridden(sim: &Sim, record: &FileRecord) -> bool {
    let copy_names: Vec<NfcPath> = sim
        .published
        .iter()
        .filter(|same| same.path == record.path && same.content == record.content)
        .map(conflict_copy_name)
        .collect();
    sim.overrides.iter().any(|over| {
        (over.path == record.path || copy_names.contains(&over.path))
            && over.content_version == over.version
            && sim.published.iter().any(|same| {
                same.path == over.path
                    && same.content == record.content
                    && same.content_version.compare(&over.version) == VectorOrder::Lesser
            })
    })
}

/// Steps storage should never be given, such as a replace before its blocks arrived.
pub fn storage_misuse(sim: &Sim) -> Vec<String> {
    sim.nodes
        .iter()
        .flat_map(|node| {
            node.fs
                .anomalies
                .iter()
                .map(move |anomaly| format!("{}: {anomaly}", node.name))
        })
        .collect()
}

/// M2 decision 6: once every counted node committed a tombstone, no node later holds a live
/// record that the tombstone dominates; a newer edit is not dominated. Left out: a node absent
/// past the limit that missed the tombstone before it settled (the known limit of decision 4),
/// tombstones whose author lost write access ([`Sim::lost_write`]), and tombstones every node
/// that committed them lost with its index (decision 62): no device holds them any more, so
/// the pull after a reset cannot bring them back. A node that drops a path and later takes an
/// older record there is caught as it happens (`history::note_forgotten`, in
/// `sim.violations`).
pub fn deleted_stays_deleted(sim: &Sim) -> Vec<String> {
    let mut broken = Vec::new();
    let held = |t: &&crate::history::Tombstone| t.settled && !t.committed.is_empty();
    for tombstone in sim.history.tombstones.iter().filter(held) {
        let gone = &tombstone.record;
        if sim.lost_write(gone) {
            continue;
        }
        for (index, node) in sim.nodes.iter().enumerate() {
            if tombstone.missed.contains(&index) {
                continue;
            }
            let Some(entry) = node.planner.entry(&gone.path) else {
                continue;
            };
            if !entry.record.deleted
                && entry.record.version.compare(&gone.version) == VectorOrder::Lesser
            {
                broken.push(format!(
                    "{}: {} is live at {} after the delete {} every node committed",
                    node.name,
                    gone.path,
                    describe(Some(&entry.record)),
                    describe(Some(gone)),
                ));
            }
        }
    }
    broken.extend(
        sim.violations
            .iter()
            .filter(|violation| violation.contains("came back"))
            .cloned(),
    );
    broken
}

pub fn describe(record: Option<&FileRecord>) -> String {
    match record {
        None => "no record".to_owned(),
        Some(record) if record.deleted => format!("deleted {:?}", record.version),
        Some(record) => format!(
            "{:?} {} exec={} mtime={} {:?}",
            record.kind,
            record
                .content
                .map_or("-".to_owned(), |c| format!("{:02x}", c[0])),
            record.exec,
            record.mtime_ns / SECOND,
            record.version
        ),
    }
}

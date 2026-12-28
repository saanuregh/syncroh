// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Known limits [`crate::check::converged`] leaves out, each as narrow as its cause.

use crate::check::same_but_sequence;
use crate::fs::Node;
use crate::planner_support::*;
use crate::sim::Sim;
use syncroh_core::index::LocalState;
use syncroh_core::paths::InvalidReason;

/// Plan decisions 67 and 68: a device that cannot publish its merged result keeps a result
/// only it knows. That is a receive-only device (in the final spec), or a device holding a
/// live file under a name that clashes in case with another here. Its record is left out only
/// when it has the very version every other node agrees on, and those nodes hold one record.
/// Send-only nodes that hold the path back (`held_back`) are not compared.
pub(crate) fn unpublishable_result(
    sim: &Sim,
    states: &[PlannerState],
    path: &NfcPath,
    records: &[Option<FileRecord>],
    held_back: &[bool],
) -> bool {
    let receive_only = &sim.specs.last().expect("a spec").folders[FOLDER].receive_only;
    let cannot_publish = |node: usize| {
        receive_only.contains(&sim.nodes[node].planner_me())
            || states[node].entries.iter().any(|entry| {
                &entry.record.path == path
                    && entry.local == LocalState::Invalid(InvalidReason::CaseClash)
                    && !entry.record.deleted
            })
    };
    let mut skipped = Vec::new();
    let mut rest = Vec::new();
    for (node, record) in records.iter().enumerate() {
        if held_back[node] {
            continue;
        }
        if cannot_publish(node) {
            skipped.push(record);
        } else {
            rest.push(record);
        }
    }
    let Some(agreed) = rest.first() else {
        return false;
    };
    let same_record = |a: &Option<FileRecord>, b: &Option<FileRecord>| match (a, b) {
        (Some(a), Some(b)) => same_but_sequence(a, b),
        _ => a == b,
    };
    !skipped.is_empty()
        && rest.iter().all(|record| same_record(record, agreed))
        && skipped.iter().all(|record| {
            record.as_ref().map(|r| &r.version) == agreed.as_ref().map(|r| &r.version)
        })
}

/// Plan decision 69: a batch no live store holds leaves a gap its author's later batches can
/// never pass on the nodes behind it. Records that differ only in their vectors are left out
/// when every vector entry a node lacks belongs to an author whose batches it cannot get past
/// such a gap. Content, kind and every other field must still agree.
pub(crate) fn behind_unfillable_gap(sim: &Sim, records: &[Option<FileRecord>]) -> bool {
    let Some(Some(first)) = records.first() else {
        return false;
    };
    let same_payload = records.iter().all(|record| {
        record.as_ref().is_some_and(|record| {
            record.path == first.path
                && record.kind == first.kind
                && record.deleted == first.deleted
                && record.size == first.size
                && record.mtime_ns == first.mtime_ns
                && record.exec == first.exec
                && record.symlink_target == first.symlink_target
                && record.content == first.content
        })
    });
    if !same_payload {
        return false;
    }
    let newest = records
        .iter()
        .flatten()
        .fold(VersionVector::new(), |all, record| {
            all.merge(&record.version)
        });
    records.iter().flatten().enumerate().all(|(node, record)| {
        let stuck = gapped_authors(sim, node);
        newest
            .iter()
            .filter(|&(device, counter)| record.version.get(device) < counter)
            .all(|(device, _)| stuck.contains(&device))
    })
}

/// After an index reset a device pulls a symlink again on every full scan, and while that step
/// runs it settles no tree conflict above it: with a file where the symlink's directory was,
/// the step always fails. Another device settles the conflict unless it cannot hold the symlink
/// or publish. A file needs its content from a device that holds it, which then settles it.
pub(crate) fn symlink_below_a_file(sim: &Sim, node: usize, record: &FileRecord) -> bool {
    let spec = &sim.specs.last().expect("a spec").folders[FOLDER];
    let could_settle = |other: usize| {
        let me = sim.nodes[other].planner_me();
        other != node
            && !sim.nodes[other].fs.mode.no_symlinks
            && !spec.receive_only.contains(&me)
            && !spec.send_only.contains(&me)
    };
    let below_a_file = record.path.as_str().match_indices('/').any(|(end, _)| {
        let above = sim.nodes[node].fs.file(&record.path.as_str()[..end]);
        above.is_some_and(|above| !matches!(above, Node::Dir { .. }))
    });
    record.kind == Kind::Symlink
        && !record.deleted
        && below_a_file
        && !(0..sim.nodes.len()).any(could_settle)
}

/// The authors whose batches `node` cannot get past a gap: the batch at its progress in an
/// author's epoch is in no node's store, while a later batch of that epoch is in one.
fn gapped_authors(sim: &Sim, node: usize) -> BTreeSet<DeviceShort> {
    let seen = sim.nodes[node].planner.batch_request().seen;
    let stores = || sim.nodes.iter().flat_map(|node| &node.store);
    let mut epochs: BTreeSet<(Fingerprint, u64)> = BTreeSet::new();
    for batch in stores() {
        epochs.insert((batch.author, batch.epoch));
    }
    epochs
        .into_iter()
        .filter(|&(author, epoch)| {
            let next = seen
                .get(&author)
                .and_then(|epochs| epochs.iter().find(|seen| seen.epoch == epoch))
                .map_or(1, |seen| seen.next_seq);
            let in_epoch =
                || stores().filter(move |batch| batch.author == author && batch.epoch == epoch);
            let held = in_epoch().any(|batch| {
                batch.first_seq <= next && next < batch.first_seq + batch.records.len() as u64
            });
            let later = in_epoch().any(|batch| batch.first_seq > next);
            !held && later
        })
        .map(|(author, _)| DeviceShort::of(&author))
        .collect()
}

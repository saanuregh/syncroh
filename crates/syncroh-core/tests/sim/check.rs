// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The invariants, each returning every break it finds.

use crate::fs::Node;
use crate::planner_support::*;
use crate::sim::Sim;
use syncroh_core::index::{LocalState, VectorOrder};

/// After draining: every node holds the same record for every path, nothing is left pending,
/// and each disk matches its index for live paths. A record waiting for content no folder
/// holds can never land; it must be content a user destroyed, and it stands in for the index
/// record of a node that has none, so every node still agrees on the path.
pub fn converged(sim: &Sim) -> Vec<String> {
    let mut broken = Vec::new();
    let states: Vec<PlannerState> = sim.nodes.iter().map(|node| node.planner.state()).collect();
    let unavailable = |record: &FileRecord| {
        !record.deleted
            && record.kind == Kind::File
            && record
                .content
                .is_some_and(|content| !sim.nodes.iter().any(|node| node.fs.holds(&content)))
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
    for path in &paths {
        let records: Vec<Option<&FileRecord>> = states
            .iter()
            .map(|state| {
                let indexed = state
                    .entries
                    .iter()
                    .find(|entry| &entry.record.path == path)
                    .map(|entry| &entry.record);
                indexed.or_else(|| {
                    state
                        .pending
                        .iter()
                        .find(|record| &record.path == path && unavailable(record))
                })
            })
            .collect();
        if records.iter().any(|record| *record != records[0]) {
            let summary: Vec<String> = sim
                .nodes
                .iter()
                .zip(&records)
                .map(|(node, record)| format!("{}: {}", node.name, describe(*record)))
                .collect();
            broken.push(format!("{path} differs: {}", summary.join("; ")));
        }
    }
    for (node, state) in sim.nodes.iter().zip(&states) {
        let pending: Vec<&FileRecord> = state
            .pending
            .iter()
            .filter(|record| !(unavailable(record) && user_destroyed(record)))
            .collect();
        if !pending.is_empty() {
            let pending: Vec<String> = pending.iter().map(|r| describe(Some(r))).collect();
            broken.push(format!("{}: records still pending: {pending:?}", node.name));
        }
        if let Some(reason) = node.paused {
            broken.push(format!("{}: folder still paused: {reason:?}", node.name));
        }
        broken.extend(disk_matches_index(node.name, &node.fs, state));
    }
    broken
}

fn disk_matches_index(name: &str, fs: &crate::fs::FakeFs, state: &PlannerState) -> Vec<String> {
    let mut broken = Vec::new();
    let unsent: BTreeSet<&NfcPath> = state.unsent.iter().map(|record| &record.path).collect();
    for entry in &state.entries {
        let record = &entry.record;
        let path = &record.path;
        if record.deleted || entry.local != LocalState::Present || unsent.contains(path) {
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
                    && *exec == record.exec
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
        if !live && !unsent.contains(&path) {
            broken.push(format!(
                "{name}: {path} on disk ({node:?}) has no live record"
            ));
        }
    }
    broken
}

/// Every live file version a device published is still in some folder, unless a later
/// published record for its path includes its content change (it was seen and replaced or
/// deleted). The content vector, not the full one, since a metadata-only change loses to a
/// concurrent delete by design (decision 53).
///
/// Content a user destroyed is exempt only when every folder that ever held it lost it to
/// its own user, and no trash holds it: then no device could have kept it. Content in a trash
/// counts as lost unless a later record supersedes it.
///
/// Weak spot: once a later edit includes a conflict's merged vector, a loser that was
/// dropped instead of copied counts as replaced.
pub fn no_content_lost(sim: &Sim) -> Vec<String> {
    let mut broken = Vec::new();
    for record in &sim.published {
        if record.deleted || record.kind != Kind::File {
            continue;
        }
        let Some(content) = record.content else {
            continue;
        };
        let in_a_folder = sim.nodes.iter().any(|node| node.fs.holds(&content));
        let mut holders = sim
            .nodes
            .iter()
            .filter(|node| node.fs.ever_held.contains(&content))
            .peekable();
        let in_trash = sim.nodes.iter().any(|node| {
            node.fs
                .trash
                .iter()
                .any(|(_, old)| matches!(old, Node::File { content: c, .. } if *c == content))
        });
        let user_destroyed = holders.peek().is_some()
            && holders.all(|node| node.fs.user_lost.contains(&content))
            && !in_trash;
        if user_destroyed {
            continue;
        }
        let superseded = sim.published.iter().any(|later| {
            later.path == record.path
                && record.content_version.compare(&later.version) == VectorOrder::Lesser
        });
        if !in_a_folder && !superseded {
            broken.push(format!(
                "content {:02x} of {} ({:?}) is in no folder and nothing replaced it",
                content[0], record.path, record.version
            ));
        }
    }
    broken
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

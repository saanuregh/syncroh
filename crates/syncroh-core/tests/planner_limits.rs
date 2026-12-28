// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Devices whose filesystem has no exec bits or no symlinks. What two such devices do together
//! is tested on folders in `syncroh-node`'s `storage_limits.rs`; these are the merges and
//! restarts that are hard to reach there.

mod planner_support;

use planner_support::*;
use syncroh_core::index::LocalState;

fn limited(world: &World) -> PlannerConfig {
    PlannerConfig {
        target: Target {
            no_exec_bit: true,
            no_symlinks: true,
            ..Target::default()
        },
        ..world.config()
    }
}

/// `base` with its exec bit changed by `author`.
fn chmod(author: &SigningKey, base: &FileRecord, exec: bool, seconds: u64) -> FileRecord {
    let mut version = base.version.clone();
    let device = DeviceShort::of(&author.public().fingerprint());
    version.bump(device, T0 + seconds).unwrap();
    FileRecord {
        exec,
        mode_version: version.clone(),
        version,
        ..base.clone()
    }
}

fn symlink(author: &SigningKey, name: &str) -> FileRecord {
    FileRecord {
        kind: Kind::Symlink,
        size: 0,
        mtime_ns: 0,
        symlink_target: Some("target".to_owned()),
        content: None,
        ..record(author, name, Some(0), 0)
    }
}

fn sent(commands: &[Command]) -> Vec<FileRecord> {
    let batches = commands.iter().filter_map(|command| match command {
        Command::SendBatch(batch) => Some(batch.records.clone()),
        _ => None,
    });
    batches.flatten().collect()
}

fn local_state(planner: &Planner, name: &str) -> LocalState {
    planner.entry(&path(name)).unwrap().local
}

const NO_SYMLINKS: LocalState = LocalState::Invalid(InvalidReason::NoSymlinks);

/// Programs save by deleting and creating, and a scan in between publishes the delete.
#[test]
fn a_file_written_again_after_its_delete_keeps_its_exec_bit() {
    let world = World::new();
    let mut planner = world.build(limited(&world), world.local.clone());
    planner.handle(at(0), full_scan(vec![file("x.sh", 1, 10)]));
    let executable = chmod(&world.peer, &planner_record(&planner, "x.sh"), true, 1);
    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, vec![executable]));
    assert_eq!(commands, [], "an exec bit alone needs no step");

    let deleted = handle_and_judge(&mut planner, at(2), full_scan(Vec::new()));
    assert_eq!(sent_paths(&deleted), [("x.sh".to_owned(), true)]);
    let again = planner.handle(at(60), full_scan(vec![file("x.sh", 2, 60)]));
    let [record] = &sent(&again)[..] else {
        panic!("{again:?}");
    };
    assert!(record.exec);
    assert_eq!(record.content, Some(hash(2)));
}

/// Overriding a peer's chmod on a send-only device cannot decide a bit it never had.
#[test]
fn an_override_keeps_exec_bits_the_device_cannot_store() {
    let world = World::new();
    let mut spec = world.spec(Vec::new());
    let me = world.local.public().fingerprint();
    spec.folders.get_mut(FOLDER).unwrap().send_only.insert(me);
    let mut planner = Planner::new(limited(&world), world.local.clone(), &spec);
    planner.handle(at(0), full_scan(vec![file("x.sh", 1, 10)]));
    let base = planner_record(&planner, "x.sh");
    let mut theirs = chmod(&world.peer, &base, true, 1);
    theirs.content = Some(hash(9));
    theirs.content_version = theirs.version.clone();
    planner.handle(at(1), batch(&world, &world.peer, 1, vec![theirs]));

    let commands = planner.handle(at(2), Event::Override);
    let [record] = &sent(&commands)[..] else {
        panic!("{commands:?}");
    };
    assert_eq!(record.content, Some(hash(1)), "its own content wins");
    assert!(record.exec);
}

/// A send-only device's override deletes what its user does not have, which a symlink it could
/// never hold is not.
#[test]
fn an_override_does_not_delete_symlinks_the_device_cannot_hold() {
    let world = World::new();
    let mut spec = world.spec(Vec::new());
    let me = world.local.public().fingerprint();
    spec.folders.get_mut(FOLDER).unwrap().send_only.insert(me);
    let mut planner = Planner::new(limited(&world), world.local.clone(), &spec);
    planner.handle(at(0), full_scan(Vec::new()));
    let theirs = vec![
        symlink(&world.peer, "link"),
        record(&world.peer, "file", Some(1), 10),
    ];
    planner.handle(at(1), batch(&world, &world.peer, 1, theirs));

    let commands = handle_and_judge(&mut planner, at(2), Event::Override);
    assert_eq!(sent_paths(&commands), [("file".to_owned(), true)]);
}

/// A conflict between a local file and a newer symlink: the file is kept as the conflict copy,
/// as anywhere, and nothing is put in its place.
#[test]
fn a_file_that_loses_to_a_symlink_becomes_a_conflict_copy() {
    let world = World::new();
    let mut planner = world.build(limited(&world), world.local.clone());
    planner.handle(at(0), full_scan(vec![file("x", 1, 10)]));
    let winner = FileRecord {
        mtime_ns: 100 * SECOND,
        ..symlink(&world.peer, "x")
    };
    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, vec![winner.clone()]));
    let [
        Command::Report(StatusEvent::NameSkipped { reason, .. }),
        Command::MoveToTrash(plan),
    ] = &commands[..]
    else {
        panic!("{commands:?}");
    };
    assert_eq!(*reason, InvalidReason::NoSymlinks);
    assert!(matches!(&plan.old, OldFile::ConflictCopy(copy) if copy.as_str().contains("conflict")));

    let commands = planner.handle(at(2), Event::Applied { path: path("x") });
    let [resolution] = &sent(&commands)[..] else {
        panic!("{commands:?}");
    };
    assert_eq!(resolution.symlink_target, winner.symlink_target);
    assert_eq!(local_state(&planner, "x"), NO_SYMLINKS);
    let copy = match &plan.old {
        OldFile::ConflictCopy(copy) => copy.as_str().to_owned(),
        OldFile::Trash => unreachable!(),
    };
    let commands = planner.handle(at(3), full_scan(vec![file(&copy, 1, 10)]));
    assert_eq!(sent_paths(&commands), [(copy, false)], "no delete of x");
}

/// A folder copied from a disk with symlinks to one without lost them to no user; copied back,
/// it gets them again.
#[test]
fn moving_a_folder_between_filesystems_neither_deletes_nor_forgets_symlinks() {
    let world = World::new();
    let mut planner = world.planner();
    let link = ScannedFile {
        kind: Kind::Symlink,
        size: 0,
        mtime_ns: 0,
        symlink_target: Some("target".to_owned()),
        content: None,
        ..file("link", 0, 0)
    };
    planner.handle(at(0), full_scan(vec![link]));
    let spec = world.spec(Vec::new());
    let restore = |config, planner: &Planner| {
        Planner::restore(config, world.local.clone(), &spec, planner.state()).0
    };

    let mut planner = restore(limited(&world), &planner);
    let commands = handle_and_judge(&mut planner, at(1), full_scan(Vec::new()));
    assert_eq!(sent_paths(&commands), []);
    assert_eq!(local_state(&planner, "link"), NO_SYMLINKS);

    let mut planner = restore(world.config(), &planner);
    let commands = planner.handle(at(100), full_scan(Vec::new()));
    let [plan] = replaces(&commands)[..] else {
        panic!("{commands:?}");
    };
    assert_eq!(plan.record.symlink_target.as_deref(), Some("target"));
}

fn planner_record(planner: &Planner, name: &str) -> FileRecord {
    planner.entry(&path(name)).unwrap().record.clone()
}

// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A path this device may not `Read` is handled like an ignored path (plan M5 decision 6).

mod planner_support;

use planner_support::*;
use syncroh_core::index::LocalState;

fn bar_local_from_private() -> PolicyFile {
    PolicyFile {
        name: "private.cedar".to_owned(),
        source: r#"forbid (principal, action == Action::"Read", resource)
            when { principal.name == "local" && context.path like "private/*" };"#
            .to_owned(),
    }
}

fn barred_planner(world: &World) -> Planner {
    world.planner_with(GuardSettings::default(), vec![bar_local_from_private()])
}

fn local_state(planner: &Planner, name: &str) -> LocalState {
    planner.entry(&path(name)).unwrap().local
}

#[test]
fn remote_record_at_barred_path_is_stored_ignored_and_not_fetched() {
    let world = World::new();
    let mut planner = barred_planner(&world);
    planner.handle(at(0), full_scan(Vec::new()));

    let records = vec![
        record(&world.peer, "private/a.jpg", Some(1), 10),
        record(&world.peer, "public/b.jpg", Some(2), 10),
    ];
    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, records));
    assert_eq!(
        fetched(&commands),
        vec![("public/b.jpg".to_owned(), hash(2))],
        "{commands:?}"
    );
    assert_eq!(local_state(&planner, "private/a.jpg"), LocalState::Ignored);
    assert!(reports(&commands).is_empty(), "{commands:?}");
}

#[test]
fn local_file_at_barred_path_is_not_published() {
    let world = World::new();
    let mut planner = barred_planner(&world);
    let commands = planner.handle(
        at(0),
        full_scan(vec![
            file("private/x.jpg", 1, 10),
            file("public/y.jpg", 2, 10),
        ]),
    );
    assert_eq!(
        sent_paths(&commands),
        vec![("public/y.jpg".to_owned(), false)]
    );
    assert!(reports(&commands).is_empty(), "{commands:?}");
    assert!(planner.entry(&path("private/x.jpg")).is_none());
}

#[test]
fn granting_the_path_rescans_and_pulls_it() {
    let world = World::new();
    let mut planner = barred_planner(&world);
    planner.handle(at(0), full_scan(Vec::new()));
    let records = vec![record(&world.peer, "private/a.jpg", Some(1), 10)];
    planner.handle(at(1), batch(&world, &world.peer, 1, records));
    assert_eq!(local_state(&planner, "private/a.jpg"), LocalState::Ignored);

    let commands = planner.handle(at(2), Event::SpecChanged(world.spec(Vec::new())));
    assert_eq!(
        commands,
        vec![Command::Rescan(ScanScope::Paths(vec![path(
            "private/a.jpg"
        )]))]
    );
    assert_eq!(
        local_state(&planner, "private/a.jpg"),
        LocalState::NeedsScan
    );

    let commands = planner.handle(at(3), scan_of(&["private/a.jpg"], Vec::new()));
    assert_eq!(
        fetched(&commands),
        vec![("private/a.jpg".to_owned(), hash(1))]
    );
    assert!(sent_paths(&commands).is_empty(), "{commands:?}");
}

#[test]
fn revoking_the_path_marks_it_ignored_without_deleting() {
    let world = World::new();
    let mut planner = world.planner();
    let commands = planner.handle(at(0), full_scan(vec![file("private/a.jpg", 1, 10)]));
    assert_eq!(
        sent_paths(&commands),
        vec![("private/a.jpg".to_owned(), false)]
    );
    assert_eq!(local_state(&planner, "private/a.jpg"), LocalState::Present);

    let spec = world.spec(vec![bar_local_from_private()]);
    let commands = planner.handle(at(1), Event::SpecChanged(spec));
    assert!(commands.is_empty(), "{commands:?}");
    assert_eq!(local_state(&planner, "private/a.jpg"), LocalState::Ignored);

    // Neither an edit nor a removal of the file here reaches the cluster.
    let commands = planner.handle(at(2), full_scan(vec![file("private/a.jpg", 9, 20)]));
    assert!(commands.is_empty(), "{commands:?}");
    let commands = handle_and_judge(&mut planner, at(3), full_scan(Vec::new()));
    assert!(commands.is_empty(), "{commands:?}");
    let entry = planner.entry(&path("private/a.jpg")).unwrap();
    assert!(!entry.record.deleted);
    assert_eq!(entry.record.content, Some(hash(1)));

    // A newer remote version is recorded and not fetched.
    let base = entry.record.clone();
    let newer = edit(&world.peer, &base, Some(5), 30, 30);
    let commands = planner.handle(at(4), batch(&world, &world.peer, 1, vec![newer]));
    assert!(!commands.iter().any(touches_disk), "{commands:?}");
    assert_eq!(local_state(&planner, "private/a.jpg"), LocalState::Ignored);
}

#[test]
fn no_authorizer_skips_nothing() {
    let world = World::new();
    let broken = PolicyFile {
        name: "broken.cedar".to_owned(),
        source: "forbid (".to_owned(),
    };

    // A broken policy loads no authorizer, so the local change is refused rather than skipped.
    let mut planner = world.planner_with(GuardSettings::default(), vec![broken.clone()]);
    let commands = planner.handle(at(0), full_scan(vec![file("private/x.jpg", 1, 10)]));
    assert!(sent_paths(&commands).is_empty(), "{commands:?}");
    assert!(
        reports(&commands).iter().any(|event| matches!(
            event,
            StatusEvent::LocalChangeNotAllowed { path: refused } if *refused == path("private/x.jpg")
        )),
        "{commands:?}"
    );

    // A policy that stops loading leaves barred paths as they were.
    let mut planner = barred_planner(&world);
    planner.handle(at(0), full_scan(Vec::new()));
    let records = vec![record(&world.peer, "private/a.jpg", Some(1), 10)];
    planner.handle(at(1), batch(&world, &world.peer, 1, records));
    let commands = planner.handle(at(2), Event::SpecChanged(world.spec(vec![broken])));
    assert!(!commands.iter().any(touches_disk), "{commands:?}");
    assert!(
        !commands
            .iter()
            .any(|command| matches!(command, Command::Rescan(_))),
        "{commands:?}"
    );
    assert_eq!(local_state(&planner, "private/a.jpg"), LocalState::Ignored);
}

/// A device that may not read the folder at all, as before it is shared with it, is not barred
/// from its paths: its files are refused, as before, and sent once the folder is shared.
#[test]
fn files_before_the_folder_is_shared_are_sent_after() {
    let world = World::new();
    for policies in [Vec::new(), vec![bar_local_from_private()]] {
        let mut unshared = world.spec(policies.clone());
        let local = world.local.public().fingerprint();
        unshared
            .folders
            .get_mut(FOLDER)
            .unwrap()
            .members
            .remove(&local);
        let mut planner = Planner::new(world.config(), world.local.clone(), &unshared);
        let commands = planner.handle(at(0), full_scan(vec![file("beach.jpg", 1, 10)]));
        assert!(sent_paths(&commands).is_empty(), "{commands:?}");

        let commands = planner.handle(at(1), Event::SpecChanged(world.spec(policies)));
        assert_eq!(
            commands,
            vec![Command::Rescan(ScanScope::Paths(vec![path("beach.jpg")]))]
        );
    }
}

/// While a record's content is fetched, the index still holds the previous record at its
/// path; `fetching_record` answers with the one the fetch will write.
#[test]
fn fetching_record_is_the_planned_record_while_its_fetch_runs() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(Vec::new()));
    let incoming = record(&world.peer, "public/b.jpg", Some(2), 10);

    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, vec![incoming.clone()]));
    assert_eq!(
        fetched(&commands),
        vec![("public/b.jpg".to_owned(), hash(2))]
    );
    assert!(planner.entry(&path("public/b.jpg")).is_none());
    let planned = planner.fetching_record(&path("public/b.jpg")).unwrap();
    assert_eq!(
        (&planned.path, planned.content, planned.modified_by),
        (&incoming.path, incoming.content, incoming.modified_by)
    );
    assert_eq!(planner.fetching_record(&path("public/other.jpg")), None);

    let commands = planner.handle(at(2), Event::BlocksReady { content: hash(2) });
    assert_eq!(replaces(&commands).len(), 1, "{commands:?}");
    assert_eq!(planner.fetching_record(&path("public/b.jpg")), None);
}

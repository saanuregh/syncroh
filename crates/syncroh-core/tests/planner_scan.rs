// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! How the planner reads scans and fills disk expectations: unseen paths, directory-only
//! ignore patterns and the exec bit in `expected`.

mod planner_support;

use planner_support::*;

fn current(planner: &Planner, name: &str) -> FileRecord {
    planner.entry(&path(name)).unwrap().record.clone()
}

#[test]
fn unknown_paths_are_kept_not_deleted() {
    let world = World::new();
    let mut planner = world.planner();
    let photos = || vec![file("photos/a.jpg", 1, 10), file("photos/b.jpg", 2, 10)];
    let mut tree = vec![dir("photos", 10), file("top.txt", 3, 10)];
    tree.extend(photos());
    planner.handle(at(0), full_scan(tree));

    // The directory cannot be listed: its entries are neither deleted nor fetched.
    let unreadable = Event::Scanned(ScanResult {
        scope: ScanScope::Full,
        found: vec![dir("photos", 10), file("top.txt", 3, 10)],
        unknown: vec![path("photos")],
    });
    let commands = planner.handle(at(1), unreadable);
    assert!(sent_paths(&commands).is_empty(), "{commands:?}");
    assert!(!commands.iter().any(touches_disk), "{commands:?}");
    assert_eq!(
        reports(&commands),
        vec![&StatusEvent::NotScanned {
            path: path("photos")
        }]
    );
    assert!(!current(&planner, "photos/a.jpg").deleted);

    // A path scan that runs into an NFC twin keeps the indexed file too.
    let twin = Event::Scanned(ScanResult {
        scope: ScanScope::Paths(vec![path("top.txt")]),
        found: Vec::new(),
        unknown: vec![path("top.txt")],
    });
    let commands = planner.handle(at(2), twin);
    assert!(sent_paths(&commands).is_empty(), "{commands:?}");
    assert!(!current(&planner, "top.txt").deleted);

    // Seen again and really gone, the files are deleted as usual.
    let commands = planner.handle(
        at(3),
        full_scan(vec![dir("photos", 10), file("top.txt", 3, 10)]),
    );
    let mut sent = sent_paths(&commands);
    sent.sort();
    assert_eq!(
        sent,
        vec![
            ("photos/a.jpg".to_owned(), true),
            ("photos/b.jpg".to_owned(), true)
        ]
    );
}

#[test]
fn directory_only_ignore_pattern_keeps_files_of_that_name() {
    let world = World::new();
    let config = PlannerConfig {
        is_ignored: IgnoreMatcher::new(|path, kind| path.as_str() == "build" && kind == Kind::Dir),
        ..world.config()
    };
    let mut planner = world.build(config, world.local.clone());
    let commands = planner.handle(at(0), full_scan(vec![file("build", 1, 10)]));
    assert_eq!(sent_paths(&commands), vec![("build".to_owned(), false)]);
    let commands = planner.handle(at(1), full_scan(Vec::new()));
    assert_eq!(sent_paths(&commands), vec![("build".to_owned(), true)]);
    let commands = planner.handle(at(2), full_scan(vec![dir("build", 20)]));
    assert!(sent_paths(&commands).is_empty(), "{commands:?}");
}

#[test]
fn chmod_changes_the_expected_disk_state() {
    let world = World::new();
    let mut planner = world.planner();
    let mut script = file("run.sh", 1, 10);
    script.exec = true;
    planner.handle(at(0), full_scan(vec![script]));
    let remote = edit(&world.peer, &current(&planner, "run.sh"), Some(2), 20, 1);
    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, vec![remote]));
    assert_eq!(fetched(&commands), vec![("run.sh".to_owned(), hash(2))]);
    let commands = planner.handle(at(2), Event::BlocksReady { content: hash(2) });
    let [Command::Replace(plan)] = commands.as_slice() else {
        panic!("expected one replace: {commands:?}");
    };
    assert!(matches!(plan.expected, DiskState::File { exec: true, .. }));
}

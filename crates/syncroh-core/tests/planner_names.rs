// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A name this device skipped because it clashed with another one (decision 18) arrives once the
//! clash is gone.

mod planner_support;
use planner_support::*;

fn folding(world: &World) -> Planner {
    world.build(folding_config(world), world.local.clone())
}

fn folding_config(world: &World) -> PlannerConfig {
    PlannerConfig {
        target: Target {
            case_insensitive: true,
            ..Target::default()
        },
        ..world.config()
    }
}

fn current(planner: &Planner, name: &str) -> FileRecord {
    planner.entry(&path(name)).unwrap().record.clone()
}

fn skipped(planner: &Planner) -> Vec<String> {
    planner
        .not_stored()
        .map(|(path, _)| path.to_string())
        .collect()
}

fn wants(name: &str, content: u8) -> Vec<(String, [u8; 32])> {
    vec![(name.to_owned(), hash(content))]
}

/// `Same.txt` and `same.txt` of the peer arrive in one batch, so this device takes neither.
fn clashing_pair(world: &World, planner: &mut Planner) -> (FileRecord, FileRecord) {
    planner.handle(at(0), full_scan(Vec::new()));
    let upper = record(&world.peer, "Same.txt", Some(1), 10);
    let lower = record(&world.peer, "same.txt", Some(2), 10);
    let both = vec![upper.clone(), lower.clone()];
    let commands = planner.handle(at(1), batch(world, &world.peer, 1, both));
    assert!(fetched(&commands).is_empty(), "{commands:?}");
    assert_eq!(skipped(planner), ["Same.txt", "same.txt"]);
    (upper, lower)
}

#[test]
fn the_other_one_arrives_when_one_of_two_clashing_names_is_deleted() {
    let world = World::new();
    let mut planner = folding(&world);
    let (_, lower) = clashing_pair(&world, &mut planner);
    let gone = edit(&world.peer, &lower, None, 20, 2);
    let commands = planner.handle(at(2), batch(&world, &world.peer, 3, vec![gone]));
    assert_eq!(fetched(&commands), wants("Same.txt", 1));
    planner.handle(at(3), Event::BlocksReady { content: hash(1) });
    planner.handle(
        at(3),
        Event::Applied {
            path: path("Same.txt"),
        },
    );
    assert!(skipped(&planner).is_empty());
}

#[test]
fn an_edit_does_not_decide_which_of_two_clashing_names_is_taken() {
    let world = World::new();
    let mut planner = folding(&world);
    let (upper, lower) = clashing_pair(&world, &mut planner);
    let edited = edit(&world.peer, &upper, Some(3), 20, 2);
    let commands = planner.handle(at(2), batch(&world, &world.peer, 3, vec![edited]));
    assert!(fetched(&commands).is_empty(), "{commands:?}");
    assert!(reports(&commands).is_empty(), "said already: {commands:?}");
    let gone = edit(&world.peer, &lower, None, 30, 3);
    let commands = planner.handle(at(3), batch(&world, &world.peer, 4, vec![gone]));
    assert_eq!(fetched(&commands), wants("Same.txt", 3));
}

#[test]
fn a_skipped_name_arrives_when_the_file_in_its_way_is_deleted() {
    for deleted_here in [false, true] {
        let world = World::new();
        let mut planner = folding(&world);
        planner.handle(at(0), full_scan(vec![file("Same.txt", 1, 10)]));
        let lower = record(&world.peer, "same.txt", Some(2), 10);
        let commands = planner.handle(at(1), batch(&world, &world.peer, 1, vec![lower]));
        assert!(fetched(&commands).is_empty(), "{commands:?}");
        assert_eq!(skipped(&planner), ["same.txt"]);

        let commands = if deleted_here {
            handle_and_judge(&mut planner, at(2), scan_of(&["Same.txt"], Vec::new()))
        } else {
            let gone = edit(&world.peer, &current(&planner, "Same.txt"), None, 20, 2);
            let commands = planner.handle(at(2), batch(&world, &world.peer, 2, vec![gone]));
            assert_eq!(trashed(&commands), ["Same.txt"]);
            assert!(fetched(&commands).is_empty(), "the file is still there");
            planner.handle(
                at(3),
                Event::Applied {
                    path: path("Same.txt"),
                },
            )
        };
        assert_eq!(fetched(&commands), wants("same.txt", 2), "{deleted_here}");
    }
}

/// What a version before this one left behind: a clash that is long gone.
#[test]
fn a_full_scan_takes_what_was_skipped_before() {
    let world = World::new();
    let mut planner = folding(&world);
    clashing_pair(&world, &mut planner);
    let mut state = planner.state();
    state
        .entries
        .retain(|entry| entry.record.path == path("Same.txt"));
    let spec = world.spec(Vec::new());
    let (config, key) = (folding_config(&world), world.local.clone());
    let (mut planner, _) = Planner::restore(config, key, &spec, state);
    let commands = planner.handle(at(5), full_scan(Vec::new()));
    assert_eq!(fetched(&commands), wants("Same.txt", 1));
}

#[test]
fn a_directory_arrives_with_its_files_when_its_name_is_free() {
    let world = World::new();
    let mut planner = folding(&world);
    planner.handle(at(0), full_scan(Vec::new()));
    let records = vec![
        dir_record(&world.peer, "Docs", 10),
        record(&world.peer, "Docs/a.txt", Some(1), 10),
        record(&world.peer, "docs", Some(2), 10),
    ];
    let gone = edit(&world.peer, &records[2], None, 20, 2);
    let commands = planner.handle(at(1), batch(&world, &world.peer, 1, records));
    assert!(!commands.iter().any(touches_disk), "{commands:?}");
    let mut commands = planner.handle(at(2), batch(&world, &world.peer, 4, vec![gone]));
    commands.extend(planner.handle(at(3), Event::Applied { path: path("Docs") }));
    assert_eq!(fetched(&commands), wants("Docs/a.txt", 1));
}

/// This device deleted its file, a peer edited it meanwhile, and the name is taken: neither
/// version is lost, and the edit arrives when the name is free again (decision 68).
#[test]
fn an_edit_held_for_a_taken_name_merges_when_the_name_is_free() {
    let world = World::new();
    let mut planner = folding(&world);
    planner.handle(at(0), full_scan(vec![file("same.txt", 1, 10)]));
    let base = current(&planner, "same.txt");
    handle_and_judge(&mut planner, at(1), scan_of(&["same.txt"], Vec::new()));
    planner.handle(
        at(10),
        scan_of(&["Same.txt"], vec![file("Same.txt", 2, 20)]),
    );
    let edited = edit(&world.peer, &base, Some(3), 30, 2);
    let commands = planner.handle(at(11), batch(&world, &world.peer, 1, vec![edited]));
    assert!(fetched(&commands).is_empty(), "{commands:?}");
    let commands = handle_and_judge(&mut planner, at(20), scan_of(&["Same.txt"], Vec::new()));
    assert_eq!(fetched(&commands), wants("same.txt", 3));
}

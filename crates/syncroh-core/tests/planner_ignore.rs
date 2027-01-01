// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Ignoring a path never deletes it on other devices (decision 52), whenever the patterns change.

mod planner_support;
use planner_support::*;

fn ignoring() -> IgnoreMatcher {
    IgnoreMatcher::new(|path, _| path.as_str() == "a.log")
}

fn config(world: &World, is_ignored: IgnoreMatcher) -> PlannerConfig {
    PlannerConfig {
        is_ignored,
        ..world.config()
    }
}

#[test]
fn patterns_changed_while_stopped_count_at_the_next_start() {
    let world = World::new();
    let spec = world.spec(Vec::new());
    let restart = |planner: &Planner, is_ignored| {
        let config = config(&world, is_ignored);
        Planner::restore(config, world.local.clone(), &spec, planner.state()).0
    };
    let mut planner = world.planner();
    let files = vec![file("a.log", 1, 10), file("b.txt", 2, 10)];
    planner.handle(at(0), full_scan(files));

    // A scan leaves out what is ignored, and nobody deleted it.
    let mut planner = restart(&planner, ignoring());
    let scan = full_scan(vec![file("b.txt", 2, 10)]);
    let commands = handle_and_judge(&mut planner, at(10), scan);
    assert_eq!(sent_paths(&commands), []);

    let base = planner.entry(&path("a.log")).unwrap().record.clone();
    let edited = edit(&world.peer, &base, Some(3), 20, 5);
    planner.handle(at(20), batch(&world, &world.peer, 1, vec![edited]));
    let mut planner = restart(&planner, IgnoreMatcher::none());
    let scan = full_scan(vec![file("b.txt", 2, 10)]);
    let commands = handle_and_judge(&mut planner, at(30), scan);
    assert_eq!(fetched(&commands), [("a.log".to_owned(), hash(3))]);
}

#[test]
fn a_file_that_lands_after_it_was_ignored_is_not_deleted() {
    let world = World::new();
    let mut planner = world.planner();
    planner.handle(at(0), full_scan(Vec::new()));
    let new = record(&world.peer, "a.log", Some(1), 10);
    planner.handle(at(1), batch(&world, &world.peer, 1, vec![new]));
    planner.handle(at(2), Event::IgnoreChanged(ignoring()));
    planner.handle(at(3), Event::BlocksReady { content: hash(1) });
    planner.handle(
        at(4),
        Event::Applied {
            path: path("a.log"),
        },
    );
    let commands = handle_and_judge(&mut planner, at(5), full_scan(Vec::new()));
    assert_eq!(sent_paths(&commands), []);
}

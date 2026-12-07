// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Tombstone pruning while this device remembers a batch it refused (M2 decision 5).

mod planner_support;

use planner_support::compact::*;
use planner_support::*;

/// A tombstone stays while a refused batch may come back: the batch holds the version it
/// replaced, so once a policy change fetches it again the delete still wins.
#[test]
fn a_tombstone_stays_while_a_refused_batch_may_hold_what_it_replaced() {
    let world = World::new();
    let desk_fp = fp(&world.desk);
    let barred = PolicyFile {
        name: "bar-d.cedar".to_owned(),
        source: format!(
            r#"forbid (principal == Device::"{desk_fp}", action in [Action::"Write", Action::"Delete"], resource)
            when {{ context.path like "d*" }};"#
        ),
    };
    let mut local = world.planner_with(GuardSettings::default(), vec![barred]);
    let commands = local.handle(at(0), full_scan(Vec::new()));
    complete(&mut local, 0, commands);
    let written = record(&world.desk, "d1.jpg", Some(9), 5);
    let deleted = edit(&world.peer, &written, None, 20, 20);
    let commands = local.handle(at(1), batch_in(&world, &world.desk, 5, 1, vec![written]));
    complete(&mut local, 1, commands);
    let commands = local.handle(at(2), batch_in(&world, &world.peer, 7, 1, vec![deleted]));
    complete(&mut local, 2, commands);
    assert!(local.entry(&path("d1.jpg")).unwrap().record.deleted);
    let progress = [(&world.desk, 5, 2), (&world.peer, 7, 2)];
    local.handle(
        at(10),
        Event::Acks(vec![
            ack(&world.peer, &progress),
            ack(&world.nas, &progress),
            ack(&world.desk, &progress),
        ]),
    );
    let kept = local.entry(&path("d1.jpg"));
    assert!(kept.is_some_and(|entry| entry.record.deleted), "{kept:?}");

    let commands = local.handle(at(20), Event::SpecChanged(world.spec(Vec::new())));
    assert!(
        commands
            .iter()
            .any(|c| matches!(c, Command::RequestBatches(_)))
    );
    let again = record(&world.desk, "d1.jpg", Some(9), 5);
    let commands = local.handle(at(21), batch_in(&world, &world.desk, 5, 1, vec![again]));
    assert!(fetched(&commands).is_empty(), "{commands:?}");
    complete(&mut local, 21, commands);
    let entry = local.entry(&path("d1.jpg"));
    assert!(
        entry.is_some_and(|entry| entry.record.deleted),
        "the deleted file came back: {entry:?}"
    );
}

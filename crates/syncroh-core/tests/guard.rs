// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::time::Duration;

use syncroh_core::guard::{DeleteGuard, DeleteSource, GuardDecision, GuardSettings};

fn at(seconds: u64) -> Duration {
    Duration::from_secs(1_800_000_000 + seconds)
}

#[test]
fn guard_trips_across_batches_in_window() {
    let mut guard = DeleteGuard::new(GuardSettings::default());
    assert_eq!(
        guard.check(at(0), DeleteSource::Local, 60, 300),
        GuardDecision::Allow
    );
    assert_eq!(
        guard.check(at(120), DeleteSource::Local, 60, 240),
        GuardDecision::Allow
    );
    assert_eq!(
        guard.check(at(240), DeleteSource::Local, 40, 180),
        GuardDecision::Pause
    );
    assert_eq!(guard.paused_by(), Some(DeleteSource::Local));
    assert_eq!(
        guard.check(at(250), DeleteSource::Local, 1, 140),
        GuardDecision::Pause
    );

    guard.resume();
    assert_eq!(guard.paused_by(), None);
    assert_eq!(
        guard.check(at(260), DeleteSource::Local, 1, 140),
        GuardDecision::Allow
    );

    let mut spread = DeleteGuard::new(GuardSettings::default());
    for batch in 0..3 {
        let decision = spread.check(at(batch * 601), DeleteSource::Local, 60, 300 - batch * 60);
        assert_eq!(decision, GuardDecision::Allow);
    }
    assert_eq!(spread.deletes_in_window(), 60);
}

#[test]
fn guard_counts_incoming_deletes() {
    let mut guard = DeleteGuard::new(GuardSettings::default());
    assert_eq!(
        guard.check(at(0), DeleteSource::Incoming, 120, 200),
        GuardDecision::Pause
    );
    assert_eq!(guard.paused_by(), Some(DeleteSource::Incoming));

    let mut mixed = DeleteGuard::new(GuardSettings::default());
    assert_eq!(
        mixed.check(at(0), DeleteSource::Local, 60, 200),
        GuardDecision::Allow
    );
    assert_eq!(
        mixed.check(at(30), DeleteSource::Incoming, 60, 140),
        GuardDecision::Pause
    );
    assert_eq!(mixed.paused_by(), Some(DeleteSource::Incoming));
    assert_eq!(
        mixed.check(at(40), DeleteSource::Local, 1, 80),
        GuardDecision::Pause
    );
}

#[test]
fn guard_survives_clock_jumping_back() {
    let mut guard = DeleteGuard::new(GuardSettings::default());
    assert_eq!(
        guard.check(at(7200), DeleteSource::Local, 90, 1000),
        GuardDecision::Allow
    );
    assert_eq!(
        guard.check(at(0), DeleteSource::Local, 20, 910),
        GuardDecision::Allow
    );
    assert_eq!(guard.deletes_in_window(), 20);
    assert_eq!(
        guard.check(at(7000), DeleteSource::Local, 1, 890),
        GuardDecision::Allow
    );
    assert_eq!(guard.deletes_in_window(), 1);
}

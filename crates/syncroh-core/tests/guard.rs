// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::time::Duration;

use syncroh_core::guard::{
    DeleteGuard, DeleteSource, GATHER_LONGEST, GATHER_QUIET, GuardDecision, GuardSettings,
};
use syncroh_core::paths::NfcPath;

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

fn paths(names: &[&str]) -> Vec<NfcPath> {
    names
        .iter()
        .map(|name| NfcPath::parse(name).unwrap())
        .collect()
}

/// Gathered deletes are due once no new one came for the quiet period, or the longest wait
/// after the first, and are judged against the count before the first gather.
#[test]
fn gathered_deletes_are_due_after_the_quiet_period_or_the_longest_wait() {
    let mut guard = DeleteGuard::new(GuardSettings::default());
    assert_eq!(guard.gathered_due_at(), None);
    guard.gather(at(0), paths(&["a"]), 300);
    guard.gather(at(1), paths(&["b"]), 299);
    assert_eq!(guard.gathered_due_at(), Some(at(1) + GATHER_QUIET));
    assert_eq!(guard.take_due(at(2)), None);
    assert_eq!(guard.take_due(at(3)), Some((paths(&["a", "b"]), 300)));
    assert_eq!(guard.gathered_due_at(), None);

    for second in 0..20 {
        guard.gather(at(10 + second), paths(&[&format!("f{second}")]), 300);
    }
    assert_eq!(guard.gathered_due_at(), Some(at(10) + GATHER_LONGEST));
}

/// The last gathered delete released ends the gathering; a clock set back makes it due.
#[test]
fn gathering_ends_when_released_and_is_due_when_the_clock_jumps_back() {
    let mut guard = DeleteGuard::new(GuardSettings::default());
    guard.gather(at(100), paths(&["a"]), 10);
    guard.release_gathered(&paths(&["a"])[0]);
    assert_eq!(guard.gathered_due_at(), None);
    assert_eq!(guard.take_due(at(200)), None);

    guard.gather(at(100), paths(&["b"]), 10);
    assert!(guard.is_gathered(&paths(&["b"])[0]));
    assert_eq!(guard.take_due(at(50)), Some((paths(&["b"]), 10)));
}

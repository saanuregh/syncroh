// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use syncroh_core::ignore::{IncomingRoute, reevaluate, route_incoming};
use syncroh_core::index::{
    DeviceShort, FileRecord, IndexEntry, Kind, LocalState, MissingAction, VersionVector,
};
use syncroh_core::paths::{InvalidReason, NfcPath};

fn record(path: &str) -> FileRecord {
    let mut version = VersionVector::new();
    version.bump(DeviceShort(2), 0).unwrap();
    FileRecord {
        path: NfcPath::parse(path).unwrap(),
        kind: Kind::File,
        deleted: false,
        size: 3,
        mtime_ns: 0,
        exec: false,
        symlink_target: None,
        content: Some([1; 32]),
        content_version: version.clone(),
        mode_version: version.clone(),
        version,
        modified_by: DeviceShort(2),
        sequence: 1,
    }
}

fn ignores_build(path: &NfcPath) -> bool {
    path.as_str().starts_with("build/")
}

fn ignores_nothing(_: &NfcPath) -> bool {
    false
}

#[test]
fn unignore_never_emits_tombstone() {
    let mut entry = IndexEntry {
        record: record("build/out.bin"),
        local: LocalState::Present,
        disk_name: None,
    };
    assert_eq!(entry.missing_on_disk(), MissingAction::Tombstone);

    entry.local = reevaluate(&entry.record.path, entry.local, ignores_build);
    assert_eq!(entry.local, LocalState::Ignored);
    assert_eq!(entry.missing_on_disk(), MissingAction::Leave);

    entry.local = reevaluate(&entry.record.path, entry.local, ignores_nothing);
    assert_eq!(entry.local, LocalState::NeedsScan);
    assert_eq!(entry.missing_on_disk(), MissingAction::Pull);

    let unrelated = reevaluate(&entry.record.path, LocalState::Present, ignores_nothing);
    assert_eq!(unrelated, LocalState::Present);

    let clash = LocalState::Invalid(InvalidReason::CaseClash);
    let ignored_clash = reevaluate(&entry.record.path, clash, ignores_build);
    assert_eq!(ignored_clash, LocalState::Ignored);
    assert_eq!(
        reevaluate(&entry.record.path, clash, ignores_nothing),
        clash
    );
}

#[test]
fn incoming_record_for_ignored_path_not_written() {
    assert_eq!(
        route_incoming(&record("build/out.bin"), ignores_build),
        IncomingRoute::RecordOnly
    );
    assert_eq!(
        route_incoming(&record("src/main.rs"), ignores_build),
        IncomingRoute::Apply
    );
}

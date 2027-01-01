// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::collections::BTreeMap;

use syncroh_core::paths::{
    InvalidReason, NfcPath, PathError, Target, check_local_names, unrepresentable,
};

fn path(text: &str) -> NfcPath {
    NfcPath::parse(text).unwrap()
}

#[test]
fn rejects_dotdot_absolute_and_syncroh_variants() {
    let rejected = [
        ("", PathError::Empty),
        ("/etc/passwd", PathError::Absolute),
        ("\\server\\share", PathError::Absolute),
        ("C:/Windows", PathError::Absolute),
        ("..", PathError::DotComponent),
        ("a/../b", PathError::DotComponent),
        ("a/./b", PathError::DotComponent),
        ("a\\..\\b", PathError::DotComponent),
        ("a/.. /b", PathError::DotComponent),
        ("a//b", PathError::EmptyComponent),
        ("a/", PathError::EmptyComponent),
        ("a\0b", PathError::Nul),
        (".syncroh", PathError::Reserved),
        (".syncroh/tmp/x", PathError::Reserved),
        (".SyncRoh/trash/x", PathError::Reserved),
        (".syncroh./x", PathError::Reserved),
        (".syncroh. . /x", PathError::Reserved),
        ("sub/.SYNCROH /x", PathError::Reserved),
        (".\u{17f}yncroh/x", PathError::Reserved),
        (".sync\u{200C}roh/x", PathError::Reserved),
        (".syncro\u{FEFF}h/x", PathError::Reserved),
        ("SYNCRO~1/x", PathError::Reserved),
        ("sub/syncro~12", PathError::Reserved),
        (".syncroh\\tmp\\x", PathError::Reserved),
        (".syncroh::$INDEX_ALLOCATION/x", PathError::Reserved),
        ("a/.\u{200C}./b", PathError::DotComponent),
        ("cafe\u{301}", PathError::NotNfc),
    ];
    for (text, error) in rejected {
        assert_eq!(NfcPath::parse(text), Err(error), "{text:?}");
    }

    assert_eq!(
        NfcPath::normalize("cafe\u{301}").unwrap().as_str(),
        "caf\u{e9}"
    );
    assert!(matches!(
        decode_wire_path("a/../b"),
        Err(postcard::Error::SerdeDeCustom)
    ));
    for text in [
        "a/b.txt",
        "syncroh/x",
        ".syncrohx",
        "sub/.syncroh-old",
        "..x",
        "a.b",
        "syncro~",
        "syncro~1a",
        "sync\u{200C}roh",
    ] {
        assert_eq!(path(text).as_str(), text);
    }
}

fn decode_wire_path(text: &str) -> Result<NfcPath, postcard::Error> {
    postcard::from_bytes(&postcard::to_allocvec(text).unwrap())
}

#[test]
fn nfc_twins_and_non_utf8_marked_invalid() {
    let disk_names: Vec<Vec<u8>> = [
        "caf\u{e9}.txt".as_bytes(),
        "cafe\u{301}.txt".as_bytes(),
        "\u{e9}t\u{e9}/a".as_bytes(),
        "e\u{301}t\u{e9}/b".as_bytes(),
        b"bad\xff.txt",
        "na\u{ef}ve".as_bytes(),
        "nai\u{308}f".as_bytes(),
        b"plain.txt",
    ]
    .iter()
    .map(|name| name.to_vec())
    .collect();
    let checked = check_local_names(&disk_names);

    let keys: Vec<_> = checked.iter().map(|name| name.key.clone()).collect();
    assert_eq!(
        keys,
        vec![
            Err(InvalidReason::NormalizationTwin),
            Err(InvalidReason::NormalizationTwin),
            Err(InvalidReason::NormalizationTwin),
            Err(InvalidReason::NormalizationTwin),
            Err(InvalidReason::NotUtf8),
            Ok(path("na\u{ef}ve")),
            Ok(path("na\u{ef}f")),
            Ok(path("plain.txt")),
        ]
    );
    assert_eq!(checked[6].disk_name, "nai\u{308}f".as_bytes());
    assert_eq!(checked[4].disk_name, b"bad\xff.txt");

    let unsafe_name = check_local_names(&[b".SYNCROH/x".to_vec()]);
    assert_eq!(
        unsafe_name[0].key,
        Err(InvalidReason::Unsafe(PathError::Reserved))
    );
}

#[test]
fn case_clash_marked_on_insensitive_target() {
    let paths = [
        path("Readme.md"),
        path("README.md"),
        path("Photos/1.jpg"),
        path("photos/2.jpg"),
        path("notes.txt"),
        path("aux.txt"),
        path("what?.txt"),
    ];

    let insensitive = Target {
        case_insensitive: true,
        windows_names: false,
        ..Target::default()
    };
    let expected: BTreeMap<NfcPath, InvalidReason> =
        ["Readme.md", "README.md", "Photos/1.jpg", "photos/2.jpg"]
            .into_iter()
            .map(|text| (path(text), InvalidReason::CaseClash))
            .collect();
    assert_eq!(unrepresentable(&paths, insensitive), expected);

    assert!(unrepresentable(&paths, Target::default()).is_empty());

    let android = Target {
        no_special_chars: true,
        ..Target::default()
    };
    let expected = BTreeMap::from([(path("what?.txt"), InvalidReason::WindowsName)]);
    assert_eq!(unrepresentable(&paths, android), expected);

    let windows = Target {
        case_insensitive: true,
        windows_names: true,
        ..Target::default()
    };
    let marked = unrepresentable(&paths, windows);
    assert_eq!(marked.len(), 6);
    assert_eq!(marked[&path("aux.txt")], InvalidReason::WindowsName);
    assert_eq!(marked[&path("what?.txt")], InvalidReason::WindowsName);
    assert!(!marked.contains_key(&path("notes.txt")));
}

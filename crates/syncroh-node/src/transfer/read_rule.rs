// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Who is served what (plan M5 decisions 3 and 4).
//!
//! A request that names only a hash (`syncroh/3` and older) is served to a peer that may read
//! the folder, as long as no user policy forbids `Read` depending on the path; otherwise it is
//! denied, since the holder cannot tell which path the peer wants.
//!
//! A request for path `q` (`syncroh/4`) is served only when this device's index holds a record
//! at `q` naming the content (else "not found", or "fetching" while this device fetches the
//! content itself), the peer may read `q`, and the file is served from a place `p`
//! that is `q` itself or that the author of the record at `q` may read. Without that last
//! check a device that may write `q` but not read `p` could sign a record at `q` naming `p`'s
//! hash and have a reader of both fetch it there for it (hash laundering).

use syncroh_core::crypto::Fingerprint;
use syncroh_core::index::DeviceShort;
use syncroh_core::paths::NfcPath;

use crate::protocol::BlocksRefusal;
use crate::transport::{ContentPlace, Located, PathRecord};

/// What a block or outboard request names: the path only from `syncroh/4` on.
#[derive(Clone, Copy, Debug)]
pub(super) struct Request<'a> {
    pub(super) folder: &'a str,
    pub(super) path: Option<&'a NfcPath>,
    pub(super) content: [u8; 32],
}

/// What the serving rule asks of the cluster's policy.
pub(crate) trait Readers {
    fn may_read(&self, device: &Fingerprint, folder: &str) -> bool;
    fn may_read_path(&self, device: &Fingerprint, folder: &str, path: &NfcPath) -> bool;
    /// Whether some user policy forbids `Read` depending on the path.
    fn reads_depend_on_path(&self) -> bool;
    fn device_for_short(&self, short: DeviceShort) -> Option<Fingerprint>;
}

/// Whether `peer` may be sent what `request` names; checked before serving, and again before
/// each piece and after a slow outboard rebuild, since access may be revoked meanwhile.
pub(super) fn may_serve(readers: &impl Readers, peer: &Fingerprint, request: Request) -> bool {
    readers.may_read(peer, request.folder)
        && match request.path {
            None => !readers.reads_depend_on_path(),
            Some(path) => readers.may_read_path(peer, request.folder, path),
        }
}

/// The place to serve `request` from, given the record the index holds at the requested path
/// and where the folder holds the content.
pub(super) fn choose_from(
    readers: &impl Readers,
    peer: &Fingerprint,
    request: Request,
    record: Option<PathRecord>,
    located: Option<Located>,
) -> Result<ContentPlace, BlocksRefusal> {
    if !readers.may_read(peer, request.folder) {
        return Err(BlocksRefusal::Denied);
    }
    let Some(path) = request.path else {
        if readers.reads_depend_on_path() {
            return Err(BlocksRefusal::Denied);
        }
        return places(located)?
            .into_iter()
            .next()
            .ok_or(BlocksRefusal::NotFound);
    };
    let Some(record) = record.filter(|record| record.content == Some(request.content)) else {
        // A device fetching the content itself does not hold the record yet; the peer is told
        // to come back, as it was before requests named paths.
        return Err(match located {
            Some(Located::Fetching) => BlocksRefusal::Fetching,
            _ => BlocksRefusal::NotFound,
        });
    };
    if !readers.may_read_path(peer, request.folder, path) {
        return Err(BlocksRefusal::Denied);
    }
    let author = readers.device_for_short(record.author);
    places(located)?
        .into_iter()
        .find(|place| {
            &place.path == path
                || author.is_some_and(|author| {
                    readers.may_read_path(&author, request.folder, &place.path)
                })
        })
        .ok_or(BlocksRefusal::Denied)
}

fn places(located: Option<Located>) -> Result<Vec<ContentPlace>, BlocksRefusal> {
    match located {
        Some(Located::At(places)) => Ok(places),
        Some(Located::Fetching) => Err(BlocksRefusal::Fetching),
        None => Err(BlocksRefusal::NotFound),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use syncroh_core::crypto::FINGERPRINT_LEN;

    use super::*;

    const FOLDER: &str = "docs";
    const CONTENT: [u8; 32] = [7; 32];

    fn device(byte: u8) -> Fingerprint {
        Fingerprint::from_bytes([byte; FINGERPRINT_LEN])
    }

    fn path(text: &str) -> NfcPath {
        NfcPath::parse(text).unwrap()
    }

    fn place(text: &str) -> ContentPlace {
        ContentPlace {
            path: path(text),
            size: 10,
            mtime_ns: 1,
        }
    }

    /// Devices 1 (the peer) and 2 (an author) may read the folder; device 2 is barred from
    /// `private/` when `path_rules` is set, and the peer from `secret/`.
    struct Policy {
        known: BTreeSet<Fingerprint>,
        path_rules: bool,
    }

    impl Policy {
        fn new(path_rules: bool) -> Policy {
            Policy {
                known: [device(1), device(2)].into(),
                path_rules,
            }
        }
    }

    impl Readers for Policy {
        fn may_read(&self, device: &Fingerprint, folder: &str) -> bool {
            folder == FOLDER && self.known.contains(device)
        }

        fn may_read_path(&self, device: &Fingerprint, folder: &str, path: &NfcPath) -> bool {
            let barred = if *device == self::device(2) {
                "private/"
            } else {
                "secret/"
            };
            self.may_read(device, folder) && !(self.path_rules && path.as_str().starts_with(barred))
        }

        fn reads_depend_on_path(&self) -> bool {
            self.path_rules
        }

        fn device_for_short(&self, short: DeviceShort) -> Option<Fingerprint> {
            self.known
                .iter()
                .find(|device| DeviceShort::of(device) == short)
                .copied()
        }
    }

    fn request(path: Option<&NfcPath>) -> Request<'_> {
        Request {
            folder: FOLDER,
            path,
            content: CONTENT,
        }
    }

    fn record_by(author: u8) -> Option<PathRecord> {
        Some(PathRecord {
            content: Some(CONTENT),
            author: DeviceShort::of(&device(author)),
        })
    }

    fn at(paths: &[&str]) -> Option<Located> {
        Some(Located::At(paths.iter().map(|text| place(text)).collect()))
    }

    fn choose(
        requested: &str,
        record: Option<PathRecord>,
        located: Option<Located>,
    ) -> Result<ContentPlace, BlocksRefusal> {
        let q = path(requested);
        choose_from(
            &Policy::new(true),
            &device(1),
            request(Some(&q)),
            record,
            located,
        )
    }

    #[test]
    fn the_requested_path_held_itself_is_served() {
        let chosen = choose("public/x", record_by(2), at(&["private/y", "public/x"]));
        assert_eq!(chosen, Ok(place("public/x")));
    }

    #[test]
    fn a_place_the_author_may_read_is_served() {
        let chosen = choose("public/x", record_by(1), at(&["private/y"]));
        assert_eq!(chosen, Ok(place("private/y")));
    }

    #[test]
    fn a_place_the_author_may_not_read_is_denied() {
        let chosen = choose("public/x", record_by(2), at(&["private/y"]));
        assert_eq!(chosen, Err(BlocksRefusal::Denied));
        let chosen = choose("public/x", record_by(2), at(&["private/y", "public/z"]));
        assert_eq!(chosen, Ok(place("public/z")));
    }

    #[test]
    fn a_missing_record_is_not_found() {
        let chosen = choose("public/x", None, at(&["public/x"]));
        assert_eq!(chosen, Err(BlocksRefusal::NotFound));
    }

    #[test]
    fn a_record_naming_other_content_is_not_found() {
        let other = PathRecord {
            content: Some([8; 32]),
            ..record_by(1).unwrap()
        };
        let chosen = choose("public/x", Some(other), at(&["public/x"]));
        assert_eq!(chosen, Err(BlocksRefusal::NotFound));
        let deleted = PathRecord {
            content: None,
            ..record_by(1).unwrap()
        };
        let chosen = choose("public/x", Some(deleted), at(&["public/x"]));
        assert_eq!(chosen, Err(BlocksRefusal::NotFound));
    }

    #[test]
    fn content_being_fetched_is_answered_as_such() {
        let chosen = choose("public/x", record_by(1), Some(Located::Fetching));
        assert_eq!(chosen, Err(BlocksRefusal::Fetching));
        let not_recorded_yet = choose("public/x", None, Some(Located::Fetching));
        assert_eq!(not_recorded_yet, Err(BlocksRefusal::Fetching));
    }

    #[test]
    fn content_held_nowhere_is_not_found() {
        let chosen = choose("public/x", record_by(1), None);
        assert_eq!(chosen, Err(BlocksRefusal::NotFound));
    }

    #[test]
    fn an_unknown_author_may_read_nothing() {
        let chosen = choose("public/x", record_by(9), at(&["public/y"]));
        assert_eq!(chosen, Err(BlocksRefusal::Denied));
        let chosen = choose("public/x", record_by(9), at(&["public/y", "public/x"]));
        assert_eq!(chosen, Ok(place("public/x")));
    }

    #[test]
    fn a_peer_barred_from_the_path_or_folder_is_denied() {
        let chosen = choose("secret/x", record_by(1), at(&["secret/x"]));
        assert_eq!(chosen, Err(BlocksRefusal::Denied));
        let q = path("public/x");
        let stranger = choose_from(
            &Policy::new(true),
            &device(5),
            request(Some(&q)),
            record_by(1),
            at(&["public/x"]),
        );
        assert_eq!(stranger, Err(BlocksRefusal::Denied));
    }

    #[test]
    fn hash_only_requests_are_served_only_without_path_rules() {
        for (path_rules, expected) in [
            (false, Ok(place("private/y"))),
            (true, Err(BlocksRefusal::Denied)),
        ] {
            let policy = Policy::new(path_rules);
            let chosen = choose_from(&policy, &device(1), request(None), None, at(&["private/y"]));
            assert_eq!(chosen, expected, "path rules: {path_rules}");
            assert_eq!(
                may_serve(&policy, &device(1), request(None)),
                !path_rules,
                "path rules: {path_rules}"
            );
        }
        let without = choose_from(&Policy::new(false), &device(1), request(None), None, None);
        assert_eq!(without, Err(BlocksRefusal::NotFound));
    }

    #[test]
    fn may_serve_checks_the_requested_path() {
        let policy = Policy::new(true);
        let (secret, public) = (path("secret/x"), path("public/x"));
        assert!(!may_serve(&policy, &device(1), request(Some(&secret))));
        assert!(may_serve(&policy, &device(1), request(Some(&public))));
        assert!(!may_serve(&policy, &device(5), request(Some(&public))));
    }
}

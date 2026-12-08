// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Known answers come from an independent Python script (hashlib, hmac and the BIP39 English
//! list from the bip39 crate), itself checked against the official BIP39 and RFC 5869 vectors.

use syncroh_core::crypto::{CryptoError, Fingerprint};
use syncroh_core::invite::{
    INVITE_SECRET_LEN, INVITE_WORD_COUNT, InviteSecret, PairRole, PairTranscript,
};

const COUNTING_WORDS: &str =
    "abandon amount liar amount expire adjust cage candy arch gather drum buyer";

fn counting_secret() -> InviteSecret {
    InviteSecret::from_bytes(&std::array::from_fn(|index| index as u8))
}

fn transcript() -> PairTranscript {
    PairTranscript {
        exporter: [0x11; 32],
        joiner: Fingerprint::from_bytes([0x22; 48]),
        joiner_endpoint: [0x33; 32],
        inviter: Fingerprint::from_bytes([0x44; 48]),
        root: Fingerprint::from_bytes([0x55; 48]),
        cluster_id: Fingerprint::from_bytes([0x66; 48]),
    }
}

fn hex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), N * 2);
    std::array::from_fn(|index| u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap())
}

#[test]
fn words_match_known_vectors() {
    assert_eq!(INVITE_SECRET_LEN, 16);
    assert_eq!(INVITE_WORD_COUNT, 12);
    assert_eq!(counting_secret().to_words().join(" "), COUNTING_WORDS);

    let cases: [([u8; 16], &str); 3] = [
        (
            [0; 16],
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon about",
        ),
        (
            [0x7f; 16],
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
        ),
        (
            [0x80; 16],
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
        ),
    ];
    for (bytes, words) in cases {
        let secret = InviteSecret::from_bytes(&bytes);
        assert_eq!(secret.to_words().join(" "), words);
        let parsed: Vec<&str> = words.split_whitespace().collect();
        assert_eq!(
            InviteSecret::from_words(&parsed).unwrap().as_bytes(),
            &bytes
        );
    }
}

#[test]
fn words_round_trip() {
    let secret = InviteSecret::generate().unwrap();
    let words = secret.to_words();
    assert_eq!(
        InviteSecret::from_words(&words).unwrap().as_bytes(),
        secret.as_bytes()
    );
    assert_ne!(
        InviteSecret::generate().unwrap().as_bytes(),
        secret.as_bytes()
    );
}

#[test]
fn words_reject_bad_input() {
    let words: Vec<&str> = COUNTING_WORDS.split_whitespace().collect();

    let mut bad_checksum = words.clone();
    bad_checksum[11] = "buzz";
    assert!(matches!(
        InviteSecret::from_words(&bad_checksum),
        Err(CryptoError::BadChecksum)
    ));

    let mut unknown = words.clone();
    unknown[4] = "notaword";
    assert!(matches!(
        InviteSecret::from_words(&unknown),
        Err(CryptoError::UnknownWord { position: 4 })
    ));

    for count in [0, 11, 13, 24] {
        let wrong: Vec<&str> = words.iter().cycle().take(count).copied().collect();
        let error = InviteSecret::from_words(&wrong).unwrap_err();
        assert!(
            matches!(error, CryptoError::WrongInviteWordCount(got) if got == count),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            format!("expected 12 invite words, got {count}")
        );
    }
}

#[test]
fn keys_match_known_vectors() {
    let secret = counting_secret();
    assert_eq!(
        *secret.address_key().unwrap(),
        hex::<32>("658febd1ab00ae3e37c0df8ea27581c68c255ca49480ab3007484568ce58abe8")
    );

    // MAC key (HKDF, 48 bytes): 84c4685d…ceb3dc8c; checked through the tags it produces.
    let mac_key = secret.mac_key().unwrap();
    assert_eq!(
        mac_key.sign(&transcript().digest(PairRole::Joiner)),
        hex::<48>(
            "8c6893b7e399710e98d5903b3011d91d2d3a555cf90430d02dba814e5f4b8c3fe23b937562fa0ae2a4d4e38e76151bfd"
        )
    );
    assert_eq!(
        mac_key.sign(&transcript().digest(PairRole::Inviter)),
        hex::<48>(
            "33be309beea8f65c781c6caa5a9edc2a0d3687f0f5ddd3c0a2ba9a309076be0c934f2aa16f9f10a911ded928c6dc0eb3"
        )
    );
}

#[test]
fn digest_matches_known_vectors() {
    assert_eq!(
        transcript().digest(PairRole::Joiner),
        hex::<48>(
            "82f38afda9236a4fece9cdbc5422ffdb8d59fa7fb4b1b4732d5856347120f2a5a1c1a22b788ca96e937823968c5d5b5f"
        )
    );
    assert_eq!(
        transcript().digest(PairRole::Inviter),
        hex::<48>(
            "d925960edecce8b50292f3ce7184a084279faa1583154c6076fcbf56e11760c787a1643bcdb7127cd065a82f5211ab73"
        )
    );
}

#[test]
fn digest_binds_every_field_and_the_role() {
    let base = transcript();
    let changed = [
        PairTranscript {
            exporter: [0x12; 32],
            ..base
        },
        PairTranscript {
            joiner: Fingerprint::from_bytes([0x23; 48]),
            ..base
        },
        PairTranscript {
            joiner_endpoint: [0x34; 32],
            ..base
        },
        PairTranscript {
            inviter: Fingerprint::from_bytes([0x45; 48]),
            ..base
        },
        PairTranscript {
            root: Fingerprint::from_bytes([0x56; 48]),
            ..base
        },
        PairTranscript {
            cluster_id: Fingerprint::from_bytes([0x67; 48]),
            ..base
        },
        PairTranscript {
            joiner: base.inviter,
            inviter: base.joiner,
            ..base
        },
    ];
    let mut digests = vec![
        base.digest(PairRole::Joiner),
        base.digest(PairRole::Inviter),
    ];
    for transcript in changed {
        digests.push(transcript.digest(PairRole::Joiner));
        digests.push(transcript.digest(PairRole::Inviter));
    }
    for (index, digest) in digests.iter().enumerate() {
        assert!(
            !digests[index + 1..].contains(digest),
            "digest {index} repeats"
        );
    }
}

#[test]
fn mac_verify_rejects_tampering() {
    let mac_key = counting_secret().mac_key().unwrap();
    let digest = transcript().digest(PairRole::Joiner);
    let tag = mac_key.sign(&digest);
    assert!(mac_key.verify(&digest, &tag));

    for bit in [0, 7, 200, 383] {
        let mut flipped = tag;
        flipped[bit / 8] ^= 1 << (bit % 8);
        assert!(!mac_key.verify(&digest, &flipped), "tag bit {bit}");

        let mut other_digest = digest;
        other_digest[bit / 8] ^= 1 << (bit % 8);
        assert!(!mac_key.verify(&other_digest, &tag), "digest bit {bit}");
    }

    assert!(!mac_key.verify(&digest, &tag[..47]));
    assert!(!mac_key.verify(&digest, &[tag.as_slice(), &[0]].concat()));
    assert!(!mac_key.verify(&digest, &[]));

    let other_key = InviteSecret::from_bytes(&[0xaa; 16]).mac_key().unwrap();
    assert!(!other_key.verify(&digest, &tag));
}

#[test]
fn debug_hides_secrets() {
    let secret = counting_secret();
    assert_eq!(format!("{secret:?}"), "InviteSecret(..)");
    assert_eq!(format!("{:?}", secret.mac_key().unwrap()), "MacKey(..)");
}

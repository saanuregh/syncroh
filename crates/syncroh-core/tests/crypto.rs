// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use syncroh_core::crypto::{
    AlgorithmId, CryptoError, Seed, Signature, SignatureList, SigningKey, seed_to_words, verify,
    words_to_seed,
};

fn zero_seed_words() -> Vec<&'static str> {
    let mut words = vec!["abandon"; 23];
    words.push("art");
    words
}

#[test]
fn words_roundtrip() {
    let zero = Seed::from_bytes(&[0u8; 32]);
    assert_eq!(seed_to_words(&zero).to_vec(), zero_seed_words());
    let decoded = words_to_seed(&zero_seed_words()).unwrap();
    assert_eq!(decoded.as_bytes(), &[0u8; 32]);

    let seed = Seed::generate().unwrap();
    let words = seed_to_words(&seed);
    let decoded = words_to_seed(&words).unwrap();
    assert_eq!(decoded.as_bytes(), seed.as_bytes());
}

#[test]
fn words_reject_bad_checksum() {
    let mut words = zero_seed_words();
    words[23] = "abandon";
    assert!(matches!(
        words_to_seed(&words),
        Err(CryptoError::BadChecksum)
    ));

    let mut unknown = zero_seed_words();
    unknown[5] = "notaword";
    assert!(matches!(
        words_to_seed(&unknown),
        Err(CryptoError::UnknownWord { position: 5 })
    ));

    let short = &zero_seed_words()[..12];
    assert!(matches!(
        words_to_seed(short),
        Err(CryptoError::WrongWordCount(12))
    ));
}

#[test]
fn derive_is_deterministic_per_label() {
    let seed = Seed::from_bytes(&[7u8; 32]);
    let root = SigningKey::from_seed(&seed, "root").unwrap().public();
    let root_again = SigningKey::from_seed(&seed, "root").unwrap().public();
    let device = SigningKey::from_seed(&seed, "device").unwrap().public();
    assert_eq!(root, root_again);
    assert_ne!(root, device);

    assert_eq!(
        seed.derive("root").unwrap().as_bytes(),
        seed.derive("root").unwrap().as_bytes()
    );
    assert_ne!(seed.derive("root").unwrap().as_bytes(), seed.as_bytes());

    let other_seed = Seed::from_bytes(&[8u8; 32]);
    let other_root = SigningKey::from_seed(&other_seed, "root").unwrap().public();
    assert_ne!(root, other_root);

    assert_eq!(
        root.fingerprint().to_string(),
        "bd2367c21e178a85260a487954d657e0ac0480763154058d821971f189d4a35c6f79446455ac588f1e09968a34859aab"
    );

    assert!(matches!(
        SigningKey::from_seed(&seed, ""),
        Err(CryptoError::EmptyLabel)
    ));
}

#[test]
fn sign_verify_roundtrip() {
    let key = SigningKey::from_seed(&Seed::generate().unwrap(), "device").unwrap();
    let public = key.public();
    let signature = key.sign("log-entry", b"hello").unwrap();
    assert_eq!(signature.alg(), AlgorithmId::MlDsa87);
    verify(&public, "log-entry", b"hello", &signature).unwrap();

    assert!(matches!(
        verify(&public, "log-entry", b"hellO", &signature),
        Err(CryptoError::BadSignature(_))
    ));
    let other = SigningKey::from_seed(&Seed::generate().unwrap(), "device")
        .unwrap()
        .public();
    assert!(matches!(
        verify(&other, "log-entry", b"hello", &signature),
        Err(CryptoError::BadSignature(_))
    ));
}

#[test]
fn verify_rejects_other_domain() {
    let key = SigningKey::from_seed(&Seed::from_bytes(&[1u8; 32]), "root").unwrap();
    let public = key.public();
    let signature = key.sign("cert", b"payload").unwrap();
    assert!(matches!(
        verify(&public, "log-entry", b"payload", &signature),
        Err(CryptoError::BadSignature(_))
    ));

    for bad in ["", "a/b", "Cert", "nul\0"] {
        assert!(matches!(
            key.sign(bad, b"payload"),
            Err(CryptoError::InvalidDomain(_))
        ));
        assert!(matches!(
            verify(&public, bad, b"payload", &signature),
            Err(CryptoError::InvalidDomain(_))
        ));
    }
}

#[test]
fn signature_list_requires_known_algorithm() {
    assert_eq!(AlgorithmId::try_from(1).unwrap(), AlgorithmId::MlDsa87);
    assert_eq!(AlgorithmId::MlDsa87.id(), 1);
    for unknown in [0u16, 2, u16::MAX] {
        assert!(matches!(
            AlgorithmId::try_from(unknown),
            Err(CryptoError::UnknownAlgorithm(id)) if id == unknown
        ));
    }

    let root = SigningKey::from_seed(&Seed::from_bytes(&[2u8; 32]), "root").unwrap();
    let device = SigningKey::from_seed(&Seed::from_bytes(&[2u8; 32]), "device").unwrap();
    let signature = root.sign("cert", b"member").unwrap();

    let mut list = SignatureList::new();
    list.push(root.public().fingerprint(), signature.clone());
    list.verify_signer(&root.public(), "cert", b"member")
        .unwrap();
    assert!(matches!(
        list.verify_signer(&device.public(), "cert", b"member"),
        Err(CryptoError::MissingSignature(_))
    ));

    let mut forged = SignatureList::new();
    forged.push(
        root.public().fingerprint(),
        Signature::from_bytes(AlgorithmId::MlDsa87, vec![0u8; signature.as_bytes().len()]),
    );
    assert!(matches!(
        forged.verify_signer(&root.public(), "cert", b"member"),
        Err(CryptoError::BadSignature(_))
    ));
}

#[test]
fn words_match_known_vectors() {
    let trezor = Seed::from_bytes(&[0x7f; 32]);
    assert_eq!(
        seed_to_words(&trezor).join(" "),
        "legal winner thank year wave sausage worth useful legal winner thank year wave sausage \
         worth useful legal winner thank year wave sausage worth title"
    );

    let counting: [u8; 32] = std::array::from_fn(|index| index as u8);
    let words = seed_to_words(&Seed::from_bytes(&counting));
    assert_eq!(
        words.join(" "),
        "abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math \
         era live bid rhythm alien crouch range attend journey unaware"
    );
    assert_eq!(words_to_seed(&words).unwrap().as_bytes(), &counting);
}

#[test]
fn derive_matches_known_vector() {
    let derived = Seed::from_bytes(&[7u8; 32]).derive("root").unwrap();
    assert_eq!(
        derived.as_bytes(),
        &hex32("7b993329e1b8e41f71b3da575ed246dbf5b7e75579d814ac8592258f1751251a")
    );
}

fn hex32(text: &str) -> [u8; 32] {
    std::array::from_fn(|index| u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap())
}

#[test]
fn words_errors_keep_their_messages() {
    let message = |words: &[&str]| words_to_seed(words).unwrap_err().to_string();
    assert_eq!(
        message(&zero_seed_words()[..12]),
        "expected 24 recovery words, got 12"
    );
    let mut unknown = zero_seed_words();
    unknown[3] = "notaword";
    assert_eq!(
        message(&unknown),
        "recovery word 3 is not in the BIP39 English word list"
    );
    assert_eq!(
        message(&["abandon"; 24]),
        "recovery words have a bad checksum"
    );
}

// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Hashes, key derivation, ML-DSA-87 signatures and recovery words.

use std::fmt;

use aws_lc_rs::digest::{self, SHA256, SHA384};
use aws_lc_rs::error::{KeyRejected, Unspecified};
use aws_lc_rs::hkdf::{HKDF_SHA384, KeyType, Salt};
use aws_lc_rs::rand;
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use zeroize::Zeroizing;

use crate::invite::INVITE_WORD_COUNT;

pub const SEED_LEN: usize = 32;
pub const FINGERPRINT_LEN: usize = 48;
pub const WORD_COUNT: usize = 24;

const HKDF_SALT: &[u8] = b"syncroh/v1";
const BITS_PER_WORD: usize = 11;
/// The longest entropy (a seed) plus one byte, enough for its checksum of at most 8 bits.
const MAX_ENTROPY_AND_CHECKSUM_LEN: usize = SEED_LEN + 1;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("expected {WORD_COUNT} recovery words, got {0}")]
    WrongWordCount(usize),
    #[error("expected {INVITE_WORD_COUNT} invite words, got {0}")]
    WrongInviteWordCount(usize),
    #[error("recovery word {position} is not in the BIP39 English word list")]
    UnknownWord { position: usize },
    #[error("recovery words have a bad checksum")]
    BadChecksum,
    #[error("key derivation label must not be empty")]
    EmptyLabel,
    #[error("signature domain {0:?} must be non-empty ASCII lowercase letters, digits or '-'")]
    InvalidDomain(String),
    #[error("unknown signature algorithm id {0}")]
    UnknownAlgorithm(u16),
    #[error("key algorithm {key:?} does not match signature algorithm {signature:?}")]
    AlgorithmMismatch {
        key: AlgorithmId,
        signature: AlgorithmId,
    },
    #[error("public key for {algorithm:?} must be {expected} bytes, got {actual}")]
    PublicKeyLength {
        algorithm: AlgorithmId,
        expected: usize,
        actual: usize,
    },
    #[error("no signature from signer {0:?}")]
    MissingSignature(Fingerprint),
    #[error("signature does not verify")]
    BadSignature(#[source] Unspecified),
    #[error("key derivation failed")]
    Derive(#[source] Unspecified),
    #[error("random number generation failed")]
    Random(#[source] Unspecified),
    #[error("signing failed")]
    Sign(#[source] Unspecified),
    #[error("signing key rejected")]
    KeyRejected(#[source] KeyRejected),
}

/// Concatenates `parts` without separators; callers own any framing.
pub fn sha384(parts: &[&[u8]]) -> [u8; 48] {
    let mut context = digest::Context::new(&SHA384);
    for part in parts {
        context.update(part);
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(context.finish().as_ref());
    out
}

pub struct Seed(Zeroizing<[u8; SEED_LEN]>);

impl Seed {
    pub fn generate() -> Result<Seed, CryptoError> {
        let mut bytes = Zeroizing::new([0u8; SEED_LEN]);
        rand::fill(bytes.as_mut()).map_err(CryptoError::Random)?;
        Ok(Seed(bytes))
    }

    pub fn from_bytes(bytes: &[u8; SEED_LEN]) -> Seed {
        Seed(Zeroizing::new(*bytes))
    }

    pub fn as_bytes(&self) -> &[u8; SEED_LEN] {
        &self.0
    }

    /// See [`derive_key`].
    pub fn derive(&self, label: &str) -> Result<Seed, CryptoError> {
        let mut out = Zeroizing::new([0u8; SEED_LEN]);
        derive_key(self.as_bytes(), label, out.as_mut())?;
        Ok(Seed(out))
    }
}

/// HKDF-SHA-384 with salt `syncroh/v1` and the label as info, filling `out`. The fixed salt
/// satisfies the FIPS rule against empty salts and keeps these keys apart from other HKDF uses
/// of the same input key.
pub(crate) fn derive_key(input: &[u8], label: &str, out: &mut [u8]) -> Result<(), CryptoError> {
    if label.is_empty() {
        return Err(CryptoError::EmptyLabel);
    }
    let prk = Salt::new(HKDF_SHA384, HKDF_SALT).extract(input);
    let info = [label.as_bytes()];
    prk.expand(&info, OutputLength(out.len()))
        .and_then(|okm| okm.fill(out))
        .map_err(CryptoError::Derive)
}

impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Seed(..)")
    }
}

struct OutputLength(usize);

impl KeyType for OutputLength {
    fn len(&self) -> usize {
        self.0
    }
}

/// Encodes the seed as 24 BIP39 English words: 256 bits of seed plus the first 8 bits of its
/// SHA-256 as the checksum, split into 11-bit word indices.
pub fn seed_to_words(seed: &Seed) -> [&'static str; WORD_COUNT] {
    entropy_to_words(seed.as_bytes())
}

pub fn words_to_seed(words: &[&str]) -> Result<Seed, CryptoError> {
    words_to_entropy::<SEED_LEN, WORD_COUNT>(words, CryptoError::WrongWordCount).map(Seed)
}

/// Encodes `entropy` as BIP39 English words: the entropy followed by the first `ENTROPY / 4`
/// bits of its SHA-256 as the checksum, split into 11-bit word indices. 16 bytes give 12 words
/// (4-bit checksum), 32 bytes give 24 words (8-bit checksum).
pub(crate) fn entropy_to_words<const ENTROPY: usize, const WORDS: usize>(
    entropy: &[u8; ENTROPY],
) -> [&'static str; WORDS] {
    const { assert_bip39_lengths(ENTROPY, WORDS) };
    let word_list = bip39::Language::English.word_list();
    let mut buffer = Zeroizing::new([0u8; MAX_ENTROPY_AND_CHECKSUM_LEN]);
    let bits = &mut buffer[..=ENTROPY];
    bits[..ENTROPY].copy_from_slice(entropy);
    bits[ENTROPY] = bip39_checksum(entropy);
    std::array::from_fn(|position| word_list[usize::from(read_word_index(bits, position))])
}

/// Decodes words made by [`entropy_to_words`]. Checks, in order: the word count (reported
/// through `wrong_count`), each word against the list, then the checksum.
pub(crate) fn words_to_entropy<const ENTROPY: usize, const WORDS: usize>(
    words: &[&str],
    wrong_count: fn(usize) -> CryptoError,
) -> Result<Zeroizing<[u8; ENTROPY]>, CryptoError> {
    const { assert_bip39_lengths(ENTROPY, WORDS) };
    if words.len() != WORDS {
        return Err(wrong_count(words.len()));
    }
    let language = bip39::Language::English;
    let mut buffer = Zeroizing::new([0u8; MAX_ENTROPY_AND_CHECKSUM_LEN]);
    let bits = &mut buffer[..=ENTROPY];
    for (position, word) in words.iter().enumerate() {
        let index = language
            .find_word(word)
            .ok_or(CryptoError::UnknownWord { position })?;
        write_word_index(bits, position, index);
    }
    let mut entropy = Zeroizing::new([0u8; ENTROPY]);
    entropy.copy_from_slice(&bits[..ENTROPY]);
    if bits[ENTROPY] != bip39_checksum(entropy.as_ref()) {
        return Err(CryptoError::BadChecksum);
    }
    Ok(entropy)
}

/// BIP39 allows 16 to 32 bytes of entropy in steps of 4, each word holding 11 bits.
const fn assert_bip39_lengths(entropy: usize, words: usize) {
    assert!(entropy >= 16 && entropy <= SEED_LEN && entropy.is_multiple_of(4));
    assert!(words * BITS_PER_WORD == entropy * 8 + entropy / 4);
}

/// The first `entropy.len() / 4` bits of SHA-256(entropy), left-aligned, other bits zero.
fn bip39_checksum(entropy: &[u8]) -> u8 {
    let checksum_bits = entropy.len() / 4;
    digest::digest(&SHA256, entropy).as_ref()[0] & (0xffu8 << (8 - checksum_bits))
}

fn read_word_index(bits: &[u8], position: usize) -> u16 {
    let start = position * BITS_PER_WORD;
    (start..start + BITS_PER_WORD).fold(0u16, |index, bit| {
        let value = (bits[bit / 8] >> (7 - bit % 8)) & 1;
        (index << 1) | u16::from(value)
    })
}

fn write_word_index(bits: &mut [u8], position: usize, index: u16) {
    let start = position * BITS_PER_WORD;
    for offset in 0..BITS_PER_WORD {
        if (index >> (BITS_PER_WORD - 1 - offset)) & 1 == 1 {
            let bit = start + offset;
            bits[bit / 8] |= 1 << (7 - bit % 8);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum AlgorithmId {
    MlDsa87 = 1,
}

impl AlgorithmId {
    pub fn id(self) -> u16 {
        self as u16
    }
}

impl TryFrom<u16> for AlgorithmId {
    type Error = CryptoError;

    fn try_from(id: u16) -> Result<Self, CryptoError> {
        match id {
            1 => Ok(AlgorithmId::MlDsa87),
            unknown => Err(CryptoError::UnknownAlgorithm(unknown)),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint([u8; FINGERPRINT_LEN]);

impl Fingerprint {
    pub fn from_bytes(bytes: [u8; FINGERPRINT_LEN]) -> Fingerprint {
        Fingerprint(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; FINGERPRINT_LEN] {
        &self.0
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({self})")
    }
}

/// Holds the raw FIPS 204 encoding only. aws-lc-rs also accepts DER keys, so the length check
/// keeps one encoding, and therefore one fingerprint, per key.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    alg: AlgorithmId,
    bytes: Vec<u8>,
}

impl PublicKey {
    pub fn from_bytes(alg: AlgorithmId, bytes: Vec<u8>) -> Result<PublicKey, CryptoError> {
        let expected = match alg {
            AlgorithmId::MlDsa87 => ML_DSA_87_SIGNING.public_key_len(),
        };
        if bytes.len() != expected {
            return Err(CryptoError::PublicKeyLength {
                algorithm: alg,
                expected,
                actual: bytes.len(),
            });
        }
        Ok(PublicKey { alg, bytes })
    }

    pub fn alg(&self) -> AlgorithmId {
        self.alg
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint(sha384(&[&self.bytes]))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("alg", &self.alg)
            .field("fingerprint", &self.fingerprint())
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Signature {
    alg: AlgorithmId,
    bytes: Vec<u8>,
}

impl Signature {
    pub fn from_bytes(alg: AlgorithmId, bytes: Vec<u8>) -> Signature {
        Signature { alg, bytes }
    }

    pub fn alg(&self) -> AlgorithmId {
        self.alg
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signature")
            .field("alg", &self.alg)
            .field("len", &self.bytes.len())
            .finish()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignatureList(Vec<(Fingerprint, Signature)>);

impl SignatureList {
    pub fn new() -> SignatureList {
        SignatureList::default()
    }

    pub fn push(&mut self, signer: Fingerprint, signature: Signature) {
        self.0.push((signer, signature));
    }

    pub fn entries(&self) -> &[(Fingerprint, Signature)] {
        &self.0
    }

    pub fn verify_signer(
        &self,
        key: &PublicKey,
        domain: &str,
        msg: &[u8],
    ) -> Result<(), CryptoError> {
        let signer = key.fingerprint();
        let (_, signature) = self
            .0
            .iter()
            .find(|(fingerprint, _)| *fingerprint == signer)
            .ok_or(CryptoError::MissingSignature(signer))?;
        verify(key, domain, msg, signature)
    }
}

pub struct SigningKey {
    key_pair: PqdsaKeyPair,
}

impl SigningKey {
    /// Builds the ML-DSA-87 key from `seed.derive(label)`, never from the seed itself, so other
    /// algorithms can later derive their keys from the same words.
    pub fn from_seed(seed: &Seed, label: &str) -> Result<SigningKey, CryptoError> {
        let derived = seed.derive(label)?;
        let key_pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, derived.as_bytes())
            .map_err(CryptoError::KeyRejected)?;
        Ok(SigningKey { key_pair })
    }

    pub fn public(&self) -> PublicKey {
        PublicKey {
            alg: AlgorithmId::MlDsa87,
            bytes: self.key_pair.public_key().as_ref().to_vec(),
        }
    }

    pub fn sign(&self, domain: &str, msg: &[u8]) -> Result<Signature, CryptoError> {
        let signed = domain_separated(domain, msg)?;
        let mut bytes = vec![0u8; ML_DSA_87_SIGNING.signature_len()];
        let len = self
            .key_pair
            .sign(&signed, &mut bytes)
            .map_err(CryptoError::Sign)?;
        bytes.truncate(len);
        Ok(Signature {
            alg: AlgorithmId::MlDsa87,
            bytes,
        })
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("fingerprint", &self.public().fingerprint())
            .finish_non_exhaustive()
    }
}

pub fn verify(
    key: &PublicKey,
    domain: &str,
    msg: &[u8],
    sig: &Signature,
) -> Result<(), CryptoError> {
    if key.alg != sig.alg {
        return Err(CryptoError::AlgorithmMismatch {
            key: key.alg,
            signature: sig.alg,
        });
    }
    let signed = domain_separated(domain, msg)?;
    let algorithm = match key.alg {
        AlgorithmId::MlDsa87 => &ML_DSA_87,
    };
    UnparsedPublicKey::new(algorithm, &key.bytes)
        .verify(&signed, &sig.bytes)
        .map_err(CryptoError::BadSignature)
}

/// Builds `"syncroh/" || domain || "/v1" || 0x00 || msg`. Domains hold no `/` or NUL, so the
/// first `/` after the prefix ends the domain, and the NUL ends the version, keeping a future
/// `v10` apart from `v1` followed by a message starting with `0`.
fn domain_separated(domain: &str, msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let valid = !domain.is_empty()
        && domain
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    if !valid {
        return Err(CryptoError::InvalidDomain(domain.to_owned()));
    }
    const PREFIX: &[u8] = b"syncroh/";
    const SUFFIX: &[u8] = b"/v1\0";
    let mut signed = Vec::with_capacity(PREFIX.len() + domain.len() + SUFFIX.len() + msg.len());
    signed.extend_from_slice(PREFIX);
    signed.extend_from_slice(domain.as_bytes());
    signed.extend_from_slice(SUFFIX);
    signed.extend_from_slice(msg);
    Ok(signed)
}

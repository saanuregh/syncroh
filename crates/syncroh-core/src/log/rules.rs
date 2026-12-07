// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The static checks of one entry against its branch: who may sign it and what its spec must
//! satisfy.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::entry::SIGNATURE_DOMAIN;
use super::{Entry, LogError, LogHash, TrustState};
use crate::crypto::{Fingerprint, PublicKey, verify};
use crate::spec::{ClusterSpec, EffectiveSpec};

pub(super) fn demoted(before: BTreeSet<Fingerprint>, spec: &ClusterSpec) -> BTreeSet<Fingerprint> {
    let after: BTreeSet<_> = spec
        .admins
        .iter()
        .filter_map(|name| spec.device(name).map(|device| device.fingerprint))
        .collect();
    before.difference(&after).copied().collect()
}

/// The state after a spec change: `rooted`'s root and rotation, `spec`, and `certificates`
/// minus the demoted admins'.
pub(super) fn with_spec(
    rooted: &TrustState,
    spec: &ClusterSpec,
    mut certificates: BTreeMap<Fingerprint, PublicKey>,
    demoted: &BTreeSet<Fingerprint>,
) -> TrustState {
    certificates.retain(|fp, _| !demoted.contains(fp));
    TrustState {
        root: rooted.root.clone(),
        rotation: rooted.rotation,
        spec: Arc::new(spec.clone()),
        certificates,
    }
}

/// `min_version` never goes below what the branch (or both merged branches) required.
pub(super) fn check_min_version(spec: &ClusterSpec, required: u32) -> Result<(), LogError> {
    if spec.min_version < required {
        return Err(LogError::MinVersionLowered {
            from: required,
            to: spec.min_version,
        });
    }
    Ok(())
}

pub(super) fn signers<'a>(
    keys: impl IntoIterator<Item = &'a PublicKey>,
) -> BTreeMap<Fingerprint, PublicKey> {
    keys.into_iter()
        .map(|key| (key.fingerprint(), key.clone()))
        .collect()
}

/// The root plus every effective admin whose certificate key is known.
pub(super) fn authorities(
    state: &TrustState,
    effective: &EffectiveSpec,
) -> BTreeMap<Fingerprint, PublicKey> {
    let admins = effective
        .admins
        .iter()
        .filter_map(|fp| state.certificates.get(fp));
    signers(admins.chain([&state.root]))
}

/// Every signature must come from an allowed signer and verify; at least one is required.
pub(super) fn check_signatures(
    entry: &Entry,
    hash: LogHash,
    allowed: &BTreeMap<Fingerprint, PublicKey>,
) -> Result<(), LogError> {
    let signatures = entry.signatures.entries();
    if signatures.is_empty() {
        return Err(LogError::Unsigned);
    }
    let mut seen = BTreeSet::new();
    for (signer, signature) in signatures {
        if !seen.insert(*signer) {
            return Err(LogError::DuplicateSigner(*signer));
        }
        let key = allowed.get(signer).ok_or(LogError::UnauthorizedSigner {
            signer: *signer,
            kind: entry.body.kind(),
        })?;
        verify(key, SIGNATURE_DOMAIN, hash.as_bytes(), signature)?;
    }
    Ok(())
}

pub(super) fn check_spec(
    spec: &ClusterSpec,
    parent: LogHash,
    certificates: &BTreeMap<Fingerprint, PublicKey>,
) -> Result<(), LogError> {
    spec.validate()?;
    match spec.base {
        None => return Err(LogError::MissingBase),
        Some(base) if base != parent => return Err(LogError::StaleBase { base, head: parent }),
        Some(_) => {}
    }
    for name in &spec.admins {
        let certified = spec
            .device(name)
            .is_some_and(|device| certificates.contains_key(&device.fingerprint));
        if !certified {
            return Err(LogError::AdminNotCertified(name.clone()));
        }
    }
    Ok(())
}

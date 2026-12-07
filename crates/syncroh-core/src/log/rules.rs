// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The static checks of one entry against its branch: who may sign it, what its spec must
//! satisfy, and the branch state after it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::entry::{FIRST_VERSION, SIGNATURE_DOMAIN};
use super::threshold::{THRESHOLD_VERSION, Threshold, enforced, threshold};
use super::{Entry, EntryBody, Log, LogError, LogHash, TrustState};
use crate::crypto::{Fingerprint, PublicKey, verify};
use crate::spec::{ClusterSpec, EffectiveSpec};

/// The fingerprints of the devices `spec` names as admins.
pub(super) fn admin_fingerprints(spec: &ClusterSpec) -> BTreeSet<Fingerprint> {
    spec.admins
        .iter()
        .filter_map(|name| spec.device(name).map(|device| device.fingerprint))
        .collect()
}

pub(super) fn demoted(before: BTreeSet<Fingerprint>, spec: &ClusterSpec) -> BTreeSet<Fingerprint> {
    before
        .difference(&admin_fingerprints(spec))
        .copied()
        .collect()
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

/// The spec's `base` must be `head`, the entry it was built on (decision 50).
pub fn check_base(spec: &ClusterSpec, head: LogHash) -> Result<(), LogError> {
    match spec.base {
        None => Err(LogError::MissingBase),
        Some(base) if base != head => Err(LogError::StaleBase { base, head }),
        Some(_) => Ok(()),
    }
}

/// Checks the spec of an entry of `version` on entry `parent`.
pub(super) fn check_spec(
    spec: &ClusterSpec,
    version: u32,
    parent: LogHash,
    certificates: &BTreeMap<Fingerprint, PublicKey>,
) -> Result<(), LogError> {
    if version == FIRST_VERSION {
        spec.validate_as_version_one()?;
    } else {
        spec.validate()?;
    }
    check_base(spec, parent)?;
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

impl Log {
    /// Checks `entry`'s signers and contents against its own branch and returns the branch
    /// state after it, the admin keys it revokes or demotes, and its threshold when it is held
    /// to one.
    pub(super) fn next_state(
        &self,
        entry: &Entry,
        hash: LogHash,
        parents: &[usize],
    ) -> Result<(TrustState, BTreeSet<Fingerprint>, Option<Threshold>), LogError> {
        let parent = &self.nodes[parents[0]].state;
        let needed = entry.body.needed_version();
        if entry.version < needed {
            return Err(LogError::NeedsVersion {
                kind: entry.body.kind(),
                needed,
            });
        }
        let held = enforced(entry, &parent.spec);
        let threshold_of = |effective: &EffectiveSpec| {
            held.then(|| {
                threshold(
                    &entry.body,
                    &parent.spec,
                    &effective.admins,
                    effective.approvals,
                )
            })
        };
        match &entry.body {
            EntryBody::Genesis { .. } => Err(LogError::UnexpectedGenesis),
            EntryBody::AdminCert { device, key } => {
                check_signatures(entry, hash, &signers([&parent.root]))?;
                if key.fingerprint() != *device {
                    return Err(LogError::CertificateKeyMismatch(*device));
                }
                let mut next = parent.clone();
                next.certificates.insert(*device, key.clone());
                Ok((next, BTreeSet::new(), None))
            }
            EntryBody::AdminRevoke { device } => {
                let effective = parent.effective();
                check_signatures(entry, hash, &authorities(parent, &effective))?;
                let mut next = parent.clone();
                if next.certificates.remove(device).is_none() {
                    return Err(LogError::NotAnAdmin(*device));
                }
                let spec = Arc::make_mut(&mut next.spec);
                let revoked: BTreeSet<_> = spec
                    .devices
                    .iter()
                    .filter(|d| d.fingerprint == *device)
                    .map(|d| d.name.clone())
                    .collect();
                spec.admins.retain(|name| !revoked.contains(name));
                if entry.version >= THRESHOLD_VERSION {
                    spec.min_version = spec.min_version.max(THRESHOLD_VERSION);
                }
                Ok((next, BTreeSet::from([*device]), threshold_of(&effective)))
            }
            EntryBody::Merge { other_parent, spec } if parents.len() == 2 => {
                let (first, second) = (parents[0], parents[1]);
                if self.is_ancestor(first, second) || self.is_ancestor(second, first) {
                    return Err(LogError::NotAFork(entry.parent, *other_parent));
                }
                let (side, competing) = self.merge_side(entry, first, second)?;
                let rooted = &self.nodes[side].state;
                let other = &self.nodes[second].state;
                // Competing rotations: the side whose root signs is the only state kept.
                let (effective, allowed, certificates, before) = if competing {
                    let effective = rooted.effective();
                    let allowed = authorities(rooted, &effective);
                    let before = rooted.admin_fingerprints();
                    (effective, allowed, rooted.certificates.clone(), before)
                } else {
                    let effective = self.combined(&[first, second]);
                    let mut allowed = authorities(parent, &effective);
                    allowed.remove(&parent.root.fingerprint());
                    allowed.insert(rooted.root.fingerprint(), rooted.root.clone());
                    let mut before = parent.admin_fingerprints();
                    before.extend(other.admin_fingerprints());
                    let certificates = self.merged_certificates(first, second);
                    (effective, allowed, certificates, before)
                };
                check_signatures(entry, hash, &allowed)?;
                check_spec(spec, entry.version, entry.parent, &certificates)?;
                check_min_version(spec, parent.spec.min_version.max(other.spec.min_version))?;
                let demoted = demoted(before, spec);
                Ok((
                    with_spec(rooted, spec, certificates, &demoted),
                    demoted,
                    threshold_of(&effective),
                ))
            }
            // A merge whose other parent this device does not hold (`late.rs`) builds on its
            // first parent alone, like a spec update.
            EntryBody::SpecUpdate { spec } | EntryBody::Merge { spec, .. } => {
                let effective = parent.effective();
                check_signatures(entry, hash, &authorities(parent, &effective))?;
                check_spec(spec, entry.version, entry.parent, &parent.certificates)?;
                check_min_version(spec, parent.spec.min_version)?;
                let demoted = demoted(parent.admin_fingerprints(), spec);
                Ok((
                    with_spec(parent, spec, parent.certificates.clone(), &demoted),
                    demoted,
                    threshold_of(&effective),
                ))
            }
            EntryBody::RootRotate { new_root } => Ok((
                self.rotated_state(entry, hash, parents[0], new_root)?,
                BTreeSet::new(),
                None,
            )),
            EntryBody::Snapshot { .. } => Ok((
                self.snapshot_state(entry, hash, parents[0])?,
                BTreeSet::new(),
                None,
            )),
            EntryBody::TombstoneAck { .. } => Err(LogError::Unsupported(entry.body.kind())),
        }
    }
}

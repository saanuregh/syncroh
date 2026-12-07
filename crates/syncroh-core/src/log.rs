// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The membership log: signed, hash-chained entries verified from the genesis root, with the
//! pinned root found on the rotation chain (decisions 5, 28, 29, 45, 49, 50, 54, 63; root
//! rotation in `rotation.rs`).
//!
//! Checking happens in two layers. On arrival, an entry is checked against its own ancestors
//! only, so whether it is stored never depends on arrival order. After every arrival,
//! `liveness` recomputes from the whole set of stored entries which ones take effect.

mod entry;
mod liveness;
mod rotation;
mod rules;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use entry::check_version;
pub use entry::{ENTRY_VERSION, Entry, EntryBody, EntryBodyOf, FIRST_VERSION, LogHash};
use liveness::Bits;
use rules::{
    authorities, check_min_version, check_signatures, check_spec, demoted, signers, with_spec,
};

use crate::crypto::{CryptoError, Fingerprint, PublicKey, SigningKey};
use crate::spec::{ClusterSpec, EffectiveSpec, SpecError};

/// Entries kept until snapshots and pruning arrive in M2.
pub const MAX_ENTRIES: usize = 4096;
/// Entries that are not ancestors of this device's head, which bounds branch flooding.
pub const MAX_SIDE_ENTRIES: usize = 256;

#[derive(Debug, thiserror::Error)]
pub enum LogError {
    #[error(
        "unsupported log entry version {0}; this build reads versions {FIRST_VERSION} to \
         {ENTRY_VERSION}"
    )]
    UnknownVersion(u32),
    #[error("a {kind} entry needs entry version {needed} or later")]
    NeedsVersion { kind: &'static str, needed: u32 },
    #[error("the log has no entries")]
    Empty,
    #[error("the first log entry must be a genesis entry with the all-zero parent")]
    NotGenesis,
    #[error(
        "the pinned root sha384:{pinned} is neither the genesis root sha384:{found} nor a \
         root this log rotated to"
    )]
    WrongRoot {
        pinned: Fingerprint,
        found: Fingerprint,
    },
    #[error("the log's genesis root sha384:{found} is not the cluster ID sha384:{expected}")]
    WrongCluster {
        expected: Fingerprint,
        found: Fingerprint,
    },
    #[error("a genesis entry may only start the log")]
    UnexpectedGenesis,
    #[error("parent {0} is not a known log entry")]
    UnknownParent(LogHash),
    #[error("the log holds the maximum of {MAX_ENTRIES} entries")]
    TooManyEntries,
    #[error("the log holds the maximum of {MAX_SIDE_ENTRIES} entries off this device's branch")]
    TooManySideEntries,
    #[error("the log entry has no signatures")]
    Unsigned,
    #[error("signer {0} appears twice on one log entry")]
    DuplicateSigner(Fingerprint),
    #[error("{signer} may not sign this {kind} entry")]
    UnauthorizedSigner {
        signer: Fingerprint,
        kind: &'static str,
    },
    #[error("admin certificate key does not match device {0}")]
    CertificateKeyMismatch(Fingerprint),
    #[error("device {0} holds no admin certificate")]
    NotAnAdmin(Fingerprint),
    #[error("admin {0:?} has no root-signed admin certificate; promoting needs the recovery words")]
    AdminNotCertified(String),
    #[error("the spec has no base log head; run `syncroh cluster diff` or `export` first")]
    MissingBase,
    #[error("the spec was built against {base}, but the log head is {head}; diff it again")]
    StaleBase { base: LogHash, head: LogHash },
    #[error("merge parents {0} and {1} are not on separate branches")]
    NotAFork(LogHash, LogHash),
    #[error("cluster changes conflict; only revocations and merges are allowed until merged")]
    Forked,
    #[error("a root rotation must be signed by both the current root and the new root")]
    RotationNeedsBothRoots,
    #[error("root sha384:{0} was already a root of this cluster; rotate to a new key")]
    RootReused(Fingerprint),
    #[error(
        "competing root rotations: the branches rotated to different roots and cannot be merged"
    )]
    CompetingRotations,
    #[error("min_version may not go down: the log requires {from}, the spec says {to}")]
    MinVersionLowered { from: u32, to: u32 },
    #[error("{0} entries are not supported by this version")]
    Unsupported(&'static str),
    #[error("log entry has trailing bytes")]
    TrailingBytes,
    #[error("log entry encoding failed")]
    Encoding(#[from] postcard::Error),
    #[error("log entry signature check failed")]
    Crypto(#[from] CryptoError),
    #[error("log entry holds an invalid spec")]
    Spec(#[from] SpecError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accepted {
    /// The entry extends this device's head and is now the head.
    Extended,
    /// The entry takes effect on another branch; cluster changes freeze until a merge.
    Forked,
    /// The entry is stored but has no effect: its signer was revoked by an entry it does not
    /// precede, or it is built on such an entry.
    Inert,
    AlreadyKnown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkInfo {
    pub head: LogHash,
    pub other_heads: Vec<LogHash>,
    pub common_ancestors: Vec<LogHash>,
}

#[derive(Clone)]
struct TrustState {
    root: PublicKey,
    /// The newest root rotation on this branch, by entry index.
    rotation: Option<usize>,
    spec: Arc<ClusterSpec>,
    /// Live root-signed admin certificates, by device fingerprint.
    certificates: BTreeMap<Fingerprint, PublicKey>,
}

impl TrustState {
    fn effective(&self) -> EffectiveSpec {
        EffectiveSpec::resolve(&self.spec, |fp| self.certificates.contains_key(fp))
    }

    fn admin_fingerprints(&self) -> BTreeSet<Fingerprint> {
        self.effective().admins
    }
}

struct Node {
    hash: LogHash,
    entry: Entry,
    parents: Vec<usize>,
    /// Indices of this entry and all its ancestors.
    ancestors: Bits,
    /// The state on this entry's own branch, from its ancestors only.
    state: TrustState,
    /// The root this entry was checked against: its branch's root, before any rotation it makes.
    root: Fingerprint,
    root_signed: bool,
    /// Signers other than the root (and, for a rotation, the new root).
    signers: Vec<Fingerprint>,
    /// The root a rotation entry rotates away from.
    rotates_from: Option<Fingerprint>,
    /// For a merge of competing rotations, the parent whose root signed it and whose state
    /// it takes.
    resolves_toward: Option<usize>,
    /// Admin keys this entry revokes or demotes.
    revokes: BTreeSet<Fingerprint>,
    /// The device a root-signed admin certificate (re)certifies.
    certifies: Option<Fingerprint>,
}

/// Verified entries from genesis, indexed in arrival order (parents before children).
pub struct Log {
    nodes: Vec<Node>,
    index: BTreeMap<LogHash, usize>,
    live: Vec<bool>,
    /// Entries signed by a rotated-away root that precede none of its rotations, and every
    /// entry built on one (see `rotation.rs`).
    tainted: Bits,
    counting: BTreeSet<usize>,
    /// Live entries that are not ancestors of another live entry, ordered by hash.
    tips: Vec<usize>,
    head: usize,
    cluster_name: String,
    /// The pinned root, which decides which rotations count (`rotation.rs`); `None` until
    /// [`Log::pin_to`].
    pin: Option<Fingerprint>,
}

impl Log {
    /// Verifies `entries` from their genesis entry, then checks that `pin` is the genesis root
    /// or a root the log rotated to ([`Log::check_pin`]).
    pub fn verify_from_root(pin: &Fingerprint, entries: &[Entry]) -> Result<Log, LogError> {
        let (genesis, rest) = entries.split_first().ok_or(LogError::Empty)?;
        let mut log = Log::from_genesis(genesis)?;
        for entry in rest {
            log.insert(entry.clone())?;
        }
        log.pin_to(pin)?;
        Ok(log)
    }

    /// Pins the log to `pin`, re-evaluates which entries take effect from it, and checks it
    /// ([`Log::check_pin`]).
    pub fn pin_to(&mut self, pin: &Fingerprint) -> Result<(), LogError> {
        self.pin = Some(*pin);
        self.evaluate();
        self.check_pin(pin)
    }

    /// A log holding only `genesis`, checked against its own root and not yet against a pin;
    /// enrollment adds entries one frame at a time and checks the pin at the end.
    pub fn from_genesis(genesis: &Entry) -> Result<Log, LogError> {
        check_version(genesis.version)?;
        let EntryBody::Genesis {
            root: root_key,
            cluster_name,
        } = &genesis.body
        else {
            return Err(LogError::NotGenesis);
        };
        if genesis.parent != LogHash::ZERO {
            return Err(LogError::NotGenesis);
        }
        let hash = genesis.hash()?;
        check_signatures(genesis, hash, &signers([root_key]))?;
        let mut ancestors = Bits::default();
        ancestors.insert(0);
        let node = Node {
            hash,
            entry: genesis.clone(),
            parents: Vec::new(),
            ancestors,
            state: TrustState {
                root: root_key.clone(),
                rotation: None,
                spec: Arc::new(ClusterSpec::empty()),
                certificates: BTreeMap::new(),
            },
            root: root_key.fingerprint(),
            root_signed: true,
            signers: Vec::new(),
            rotates_from: None,
            resolves_toward: None,
            revokes: BTreeSet::new(),
            certifies: None,
        };
        Ok(Log {
            nodes: vec![node],
            index: BTreeMap::from([(hash, 0)]),
            live: vec![true],
            tainted: Bits::default(),
            counting: BTreeSet::new(),
            tips: vec![0],
            head: 0,
            cluster_name: cluster_name.clone(),
            pin: None,
        })
    }

    pub fn head(&self) -> LogHash {
        self.nodes[self.head].hash
    }

    /// Every live head: this device's head first, then the other fork branches' by hash.
    pub fn heads(&self) -> Vec<LogHash> {
        let others = self.tips.iter().filter(|&&tip| tip != self.head);
        std::iter::once(self.head)
            .chain(others.copied())
            .map(|index| self.nodes[index].hash)
            .collect()
    }

    pub fn cluster_name(&self) -> &str {
        &self.cluster_name
    }

    /// Every stored entry in arrival order, parents before children, inert ones included.
    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.nodes.iter().map(|node| &node.entry)
    }

    /// The head's spec with `base` set to the head, ready for `cluster export` or editing.
    pub fn head_spec(&self) -> ClusterSpec {
        let mut spec = (*self.nodes[self.head].state.spec).clone();
        spec.base = Some(self.head());
        spec
    }

    /// The spec on entry `hash`'s own branch with `base` set to `hash`, as `cluster export`
    /// wrote it then; `None` for an entry this log does not hold.
    pub fn spec_at(&self, hash: &LogHash) -> Option<ClusterSpec> {
        let node = self.nodes.iter().find(|node| node.hash == *hash)?;
        let mut spec = (*node.state.spec).clone();
        spec.base = Some(*hash);
        Some(spec)
    }

    /// Extend-only: an entry is stored only when its parents are known entries. A live child
    /// of the head moves the head; any other live entry is a fork branch.
    pub fn accept(&mut self, entry: Entry) -> Result<Accepted, LogError> {
        let Some((index, extends_head)) = self.insert(entry)? else {
            return Ok(Accepted::AlreadyKnown);
        };
        self.evaluate();
        Ok(match (self.live[index], extends_head) {
            (false, _) => Accepted::Inert,
            (true, true) => Accepted::Extended,
            (true, false) => Accepted::Forked,
        })
    }

    /// Signs `body` on top of the head and accepts it. While the log is forked only
    /// revocations and merges may be created, since cluster changes are frozen (decision 28).
    pub fn append(&mut self, body: EntryBody, signer: &SigningKey) -> Result<Entry, LogError> {
        self.check_unfrozen(&body)?;
        let mut entry = Entry::new(self.head(), body);
        entry.sign(signer)?;
        self.accept(entry.clone())?;
        Ok(entry)
    }

    /// While the log is forked only revocations and merges may be created (decision 28).
    fn check_unfrozen(&self, body: &EntryBody) -> Result<(), LogError> {
        let allowed_in_fork = matches!(
            body,
            EntryBody::AdminRevoke { .. } | EntryBody::Merge { .. }
        );
        if !allowed_in_fork && self.fork().is_some() {
            return Err(LogError::Forked);
        }
        Ok(())
    }

    /// `cluster apply`: the spec's `base` must be the current head.
    pub fn apply(&mut self, spec: ClusterSpec, signer: &SigningKey) -> Result<Entry, LogError> {
        self.append(EntryBody::SpecUpdate { spec }, signer)
    }

    /// Outside a fork, the head's spec. During a fork, decision 50: what every live branch and
    /// every common ancestor grants, and every removal and revocation any of them made. Admin
    /// keys revoked by a counting revocation that some live branch does not contain are dropped.
    pub fn current_spec(&self) -> EffectiveSpec {
        let mut effective = self.combined(&self.tips);
        effective.admins.retain(|admin| {
            !self.counting.iter().any(|&revocation| {
                self.nodes[revocation].revokes.contains(admin)
                    && self
                        .tips
                        .iter()
                        .any(|&tip| !self.is_ancestor(revocation, tip))
            })
        });
        effective
    }

    pub fn fork(&self) -> Option<ForkInfo> {
        if self.tips.len() < 2 {
            return None;
        }
        let hashes = |indices: &[usize]| indices.iter().map(|&i| self.nodes[i].hash).collect();
        let others: Vec<_> = self
            .tips
            .iter()
            .copied()
            .filter(|&t| t != self.head)
            .collect();
        Some(ForkInfo {
            head: self.head(),
            other_heads: hashes(&others),
            common_ancestors: hashes(&self.newest_common_ancestors(&self.tips)),
        })
    }

    /// Stores a statically valid entry; returns its index and whether it extends the head.
    fn insert(&mut self, entry: Entry) -> Result<Option<(usize, bool)>, LogError> {
        check_version(entry.version)?;
        let hash = entry.hash()?;
        if self.index.contains_key(&hash) {
            return Ok(None);
        }
        let mut parent_hashes = vec![entry.parent];
        if let EntryBody::Merge { other_parent, .. } = &entry.body {
            parent_hashes.push(*other_parent);
        }
        let parents = parent_hashes
            .iter()
            .map(|p| {
                self.index
                    .get(p)
                    .copied()
                    .ok_or(LogError::UnknownParent(*p))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if self.nodes.len() >= MAX_ENTRIES {
            return Err(LogError::TooManyEntries);
        }
        let extends_head = parents.contains(&self.head);
        let side_entries = self.nodes.len() - self.nodes[self.head].ancestors.count();
        if !extends_head && side_entries >= MAX_SIDE_ENTRIES {
            return Err(LogError::TooManySideEntries);
        }
        let (state, revokes) = self.next_state(&entry, hash, &parents)?;
        let (root, rotates_from) = match &entry.body {
            EntryBody::RootRotate { .. } => {
                let old = self.nodes[parents[0]].state.root.fingerprint();
                (old, Some(old))
            }
            _ => (state.root.fingerprint(), None),
        };
        let resolves_toward = match &entry.body {
            EntryBody::Merge { .. } => match self.merge_side(&entry, parents[0], parents[1])? {
                (side, true) => Some(side),
                (_, false) => None,
            },
            _ => None,
        };
        let new_root = state.root.fingerprint();
        let index = self.nodes.len();
        let mut ancestors = Bits::default();
        for &parent in &parents {
            ancestors.union_with(&self.nodes[parent].ancestors);
        }
        ancestors.insert(index);
        let signer_list = entry.signatures.entries().iter().map(|(fp, _)| *fp);
        let certifies = match &entry.body {
            EntryBody::AdminCert { device, .. } => Some(*device),
            _ => None,
        };
        self.nodes.push(Node {
            hash,
            root,
            root_signed: signer_list.clone().any(|fp| fp == root),
            signers: signer_list
                .filter(|fp| *fp != root && *fp != new_root)
                .collect(),
            rotates_from,
            resolves_toward,
            entry,
            parents,
            ancestors,
            state,
            revokes,
            certifies,
        });
        self.index.insert(hash, index);
        if extends_head {
            self.head = index;
        }
        Ok(Some((index, extends_head)))
    }

    /// Checks `entry` against its own branch and returns the branch state after it, plus the
    /// admin keys it revokes or demotes.
    fn next_state(
        &self,
        entry: &Entry,
        hash: LogHash,
        parents: &[usize],
    ) -> Result<(TrustState, BTreeSet<Fingerprint>), LogError> {
        let parent = &self.nodes[parents[0]].state;
        let needed = entry.body.needed_version();
        if entry.version < needed {
            return Err(LogError::NeedsVersion {
                kind: entry.body.kind(),
                needed,
            });
        }
        match &entry.body {
            EntryBody::Genesis { .. } => Err(LogError::UnexpectedGenesis),
            EntryBody::AdminCert { device, key } => {
                check_signatures(entry, hash, &signers([&parent.root]))?;
                if key.fingerprint() != *device {
                    return Err(LogError::CertificateKeyMismatch(*device));
                }
                let mut next = parent.clone();
                next.certificates.insert(*device, key.clone());
                Ok((next, BTreeSet::new()))
            }
            EntryBody::AdminRevoke { device } => {
                check_signatures(entry, hash, &authorities(parent, &parent.effective()))?;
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
                Ok((next, BTreeSet::from([*device])))
            }
            EntryBody::SpecUpdate { spec } => {
                check_signatures(entry, hash, &authorities(parent, &parent.effective()))?;
                check_spec(spec, entry.parent, &parent.certificates)?;
                check_min_version(spec, parent.spec.min_version)?;
                let demoted = demoted(parent.admin_fingerprints(), spec);
                Ok((
                    with_spec(parent, spec, parent.certificates.clone(), &demoted),
                    demoted,
                ))
            }
            EntryBody::Merge { other_parent, spec } => {
                let (first, second) = (parents[0], parents[1]);
                if self.is_ancestor(first, second) || self.is_ancestor(second, first) {
                    return Err(LogError::NotAFork(entry.parent, *other_parent));
                }
                let (side, competing) = self.merge_side(entry, first, second)?;
                let rooted = &self.nodes[side].state;
                let other = &self.nodes[second].state;
                // Competing rotations: the side whose root signs is the only state kept.
                let (allowed, certificates, before) = if competing {
                    let allowed = authorities(rooted, &rooted.effective());
                    (
                        allowed,
                        rooted.certificates.clone(),
                        rooted.admin_fingerprints(),
                    )
                } else {
                    let effective = self.combined(&[first, second]);
                    let mut allowed = authorities(parent, &effective);
                    allowed.remove(&parent.root.fingerprint());
                    allowed.insert(rooted.root.fingerprint(), rooted.root.clone());
                    let mut before = parent.admin_fingerprints();
                    before.extend(other.admin_fingerprints());
                    (allowed, self.merged_certificates(first, second), before)
                };
                check_signatures(entry, hash, &allowed)?;
                check_spec(spec, entry.parent, &certificates)?;
                check_min_version(spec, parent.spec.min_version.max(other.spec.min_version))?;
                let demoted = demoted(before, spec);
                Ok((with_spec(rooted, spec, certificates, &demoted), demoted))
            }
            EntryBody::RootRotate { new_root } => Ok((
                self.rotated_state(entry, hash, parents[0], new_root)?,
                BTreeSet::new(),
            )),
            EntryBody::Snapshot { .. } | EntryBody::TombstoneAck { .. } => {
                Err(LogError::Unsupported(entry.body.kind()))
            }
        }
    }

    /// Certificates on either branch, minus any that existed at a common ancestor and are gone
    /// on either branch. Certificates are only added by root-signed entries, so a root
    /// certificate on one branch survives the merge, and every revocation on either side holds.
    fn merged_certificates(&self, first: usize, second: usize) -> BTreeMap<Fingerprint, PublicKey> {
        let (a, b) = (&self.nodes[first].state, &self.nodes[second].state);
        let mut certificates = a.certificates.clone();
        certificates.extend(b.certificates.clone());
        for common in self.newest_common_ancestors(&[first, second]) {
            for fp in self.nodes[common].state.certificates.keys() {
                if !a.certificates.contains_key(fp) || !b.certificates.contains_key(fp) {
                    certificates.remove(fp);
                }
            }
        }
        certificates
    }

    /// Intersects the effective specs of `tips` and of their newest common ancestors.
    fn combined(&self, tips: &[usize]) -> EffectiveSpec {
        let mut effective = self.nodes[tips[0]].state.effective();
        if tips.len() > 1 {
            let points = tips[1..].iter().copied();
            for point in points.chain(self.newest_common_ancestors(tips)) {
                effective = effective.intersect(&self.nodes[point].state.effective());
            }
        }
        effective
    }

    /// Common ancestors that are not parents of another common ancestor, ordered by hash. The
    /// common set is closed under ancestry, so anything older is a parent of some member.
    fn newest_common_ancestors(&self, tips: &[usize]) -> Vec<usize> {
        let mut common = self.nodes[tips[0]].ancestors.clone();
        for &tip in &tips[1..] {
            common.intersect_with(&self.nodes[tip].ancestors);
        }
        let older: BTreeSet<_> = common
            .iter()
            .flat_map(|i| self.nodes[i].parents.iter().copied())
            .collect();
        let mut newest: Vec<_> = common.iter().filter(|i| !older.contains(i)).collect();
        newest.sort_by_key(|&i| self.nodes[i].hash);
        newest
    }

    fn is_ancestor(&self, ancestor: usize, of: usize) -> bool {
        self.nodes[of].ancestors.contains(ancestor)
    }
}

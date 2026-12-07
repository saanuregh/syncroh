// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The membership log: signed, hash-chained entries verified from the genesis root, with the
//! pinned root found on the rotation chain (decisions 5, 28, 29, 45, 49, 50, 54, 63; root
//! rotation in `rotation.rs`). A log may instead start from a root-signed snapshot that
//! replaced the entries before it (`snapshot.rs`, `late.rs`).
//!
//! Checking happens in two layers. On arrival, an entry is checked against its own ancestors
//! only, so whether it is stored never depends on arrival order. After every arrival,
//! `liveness` recomputes from the whole set of stored entries which ones take effect.

mod arrival;
mod branches;
mod entry;
mod late;
mod liveness;
mod rotation;
mod rules;
mod snapshot;
mod threshold;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use arrival::Inserted;
use entry::check_version;
pub use entry::{
    ENTRY_VERSION, Entry, EntryBody, EntryBodyOf, FIRST_VERSION, LogHash, SnapshotState,
};
use liveness::Bits;
pub use rotation::ROTATION_VERSION;
pub use rules::check_base;
use rules::{check_signatures, signers};
use snapshot::Base;
pub use snapshot::SNAPSHOT_VERSION;
use threshold::Threshold;
pub use threshold::{Approvals, THRESHOLD_VERSION, removals_only};

use crate::crypto::{CryptoError, Fingerprint, PublicKey, SigningKey};
use crate::spec::{ClusterSpec, EffectiveSpec, SpecError};

/// Entries a log holds before it needs a snapshot (`syncroh cluster snapshot`).
pub const MAX_ENTRIES: usize = 4096;
/// Entries that are not ancestors of this device's head, which bounds branch flooding.
pub const MAX_SIDE_ENTRIES: usize = 256;
/// Revocations and snapshots a log takes beyond either cap above, so a full log never blocks
/// them.
pub const MAX_EXEMPT_ENTRIES: usize = 1024;
/// The most entries a log holds, for the limits of a log exchange.
pub const MAX_LOG_ENTRIES: usize = MAX_ENTRIES + MAX_EXEMPT_ENTRIES;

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
    #[error("the first log entry must be a genesis entry with the all-zero parent, or a snapshot")]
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
    #[error(
        "this {kind} needs {required} admin approval(s) or the recovery words; it has {signed}"
    )]
    NeedsApprovals {
        kind: &'static str,
        signed: usize,
        required: usize,
    },
    #[error("the proposal builds on {0}, which is not this device's log head")]
    NotOnHead(LogHash),
    #[error("the entry is in the log already")]
    AlreadyInLog,
    #[error("invalid log snapshot: {0}")]
    BadSnapshot(&'static str),
    #[error("cluster changes conflict; merge the branches before taking a snapshot")]
    SnapshotDuringFork,
    #[error("the log already starts at its head; there is nothing to prune")]
    NothingToPrune,
    #[error(
        "admin {0} is revoked by an entry off the head's branch; demote it before taking a \
         snapshot"
    )]
    RevokedAdminInSnapshot(Fingerprint),
    #[error(
        "the snapshot's root chain does not reach this log's root sha384:{0}; it is older than \
         this log or forged"
    )]
    SnapshotBehind(Fingerprint),
    #[error(
        "an entry arrived for history this device pruned; cluster changes are frozen until an \
         admin applies a merge"
    )]
    PrunedHistoryConflict,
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
    /// The entry is stored but has no effect: a signer was revoked by an entry it does not
    /// precede (for an entry held to an approval threshold, so many that too few remain), or
    /// it is built on such an entry.
    Inert,
    AlreadyKnown,
    /// A late entry, built on history this device pruned, that is neither root-signed nor a
    /// revocation by an admin at the snapshot (decision 13). Not stored; cluster changes freeze
    /// until a merge arrives.
    Refused,
    /// The entry builds on history this device does not hold, or its signers are not the root
    /// or admins at the snapshot, so it cannot be checked. Not stored.
    Unplaced,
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

#[derive(Clone)]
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
    /// `None` for an entry that is not held to an approval threshold (`threshold.rs`).
    threshold: Option<Threshold>,
    /// A late entry (`late.rs`): its parent was pruned, so it has no parents here and was
    /// checked against the state at the log's snapshot.
    late: bool,
}

/// Verified entries from genesis or a snapshot, indexed in arrival order (parents before
/// children).
#[derive(Clone)]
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
    /// The genesis root's fingerprint.
    cluster_id: Fingerprint,
    /// The pinned root, which decides which rotations count (`rotation.rs`); `None` until
    /// [`Log::pin_to`].
    pin: Option<Fingerprint>,
    /// What the snapshot this log starts from replaced; `None` for a log from genesis.
    base: Option<Base>,
    /// Entries this device pruned, and the head of the snapshot it starts from: a copy that
    /// arrives again is ignored, and a child is a late entry.
    pruned: BTreeSet<LogHash>,
    /// Late entries, and snapshots carrying a competing root chain, refused and not yet named
    /// by a merge; cluster changes are frozen while any remain.
    refused_late: BTreeSet<LogHash>,
}

impl Log {
    /// Verifies stored `entries` from their genesis or snapshot entry, then checks that `pin`
    /// is the genesis root or a root the log rotated to ([`Log::check_pin`]). An entry whose
    /// parent is missing from a log that starts from a snapshot was stored as a late entry.
    pub fn verify_from_root(pin: &Fingerprint, entries: &[Entry]) -> Result<Log, LogError> {
        let (first, rest) = entries.split_first().ok_or(LogError::Empty)?;
        let mut log = Log::from_first(first)?;
        for entry in rest {
            log.insert(entry.clone(), true)?;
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
            threshold: None,
            late: false,
        };
        Ok(Log::starting_at(node, cluster_name.clone(), None))
    }

    fn starting_at(node: Node, cluster_name: String, base: Option<Base>) -> Log {
        let cluster_id = match &base {
            Some(base) => base.roots[0].fingerprint(),
            None => node.root,
        };
        let pruned = base.iter().map(|base| base.head).collect();
        Log {
            index: BTreeMap::from([(node.hash, 0)]),
            nodes: vec![node],
            live: vec![true],
            tainted: Bits::default(),
            counting: BTreeSet::new(),
            tips: vec![0],
            head: 0,
            cluster_name,
            cluster_id,
            pin: None,
            base,
            pruned,
            refused_late: BTreeSet::new(),
        }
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

    /// How many entries [`Log::entries`] yields.
    pub fn entry_count(&self) -> usize {
        self.nodes.len()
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
    /// of the head moves the head; any other live entry is a fork branch. A log that starts
    /// from a snapshot also takes late entries (`late.rs`) and a newer snapshot whose head it
    /// lacks. Once a live snapshot is on the head's branch and nothing forks around it, the
    /// log restarts from it (`snapshot.rs`).
    pub fn accept(&mut self, entry: Entry) -> Result<Accepted, LogError> {
        if let EntryBody::Snapshot { head, .. } = &entry.body
            && !self.index.contains_key(head)
        {
            return self.adopt_snapshot(entry);
        }
        let (index, extends_head) = match self.insert(entry, false)? {
            Inserted::Stored(index, extends_head) => (index, extends_head),
            Inserted::Known => return Ok(Accepted::AlreadyKnown),
            Inserted::Refused => return Ok(Accepted::Refused),
            Inserted::Unplaced => return Ok(Accepted::Unplaced),
        };
        self.evaluate();
        let accepted = match (self.live[index], extends_head) {
            (false, _) => Accepted::Inert,
            (true, true) => Accepted::Extended,
            (true, false) => Accepted::Forked,
        };
        let node = &self.nodes[index];
        if accepted != Accepted::Inert
            && let EntryBody::Merge { other_parent, .. } = &node.entry.body
            && node.parents.len() == 1
        {
            let named = *other_parent;
            self.refused_late.remove(&named);
        }
        self.rebase_if_settled()?;
        Ok(accepted)
    }

    /// Signs `body` on top of the head and accepts it. While the log is forked only
    /// revocations and merges may be created, since cluster changes are frozen (decision 28).
    pub fn append(&mut self, body: EntryBody, signer: &SigningKey) -> Result<Entry, LogError> {
        let mut entry = self.next_entry(body)?;
        entry.sign(signer)?;
        self.accept(entry.clone())?;
        Ok(entry)
    }

    /// `body` as an unsigned entry on the head, at the version [`Entry::with_approvals`]
    /// picks for the current `approvals`; refused while cluster changes are frozen.
    pub fn next_entry(&self, body: EntryBody) -> Result<Entry, LogError> {
        if matches!(body, EntryBody::TombstoneAck { .. }) {
            return Err(LogError::Unsupported(body.kind()));
        }
        self.check_unfrozen(&body)?;
        let approvals = self.current_spec().approvals;
        Ok(Entry::with_approvals(self.head(), approvals, body))
    }

    /// While the log is forked, or a late entry was refused, only revocations and merges may
    /// be created (decision 28).
    fn check_unfrozen(&self, body: &EntryBody) -> Result<(), LogError> {
        let allowed_in_fork = matches!(
            body,
            EntryBody::AdminRevoke { .. } | EntryBody::Merge { .. }
        );
        if !allowed_in_fork && self.fork().is_some() {
            return Err(LogError::Forked);
        }
        if !allowed_in_fork && self.history_conflict() {
            return Err(LogError::PrunedHistoryConflict);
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
}

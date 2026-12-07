// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Snapshots (plan M2 decisions 13, 14; decisions 28, 54). A snapshot is an entry on the head,
//! signed by the root of the head's branch alone, that carries what a device needs to verify
//! and continue from the head without the entries before it: the genesis entry, every root
//! rotation on the head's branch and the certificate of every admin key live there, each
//! verbatim, plus the head's spec and root. Demoted and revoked admins are not carried, so a
//! snapshot never certifies them again.
//!
//! A log either holds a snapshot as an ordinary entry, checked against its head's state, or
//! starts from one: verified from its carried genesis, along its carried rotations to the
//! root that signed it, whose chain must reach the device's pin. Once a live snapshot is on the
//! head's branch, the log is not forked, and every later entry builds only on it or later
//! entries, the log restarts from it and the entries before it are pruned; not while an admin
//! the snapshot certifies is revoked by a counting revocation off its branch, which the
//! pruned log could not show. A device whose log lacks a snapshot's head (it fell behind)
//! restarts from the snapshot directly when the snapshot is newer than every snapshot it holds
//! (its `height`) and its root chain is the log's own or extends it, after taking the
//! rotations it carries as entries where it can (`Log::adopt_snapshot`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::entry::check_version;
use super::liveness::Bits;
use super::rotation::check_rotation_signatures;
use super::rules::{check_signatures, signers};
use super::{Accepted, Entry, EntryBody, Log, LogError, LogHash, Node, SnapshotState, TrustState};
use crate::crypto::{Fingerprint, PublicKey};
use crate::spec::ClusterSpec;

/// The entry version of a snapshot, and the `min_version` it raises the spec to.
pub const SNAPSHOT_VERSION: u32 = 2;

/// What the snapshot a log starts from replaced.
#[derive(Clone)]
pub(super) struct Base {
    /// The snapshot's head, the newest entry it replaced.
    pub(super) head: LogHash,
    pub(super) genesis: Entry,
    pub(super) rotations: Vec<Entry>,
    pub(super) certificates: Vec<Entry>,
    /// The genesis root, then each root rotated to.
    pub(super) roots: Vec<PublicKey>,
    /// Hashes of the entries the snapshot carries.
    pub(super) carried: BTreeSet<LogHash>,
}

/// A snapshot's carried entries, decoded and verified.
struct Carried {
    genesis: Entry,
    rotations: Vec<Entry>,
    certificates: Vec<Entry>,
    roots: Vec<PublicKey>,
    keys: BTreeMap<Fingerprint, PublicKey>,
}

/// Decodes the carried entries and checks them against each other: a genesis signed by its
/// root, a chain of rotations from it each signed by the root it leaves and the root it
/// reaches, ending at `state.root`, and certificates each signed by a root of that chain.
fn decode(state: &SnapshotState) -> Result<Carried, LogError> {
    let genesis = Entry::from_bytes(&state.genesis)?;
    let EntryBody::Genesis { root, .. } = &genesis.body else {
        return Err(LogError::BadSnapshot(
            "its first carried entry is not a genesis entry",
        ));
    };
    if genesis.parent != LogHash::ZERO {
        return Err(LogError::NotGenesis);
    }
    check_signatures(&genesis, genesis.hash()?, &signers([root]))?;
    let mut roots = vec![root.clone()];
    let mut rotations = Vec::new();
    for bytes in &state.rotations {
        let rotation = Entry::from_bytes(bytes)?;
        let EntryBody::RootRotate { new_root } = &rotation.body else {
            return Err(LogError::BadSnapshot(
                "a carried rotation is not a root rotation",
            ));
        };
        let old = roots.last().expect("the genesis root is first");
        check_rotation_signatures(&rotation, rotation.hash()?, old, new_root)?;
        if roots.contains(new_root) {
            return Err(LogError::RootReused(new_root.fingerprint()));
        }
        roots.push(new_root.clone());
        rotations.push(rotation);
    }
    if roots.last() != Some(&state.root) {
        return Err(LogError::BadSnapshot(
            "its root is not the end of its rotations",
        ));
    }
    let mut certificates = Vec::new();
    let mut keys = BTreeMap::new();
    for bytes in &state.admin_certs {
        let certificate = Entry::from_bytes(bytes)?;
        let EntryBody::AdminCert { device, key } = &certificate.body else {
            return Err(LogError::BadSnapshot("a carried certificate is not one"));
        };
        if key.fingerprint() != *device {
            return Err(LogError::CertificateKeyMismatch(*device));
        }
        check_signatures(&certificate, certificate.hash()?, &signers(&roots))?;
        if keys.insert(*device, key.clone()).is_some() {
            return Err(LogError::BadSnapshot(
                "it carries two certificates for one device",
            ));
        }
        certificates.push(certificate);
    }
    Ok(Carried {
        genesis,
        rotations,
        certificates,
        roots,
        keys,
    })
}

/// Entries are the same entry when their hashes are, whoever signed each copy.
fn hashes<'a>(entries: impl IntoIterator<Item = &'a Entry>) -> Result<Vec<LogHash>, LogError> {
    entries.into_iter().map(Entry::hash).collect()
}

fn raised(spec: &ClusterSpec) -> ClusterSpec {
    let mut spec = spec.clone();
    spec.min_version = spec.min_version.max(SNAPSHOT_VERSION);
    spec
}

impl Log {
    /// A log holding only its first entry: a genesis entry ([`Log::from_genesis`]) or a
    /// snapshot ([`Log::from_snapshot`]).
    pub fn from_first(entry: &Entry) -> Result<Log, LogError> {
        match entry.body {
            EntryBody::Snapshot { .. } => Log::from_snapshot(entry),
            _ => Log::from_genesis(entry),
        }
    }

    /// A log starting from `snapshot`, checked against the roots it carries and not yet
    /// against a pin.
    pub fn from_snapshot(snapshot: &Entry) -> Result<Log, LogError> {
        check_version(snapshot.version)?;
        let EntryBody::Snapshot { head, state } = &snapshot.body else {
            return Err(LogError::NotGenesis);
        };
        if snapshot.version < SNAPSHOT_VERSION {
            return Err(LogError::NeedsVersion {
                kind: snapshot.body.kind(),
                needed: SNAPSHOT_VERSION,
            });
        }
        if snapshot.parent != *head {
            return Err(LogError::BadSnapshot("its parent is not its head"));
        }
        if state.height == 0 {
            return Err(LogError::BadSnapshot("its height is 0"));
        }
        let carried = decode(state)?;
        let hash = snapshot.hash()?;
        check_signatures(snapshot, hash, &signers([&state.root]))?;
        let EntryBody::Genesis { cluster_name, .. } = &carried.genesis.body else {
            unreachable!("decode checks the genesis entry");
        };
        let cluster_name = cluster_name.clone();
        let mut ancestors = Bits::default();
        ancestors.insert(0);
        let node = Node {
            hash,
            entry: snapshot.clone(),
            parents: Vec::new(),
            ancestors,
            state: TrustState {
                root: state.root.clone(),
                rotation: None,
                spec: Arc::new(raised(&state.spec)),
                certificates: carried.keys,
            },
            root: state.root.fingerprint(),
            root_signed: true,
            signers: Vec::new(),
            rotates_from: None,
            resolves_toward: None,
            revokes: BTreeSet::new(),
            certifies: None,
            threshold: None,
            late: false,
        };
        let carried_entries = [&carried.genesis]
            .into_iter()
            .chain(&carried.rotations)
            .chain(&carried.certificates);
        let base = Base {
            head: *head,
            carried: carried_entries.map(Entry::hash).collect::<Result<_, _>>()?,
            genesis: carried.genesis,
            rotations: carried.rotations,
            certificates: carried.certificates,
            roots: carried.roots,
        };
        Ok(Log::starting_at(node, cluster_name, Some(base)))
    }

    /// The hash of the entry this log starts from: its genesis entry or its snapshot.
    pub fn start_hash(&self) -> LogHash {
        self.nodes[0].hash
    }

    /// Every stored entry's hash, plus the head of the snapshot this log starts from: what a
    /// log request names, so that a peer holding that head sends nothing before it.
    pub fn held_hashes(&self) -> BTreeSet<LogHash> {
        let stored = self.nodes.iter().map(|node| node.hash);
        stored
            .chain(self.base.iter().map(|base| base.head))
            .collect()
    }

    /// The stored entries a peer holding `have` lacks, in arrival order: those neither in
    /// `have` nor ancestors of an entry in it.
    pub fn missing_from(&self, have: &BTreeSet<LogHash>) -> Vec<&Entry> {
        let mut covered = Bits::default();
        for hash in have {
            if let Some(&index) = self.index.get(hash) {
                covered.union_with(&self.nodes[index].ancestors);
            }
        }
        (0..self.nodes.len())
            .filter(|&index| !covered.contains(index))
            .map(|index| &self.nodes[index].entry)
            .collect()
    }

    /// Records entries this device pruned earlier (its log archive), so that a copy arriving
    /// again is ignored and a child of one is a late entry.
    pub fn note_pruned(&mut self, hashes: impl IntoIterator<Item = LogHash>) {
        self.pruned.extend(hashes);
    }

    pub(super) fn base_roots(&self) -> impl Iterator<Item = Fingerprint> + '_ {
        let roots = self.base.iter().flat_map(|base| &base.roots);
        roots.map(PublicKey::fingerprint)
    }

    /// The snapshot of the head, unsigned, for the head's root to sign. Refused while the log
    /// is forked or a late entry was refused, and while an admin certified at the head is
    /// revoked by a counting revocation off the head's branch ([`Log::revoked_off_branch`]),
    /// which a snapshot could not carry.
    pub fn snapshot(&self) -> Result<Entry, LogError> {
        if self.fork().is_some() {
            return Err(LogError::SnapshotDuringFork);
        }
        if self.history_conflict() {
            return Err(LogError::PrunedHistoryConflict);
        }
        if self.head == 0 {
            return Err(LogError::NothingToPrune);
        }
        if let Some(revoked) = self.revoked_off_branch(self.head) {
            return Err(LogError::RevokedAdminInSnapshot(revoked));
        }
        let node = &self.nodes[self.head];
        let certificates = &node.state.certificates;
        let encode = |entries: Vec<&Entry>| -> Result<Vec<Vec<u8>>, LogError> {
            entries.into_iter().map(Entry::to_bytes).collect()
        };
        let admin_certs = certificates
            .iter()
            .map(|(device, key)| self.certificate(self.head, device, key))
            .collect::<Result<Vec<_>, _>>()?;
        let state = SnapshotState {
            genesis: self.genesis_entry().to_bytes()?,
            rotations: encode(self.rotations_to(self.head))?,
            admin_certs: encode(admin_certs)?,
            spec: (*node.state.spec).clone(),
            root: node.state.root.clone(),
            height: self.snapshot_height(self.head) + 1,
        };
        let body = EntryBody::Snapshot {
            head: node.hash,
            state: Box::new(state),
        };
        Ok(Entry::new(node.hash, body))
    }

    /// The branch state after snapshot `entry` on entry `parent`: unchanged but for
    /// `min_version`, once the snapshot is shown to carry exactly that state.
    pub(super) fn snapshot_state(
        &self,
        entry: &Entry,
        hash: LogHash,
        parent: usize,
    ) -> Result<TrustState, LogError> {
        let EntryBody::Snapshot { head, state } = &entry.body else {
            unreachable!("called for snapshots only");
        };
        if *head != entry.parent {
            return Err(LogError::BadSnapshot("its parent is not its head"));
        }
        let branch = &self.nodes[parent].state;
        check_signatures(entry, hash, &signers([&branch.root]))?;
        let carried = decode(state)?;
        if carried.genesis.hash()? != self.genesis_entry().hash()? {
            return Err(LogError::BadSnapshot("its genesis entry is not this log's"));
        }
        let rotations = hashes(&carried.rotations)?;
        if rotations != hashes(self.rotations_to(parent))? {
            return Err(LogError::BadSnapshot(
                "its rotations are not those of its head's branch",
            ));
        }
        if state.spec != *branch.spec
            || state.root != branch.root
            || carried.keys != branch.certificates
        {
            return Err(LogError::BadSnapshot("its state is not its head's"));
        }
        if state.height != self.snapshot_height(parent) + 1 {
            return Err(LogError::BadSnapshot(
                "its height does not follow its head's snapshots",
            ));
        }
        let mut next = branch.clone();
        next.spec = Arc::new(raised(&branch.spec));
        Ok(next)
    }

    fn genesis_entry(&self) -> &Entry {
        match &self.base {
            Some(base) => &base.genesis,
            None => &self.nodes[0].entry,
        }
    }

    /// The height of the newest snapshot among entry `at` and its ancestors, the log's own
    /// starting snapshot included; 0 when there is none.
    fn snapshot_height(&self, at: usize) -> u64 {
        let ancestors = self.nodes[at].ancestors.iter();
        let heights = ancestors.filter_map(|index| height(&self.nodes[index].entry));
        heights.max().unwrap_or(0)
    }

    /// The height of the newest snapshot this log holds, on any branch.
    fn newest_snapshot_height(&self) -> u64 {
        let heights = self.nodes.iter().filter_map(|node| height(&node.entry));
        heights.max().unwrap_or(0)
    }

    /// An admin certified at entry `at` whose key a counting revocation off `at`'s branch
    /// revokes: one `at` does not build on, whether concurrent with it or built on it and
    /// inert (two admins who revoke each other, say). A snapshot of `at` would certify that
    /// admin again where the revocation is pruned.
    pub(super) fn revoked_off_branch(&self, at: usize) -> Option<Fingerprint> {
        let certificates = self.nodes[at].state.certificates.keys();
        certificates.copied().find(|admin| {
            self.counting.iter().any(|&revocation| {
                self.nodes[revocation].revokes.contains(admin) && !self.is_ancestor(revocation, at)
            })
        })
    }

    /// Every rotation entry from genesis to entry `at`'s root, oldest first.
    fn rotations_to(&self, at: usize) -> Vec<&Entry> {
        let pruned = self.base.iter().flat_map(|base| &base.rotations);
        let stored = self.rotation_chain(at).into_iter();
        pruned
            .chain(stored.map(|index| &self.nodes[index].entry))
            .collect()
    }

    /// The certificate for `device` with `key` before entry `at`: the one with the lowest hash
    /// among those the log's snapshot carries and those stored on `at`'s branch, so every
    /// device picks the same.
    fn certificate(
        &self,
        at: usize,
        device: &Fingerprint,
        key: &PublicKey,
    ) -> Result<&Entry, LogError> {
        let carried = self.base.iter().flat_map(|base| &base.certificates);
        let stored = self.nodes[at]
            .ancestors
            .iter()
            .map(|index| &self.nodes[index].entry);
        let mut found = Vec::new();
        for entry in carried.chain(stored) {
            if matches!(&entry.body, EntryBody::AdminCert { device: d, key: k }
                if d == device && k == key)
            {
                found.push((entry.hash()?, entry));
            }
        }
        let lowest = found.into_iter().min_by_key(|(hash, _)| *hash);
        lowest
            .map(|(_, entry)| entry)
            .ok_or(LogError::NotAnAdmin(*device))
    }

    /// Restarts the log from the newest live snapshot on the head's branch, when the log is
    /// not forked, every later entry builds only on that snapshot or later entries, and no
    /// admin it certifies is revoked off its branch ([`Log::revoked_off_branch`]), so every
    /// device ends with the same admins whether it pruned or not. The entries before it become
    /// pruned.
    pub(super) fn rebase_if_settled(&mut self) -> Result<(), LogError> {
        if self.tips.len() > 1 || self.history_conflict() {
            return Ok(());
        }
        let on_head = &self.nodes[self.head].ancestors;
        let newest = (1..self.nodes.len())
            .filter(|&index| {
                on_head.contains(index)
                    && self.live[index]
                    && matches!(self.nodes[index].entry.body, EntryBody::Snapshot { .. })
            })
            .max_by_key(|&index| self.nodes[index].ancestors.count());
        let Some(snapshot) = newest else {
            return Ok(());
        };
        if self.revoked_off_branch(snapshot).is_some() {
            return Ok(());
        }
        let kept: Vec<usize> = (snapshot..self.nodes.len())
            .filter(|&index| self.is_ancestor(snapshot, index))
            .collect();
        let closed = kept[1..].iter().all(|&index| {
            let parents = &self.nodes[index].parents;
            parents
                .iter()
                .all(|&parent| self.is_ancestor(snapshot, parent))
        });
        if !closed {
            return Ok(());
        }
        let mut rebased = Log::from_snapshot(&self.nodes[snapshot].entry)?;
        for &index in &kept[1..] {
            rebased.insert(self.nodes[index].entry.clone(), true)?;
        }
        let replaced = (0..self.nodes.len()).filter(|&index| !self.is_ancestor(snapshot, index));
        rebased
            .pruned
            .extend(replaced.map(|index| self.nodes[index].hash));
        rebased.pruned.extend(self.pruned.iter().copied());
        rebased.pin = self.pin;
        rebased.evaluate();
        *self = rebased;
        Ok(())
    }

    /// A snapshot whose head this log lacks (`accept` sends it here). First each rotation it
    /// carries that builds on an entry this log holds or pruned is taken as an entry, so it
    /// competes with this log's own rotations like any rotation (`rotation.rs`). Then:
    ///
    /// - during a fork or a freeze, it is ignored;
    /// - when its root chain branches off this log's head's, the two compete: it is ignored
    ///   when this device's pin lies on this log's chain past the point where they part (the
    ///   other rotation is stale there), and otherwise it is refused and freezes cluster
    ///   changes until a merge names it, like a refused late entry;
    /// - when it is no higher than every snapshot this log holds, it is older and ignored;
    /// - when its chain is a strict prefix of this log's, a rotated-away root signed it
    ///   (`SnapshotBehind`);
    /// - otherwise the log restarts from it.
    pub(super) fn adopt_snapshot(&mut self, entry: Entry) -> Result<Accepted, LogError> {
        let EntryBody::Snapshot { head, state } = &entry.body else {
            unreachable!("called for snapshots only");
        };
        let (head, height) = (*head, state.height);
        let hash = entry.hash()?;
        if self.knows(&hash) {
            return Ok(Accepted::AlreadyKnown);
        }
        if self.knows(&head) || self.tips.len() > 1 || self.history_conflict() {
            return Ok(Accepted::Unplaced);
        }
        let mut adopted = Log::from_snapshot(&entry)?;
        if adopted.genesis_entry().hash()? != self.genesis_entry().hash()? {
            return Err(LogError::WrongCluster {
                expected: self.cluster_id,
                found: adopted.cluster_id,
            });
        }
        if self.take_carried_rotations(&adopted)? {
            if self.index.contains_key(&head) {
                return self.accept(entry);
            }
            if self.tips.len() > 1 {
                return Ok(Accepted::Unplaced);
            }
            if self.history_conflict() {
                return Ok(Accepted::Refused);
            }
        }
        let ours = self.root_chain(self.head);
        let theirs: Vec<Fingerprint> = adopted.base_roots().collect();
        let shared = ours.iter().zip(&theirs).take_while(|(a, b)| a == b).count();
        if shared < ours.len() && shared < theirs.len() {
            let pinned_past = self
                .pin
                .and_then(|pin| ours.iter().position(|root| *root == pin))
                .is_some_and(|position| position >= shared);
            if pinned_past {
                return Ok(Accepted::Unplaced);
            }
            self.refused_late.insert(hash);
            return Ok(Accepted::Refused);
        }
        if height <= self.newest_snapshot_height() {
            return Ok(Accepted::Unplaced);
        }
        if shared < ours.len() {
            let root = *ours.last().expect("a root chain starts at genesis");
            return Err(LogError::SnapshotBehind(root));
        }
        adopted
            .pruned
            .extend(self.nodes.iter().map(|node| node.hash));
        adopted.pruned.extend(self.pruned.iter().copied());
        adopted.pin = self.pin;
        adopted.evaluate();
        if let Some(pin) = self.pin {
            adopted.check_pin(&pin)?;
        }
        *self = adopted;
        Ok(Accepted::Extended)
    }

    /// Accepts each rotation `snapshot_log` carries that this log lacks and whose parent it
    /// holds or pruned; returns whether any was stored or refused.
    fn take_carried_rotations(&mut self, snapshot_log: &Log) -> Result<bool, LogError> {
        let carried = snapshot_log.base.iter().flat_map(|base| &base.rotations);
        let mut taken = false;
        for rotation in carried.cloned().collect::<Vec<_>>() {
            if self.knows(&rotation.hash()?) || !self.knows(&rotation.parent) {
                continue;
            }
            taken |= !matches!(
                self.accept(rotation)?,
                Accepted::Unplaced | Accepted::AlreadyKnown
            );
        }
        Ok(taken)
    }
}

/// A snapshot entry's height; `None` for any other entry.
fn height(entry: &Entry) -> Option<u64> {
    match &entry.body {
        EntryBody::Snapshot { state, .. } => Some(state.height),
        _ => None,
    }
}

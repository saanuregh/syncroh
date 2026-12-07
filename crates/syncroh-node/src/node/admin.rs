// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Root-signed cluster changes (decisions 49, 54). The root key never enters the node: the
//! CLI asks for an [`AdminPlan`], rebuilds the root key from the recovery words in its own
//! short-lived process, signs the plan's entries, and hands them to
//! [`Node::apply_root_signed`], which verifies them through the log like any other entry.

use syncroh_core::crypto::Fingerprint;
use syncroh_core::log::{Accepted, Entry, EntryBody, Log, LogError, LogHash};
use syncroh_core::spec::ClusterSpec;

use super::control::Control;
use super::rotation::gate_below;
use super::{Node, NodeError};
use crate::transport::blocking;

/// What the root must sign to apply a spec that adds admins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminPlan {
    /// The current log head: the parent of the first entry, and the spec's required base.
    pub head: LogHash,
    /// The root on the head's branch, which signs new certificates; the signing key must match.
    pub root: Fingerprint,
    /// One `AdminCert` per admin in the spec that holds no certificate yet, to sign in order,
    /// each on top of the previous one.
    pub certificates: Vec<EntryBody>,
    /// This device is not an admin even after the certificates, so the spec update itself
    /// must be root-signed too (promoting this device on itself).
    pub sign_spec_as_root: bool,
}

impl Node {
    /// The entries the root must sign to apply `spec`. Each new admin's full public key must
    /// be known: this device's own, or one stored when that device's hello verified.
    pub async fn admin_plan(&self, spec: &ClusterSpec) -> Result<AdminPlan, NodeError> {
        let (store, root, own) = (self.store.clone(), self.root, self.key.public());
        let spec = spec.clone();
        blocking(move || {
            let log = Log::verify_from_root(&root, &store.log_entries()?)?;
            let head = check_base(&log, &spec)?;
            let certified = log.current_spec().admins;
            let mut certificates = Vec::new();
            for name in &spec.admins {
                let Some(device) = spec.device(name) else {
                    continue;
                };
                if certified.contains(&device.fingerprint) {
                    continue;
                }
                let key = if device.fingerprint == own.fingerprint() {
                    own.clone()
                } else {
                    store
                        .peer_key(&device.fingerprint)?
                        .ok_or_else(|| NodeError::AdminKeyUnknown(name.clone()))?
                };
                certificates.push(EntryBody::AdminCert {
                    device: device.fingerprint,
                    key,
                });
            }
            // Certificates alone grant nothing: only a device that is an admin at the head
            // may sign the spec update that lists the new admins.
            let sign_spec_as_root = !certified.contains(&own.fingerprint());
            Ok(AdminPlan {
                head,
                root: log.head_root(),
                certificates,
                sign_spec_as_root,
            })
        })
        .await
    }

    /// Appends root-signed entries built from an [`AdminPlan`], then `spec`: the last entry
    /// when it is a root-signed spec update for `spec`, otherwise signed here with this
    /// device's admin key on top of the certificates. Every entry must extend the head, so
    /// nothing is stored unless all of them are accepted.
    pub async fn apply_root_signed(
        &self,
        mut spec: ClusterSpec,
        entries: Vec<Entry>,
    ) -> Result<Vec<Entry>, NodeError> {
        crate::spec_rules::check(&spec).map_err(NodeError::SpecRefused)?;
        let gate = self.version_gate(spec.min_version);
        self.refuse_while_frozen()?;
        let _applying = self.applying.lock().await;
        let (store, root, key) = (self.store.clone(), self.root, self.key.clone());
        let appended = blocking(move || -> Result<Vec<Entry>, NodeError> {
            let mut log = Log::verify_from_root(&root, &store.log_entries()?)?;
            check_base(&log, &spec)?;
            gate_below(&log, spec.min_version, gate)?;
            let (last, certificates) = match entries.split_last() {
                Some((last, rest)) if matches!(last.body, EntryBody::SpecUpdate { .. }) => {
                    (Some(last.clone()), rest.to_vec())
                }
                _ => (None, entries),
            };
            let mut appended = Vec::new();
            for entry in certificates {
                if !matches!(entry.body, EntryBody::AdminCert { .. }) {
                    return Err(NodeError::BadRootEntries(
                        "only admin certificates may come before the spec update",
                    ));
                }
                extend(&mut log, &entry)?;
                appended.push(entry);
            }
            match last {
                Some(entry) => {
                    let EntryBody::SpecUpdate { spec: signed } = &entry.body else {
                        unreachable!("matched as a spec update above");
                    };
                    spec.base = signed.base;
                    if *signed != spec {
                        return Err(NodeError::BadRootEntries(
                            "the signed spec update is not the spec being applied",
                        ));
                    }
                    extend(&mut log, &entry)?;
                    appended.push(entry);
                }
                None => {
                    spec.base = Some(log.head());
                    appended.push(log.apply(spec, &key)?);
                }
            }
            store.put_log_entries(&appended)?;
            Ok(appended)
        })
        .await?;
        if self.transport.reload_log().await? {
            let spec = self.transport.spec();
            let _ = self.control.send(Control::SpecApplied(Box::new(spec)));
        }
        Ok(appended)
    }
}

/// The spec's base must be the current head (decision 50); returns the head.
fn check_base(log: &Log, spec: &ClusterSpec) -> Result<LogHash, NodeError> {
    let head = log.head();
    match spec.base {
        None => Err(LogError::MissingBase.into()),
        Some(base) if base != head => Err(LogError::StaleBase { base, head }.into()),
        Some(_) => Ok(head),
    }
}

/// Accepts `entry`, which must move the head forward.
pub(super) fn extend(log: &mut Log, entry: &Entry) -> Result<(), NodeError> {
    match log.accept(entry.clone())? {
        Accepted::Extended => Ok(()),
        _ => Err(NodeError::BadRootEntries(
            "an entry does not extend the log head",
        )),
    }
}

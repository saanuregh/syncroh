// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the membership log grants right now, rebuilt whole after every log change.

use std::collections::BTreeSet;
use std::sync::Arc;

use iroh::EndpointId;
use syncroh_core::crypto::Fingerprint;
use syncroh_core::index::DeviceShort;
use syncroh_core::log::LogHash;
use syncroh_core::paths::NfcPath;
use syncroh_core::policy::{Action, Authorizer, Decision, PolicyError, Principal, Resource};
use syncroh_core::spec::EffectiveSpec;

use super::SessionError;
use crate::transfer::Readers;

/// What the log grants now; replaced whole after every log change.
pub(crate) struct Trust {
    pub(crate) spec: EffectiveSpec,
    pub(crate) authorizer: Authorizer,
    pub(crate) heads: Vec<LogHash>,
    /// Every stored entry hash, and the head of the snapshot the log starts from, for log
    /// requests ([`Log::held_hashes`]).
    pub(crate) hashes: Arc<BTreeSet<LogHash>>,
    /// A late entry the log refused ([`Log::refused_late`]); cluster changes are frozen
    /// while there is one.
    pub(crate) refused_late: Option<LogHash>,
}

impl Trust {
    pub(crate) fn device_for_endpoint(&self, endpoint_id: &EndpointId) -> Option<Fingerprint> {
        self.spec
            .devices
            .iter()
            .find(|(_, device)| device.endpoint_id == *endpoint_id.as_bytes())
            .map(|(fingerprint, _)| *fingerprint)
    }

    pub(crate) fn may_read(&self, peer: &Fingerprint, folder: &str) -> bool {
        let resource = Resource::Folder(folder.to_owned());
        self.authorizer
            .check(&Principal(*peer), Action::Read, &resource)
            == Decision::Allow
    }

    pub(crate) fn may_read_path(&self, device: &Fingerprint, folder: &str, path: &NfcPath) -> bool {
        let resource = Resource::Path {
            folder: folder.to_owned(),
            path: path.as_str().to_owned(),
        };
        self.authorizer
            .check(&Principal(*device), Action::Read, &resource)
            == Decision::Allow
    }

    /// The listed device whose fingerprint starts with `short`, as records name their author.
    pub(crate) fn device_for_short(&self, short: DeviceShort) -> Option<Fingerprint> {
        self.spec
            .devices
            .keys()
            .find(|device| DeviceShort::of(device) == short)
            .copied()
    }

    /// Whether the author of a record may read `path` in `folder`, so content from there may
    /// be written at the record's path (plan M5 decision 7); false for an unlisted author.
    pub(crate) fn author_may_read(
        &self,
        author: DeviceShort,
        folder: &str,
        path: &NfcPath,
    ) -> bool {
        self.device_for_short(author)
            .is_some_and(|device| self.may_read_path(&device, folder, path))
    }

    /// Whether `author` may write or delete in `folder` as a whole; a batch from an author
    /// who may do neither is never stored or relayed.
    pub(crate) fn may_change(&self, author: &Fingerprint, folder: &str) -> bool {
        let resource = Resource::Folder(folder.to_owned());
        [Action::Write, Action::Delete].into_iter().any(|action| {
            self.authorizer
                .check(&Principal(*author), action, &resource)
                == Decision::Allow
        })
    }
}

impl Readers for Trust {
    fn may_read(&self, device: &Fingerprint, folder: &str) -> bool {
        Trust::may_read(self, device, folder)
    }

    fn may_read_path(&self, device: &Fingerprint, folder: &str, path: &NfcPath) -> bool {
        Trust::may_read_path(self, device, folder, path)
    }

    fn reads_depend_on_path(&self) -> bool {
        self.authorizer.reads_depend_on_path()
    }

    fn device_for_short(&self, short: DeviceShort) -> Option<Fingerprint> {
        Trust::device_for_short(self, short)
    }
}

/// What an unenrolled device grants: nothing, to nobody.
pub(crate) fn unenrolled_trust() -> Result<Trust, SessionError> {
    Ok(Trust {
        spec: empty_spec(),
        authorizer: deny_all()?,
        heads: Vec::new(),
        hashes: Arc::default(),
        refused_late: None,
    })
}

fn empty_spec() -> EffectiveSpec {
    EffectiveSpec {
        devices: Default::default(),
        admins: Default::default(),
        folders: Default::default(),
        approvals: 1,
        policy_sets: vec![Vec::new()],
        absence_limit_days: syncroh_core::spec::DEFAULT_ABSENCE_LIMIT_DAYS,
    }
}

/// Rules that allow nothing, for when the spec's own rules fail to load.
pub(crate) fn deny_all() -> Result<Authorizer, PolicyError> {
    Authorizer::new(&empty_spec())
}

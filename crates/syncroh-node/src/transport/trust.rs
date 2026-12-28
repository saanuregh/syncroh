// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the membership log grants right now, rebuilt whole after every log change.

use std::collections::BTreeSet;
use std::sync::Arc;

use iroh::EndpointId;
use syncroh_core::crypto::Fingerprint;
use syncroh_core::log::LogHash;
use syncroh_core::policy::{Action, Authorizer, Decision, PolicyError, Principal, Resource};
use syncroh_core::spec::EffectiveSpec;

use super::SessionError;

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
    /// The root on the head's branch ([`Log::head_root`]); `None` before enrollment.
    pub(crate) head_root: Option<Fingerprint>,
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

    /// Whether every device that may read `folder` may also read `other`, so content from
    /// `other` put into `folder` reaches nobody who could not read it already.
    pub(crate) fn readers_may_read(&self, folder: &str, other: &str) -> bool {
        self.spec
            .devices
            .keys()
            .all(|device| !self.may_read(device, folder) || self.may_read(device, other))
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

/// What an unenrolled device grants: nothing, to nobody.
pub(crate) fn unenrolled_trust() -> Result<Trust, SessionError> {
    Ok(Trust {
        spec: empty_spec(),
        authorizer: deny_all()?,
        heads: Vec::new(),
        hashes: Arc::default(),
        refused_late: None,
        head_root: None,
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

// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The cluster spec: `cluster.toml` plus `*.cedar` policy files (decisions 26, 43, 50).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::crypto::{FINGERPRINT_LEN, Fingerprint};
use crate::log::LogHash;
use crate::wire;

pub const SPEC_FORMAT: u32 = 1;
pub const CLUSTER_FILE: &str = "cluster.toml";
pub const POLICY_SUFFIX: &str = ".cedar";
pub const FINGERPRINT_PREFIX: &str = "sha384:";
const MAX_NAME_LEN: usize = 64;
const ENDPOINT_ID_LEN: usize = 32;
/// The protocol version a spec with send-only devices needs: version-1 log entries cannot
/// carry `send_only`, and M1 devices would not hold back.
pub const SEND_ONLY_VERSION: u32 = 2;

#[derive(Debug, thiserror::Error)]
pub enum SpecError {
    #[error("the spec directory has no {CLUSTER_FILE}")]
    MissingClusterFile,
    #[error("the spec directory lists {0:?} twice")]
    DuplicateFile(String),
    #[error("{CLUSTER_FILE} is not valid")]
    Toml(#[from] toml::de::Error),
    #[error("{CLUSTER_FILE} has no `format` field")]
    MissingFormat,
    #[error("unsupported {CLUSTER_FILE} format {0}; this build reads format {SPEC_FORMAT}")]
    UnknownFormat(u32),
    #[error("{field} {value:?} must be 1 to 64 ASCII letters, digits, '.', '_' or '-'")]
    InvalidName { field: &'static str, value: String },
    #[error("fingerprint {0:?} must be `sha384:` followed by 96 hex digits")]
    InvalidFingerprint(String),
    #[error("endpoint id {0:?} must be 64 hex digits")]
    InvalidEndpointId(String),
    #[error("log hash {0:?} must be `sha384:` followed by 96 hex digits")]
    InvalidLogHash(String),
    #[error("duplicate {kind} {value:?}")]
    Duplicate { kind: &'static str, value: String },
    #[error("{context} names unknown device {device:?}")]
    UnknownDevice { context: String, device: String },
    #[error("folder {folder:?} names group {group:?}, which no device belongs to")]
    UnknownGroup { folder: String, group: String },
    #[error("folder {folder:?}: receive-only device {device:?} is not a member of the folder")]
    ReceiveOnlyNotMember { folder: String, device: String },
    #[error("folder {folder:?}: send-only device {device:?} is not a member of the folder")]
    SendOnlyNotMember { folder: String, device: String },
    #[error("folder {folder:?}: device {device:?} cannot be both send-only and receive-only")]
    SendAndReceiveOnly { folder: String, device: String },
    #[error("send_only needs min_version {SEND_ONLY_VERSION} or above")]
    SendOnlyNeedsVersion,
    #[error("approvals must be at least 1, got {0}")]
    InvalidApprovals(u32),
    #[error("min_version must be at least 1")]
    InvalidMinVersion,
    #[error("policy file name {0:?} must end in .cedar and contain no path separator")]
    InvalidPolicyName(String),
}

/// One file of a spec directory, read by the caller; syncroh-core does no IO.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpecFile {
    pub name: String,
    pub contents: String,
}

/// The top-level files of a spec directory. Files other than `cluster.toml` and `*.cedar` are
/// ignored, so the directory can also hold a README or `.git`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpecFiles {
    pub files: Vec<SpecFile>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterSpec {
    pub format: u32,
    pub base: Option<LogHash>,
    pub devices: Vec<DeviceEntry>,
    pub admins: Vec<String>,
    pub folders: Vec<FolderEntry>,
    pub approvals: u32,
    pub policies: Vec<PolicyFile>,
    /// The protocol version every member must run. Only version-2 log entries carry it
    /// (`log::Entry`); a version-1 entry's spec reads as 1.
    pub min_version: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceEntry {
    pub name: String,
    #[serde(with = "wire::fingerprint")]
    pub fingerprint: Fingerprint,
    pub endpoint_id: [u8; ENDPOINT_ID_LEN],
    pub groups: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderEntry {
    pub id: String,
    pub devices: Vec<String>,
    pub groups: Vec<String>,
    pub receive_only: Vec<String>,
    /// Members that keep their own version: incoming changes are not applied there until
    /// `folder override` (M2 decision 19). Only carried by version-2 log entries.
    pub send_only: Vec<String>,
}

/// One `*.cedar` file, kept verbatim so the signed spec holds exactly what the admin wrote;
/// `policy::Authorizer` parses and enforces it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PolicyFile {
    pub name: String,
    pub source: String,
}

#[derive(Deserialize)]
struct FormatProbe {
    format: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSpec {
    format: u32,
    base: Option<String>,
    #[serde(default = "default_approvals")]
    approvals: u32,
    #[serde(default = "default_min_version")]
    min_version: u32,
    #[serde(default)]
    admins: Vec<String>,
    #[serde(default, rename = "device")]
    devices: Vec<RawDevice>,
    #[serde(default, rename = "folder")]
    folders: Vec<RawFolder>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDevice {
    name: String,
    fingerprint: String,
    endpoint_id: String,
    #[serde(default)]
    groups: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFolder {
    id: String,
    #[serde(default)]
    devices: Vec<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    receive_only: Vec<String>,
    #[serde(default)]
    send_only: Vec<String>,
}

fn default_approvals() -> u32 {
    1
}

fn default_min_version() -> u32 {
    1
}

/// Parses and validates a spec directory. Unknown fields are errors, so a misspelt
/// `receive_only` cannot silently grant write access.
pub fn parse_spec_dir(files: &SpecFiles) -> Result<ClusterSpec, SpecError> {
    let mut seen = BTreeSet::new();
    let mut cluster_toml = None;
    let mut policies = Vec::new();
    for file in &files.files {
        if !seen.insert(file.name.as_str()) {
            return Err(SpecError::DuplicateFile(file.name.clone()));
        }
        if file.name == CLUSTER_FILE {
            cluster_toml = Some(file.contents.as_str());
        } else if file.name.ends_with(POLICY_SUFFIX) {
            policies.push(PolicyFile {
                name: file.name.clone(),
                source: file.contents.clone(),
            });
        }
    }
    let text = cluster_toml.ok_or(SpecError::MissingClusterFile)?;
    match toml::from_str::<FormatProbe>(text)?.format {
        None => return Err(SpecError::MissingFormat),
        Some(SPEC_FORMAT) => {}
        Some(other) => return Err(SpecError::UnknownFormat(other)),
    }
    let raw: RawSpec = toml::from_str(text)?;
    policies.sort();
    let devices = raw
        .devices
        .into_iter()
        .map(|device| {
            Ok(DeviceEntry {
                fingerprint: parse_fingerprint(&device.fingerprint)?,
                endpoint_id: decode_hex(&device.endpoint_id)
                    .ok_or_else(|| SpecError::InvalidEndpointId(device.endpoint_id.clone()))?,
                name: device.name,
                groups: device.groups,
            })
        })
        .collect::<Result<_, SpecError>>()?;
    let mut spec = ClusterSpec {
        format: raw.format,
        base: raw.base.as_deref().map(str::parse).transpose()?,
        devices,
        admins: raw.admins,
        folders: raw
            .folders
            .into_iter()
            .map(|folder| FolderEntry {
                id: folder.id,
                devices: folder.devices,
                groups: folder.groups,
                receive_only: folder.receive_only,
                send_only: folder.send_only,
            })
            .collect(),
        approvals: raw.approvals,
        policies,
        min_version: raw.min_version,
    };
    // Version-1 log entries cannot carry `send_only`, so using it raises the version every
    // member must run, as `diff` then shows.
    if spec
        .folders
        .iter()
        .any(|folder| !folder.send_only.is_empty())
    {
        spec.min_version = spec.min_version.max(SEND_ONLY_VERSION);
    }
    spec.validate()?;
    Ok(spec)
}

pub fn parse_fingerprint(text: &str) -> Result<Fingerprint, SpecError> {
    text.strip_prefix(FINGERPRINT_PREFIX)
        .and_then(decode_hex::<FINGERPRINT_LEN>)
        .map(Fingerprint::from_bytes)
        .ok_or_else(|| SpecError::InvalidFingerprint(text.to_owned()))
}

pub(crate) fn decode_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * 2 || !text.is_ascii() {
        return None;
    }
    let mut out = [0u8; N];
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (byte, [high, low]) in out.iter_mut().zip(pairs) {
        let high = char::from(*high).to_digit(16)?;
        let low = char::from(*low).to_digit(16)?;
        *byte = u8::try_from(high * 16 + low).ok()?;
    }
    Some(out)
}

impl ClusterSpec {
    /// The spec of a new cluster before its first update.
    pub fn empty() -> ClusterSpec {
        ClusterSpec {
            format: SPEC_FORMAT,
            base: None,
            devices: Vec::new(),
            admins: Vec::new(),
            folders: Vec::new(),
            approvals: 1,
            policies: Vec::new(),
            min_version: 1,
        }
    }

    pub fn device(&self, name: &str) -> Option<&DeviceEntry> {
        self.devices.iter().find(|device| device.name == name)
    }

    /// Checks every rule `parse_spec_dir` checks; log entries decoded from the network go through
    /// this too.
    pub fn validate(&self) -> Result<(), SpecError> {
        if self.format != SPEC_FORMAT {
            return Err(SpecError::UnknownFormat(self.format));
        }
        let mut names = BTreeSet::new();
        let mut fingerprints = BTreeSet::new();
        let mut endpoints = BTreeSet::new();
        let mut groups = BTreeSet::new();
        for device in &self.devices {
            check_name("device name", &device.name)?;
            unique(&mut names, "device", &device.name)?;
            if !fingerprints.insert(device.fingerprint) {
                return duplicate("device fingerprint", &device.fingerprint);
            }
            if !endpoints.insert(device.endpoint_id) {
                return duplicate("device endpoint id", &device.name);
            }
            let mut device_groups = BTreeSet::new();
            for group in &device.groups {
                check_name("group name", group)?;
                unique(&mut device_groups, "group", group)?;
                groups.insert(group.as_str());
            }
        }
        let mut admins = BTreeSet::new();
        for admin in &self.admins {
            self.known_device("admins", admin)?;
            unique(&mut admins, "admin", admin)?;
        }
        let mut folder_ids = BTreeSet::new();
        for folder in &self.folders {
            check_name("folder id", &folder.id)?;
            unique(&mut folder_ids, "folder", &folder.id)?;
            let context = format!("folder {:?}", folder.id);
            let mut members = BTreeSet::new();
            for name in &folder.devices {
                self.known_device(&context, name)?;
                unique(&mut members, "folder device", name)?;
            }
            let mut folder_groups = BTreeSet::new();
            for group in &folder.groups {
                if !groups.contains(group.as_str()) {
                    return Err(SpecError::UnknownGroup {
                        folder: folder.id.clone(),
                        group: group.clone(),
                    });
                }
                unique(&mut folder_groups, "folder group", group)?;
            }
            let is_member = |device: &DeviceEntry| {
                members.contains(device.name.as_str())
                    || device.groups.iter().any(|g| folder.groups.contains(g))
            };
            let mut receive_only = BTreeSet::new();
            for name in &folder.receive_only {
                if !is_member(self.known_device(&context, name)?) {
                    return Err(SpecError::ReceiveOnlyNotMember {
                        folder: folder.id.clone(),
                        device: name.clone(),
                    });
                }
                unique(&mut receive_only, "receive-only device", name)?;
            }
            let mut send_only = BTreeSet::new();
            for name in &folder.send_only {
                if !is_member(self.known_device(&context, name)?) {
                    return Err(SpecError::SendOnlyNotMember {
                        folder: folder.id.clone(),
                        device: name.clone(),
                    });
                }
                if receive_only.contains(name.as_str()) {
                    return Err(SpecError::SendAndReceiveOnly {
                        folder: folder.id.clone(),
                        device: name.clone(),
                    });
                }
                unique(&mut send_only, "send-only device", name)?;
            }
            if !send_only.is_empty() && self.min_version < SEND_ONLY_VERSION {
                return Err(SpecError::SendOnlyNeedsVersion);
            }
        }
        if self.approvals == 0 {
            return Err(SpecError::InvalidApprovals(self.approvals));
        }
        if self.min_version == 0 {
            return Err(SpecError::InvalidMinVersion);
        }
        let mut policy_names = BTreeSet::new();
        for policy in &self.policies {
            let stem = policy.name.strip_suffix(POLICY_SUFFIX).unwrap_or_default();
            if stem.is_empty() || policy.name.contains(['/', '\\']) {
                return Err(SpecError::InvalidPolicyName(policy.name.clone()));
            }
            unique(&mut policy_names, "policy file", &policy.name)?;
        }
        Ok(())
    }

    fn known_device(&self, context: &str, name: &str) -> Result<&DeviceEntry, SpecError> {
        self.device(name).ok_or_else(|| SpecError::UnknownDevice {
            context: context.to_owned(),
            device: name.to_owned(),
        })
    }
}

fn check_name(field: &'static str, value: &str) -> Result<(), SpecError> {
    let valid = !value.is_empty()
        && value.len() <= MAX_NAME_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if valid {
        Ok(())
    } else {
        Err(SpecError::InvalidName {
            field,
            value: value.to_owned(),
        })
    }
}

fn unique<'a>(
    seen: &mut BTreeSet<&'a str>,
    kind: &'static str,
    value: &'a str,
) -> Result<(), SpecError> {
    if seen.insert(value) {
        Ok(())
    } else {
        duplicate(kind, &value)
    }
}

fn duplicate(kind: &'static str, value: &dyn std::fmt::Display) -> Result<(), SpecError> {
    Err(SpecError::Duplicate {
        kind,
        value: value.to_string(),
    })
}

/// The spec a device enforces, with names resolved to fingerprints and groups expanded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveSpec {
    pub devices: BTreeMap<Fingerprint, EffectiveDevice>,
    /// Devices listed as admins that also hold a live root-signed admin certificate.
    pub admins: BTreeSet<Fingerprint>,
    pub folders: BTreeMap<String, EffectiveFolder>,
    pub approvals: u32,
    /// A request is allowed only when every set allows it. Outside a fork there is one set;
    /// during a fork there is one per branch and per common ancestor (decision 50).
    pub policy_sets: Vec<Vec<PolicyFile>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveDevice {
    pub name: String,
    pub endpoint_id: [u8; ENDPOINT_ID_LEN],
    pub groups: BTreeSet<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EffectiveFolder {
    pub members: BTreeSet<Fingerprint>,
    pub receive_only: BTreeSet<Fingerprint>,
    pub send_only: BTreeSet<Fingerprint>,
}

impl EffectiveSpec {
    pub(crate) fn resolve(spec: &ClusterSpec, certified: impl Fn(&Fingerprint) -> bool) -> Self {
        let fingerprint_of = |name: &String| spec.device(name).map(|device| device.fingerprint);
        let devices = spec
            .devices
            .iter()
            .map(|device| {
                let effective = EffectiveDevice {
                    name: device.name.clone(),
                    endpoint_id: device.endpoint_id,
                    groups: device.groups.iter().cloned().collect(),
                };
                (device.fingerprint, effective)
            })
            .collect();
        let folders = spec
            .folders
            .iter()
            .map(|folder| {
                let in_group = spec
                    .devices
                    .iter()
                    .filter(|device| device.groups.iter().any(|g| folder.groups.contains(g)))
                    .map(|device| device.fingerprint);
                let effective = EffectiveFolder {
                    members: folder
                        .devices
                        .iter()
                        .filter_map(fingerprint_of)
                        .chain(in_group)
                        .collect(),
                    receive_only: folder
                        .receive_only
                        .iter()
                        .filter_map(fingerprint_of)
                        .collect(),
                    send_only: folder.send_only.iter().filter_map(fingerprint_of).collect(),
                };
                (folder.id.clone(), effective)
            })
            .collect();
        EffectiveSpec {
            devices,
            admins: spec
                .admins
                .iter()
                .filter_map(fingerprint_of)
                .filter(|fingerprint| certified(fingerprint))
                .collect(),
            folders,
            approvals: spec.approvals,
            policy_sets: vec![spec.policies.clone()],
        }
    }

    /// Keeps only what both sides grant and every restriction either side imposes. A device
    /// whose endpoint id differs between the sides is dropped, since the change is a removal of
    /// the old address plus an addition of the new one.
    pub(crate) fn intersect(&self, other: &EffectiveSpec) -> EffectiveSpec {
        let devices: BTreeMap<_, _> = self
            .devices
            .iter()
            .filter_map(|(fingerprint, mine)| {
                let theirs = other.devices.get(fingerprint)?;
                (mine.endpoint_id == theirs.endpoint_id).then(|| {
                    let device = EffectiveDevice {
                        name: mine.name.clone(),
                        endpoint_id: mine.endpoint_id,
                        groups: mine.groups.intersection(&theirs.groups).cloned().collect(),
                    };
                    (*fingerprint, device)
                })
            })
            .collect();
        let folders = self
            .folders
            .iter()
            .filter_map(|(id, mine)| {
                let theirs = other.folders.get(id)?;
                let members: BTreeSet<_> = mine
                    .members
                    .intersection(&theirs.members)
                    .filter(|fingerprint| devices.contains_key(fingerprint))
                    .copied()
                    .collect();
                let restricted = |mine: &BTreeSet<Fingerprint>, theirs| {
                    mine.union(theirs)
                        .filter(|fingerprint| members.contains(fingerprint))
                        .copied()
                        .collect()
                };
                let folder = EffectiveFolder {
                    receive_only: restricted(&mine.receive_only, &theirs.receive_only),
                    send_only: restricted(&mine.send_only, &theirs.send_only),
                    members,
                };
                Some((id.clone(), folder))
            })
            .collect();
        let mut policy_sets = self.policy_sets.clone();
        for set in &other.policy_sets {
            if !policy_sets.contains(set) {
                policy_sets.push(set.clone());
            }
        }
        EffectiveSpec {
            admins: self
                .admins
                .intersection(&other.admins)
                .filter(|fingerprint| devices.contains_key(fingerprint))
                .copied()
                .collect(),
            devices,
            folders,
            approvals: self.approvals.max(other.approvals),
            policy_sets,
        }
    }
}

// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fixtures shared by the log test binaries; each binary uses only some of them.

#![allow(dead_code)]

pub use std::collections::BTreeSet;

pub use syncroh_core::crypto::{Fingerprint, Seed, SigningKey};
pub use syncroh_core::log::{Accepted, Entry, EntryBody, Log, LogError, LogHash};
pub use syncroh_core::spec::{ClusterSpec, SpecFile, SpecFiles, parse_spec_dir};

pub fn key(seed: u8, label: &str) -> SigningKey {
    SigningKey::from_seed(&Seed::from_bytes(&[seed; 32]), label).unwrap()
}

pub fn fp(key: &SigningKey) -> Fingerprint {
    key.public().fingerprint()
}

pub struct Device {
    pub name: &'static str,
    pub key: SigningKey,
}

impl Device {
    pub fn new(name: &'static str, seed: u8) -> Device {
        Device {
            name,
            key: key(seed, "device"),
        }
    }

    pub fn fp(&self) -> Fingerprint {
        fp(&self.key)
    }
}

/// Admins `h` and `m`; members `d1` to `d3` share `photos`; `d4`, `d5` and `x` are not enrolled.
pub struct Cluster {
    pub root: SigningKey,
    pub log: Log,
    pub h: Device,
    pub m: Device,
    pub d1: Device,
    pub d2: Device,
    pub d3: Device,
    pub d4: Device,
    pub d5: Device,
    pub x: Device,
}

pub fn genesis(root: &SigningKey) -> Entry {
    let body = EntryBody::Genesis {
        root: root.public(),
        cluster_name: "home".to_owned(),
    };
    let mut entry = Entry::new(LogHash::ZERO, body);
    entry.sign(root).unwrap();
    entry
}

/// Builds a spec through `cluster.toml`, with one folder `photos` shared with `members`.
pub fn spec(
    base: LogHash,
    devices: &[&Device],
    admins: &[&Device],
    members: &[&Device],
) -> ClusterSpec {
    let names = |list: &[&Device]| {
        let quoted: Vec<_> = list.iter().map(|d| format!("{:?}", d.name)).collect();
        quoted.join(", ")
    };
    let mut text = format!(
        "format = 1\nbase = \"{base}\"\nadmins = [{}]\n",
        names(admins)
    );
    for device in devices {
        let fingerprint = device.fp().to_string();
        text += &format!(
            "\n[[device]]\nname = {:?}\nfingerprint = \"sha384:{fingerprint}\"\nendpoint_id = \"{}\"\n",
            device.name,
            &fingerprint[..64]
        );
    }
    text += &format!(
        "\n[[folder]]\nid = \"photos\"\ndevices = [{}]\n",
        names(members)
    );
    let files = SpecFiles {
        files: vec![SpecFile {
            name: "cluster.toml".to_owned(),
            contents: text,
        }],
    };
    parse_spec_dir(&files).unwrap()
}

pub fn signed(parent: LogHash, body: EntryBody, signer: &SigningKey) -> Entry {
    let mut entry = Entry::new(parent, body);
    entry.sign(signer).unwrap();
    entry
}

pub fn cert(device: &Device) -> EntryBody {
    EntryBody::AdminCert {
        device: device.fp(),
        key: device.key.public(),
    }
}

pub fn cluster() -> Cluster {
    let root = key(1, "root");
    let mut log = Log::verify_from_root(&fp(&root), &[genesis(&root)]).unwrap();
    let [h, m, d1, d2, d3] = [("h", 2), ("m", 3), ("d1", 4), ("d2", 5), ("d3", 6)]
        .map(|(name, seed)| Device::new(name, seed));
    log.append(cert(&h), &root).unwrap();
    log.append(cert(&m), &root).unwrap();
    let initial = spec(
        log.head(),
        &[&h, &m, &d1, &d2, &d3],
        &[&h, &m],
        &[&d1, &d2, &d3],
    );
    log.apply(initial, &root).unwrap();
    Cluster {
        root,
        log,
        h,
        m,
        d1,
        d2,
        d3,
        d4: Device::new("d4", 7),
        d5: Device::new("d5", 8),
        x: Device::new("x", 9),
    }
}

pub fn all_entries(log: &Log) -> Vec<Entry> {
    log.entries().cloned().collect()
}

pub fn set(devices: &[&Device]) -> BTreeSet<Fingerprint> {
    devices.iter().map(|d| d.fp()).collect()
}

/// Branch A on the head, by `h`: removes `d2`, adds `d4`. Branch B from the same base, by `m`:
/// removes `d3`, adds `d5`. Returns (base, A, B).
pub fn fork(c: &mut Cluster) -> (LogHash, Entry, Entry) {
    let base = c.log.head();
    let branch_a = spec(
        base,
        &[&c.h, &c.m, &c.d1, &c.d3, &c.d4],
        &[&c.h, &c.m],
        &[&c.d1, &c.d3, &c.d4],
    );
    let a = c.log.apply(branch_a, &c.h.key).unwrap();
    let branch_b = spec(
        base,
        &[&c.h, &c.m, &c.d1, &c.d2, &c.d5],
        &[&c.h, &c.m],
        &[&c.d1, &c.d2, &c.d5],
    );
    let b = signed(base, EntryBody::SpecUpdate { spec: branch_b }, &c.m.key);
    assert_eq!(c.log.accept(b.clone()).unwrap(), Accepted::Forked);
    (base, a, b)
}

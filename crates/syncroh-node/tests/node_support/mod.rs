// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fixtures for the node tests: devices with a state directory, a key file and a config on a
//! tempdir, a root-signed membership log seeded into each store, and iroh endpoints on
//! localhost without relays or discovery, which find each other through a memory lookup.

#![allow(dead_code, unused_imports)]

mod traffic;

use std::path::{Path, PathBuf};
use std::time::Duration;

use iroh::RelayMode;
pub use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::{Endpoint, presets::Empty};
pub use syncroh_node::config::{ConfigError, FolderConfig};
pub use syncroh_node::keys::{self, DeviceKeys, KeyBackend, KeyError};
pub use syncroh_node::node::{FolderState, Node, NodeError, NodeOptions, ReloadOutcome};
use syncroh_node::protocol::Version;
pub use syncroh_node::scan::WatchSettings;
pub use syncroh_node::store::Store;
pub use syncroh_node::syncroh_core::crypto::{Fingerprint, Seed, SigningKey};
pub use syncroh_node::syncroh_core::log::{Entry, EntryBody, Log, LogHash};
pub use syncroh_node::syncroh_core::paths::NfcPath;
pub use syncroh_node::syncroh_core::spec::ClusterSpec;
use syncroh_node::syncroh_core::spec::{SpecFile, SpecFiles, parse_spec_dir};
use syncroh_node::transport::{BindEndpointError, crypto_provider, quic_transport_config};
pub use tempfile::TempDir;
pub use traffic::*;

pub const WAIT: Duration = Duration::from_secs(60);

/// One device: its state directory (with `device.key`), its `syncroh.toml` and its folders,
/// all in one tempdir.
pub struct Device {
    pub name: &'static str,
    pub dir: TempDir,
    pub seed: [u8; 32],
    pub lookup: MemoryLookup,
}

impl Device {
    /// A device whose file backend already holds the seed `[seed; 32]`.
    pub fn new(name: &'static str, seed: u8) -> Device {
        let device = Device::without_key(name, seed);
        keys::write_key_file(&device.key_path(), &Seed::from_bytes(&device.seed)).unwrap();
        device
    }

    /// A device whose state directory exists but holds no key yet.
    pub fn without_key(name: &'static str, seed: u8) -> Device {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join("state")).unwrap();
        Device {
            name,
            dir,
            seed: [seed; 32],
            lookup: MemoryLookup::new(),
        }
    }

    pub fn keys(&self) -> DeviceKeys {
        DeviceKeys::from_seed(Seed::from_bytes(&self.seed), KeyBackend::File)
    }

    pub fn fp(&self) -> Fingerprint {
        self.keys().fingerprint().unwrap()
    }

    pub fn endpoint_id(&self) -> [u8; 32] {
        self.keys().endpoint_id().unwrap()
    }

    pub fn state_dir(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    pub fn key_path(&self) -> PathBuf {
        self.state_dir().join(keys::KEY_FILE_NAME)
    }

    pub fn config_path(&self) -> PathBuf {
        self.dir.path().join("syncroh.toml")
    }

    /// The folder's root, created with its `.syncroh` marker.
    pub fn folder(&self, id: &str) -> PathBuf {
        let root = self.dir.path().join(id);
        std::fs::create_dir_all(root.join(".syncroh")).unwrap();
        root
    }

    /// The config text for these folders; `extra` goes into `[device]`.
    pub fn config_text(&self, root: &Fingerprint, folders: &[&str], extra: &str) -> String {
        let mut text = format!(
            "# written by the node tests\n[device]\nname = {:?}\n{extra}\n[cluster]\nroot = \
             \"sha384:{root}\"\n\n[network]\nlocal_discovery = false\n",
            self.name
        );
        for id in folders {
            text += &format!(
                "\n[[folder]]\nid = {id:?}\npath = {:?}\n",
                self.folder(id).to_str().unwrap()
            );
        }
        text
    }

    pub fn write_config(&self, root: &Fingerprint, folders: &[&str]) {
        std::fs::write(self.config_path(), self.config_text(root, folders, "")).unwrap();
    }

    /// Stores the cluster's log entries (once) and starts the node on a local endpoint that
    /// finds peers through [`introduce`].
    pub async fn start(&self, cluster: &Cluster) -> Result<Node, NodeError> {
        let store = Store::open(self.state_dir().join("index.redb")).unwrap();
        store.put_log_entries(&cluster.entries()).unwrap();
        drop(store);
        self.launch().await
    }

    /// Starts the node with whatever its store holds, possibly no log at all.
    pub async fn launch(&self) -> Result<Node, NodeError> {
        self.launch_watching(WatchSettings::default()).await
    }

    /// [`Device::launch`] with these watcher settings.
    pub async fn launch_watching(&self, watch: WatchSettings) -> Result<Node, NodeError> {
        self.launch_with(|options| options.watch = watch).await
    }

    /// [`Device::launch`] with options `adjust` changes.
    pub async fn launch_with(
        &self,
        adjust: impl FnOnce(&mut NodeOptions),
    ) -> Result<Node, NodeError> {
        let mut options = self.options();
        adjust(&mut options);
        Node::start(options).await
    }

    /// The options [`Device::launch`] starts the node with: a local endpoint that finds peers
    /// through [`introduce`].
    pub fn options(&self) -> NodeOptions {
        let lookup = self.lookup.clone();
        let mut options = NodeOptions::new(self.config_path(), self.state_dir());
        options.bind = Some(Box::new(move |secret| {
            Box::pin(async move {
                Endpoint::builder(Empty)
                    .crypto_provider(crypto_provider())
                    .transport_config(quic_transport_config())
                    .secret_key(secret)
                    .alpns(Version::CURRENT.alpns())
                    .relay_mode(RelayMode::Disabled)
                    .address_lookup(lookup)
                    .bind()
                    .await
                    .map_err(BindEndpointError::Bind)
            })
        }));
        options
    }

    pub fn write(&self, folder: &str, path: &str, bytes: &[u8]) {
        let file = self.folder(folder).join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, bytes).unwrap();
    }

    /// [`Device::write`] in one step, as many programs save a file. A scan can catch a file
    /// written in place while it is empty; that version then reaches the other devices, which have
    /// nothing left to reuse for the finished one.
    pub fn save(&self, folder: &str, path: &str, bytes: &[u8]) {
        let new = self.dir.path().join("being-saved");
        std::fs::write(&new, bytes).unwrap();
        std::fs::rename(new, self.folder(folder).join(path)).unwrap();
    }

    pub fn read(&self, folder: &str, path: &str) -> Option<Vec<u8>> {
        std::fs::read(self.folder(folder).join(path)).ok()
    }
}

/// Lets two started nodes find each other's local addresses.
pub fn introduce(a: &Device, node_a: &Node, b: &Device, node_b: &Node) {
    a.lookup.add_endpoint_info(node_b.endpoint().addr());
    b.lookup.add_endpoint_info(node_a.endpoint().addr());
}

pub async fn sync(node: &Node) {
    sync_within(node, WAIT).await;
}

pub async fn sync_within(node: &Node, limit: Duration) {
    tokio::time::timeout(limit, node.sync_once())
        .await
        .expect("sync_once returned in time")
        .unwrap();
}

pub fn blake3_of(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

/// Windows has no mode bits: there the file only becomes read-only without the owner's write bit.
pub fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    let permissions = std::os::unix::fs::PermissionsExt::from_mode(mode);
    #[cfg(windows)]
    let permissions = {
        let mut permissions = std::fs::metadata(path).unwrap().permissions();
        permissions.set_readonly(mode & 0o200 == 0);
        permissions
    };
    std::fs::set_permissions(path, permissions).unwrap();
}

/// Makes `link` lead to the directory `target`: a symlink, or on Windows a junction, which needs
/// no privilege.
pub fn link_dir(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    assert!(
        std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([link, target])
            .status()
            .unwrap()
            .success()
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A device as the spec lists it.
#[derive(Clone)]
pub struct Member {
    pub name: String,
    pub fp: Fingerprint,
    pub endpoint_id: [u8; 32],
}

impl Device {
    pub fn member(&self) -> Member {
        Member {
            name: self.name.to_owned(),
            fp: self.fp(),
            endpoint_id: self.endpoint_id(),
        }
    }
}

/// A running node as the spec lists it.
pub fn member_of(name: &str, node: &Node) -> Member {
    Member {
        name: name.to_owned(),
        fp: node.device(),
        endpoint_id: *node.endpoint_id().as_bytes(),
    }
}

/// A spec on `base` with these devices, folders (by member names) and admins.
pub fn spec(
    base: LogHash,
    members: &[Member],
    folders: &[(&str, &[&str])],
    admins: &[&str],
) -> ClusterSpec {
    let quoted = |names: &[&str]| {
        let quoted: Vec<_> = names.iter().map(|name| format!("{name:?}")).collect();
        quoted.join(", ")
    };
    let mut text = format!(
        "format = 1\nbase = \"{base}\"\nadmins = [{}]\n",
        quoted(admins)
    );
    for member in members {
        text += &format!(
            "\n[[device]]\nname = {:?}\nfingerprint = \"sha384:{}\"\nendpoint_id = \"{}\"\n",
            member.name,
            member.fp,
            hex(&member.endpoint_id)
        );
    }
    for (id, names) in folders {
        text += &format!("\n[[folder]]\nid = {id:?}\ndevices = [{}]\n", quoted(names));
    }
    let files = SpecFiles {
        files: vec![SpecFile {
            name: "cluster.toml".to_owned(),
            contents: text,
        }],
    };
    parse_spec_dir(&files).unwrap()
}

/// A root-signed log: genesis, admin certificates, then one spec update.
pub struct Cluster {
    pub root: SigningKey,
    pub log: Log,
}

impl Cluster {
    pub fn new(devices: &[&Device], folders: &[(&str, &[&Device])]) -> Cluster {
        let members: Vec<Member> = devices.iter().map(|device| device.member()).collect();
        let names: Vec<(&str, Vec<&str>)> = folders
            .iter()
            .map(|(id, devices)| (*id, devices.iter().map(|device| device.name).collect()))
            .collect();
        let folders: Vec<(&str, &[&str])> = names
            .iter()
            .map(|(id, names)| (*id, names.as_slice()))
            .collect();
        Cluster::with_admins(1, &members, &folders, &[])
    }

    /// `admins` must be members; each gets a root-signed certificate first.
    pub fn with_admins(
        root_seed: u8,
        members: &[Member],
        folders: &[(&str, &[&str])],
        admins: &[(&str, &Device)],
    ) -> Cluster {
        let root = SigningKey::from_seed(&Seed::from_bytes(&[root_seed; 32]), "root").unwrap();
        let mut genesis = Entry::new(
            LogHash::ZERO,
            EntryBody::Genesis {
                root: root.public(),
                cluster_name: "home".to_owned(),
            },
        );
        genesis.sign(&root).unwrap();
        let mut log = Log::verify_from_root(&root.public().fingerprint(), &[genesis]).unwrap();
        for (_, admin) in admins {
            let key = admin.keys().signing_key().unwrap();
            let cert = EntryBody::AdminCert {
                device: key.public().fingerprint(),
                key: key.public(),
            };
            log.append(cert, &root).unwrap();
        }
        let names: Vec<&str> = admins.iter().map(|(name, _)| *name).collect();
        log.apply(spec(log.head(), members, folders, &names), &root)
            .unwrap();
        Cluster { root, log }
    }

    pub fn root_fp(&self) -> Fingerprint {
        self.root.public().fingerprint()
    }

    pub fn entries(&self) -> Vec<Entry> {
        self.log.entries().cloned().collect()
    }
}

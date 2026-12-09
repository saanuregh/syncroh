// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fixtures shared by the protocol test binaries: real keys, a real membership log and spec,
//! index stores and folders on tempdirs, iroh endpoints on localhost without relays or
//! discovery. Each binary uses only some of them.

#![allow(dead_code, unused_imports)]

mod raw;

pub use raw::*;
pub use std::collections::HashMap;
pub use std::sync::{Arc, Mutex};
pub use std::time::Duration;

pub use iroh::endpoint::{Connection, ConnectionError, Endpoint, presets::Empty};
pub use iroh::{RelayMode, SecretKey};
pub use syncroh_node::protocol::{
    ALPN, BlocksRefusal, HelloError, MAX_FRAME, MAX_OUTBOARD_FILE, Message, PREVIOUS_ALPN,
    PROTOCOL_VERSION, Party, Role, SMALL_FRAME, Transcript, Version, encode_frame, read_frame,
    sign_hello, verify_hello, write_frame,
};
pub use syncroh_node::scan::{IgnoreRules, ScanOptions, scan};
pub use syncroh_node::storage::{FolderHandle, FolderSettings, LocalFs, Storage};
pub use syncroh_node::store::{BatchOutcome, Store};
pub use syncroh_node::syncroh_core::crypto::{Fingerprint, Seed, SigningKey};
pub use syncroh_node::syncroh_core::index::{
    DeviceShort, FileRecord, Kind, SignedBatch, VersionVector,
};
pub use syncroh_node::syncroh_core::log::{Entry, EntryBody, Log, LogHash};
pub use syncroh_node::syncroh_core::paths::NfcPath;
pub use syncroh_node::syncroh_core::planner::{BatchRequest, BlockRequest, ScanScope};
pub use syncroh_node::syncroh_core::spec::{ClusterSpec, SpecFile, SpecFiles, parse_spec_dir};
pub use syncroh_node::transfer::{Fetched, TransferError};
pub use syncroh_node::transport::{
    ClusterIdentity, ContentLocator, ContentPlace, Located, Locators, PathRecord, RecordLocator,
    Session, SessionError, SessionEvent, Transport, close_code, crypto_provider,
    quic_transport_config,
};
pub use tempfile::TempDir;
pub use tokio::sync::mpsc;

pub const WAIT: Duration = Duration::from_secs(20);
pub const MIB: usize = 1024 * 1024;

pub struct Device {
    pub name: &'static str,
    pub key_seed: u8,
    pub key: SigningKey,
    pub secret: SecretKey,
}

pub fn device_key(seed: u8) -> SigningKey {
    SigningKey::from_seed(&Seed::from_bytes(&[seed; 32]), "device").unwrap()
}

impl Device {
    pub fn new(name: &'static str, seed: u8) -> Device {
        Device {
            name,
            key_seed: seed,
            key: device_key(seed),
            secret: SecretKey::from_bytes(&[seed; 32]),
        }
    }

    /// Same EndpointId as `self`, another device key: a stolen routing key.
    pub fn imposter(&self, key_seed: u8) -> Device {
        Device {
            name: self.name,
            key_seed,
            key: device_key(key_seed),
            secret: self.secret.clone(),
        }
    }

    pub fn fp(&self) -> Fingerprint {
        self.key.public().fingerprint()
    }

    pub fn endpoint_id(&self) -> [u8; 32] {
        *self.secret.public().as_bytes()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn spec(base: LogHash, devices: &[&Device], folders: &[(&str, &[&Device])]) -> ClusterSpec {
    let names = |list: &[&Device]| {
        let quoted: Vec<_> = list.iter().map(|d| format!("{:?}", d.name)).collect();
        quoted.join(", ")
    };
    let mut text = format!("format = 1\nbase = \"{base}\"\nadmins = []\n");
    for device in devices {
        text += &format!(
            "\n[[device]]\nname = {:?}\nfingerprint = \"sha384:{}\"\nendpoint_id = \"{}\"\n",
            device.name,
            device.fp(),
            hex(&device.endpoint_id())
        );
    }
    for (id, members) in folders {
        text += &format!(
            "\n[[folder]]\nid = {id:?}\ndevices = [{}]\n",
            names(members)
        );
    }
    let files = SpecFiles {
        files: vec![SpecFile {
            name: "cluster.toml".to_owned(),
            contents: text,
        }],
    };
    parse_spec_dir(&files).unwrap()
}

/// A root-signed log: genesis, then one spec update per call.
pub struct Cluster {
    pub root: SigningKey,
    pub log: Log,
}

impl Cluster {
    pub fn new(devices: &[&Device], folders: &[(&str, &[&Device])]) -> Cluster {
        let root = SigningKey::from_seed(&Seed::from_bytes(&[1; 32]), "root").unwrap();
        let mut genesis = Entry::new(
            LogHash::ZERO,
            EntryBody::Genesis {
                root: root.public(),
                cluster_name: "home".to_owned(),
            },
        );
        genesis.sign(&root).unwrap();
        let mut log = Log::verify_from_root(&root.public().fingerprint(), &[genesis]).unwrap();
        log.apply(spec(log.head(), devices, folders), &root)
            .unwrap();
        Cluster { root, log }
    }

    /// Appends a spec update and returns its entry.
    pub fn update(&mut self, devices: &[&Device], folders: &[(&str, &[&Device])]) -> Entry {
        let next = spec(self.log.head(), devices, folders);
        self.log.apply(next, &self.root).unwrap()
    }

    pub fn root_fp(&self) -> Fingerprint {
        self.root.public().fingerprint()
    }

    pub fn entries(&self) -> Vec<Entry> {
        self.log.entries().cloned().collect()
    }
}

pub struct Node {
    _dir: TempDir,
    pub transport: Transport,
    pub events: mpsc::Receiver<SessionEvent>,
    pub store: Arc<Store>,
    pub folder: FolderHandle,
    paths: Arc<Mutex<HashMap<[u8; 32], ContentPlace>>>,
    records: Arc<Mutex<HashMap<NfcPath, PathRecord>>>,
    author: DeviceShort,
}

pub async fn endpoint(secret: &SecretKey) -> Endpoint {
    Endpoint::builder(Empty)
        .crypto_provider(crypto_provider())
        .transport_config(quic_transport_config())
        .secret_key(secret.clone())
        .alpns(Version::CURRENT.alpns())
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await
        .unwrap()
}

/// A node whose store holds `entries` and which serves the folder `photos` from what
/// [`Node::share`] scanned. Its cluster ID is the root.
pub async fn node(device: &Device, root: Fingerprint, entries: &[Entry]) -> Node {
    node_in(device, ClusterIdentity { root, id: root }, entries).await
}

/// As [`node`], with a cluster ID that may differ from the pinned root.
pub async fn node_in(device: &Device, cluster: ClusterIdentity, entries: &[Entry]) -> Node {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(dir.path().join("index.redb")).unwrap());
    store.put_log_entries(entries).unwrap();
    let folder_root = dir.path().join("photos");
    std::fs::create_dir_all(folder_root.join(".syncroh")).unwrap();
    let folder = LocalFs::new()
        .open_folder(&folder_root, FolderSettings::default())
        .unwrap();
    let paths: Arc<Mutex<HashMap<[u8; 32], ContentPlace>>> = Arc::default();
    let lookup = paths.clone();
    let content: ContentLocator = Arc::new(move |folder_id, content| {
        (folder_id == "photos")
            .then(|| lookup.lock().unwrap().get(content).cloned())
            .flatten()
            .map(|place| Located::At(vec![place]))
    });
    let records: Arc<Mutex<HashMap<NfcPath, PathRecord>>> = Arc::default();
    let record_lookup = records.clone();
    let record_at: RecordLocator = Arc::new(move |folder_id, path| {
        (folder_id == "photos")
            .then(|| record_lookup.lock().unwrap().get(path).copied())
            .flatten()
    });
    let locators = Locators {
        content,
        records: record_at,
    };
    let (transport, events) = Transport::new(
        endpoint(&device.secret).await,
        device_key(device.key_seed),
        cluster,
        store.clone(),
        locators,
    )
    .unwrap();
    transport.add_folder("photos", folder.clone());
    Node {
        _dir: dir,
        transport,
        events,
        store,
        folder,
        paths,
        records,
        author: DeviceShort::of(&device.fp()),
    }
}

impl Node {
    /// Writes and scans a file in `photos`, so it can be served; returns its block request.
    pub fn share(&self, name: &str, bytes: &[u8]) -> BlockRequest {
        std::fs::write(self.folder.root().join(name), bytes).unwrap();
        let rules = IgnoreRules::new(&[]).unwrap();
        scan(&self.folder, &ScanScope::Full, &ScanOptions::new(&rules)).unwrap();
        let content = *blake3::hash(bytes).as_bytes();
        let path = NfcPath::parse(name).unwrap();
        let mtime = std::fs::metadata(self.folder.root().join(name))
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let place = ContentPlace {
            path: path.clone(),
            size: bytes.len() as u64,
            mtime_ns: mtime.as_nanos() as i64,
        };
        self.paths.lock().unwrap().insert(content, place);
        let record = PathRecord {
            content: Some(content),
            author: self.author,
        };
        self.records.lock().unwrap().insert(path.clone(), record);
        BlockRequest {
            path,
            content,
            size: bytes.len() as u64,
        }
    }

    pub async fn connect(&self, device: &Device, to: &Node) -> Result<Session, SessionError> {
        self.transport
            .connect_addr(&device.fp(), to.transport.endpoint().addr())
            .await
    }

    /// Accepts one connection and runs its setup.
    pub async fn accept_one(&self) -> Result<Session, SessionError> {
        let incoming = tokio::time::timeout(WAIT, self.transport.accept())
            .await
            .unwrap()
            .unwrap();
        incoming.establish().await
    }

    pub async fn next_event(&mut self) -> SessionEvent {
        tokio::time::timeout(WAIT, self.events.recv())
            .await
            .expect("an event in time")
            .expect("event channel open")
    }

    /// Skips events until one `matches` accepts.
    pub async fn event_where(&mut self, matches: impl Fn(&SessionEvent) -> bool) -> SessionEvent {
        loop {
            let event = self.next_event().await;
            if matches(&event) {
                return event;
            }
        }
    }

    pub fn no_event(&mut self) -> bool {
        self.events.try_recv().is_err()
    }
}

/// The application close code somewhere in the error's source chain.
pub fn close_code_of(error: &(dyn std::error::Error + 'static)) -> Option<u32> {
    let mut current = Some(error);
    while let Some(error) = current {
        if let Some(ConnectionError::ApplicationClosed(close)) = error.downcast_ref() {
            return Some(close.error_code.into_inner() as u32);
        }
        current = error.source();
    }
    None
}

pub async fn closed_code(conn: &Connection) -> Option<u32> {
    close_code_from(tokio::time::timeout(WAIT, conn.closed()).await.unwrap())
}

pub fn close_code_from(error: ConnectionError) -> Option<u32> {
    match error {
        ConnectionError::ApplicationClosed(close) => Some(close.error_code.into_inner() as u32),
        _ => None,
    }
}

fn record(path: &str, author: &Device) -> FileRecord {
    let mut version = VersionVector::new();
    version.bump(DeviceShort::of(&author.fp()), 1).unwrap();
    FileRecord {
        path: NfcPath::parse(path).unwrap(),
        kind: Kind::File,
        deleted: false,
        size: 3,
        mtime_ns: 1_700_000_000_000_000_000,
        exec: false,
        symlink_target: None,
        content: Some(*blake3::hash(b"abc").as_bytes()),
        version: version.clone(),
        content_version: version,
        mode_version: VersionVector::new(),
        modified_by: DeviceShort::of(&author.fp()),
        sequence: 1,
    }
}

pub fn batch(author: &Device, root: &Fingerprint, folder: &str) -> SignedBatch {
    let records = vec![record("notes.txt", author)];
    SignedBatch::sign(&author.key, root, folder.to_owned(), 7, 1, records).unwrap()
}

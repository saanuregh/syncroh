// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The phone apps' engine as Kotlin and Swift use it, against a desktop node in the same
//! process. Endpoints are on localhost, without relays or discovery.

// Phones are Unix systems, and the test's paths are theirs.
#![cfg(unix)]

#[path = "../../syncroh-node/tests/node_support/mod.rs"]
mod node_support;
#[path = "../../syncroh-node/tests/pairing_support/mod.rs"]
mod pairing_support;

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use iroh::endpoint::{Endpoint, RelayMode, presets::Empty};
use node_support::*;
use pairing_support::{admin, eventually, invite};
use syncroh_mobile::*;
use syncroh_node::protocol::Version;
use syncroh_node::transport::{BindEndpointError, crypto_provider, quic_transport_config};

/// The app's key storage: a secret in memory, which can be broken.
#[derive(Default)]
struct Vault {
    secret: Mutex<Option<Vec<u8>>>,
    broken: Mutex<bool>,
    stored: AtomicUsize,
}

impl KeyVault for Vault {
    fn load(&self) -> Result<Option<Vec<u8>>, VaultError> {
        if *self.broken.lock().unwrap() {
            return Err(VaultError::Unavailable {
                reason: "the phone is locked".to_owned(),
            });
        }
        Ok(self.secret.lock().unwrap().clone())
    }

    fn store(&self, secret: Vec<u8>) -> Result<(), VaultError> {
        self.stored.fetch_add(1, Ordering::Relaxed);
        *self.secret.lock().unwrap() = Some(secret);
        Ok(())
    }
}

#[derive(Default)]
struct Listener {
    calls: Mutex<Vec<(Instant, Overview)>>,
    was_busy: AtomicBool,
}

impl OverviewListener for Listener {
    fn changed(&self, overview: Overview) {
        self.calls.lock().unwrap().push((Instant::now(), overview));
    }

    fn needs_you(&self, _title: String, _text: String) {}

    fn busy(&self, busy: bool) {
        self.was_busy.fetch_or(busy, Ordering::Relaxed);
    }
}

impl Listener {
    fn last(&self) -> Option<Overview> {
        let calls = self.calls.lock().unwrap();
        calls.last().map(|(_, overview)| overview.clone())
    }

    /// Waits until the last overview the app was told is like this.
    async fn wait(&self, what: &str, like: impl Fn(&Overview) -> bool) {
        eventually(what, || async { self.last().as_ref().is_some_and(&like) }).await;
    }
}

/// An installed app: its vault, and the directory the system gave it.
struct Phone {
    vault: Arc<Vault>,
    container: PathBuf,
    lookup: MemoryLookup,
}

impl Phone {
    fn new(container: PathBuf) -> Phone {
        std::fs::create_dir_all(container.join("Documents")).unwrap();
        Phone {
            vault: Arc::default(),
            container,
            lookup: MemoryLookup::new(),
        }
    }

    fn state_dir(&self) -> PathBuf {
        self.container.join("Library/state")
    }

    fn options(&self) -> StartOptions {
        let text = |path: PathBuf| path.to_str().unwrap().to_owned();
        StartOptions {
            device_name: "phone".to_owned(),
            config_dir: text(self.container.join("Library/config")),
            state_dir: text(self.state_dir()),
            folder_base: Some(text(self.container.join("Documents"))),
            watch_files: false,
            local_discovery: false,
        }
    }

    async fn start(&self, listener: Arc<Listener>) -> Result<Arc<SyncApp>, AppError> {
        self.start_as(self.options(), listener).await
    }

    async fn start_as(
        &self,
        options: StartOptions,
        listener: Arc<Listener>,
    ) -> Result<Arc<SyncApp>, AppError> {
        let lookup = self.lookup.clone();
        SyncApp::start_with(options, self.vault.clone(), listener, |options| {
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
        })
        .await
    }

    fn file(&self, name: &str) -> PathBuf {
        self.container.join("Documents/Docs").join(name)
    }
}

/// The status line and headers of a GET, from any HTTP client.
fn get(url: &str) -> String {
    let rest = url.strip_prefix("http://").unwrap();
    let (host, path) = rest.split_once('/').unwrap();
    let mut stream = std::net::TcpStream::connect(host).unwrap();
    write!(
        stream,
        "GET /{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}

fn read(path: &Path) -> Option<Vec<u8>> {
    std::fs::read(path).ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_joins_and_syncs_and_an_app_update_moves_its_files() {
    let (a, dir) = (Device::new("a", 11), TempDir::new().unwrap());
    let (_cluster, node_a) = admin(&a).await;
    let mut phone = Phone::new(dir.path().join("before"));
    let listener = Arc::new(Listener::default());
    let app = phone.start(listener.clone()).await.unwrap();
    assert_eq!(app.device_name(), "phone");
    listener
        .wait("the first overview", |overview| {
            overview.state.health == Health::NotInCluster
        })
        .await;

    // The web UI answers in this process, to its one-time link only.
    let url = app.web_ui_url().await.unwrap();
    assert!(url.starts_with("http://127.0.0.1:"), "{url}");
    assert!(get(&url).starts_with("HTTP/1.1 303"));
    assert!(
        !get(&url).starts_with("HTTP/1.1 303"),
        "the link worked twice"
    );

    let invite = invite(&node_a, "phone", &["docs"]).await;
    let error = app.join("syncroh://nonsense".to_owned()).await.unwrap_err();
    assert!(matches!(error, AppError::Failed(_)), "{error:?}");
    assert_eq!(
        app.join(invite.link).await.unwrap(),
        JoinStep::Joined {
            waiting_for_approvals: false
        }
    );
    listener
        .wait("the shared folder is offered", |overview| {
            overview.offered == ["docs"]
        })
        .await;
    let outside = dir.path().join("outside").to_str().unwrap().to_owned();
    let error = app.add_folder("docs".to_owned(), outside).await;
    assert!(error.unwrap_err().to_string().contains("is not below"));
    app.add_folder("docs".to_owned(), "Docs".to_owned())
        .await
        .unwrap();
    assert!(app.overview().await.unwrap().offered.is_empty());

    a.write("docs", "from-a.txt", b"hello phone");
    sync(&node_a).await;
    app.network_changed().await;
    eventually("the desktop's file arrives", || async {
        app.sync_once().await.unwrap();
        read(&phone.file("from-a.txt")).as_deref() == Some(b"hello phone")
    })
    .await;
    std::fs::write(phone.file("from-phone.txt"), b"hello desktop").unwrap();
    // The app may stop the engine right after this, so the others must have the file by then.
    app.sync_once().await.unwrap();
    assert_eq!(
        a.read("docs", "from-phone.txt").as_deref(),
        Some(&b"hello desktop"[..])
    );
    assert!(listener.was_busy.load(Ordering::Relaxed));

    app.set_paused(true).await.unwrap();
    listener.wait("paused", |overview| overview.paused).await;
    app.set_paused(false).await.unwrap();

    app.stop().await.unwrap();
    app.stop().await.unwrap();
    assert!(matches!(app.overview().await, Err(AppError::Stopped)));
    assert!(!phone.state_dir().join("device.key").exists());
    let calls = listener.calls.lock().unwrap().clone();
    for pair in calls.windows(2) {
        assert!(pair[1].0 - pair[0].0 >= Duration::from_millis(240));
        assert_ne!(pair[0].1, pair[1].1, "told the same twice");
    }

    let after = dir.path().join("after");
    std::fs::rename(&phone.container, &after).unwrap();
    phone.container = after;
    phone.lookup.add_endpoint_info(node_a.endpoint().addr());
    a.write("docs", "while-away.txt", b"written during the update");
    std::fs::remove_file(phone.file("from-a.txt")).unwrap();
    sync(&node_a).await;
    let listener = Arc::new(Listener::default());
    let app = phone.start(listener.clone()).await.unwrap();
    assert_eq!(phone.vault.stored.load(Ordering::Relaxed), 1);
    let shown = app.overview().await.unwrap();
    assert!(shown.offered.is_empty(), "{shown:?}");
    assert_eq!(shown.folders.len(), 1);
    assert_eq!(
        shown.folders[0].path,
        phone.file("").to_str().unwrap().trim_end_matches('/')
    );
    // Only the device the cluster knows is let in, so this also shows that the key is the same.
    eventually("the folder syncs both ways again", || async {
        app.sync_once().await.unwrap();
        sync(&node_a).await;
        read(&phone.file("while-away.txt")).is_some() && a.read("docs", "from-a.txt").is_none()
    })
    .await;

    // Leaving the app ends a sync that waits for a device out of reach.
    pairing_support::stop(node_a).await;
    let began = Instant::now();
    let (synced, stopped) = tokio::join!(app.sync_once(), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        app.stop().await
    });
    stopped.unwrap();
    assert!(matches!(synced, Ok(()) | Err(AppError::Stopped)));
    assert!(began.elapsed() < Duration::from_secs(5));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_vault_in_trouble_never_makes_a_new_device() {
    let dir = TempDir::new().unwrap();
    let phone = Phone::new(dir.path().to_owned());
    let start = || phone.start(Arc::default());
    let refused = async |why: &str| {
        let error = start().await.err().expect("the start is refused");
        assert!(error.to_string().contains(why), "{error}");
        assert!(!phone.state_dir().join("device.key").exists());
    };

    *phone.vault.broken.lock().unwrap() = true;
    refused("the phone is locked").await;
    assert_eq!(phone.vault.stored.load(Ordering::Relaxed), 0);

    *phone.vault.broken.lock().unwrap() = false;
    let app = start().await.unwrap();
    app.stop().await.unwrap();

    *phone.vault.broken.lock().unwrap() = true;
    refused("the phone is locked").await;
    *phone.vault.broken.lock().unwrap() = false;
    let secret = phone.vault.secret.lock().unwrap().take();
    refused("the device key is missing").await;
    assert_eq!(phone.vault.stored.load(Ordering::Relaxed), 1);

    *phone.vault.secret.lock().unwrap() = secret;
    start().await.unwrap().stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_writes_its_own_settings_and_log() {
    let dir = TempDir::new().unwrap();
    let logs = dir.path().join("logs");
    init_logging(logs.to_str().unwrap().to_owned()).unwrap();
    init_logging("/ignored".to_owned()).unwrap();
    assert_eq!(log_dir().unwrap(), logs.to_str().unwrap());

    let phone = Phone::new(dir.path().join("app"));
    let mut options = phone.options();
    options.device_name = "Ann's phone".to_owned();
    let error = phone.start_as(options.clone(), Arc::default()).await;
    let error = error.err().expect("the name is refused").to_string();
    assert!(error.contains("cannot be used in a cluster"), "{error}");

    let config = phone.container.join("Library/config/syncroh.toml");
    let discovery = |on: bool| format!("local_discovery = {on}");
    let app = phone.start(Arc::default()).await.unwrap();
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(text.contains("key_backend = \"keychain\""), "{text}");
    assert!(text.contains(&discovery(false)), "{text}");
    let error = phone.start(Arc::default()).await;
    let error = error.err().expect("one at a time").to_string();
    assert!(error.contains("is using the state directory"), "{error}");
    // Dropped without `stop`, it stops itself.
    drop(app);

    options.device_name = "another".to_owned();
    options.local_discovery = true;
    eventually("the dropped app lets go of its files", || async {
        match phone.start_as(options.clone(), Arc::default()).await {
            Ok(app) => {
                assert_eq!(app.device_name(), "phone", "the first name stays");
                app.stop().await.unwrap();
                true
            }
            Err(_) => false,
        }
    })
    .await;
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(text.contains(&discovery(true)), "{text}");

    let file = std::fs::read_dir(&logs).unwrap().next().unwrap().unwrap();
    assert!(
        file.file_name()
            .to_str()
            .unwrap()
            .starts_with("syncroh.log.")
    );
    let log = std::fs::read_to_string(file.path()).unwrap();
    assert!(log.contains("syncroh is running"), "{log}");
}

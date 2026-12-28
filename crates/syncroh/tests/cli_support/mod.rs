// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fixtures for the CLI tests: devices with their config, state and socket in a tempdir, the
//! real `syncroh` binary run against them, and daemons on localhost with relays and mDNS off
//! that find each other through `[network.addresses]`.

#![allow(dead_code)]

use std::fs;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use syncroh_node::syncroh_core::crypto::{Seed, seed_to_words};
pub use tempfile::TempDir;

pub const WAIT: Duration = Duration::from_secs(60);

pub fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_syncroh")
}

/// Writes the recovery words of the root seed `[seed; 32]`, readable by the owner only.
pub fn write_words(path: &Path, seed: u8) {
    let words = seed_to_words(&Seed::from_bytes(&[seed; 32])).join(" ") + "\n";
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(path, words).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(windows)]
    {
        use std::io::Write;
        let _ = fs::remove_file(path);
        let mut file = syncroh_windows::security::create_file(path).unwrap();
        file.write_all(words.as_bytes()).unwrap();
    }
}

/// A free UDP port for a daemon to bind later. It is below the range the OS hands out for port 0
/// (from 32768 on Linux, 49152 on macOS), so no other socket is given it in between, and no two
/// calls in one test process return the same port.
pub fn free_port() -> u16 {
    const FIRST: u32 = 10_000;
    const COUNT: u32 = 20_000;
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // Test processes that run at the same time start at different ports.
    let start = std::process::id().wrapping_mul(101);
    (0..COUNT)
        .map(|_| {
            let offset = start.wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed)) % COUNT;
            u16::try_from(FIRST + offset).unwrap()
        })
        .find(|&port| UdpSocket::bind(("0.0.0.0", port)).is_ok())
        .expect("a free UDP port")
}

/// Polls `check` until it returns true or [`WAIT`] passes.
pub fn wait_until(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// One device's files: `syncroh.toml`, `state/`, `run/api.sock` and its folders.
pub struct Device {
    pub name: String,
    pub dir: TempDir,
    pub port: u16,
}

impl Device {
    pub fn new(name: &str) -> Device {
        Device {
            name: name.to_owned(),
            dir: TempDir::new().unwrap(),
            port: free_port(),
        }
    }

    pub fn path(&self, relative: &str) -> PathBuf {
        self.dir.path().join(relative)
    }

    pub fn config_path(&self) -> PathBuf {
        self.path("syncroh.toml")
    }

    pub fn socket(&self) -> PathBuf {
        self.path("run/api.sock")
    }

    /// `syncroh.toml` without `[cluster]`, for `init` to complete. `key_file` and the peers'
    /// (EndpointId, port) pairs are optional. The key stays in a file (`key_backend =
    /// "file"`), so no test touches the OS keychain of the user running it, and the web UI is
    /// off, so no test daemon listens on the default UI port.
    pub fn write_config(&self, key_file: Option<&Path>, peers: &[(&str, u16)], root: Option<&str>) {
        let mut text = format!(
            "# test device\n[device]\nname = {:?}\nkey_backend = \"file\"\n",
            self.name
        );
        if let Some(key_file) = key_file {
            text += &format!("key_file = {:?}\n", key_file.to_str().unwrap());
        }
        if let Some(root) = root {
            text += &format!("\n[cluster]\nroot = {root:?}\n");
        }
        text += "\n[ui]\nenable = false\n";
        text += &format!(
            "\n[network]\nrelays = \"none\"\nlocal_discovery = false\nport = {}\n",
            self.port
        );
        if !peers.is_empty() {
            text += "\n[network.addresses]\n";
            for (endpoint_id, port) in peers {
                text += &format!("{endpoint_id:?} = [\"127.0.0.1:{port}\"]\n");
            }
        }
        fs::write(self.config_path(), text).unwrap();
    }

    /// Appends `text` to `syncroh.toml`.
    pub fn append_config(&self, text: &str) {
        let mut config = fs::read_to_string(self.config_path()).unwrap();
        config += text;
        fs::write(self.config_path(), config).unwrap();
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(binary());
        command
            .arg("--config")
            .arg(self.config_path())
            .arg("--state-dir")
            .arg(self.path("state"))
            .arg("--socket")
            .arg(self.socket())
            .args(args)
            .env("HOME", self.path("home"))
            .env("XDG_CONFIG_HOME", self.path("home/config"))
            .env("XDG_DATA_HOME", self.path("home/data"))
            .env("XDG_STATE_HOME", self.path("home/state"))
            .env("XDG_CACHE_HOME", self.path("home/cache"))
            .env("XDG_RUNTIME_DIR", self.path("home/run"))
            // A config `init` writes uses `key_backend = "auto"`: no Secret Service here.
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}", self.path("no-session-bus").display()),
            )
            .env_remove("JOURNAL_STREAM")
            .env_remove("NOTIFY_SOCKET")
            .stdin(Stdio::null());
        command
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// Runs a command that must succeed; returns its stdout.
    pub fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "{} {args:?} failed:\n{}{}",
            self.name,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    /// Runs a command that must fail; returns its stderr.
    pub fn fails(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(
            !output.status.success(),
            "{} {args:?} succeeded:\n{}",
            self.name,
            String::from_utf8_lossy(&output.stdout)
        );
        String::from_utf8(output.stderr).unwrap()
    }

    /// `init` with the words of root seed `[seed; 32]`; returns the pinned root fingerprint.
    pub fn init(&self, seed: u8) -> String {
        let words = self.path("words.txt");
        write_words(&words, seed);
        let out = self.ok(&["init", "--words-file", words.to_str().unwrap()]);
        field(&out, "root ").to_owned()
    }

    /// (fingerprint, EndpointId) from `device key`.
    pub fn key(&self) -> (String, String) {
        let out = self.ok(&["device", "key"]);
        (quoted(&out, "fingerprint"), quoted(&out, "endpoint_id"))
    }

    /// Starts `syncroh run` and waits until its API answers.
    pub fn start(&self) -> Daemon {
        let log = fs::File::create(self.path("daemon.log")).unwrap();
        let child = self
            .command(&["run"])
            .env("SYNCROH_LOG", "debug")
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        let mut daemon = Daemon {
            child,
            log: self.path("daemon.log"),
            socket: self.socket(),
        };
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = daemon.child.try_wait().unwrap() {
                panic!(
                    "{}'s daemon exited ({status}):\n{}",
                    self.name,
                    daemon.log()
                );
            }
            let status = self.run(&["status"]);
            if status.status.success() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting until {}'s daemon answers; status said:\n{}\ndaemon log:\n{}",
                self.name,
                String::from_utf8_lossy(&status.stderr),
                daemon.log()
            );
            std::thread::sleep(Duration::from_millis(200));
        }
        daemon
    }

    pub fn folder(&self, id: &str) -> PathBuf {
        self.path(id)
    }
}

/// A running `syncroh run`; stopped when dropped, with SIGTERM, or on Windows, which has none,
/// with [`Command::Shutdown`](syncroh_node::api::Command::Shutdown).
pub struct Daemon {
    child: Child,
    log: PathBuf,
    socket: PathBuf,
}

impl Daemon {
    pub fn log(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Ends the daemon as a crash or a power loss does.
    pub fn kill(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }

    /// Asks the daemon to stop and waits for it; panics unless it exits cleanly.
    pub fn stop(mut self) {
        let status = self.terminate();
        assert!(
            status.success(),
            "daemon exited with {status}:\n{}",
            self.log()
        );
    }

    fn terminate(&mut self) -> std::process::ExitStatus {
        ask_to_stop(&self.child, &self.socket);
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                return self.child.wait().unwrap();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Asks the daemon `child`, which serves `socket`, to stop.
pub fn ask_to_stop(child: &Child, socket: &Path) {
    if cfg!(unix) {
        let _ = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
    } else {
        let _ = syncroh_node::api::call(socket, syncroh_node::api::Command::Shutdown);
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            self.terminate();
        }
    }
}

/// The rest of the first line starting with `prefix`.
pub fn field<'a>(text: &'a str, prefix: &str) -> &'a str {
    text.lines()
        .find_map(|line| line.strip_prefix(prefix))
        .unwrap_or_else(|| panic!("no line starting with {prefix:?} in:\n{text}"))
}

/// The quoted value of `key = "value"`.
pub fn quoted(text: &str, key: &str) -> String {
    let value = field(text, &format!("{key} = "));
    value.trim_matches('"').to_owned()
}

/// Two daemons on localhost: `a` created the cluster (root seed 7) and is its admin; `b` uses
/// a key file and was added to the spec by `a`, which enrolled it. Both run folder `docs`,
/// shared between them.
pub struct Pair {
    pub a: Device,
    pub b: Device,
    pub daemon_a: Daemon,
    pub daemon_b: Daemon,
}

impl Pair {
    pub fn start() -> Pair {
        let (a, b) = (Device::new("a"), Device::new("b"));
        let key_file = b.path("b.key");
        let keygen = a.ok(&[
            "device",
            "keygen",
            key_file.to_str().unwrap(),
            "--name",
            "b",
        ]);
        let (b_fp, b_endpoint) = (
            quoted(&keygen, "fingerprint"),
            quoted(&keygen, "endpoint_id"),
        );

        a.write_config(None, &[(&b_endpoint, b.port)], None);
        let root = a.init(7);
        let (_, a_endpoint) = a.key();
        b.write_config(Some(&key_file), &[(&a_endpoint, a.port)], Some(&root));

        let daemon_a = a.start();
        let daemon_b = b.start();
        assert!(b.ok(&["status"]).contains("waiting for enrollment"));

        a.ok(&["folder", "add", "docs", a.folder("docs").to_str().unwrap()]);
        let spec = a.path("spec");
        a.ok(&["cluster", "export", spec.to_str().unwrap()]);
        let mut text = fs::read_to_string(spec.join("cluster.toml")).unwrap();
        text += &format!(
            "\n[[device]]\nname = \"b\"\nfingerprint = {b_fp:?}\nendpoint_id = \
             {b_endpoint:?}\n\n[[folder]]\nid = \"docs\"\ndevices = [\"a\", \"b\"]\n"
        );
        fs::write(spec.join("cluster.toml"), text).unwrap();
        a.ok(&["cluster", "apply", spec.to_str().unwrap()]);

        wait_until("b is enrolled", || {
            !b.ok(&["status"]).contains("waiting for enrollment")
        });
        b.ok(&["folder", "add", "docs", b.folder("docs").to_str().unwrap()]);
        Pair {
            a,
            b,
            daemon_a,
            daemon_b,
        }
    }
}

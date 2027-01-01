// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fixtures for the web UI tests: configs with the UI on a free loopback port, a node served
//! with its API socket and UI, and a small HTTP/1.1 client that sends exactly the headers a
//! test names, so a wrong Host can be tested.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use syncroh_node::api::{self, ApiListener, Command, Reply};
use syncroh_node::ui::{self, UiServer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::node_support::*;

/// A config with relays and mDNS off and the UI on a free loopback port. `name` is the
/// config's device name, which only the config checks (the spec's names are plain).
pub fn config(
    name: &str,
    root: Option<&Fingerprint>,
    folders: &[(&str, &Path)],
    extra: &str,
) -> String {
    let mut text = format!("[device]\nname = {name:?}\n");
    if let Some(root) = root {
        text += &format!("\n[cluster]\nroot = \"sha384:{root}\"\n");
    }
    text += "\n[network]\nrelays = \"none\"\nlocal_discovery = false\n";
    for (id, path) in folders {
        text += &format!(
            "\n[[folder]]\nid = {id:?}\npath = {:?}\ndelete_guard = {{ percent = 50, min_files = 2 }}\n",
            path.to_str().unwrap()
        );
    }
    text + extra
}

pub const UI_ON: &str = "\n[ui]\naddress = \"127.0.0.1:0\"\n";

/// A folder directory with its marker, at `relative` inside the device's tempdir.
pub fn folder_dir(device: &Device, relative: &str) -> PathBuf {
    let root = device.dir.path().join(relative);
    std::fs::create_dir_all(root.join(".syncroh")).unwrap();
    root
}

/// A node with its API socket and web UI.
pub struct Served {
    pub node: Arc<Node>,
    pub ui: UiServer,
    pub socket: PathBuf,
    pub shutdown: oneshot::Sender<()>,
    pub api: JoinHandle<()>,
}

pub async fn serve(device: &Device, node: Node) -> Served {
    let lock = api::lock_state_dir(&device.state_dir()).unwrap();
    let socket = device.dir.path().join("run").join(api::SOCKET_FILE_NAME);
    let listener = ApiListener::bind(&socket, &lock).await.unwrap();
    let node = Arc::new(node);
    let ui = ui::start(&node).await;
    let (shutdown, stop) = oneshot::channel::<()>();
    let served = node.clone();
    let api = tokio::spawn(async move {
        let _lock = lock;
        api::serve(&listener, served, async {
            let _ = stop.await;
        })
        .await;
    });
    Served {
        node,
        ui,
        socket,
        shutdown,
        api,
    }
}

impl Served {
    pub fn addr(&self) -> SocketAddr {
        self.ui.address().expect("the UI listens")
    }

    /// `Command::UiLogin` over the API socket, as `syncroh ui` sends it.
    pub async fn login_url(&self, page: &str) -> Result<String, String> {
        let (socket, page) = (self.socket.clone(), page.to_owned());
        tokio::task::spawn_blocking(
            move || match api::call(&socket, Command::UiLogin { page }) {
                Ok(Reply::UiLogin { url }) => Ok(url),
                Ok(other) => panic!("unexpected {other:?}"),
                Err(error) => Err(error.to_string()),
            },
        )
        .await
        .unwrap()
    }

    /// A client signed in through a fresh login link.
    pub async fn client(&self) -> Client {
        let url = self.login_url("/").await.unwrap();
        let path = url
            .strip_prefix(&format!("http://{}", self.addr()))
            .expect("the link names the UI's address");
        let mut client = Client::new(self.addr());
        let answer = client.get(path).await;
        assert_eq!(answer.status, 303, "{answer:?}");
        client.cookie = Some(session_cookie(&answer).expect("login sets the session cookie"));
        client
    }

    pub async fn stop(self) {
        self.ui.stop().await;
        let _ = self.shutdown.send(());
        self.api.await.unwrap();
        let node = Arc::into_inner(self.node).expect("only the test holds the node");
        node.stop().await.unwrap();
    }
}

#[cfg(unix)]
pub mod hostile {
    pub const PATH: &str = "<script>x</script>";
    pub const PATH_ESCAPED: &str = "&lt;script&gt;x&lt;/script&gt;";
    pub const FILE: &str = "\"<img src=x>.txt";
    pub const FILE_ESCAPED: &str = "&quot;&lt;img src=x&gt;.txt";
}
/// Windows allows no `<`, `>` or `"` in names.
#[cfg(windows)]
pub mod hostile {
    pub const PATH: &str = "x' & y";
    pub const PATH_ESCAPED: &str = "x&#39; &amp; y";
    pub const FILE: &str = "&lt;img&gt;.txt";
    pub const FILE_ESCAPED: &str = "&amp;lt;img&amp;gt;.txt";
}

/// A cluster of admin `a` and members `b` and `c`, with `photos` (at a path with markup in it
/// on `a`) shared by `a` and `b`; `a`'s config names it `a"b`. Only `a` runs, with its UI.
pub async fn admin_with_ui(a: &Device, b: &Device) -> (Cluster, Served, PathBuf) {
    let c = Device::new("c", a.seed[0].wrapping_add(100));
    let cluster = Cluster::with_admins(
        1,
        &[a.member(), b.member(), c.member()],
        &[("photos", &["a", "b"])],
        &[("a", a)],
    );
    let photos = folder_dir(a, hostile::PATH);
    let text = config(
        "a\"b",
        Some(&cluster.root_fp()),
        &[("photos", &photos)],
        UI_ON,
    );
    std::fs::write(a.config_path(), text).unwrap();
    let served = serve(a, a.start(&cluster).await.unwrap()).await;
    (cluster, served, photos)
}

/// Starts `b` (no UI) and lets it and `a` find each other.
pub async fn peer(a: &Device, node_a: &Node, b: &Device, cluster: &Cluster) -> (Node, PathBuf) {
    let photos = folder_dir(b, "photos");
    let text = config(
        "b",
        Some(&cluster.root_fp()),
        &[("photos", &photos)],
        "\n[ui]\nenable = false\n",
    );
    std::fs::write(b.config_path(), text).unwrap();
    let node_b = b.start(cluster).await.unwrap();
    introduce(a, node_a, b, &node_b);
    (node_b, photos)
}

pub async fn eventually(what: &str, mut check: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !check().await {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Answer {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The page's form token, from its first form.
    pub fn form_token(&self) -> String {
        let marker = "name=\"form_token\" value=\"";
        let start = self.body.find(marker).expect("the page has a form") + marker.len();
        let end = self.body[start..].find('"').unwrap();
        self.body[start..start + end].to_owned()
    }
}

pub fn session_cookie(answer: &Answer) -> Option<String> {
    let cookie = answer.header("set-cookie")?;
    Some(cookie.split(';').next()?.to_owned())
}

pub fn form_encode(fields: &[(&str, &str)]) -> String {
    let encode = |text: &str| -> String {
        text.bytes()
            .map(|byte| {
                if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                    char::from(byte).to_string()
                } else {
                    format!("%{byte:02X}")
                }
            })
            .collect()
    };
    fields
        .iter()
        .map(|(key, value)| format!("{}={}", encode(key), encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// HTTP/1.1 over one connection per request, with exactly these headers.
pub struct Client {
    pub addr: SocketAddr,
    pub host: String,
    pub cookie: Option<String>,
    pub origin: Option<String>,
}

impl Client {
    pub fn new(addr: SocketAddr) -> Client {
        Client {
            addr,
            host: addr.to_string(),
            cookie: None,
            origin: None,
        }
    }

    pub async fn send(&self, method: &str, path: &str, body: Option<&str>) -> TcpStream {
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.host
        );
        if let Some(cookie) = &self.cookie {
            request += &format!("Cookie: {cookie}\r\n");
        }
        if let Some(origin) = &self.origin {
            request += &format!("Origin: {origin}\r\n");
        }
        if let Some(body) = body {
            request += &format!(
                "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n",
                body.len()
            );
        }
        request += "\r\n";
        request += body.unwrap_or("");
        let mut stream = TcpStream::connect(self.addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        stream
    }

    pub async fn request(&self, method: &str, path: &str, body: Option<&str>) -> Answer {
        let mut stream = self.send(method, path, body).await;
        let mut raw = Vec::new();
        tokio::time::timeout(WAIT, stream.read_to_end(&mut raw))
            .await
            .expect("the answer came in time")
            .unwrap();
        parse(&String::from_utf8_lossy(&raw))
    }

    pub async fn get(&self, path: &str) -> Answer {
        self.request("GET", path, None).await
    }

    pub async fn post(&self, path: &str, fields: &[(&str, &str)]) -> Answer {
        self.request("POST", path, Some(&form_encode(fields))).await
    }

    /// A POST with the form token of the page at `from`.
    pub async fn act(&self, from: &str, path: &str, fields: &[(&str, &str)]) -> Answer {
        let token = self.get(from).await.form_token();
        let mut fields = fields.to_vec();
        fields.push(("form_token", &token));
        self.post(path, &fields).await
    }
}

pub fn parse(raw: &str) -> Answer {
    let (head, body) = raw.split_once("\r\n\r\n").expect("a whole HTTP answer");
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(": "))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    let chunked = headers
        .iter()
        .any(|(key, value)| key.eq_ignore_ascii_case("transfer-encoding") && value == "chunked");
    let body = if chunked {
        unchunk(body)
    } else {
        body.to_owned()
    };
    Answer {
        status,
        headers,
        body,
    }
}

pub fn unchunk(mut body: &str) -> String {
    let mut out = String::new();
    while let Some((size, rest)) = body.split_once("\r\n") {
        let size = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        out.push_str(&rest[..size]);
        body = &rest[size + 2..];
    }
    out
}

// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The web UI (M3 decisions 3-9) over real HTTP on 127.0.0.1: sign-in by one-time link, the
//! Host, session and form-token checks, the security headers, every page with hostile names,
//! each action, the event stream, and the join page (client and fixtures in `ui_support`).

// Needs the unix daemon, key files and folder storage, which Windows refuses (M3 decision 2).
#![cfg(unix)]

mod node_support;
mod ui_support;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use node_support::*;
use syncroh_node::api::{self, Command, Reply};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use ui_support::*;

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
                   frame-ancestors 'none'";
const HOSTILE_PATH: &str = "<script>x</script>";
const HOSTILE_FILE: &str = "\"<img src=x>.txt";

/// A cluster of admin `a` and members `b` and `c`, with `photos` (at a path with markup in it
/// on `a`) shared by `a` and `b`; `a`'s config names it `a"b`. Only `a` runs, with its UI.
async fn admin_with_ui(a: &Device, b: &Device) -> (Cluster, Served, PathBuf) {
    let c = Device::new("c", a.seed[0].wrapping_add(100));
    let cluster = Cluster::with_admins(
        1,
        &[a.member(), b.member(), c.member()],
        &[("photos", &["a", "b"])],
        &[("a", a)],
    );
    let photos = folder_dir(a, HOSTILE_PATH);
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
async fn peer(a: &Device, node_a: &Node, b: &Device, cluster: &Cluster) -> (Node, PathBuf) {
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

/// `b` deletes `name`, so `a` moves its copy to the trash when it applies the delete.
async fn trash_on_a(node_a: &Node, node_b: &Node, b_photos: &Path, name: &str) {
    std::fs::write(b_photos.join(name), b"x").unwrap();
    sync(node_b).await;
    sync(node_a).await;
    std::fs::remove_file(b_photos.join(name)).unwrap();
    sync(node_b).await;
    sync(node_a).await;
}

async fn eventually(what: &str, mut check: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !check().await {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn folder_state(node: &Node, id: &str) -> FolderState {
    let status = node.status().await.unwrap();
    status
        .folders
        .iter()
        .find(|folder| folder.id == id)
        .unwrap()
        .state
        .clone()
}

/// Writes `names` into `dir`, syncs both nodes, deletes all but the first and waits for the
/// pause.
async fn trip_guard(node: &Node, peer: &Node, dir: &Path, names: &[&str]) {
    for name in names {
        std::fs::write(dir.join(name), name).unwrap();
    }
    sync(node).await;
    sync(peer).await;
    for name in &names[1..] {
        std::fs::remove_file(dir.join(name)).unwrap();
    }
    let _ = node.sync_once().await;
    eventually("the delete guard pauses photos", async || {
        matches!(folder_state(node, "photos").await, FolderState::Paused(_))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn login_link_works_once_and_sets_a_strict_session_cookie() {
    let (a, b) = (Device::new("a", 61), Device::new("b", 62));
    let (_, served, _) = admin_with_ui(&a, &b).await;
    let url = served.login_url().await.unwrap();
    assert!(
        url.starts_with(&format!("http://{}/login?t=", served.addr())),
        "{url}"
    );
    let path = url
        .split_once(&served.addr().to_string())
        .unwrap()
        .1
        .to_owned();

    let mut client = Client::new(served.addr());
    let first = client.get(&path).await;
    assert_eq!(first.status, 303, "{first:?}");
    assert_eq!(first.header("location"), Some("/"));
    let cookie = first.header("set-cookie").unwrap();
    for part in ["syncroh_session=", "HttpOnly", "SameSite=Strict", "Path=/"] {
        assert!(cookie.contains(part), "{cookie}");
    }
    client.cookie = session_cookie(&first);
    assert_eq!(client.get("/").await.status, 200);

    let again = Client::new(served.addr()).get(&path).await;
    assert_eq!(again.status, 401, "a used link is refused: {again:?}");
    assert!(again.header("set-cookie").is_none());
    assert!(again.body.contains("syncroh ui"), "{}", again.body);
    served.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_must_name_the_ui_host_and_carry_a_session() {
    let (a, b) = (Device::new("a", 63), Device::new("b", 64));
    let (_, served, _) = admin_with_ui(&a, &b).await;
    let mut client = served.client().await;

    for host in ["evil.example", "evil.example:80", "127.0.0.2:7317", ""] {
        client.host = host.to_owned();
        let refused = client.get("/").await;
        assert_eq!(refused.status, 421, "Host {host:?}: {refused:?}");
        assert!(!refused.body.contains("Overview"));
    }
    client.host = format!("localhost:{}", served.addr().port());
    assert_eq!(client.get("/").await.status, 200);

    let anonymous = Client::new(served.addr()).get("/folders").await;
    assert_eq!(anonymous.status, 401);
    assert!(anonymous.body.contains("syncroh ui"), "{}", anonymous.body);
    let mut forged = Client::new(served.addr());
    forged.cookie = Some(format!("syncroh_session={}", "ab".repeat(16)));
    assert_eq!(forged.get("/").await.status, 401);
    served.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn posts_need_this_sessions_form_token() {
    let (a, b) = (Device::new("a", 65), Device::new("b", 66));
    let (_, served, _) = admin_with_ui(&a, &b).await;
    let client = served.client().await;
    let other = served.client().await;

    let missing = client.post("/sync", &[("back", "/")]).await;
    assert_eq!(missing.status, 403, "{missing:?}");
    let foreign = other.get("/").await.form_token();
    let wrong = client
        .post("/sync", &[("back", "/"), ("form_token", &foreign)])
        .await;
    assert_eq!(wrong.status, 403, "{wrong:?}");
    let right = client.act("/", "/sync", &[("back", "/folders")]).await;
    assert_eq!(right.status, 303, "{right:?}");
    assert_eq!(right.header("location"), Some("/folders"));

    // A browser posting our own form under `no-referrer` sends `Origin: null`; another site
    // is refused even with a valid token.
    let mut client = client;
    client.origin = Some("null".to_owned());
    assert_eq!(client.act("/", "/sync", &[("back", "/")]).await.status, 303);
    client.origin = Some(format!("http://{}", served.addr()));
    assert_eq!(client.act("/", "/sync", &[("back", "/")]).await.status, 303);
    let token = client.get("/").await.form_token();
    client.origin = Some("http://evil.example".to_owned());
    let foreign = client
        .post("/sync", &[("back", "/"), ("form_token", &token)])
        .await;
    assert_eq!(foreign.status, 403, "{foreign:?}");
    served.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pages_carry_the_security_headers_and_no_cors() {
    let (a, b) = (Device::new("a", 67), Device::new("b", 68));
    let (_, served, _) = admin_with_ui(&a, &b).await;
    let client = served.client().await;
    let page = client.get("/").await;
    let signed_out = Client::new(served.addr()).get("/").await;
    let asset = client.get("/assets/app.js").await;
    for answer in [&page, &signed_out, &asset] {
        assert_eq!(answer.header("content-security-policy"), Some(CSP));
        assert_eq!(answer.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(answer.header("referrer-policy"), Some("no-referrer"));
        assert!(answer.header("access-control-allow-origin").is_none());
    }
    assert_eq!(page.header("cache-control"), Some("no-store"));
    assert_eq!(signed_out.header("cache-control"), Some("no-store"));
    assert!(
        asset
            .header("content-type")
            .unwrap()
            .starts_with("text/javascript")
    );
    assert!(!page.body.contains("<script>") && !page.body.contains(" style=\""));
    served.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_page_renders_and_escapes_names() {
    let (a, b) = (Device::new("a", 69), Device::new("b", 70));
    let (cluster, served, _) = admin_with_ui(&a, &b).await;
    let (node_b, b_photos) = peer(&a, &served.node, &b, &cluster).await;
    std::fs::write(b_photos.join("keep.txt"), b"x").unwrap();
    trash_on_a(&served.node, &node_b, &b_photos, HOSTILE_FILE).await;
    let client = served.client().await;

    for path in [
        "/",
        "/folders",
        "/folders/photos",
        "/devices",
        "/proposals",
        "/conflicts",
        "/trash",
        "/trash/photos",
        "/cluster",
        "/invite",
    ] {
        let page = client.get(path).await;
        assert_eq!(page.status, 200, "{path}: {page:?}");
        assert!(page.body.contains("a&quot;b"), "{path} names the device");
        assert!(!page.body.contains("a\"b"), "{path} has an unescaped quote");
        assert!(!page.body.contains(HOSTILE_PATH), "{path} has raw markup");
        assert!(!page.body.contains("<img src=x>"), "{path} has raw markup");
    }
    let folders = client.get("/folders").await;
    assert!(
        folders.body.contains("&lt;script&gt;x&lt;/script&gt;"),
        "{}",
        folders.body
    );
    let trash = client.get("/trash/photos").await;
    assert!(
        trash.body.contains("&quot;&lt;img src=x&gt;.txt"),
        "{}",
        trash.body
    );
    assert_eq!(client.get("/folders/nope").await.status, 404);
    node_b.stop().await.unwrap();
    served.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_action_calls_the_node_and_redirects() {
    let (a, b) = (Device::new("a", 71), Device::new("b", 72));
    let (cluster, served, photos) = admin_with_ui(&a, &b).await;
    let node = served.node.clone();
    let (node_b, b_photos) = peer(&a, &node, &b, &cluster).await;
    let client = served.client().await;

    // sync
    let answer = client.act("/", "/sync", &[("back", "/")]).await;
    assert_eq!((answer.status, answer.header("location")), (303, Some("/")));
    assert!(client.get("/").await.body.contains("Synced."));

    // restore from trash
    std::fs::write(b_photos.join("stays.txt"), b"stays").unwrap();
    trash_on_a(&node, &node_b, &b_photos, "gone.txt").await;
    let page = client.get("/trash/photos").await;
    let marker = "name=\"id\" value=\"";
    let start = page.body.find(marker).expect("a trash row") + marker.len();
    let id = page.body[start..start + page.body[start..].find('"').unwrap()].to_owned();
    let answer = client
        .act("/trash/photos", "/trash/photos/restore", &[("id", &id)])
        .await;
    assert_eq!(
        (answer.status, answer.header("location")),
        (303, Some("/trash/photos"))
    );
    assert_eq!(std::fs::read(photos.join("gone.txt")).unwrap(), b"x");

    // resume, then reject, a delete guard pause
    trip_guard(
        &node,
        &node_b,
        &photos,
        &["k.txt", "d1.txt", "d2.txt", "d3.txt", "d4.txt"],
    )
    .await;
    let page = client.get("/folders/photos").await;
    assert!(page.body.contains("held · "), "{}", page.body);
    let answer = client
        .act("/folders/photos", "/folders/photos/resume", &[])
        .await;
    assert_eq!(
        (answer.status, answer.header("location")),
        (303, Some("/folders/photos"))
    );
    assert_eq!(folder_state(&node, "photos").await, FolderState::Running);
    trip_guard(
        &node,
        &node_b,
        &photos,
        &["k.txt", "e1.txt", "e2.txt", "e3.txt", "e4.txt"],
    )
    .await;
    let answer = client
        .act("/folders/photos", "/folders/photos/reject", &[])
        .await;
    assert_eq!(
        (answer.status, answer.header("location")),
        (303, Some("/folders/photos"))
    );
    assert_eq!(folder_state(&node, "photos").await, FolderState::Running);

    // override: photos is not send-only here, so the node refuses and the page says why
    let answer = client
        .act("/folders/photos", "/folders/photos/override", &[])
        .await;
    assert_eq!(
        (answer.status, answer.header("location")),
        (303, Some("/folders/photos"))
    );
    let page = client.get("/folders/photos").await;
    assert!(page.body.contains("callout bad flash"), "{}", page.body);

    // share with c
    let answer = client
        .act(
            "/folders/photos",
            "/folders/photos/share",
            &[("device", "c")],
        )
        .await;
    assert_eq!(
        (answer.status, answer.header("location")),
        (303, Some("/folders/photos"))
    );
    let spec = node.log().await.unwrap().head_spec();
    let entry = spec
        .folders
        .iter()
        .find(|folder| folder.id == "photos")
        .unwrap();
    assert!(entry.devices.contains(&"c".to_owned()), "{entry:?}");

    // approve: an unknown proposal is refused by the node
    let unknown = format!("sha384:{}", "00".repeat(48));
    let answer = client
        .act("/proposals", "/proposals/approve", &[("id", &unknown)])
        .await;
    assert_eq!(
        (answer.status, answer.header("location")),
        (303, Some("/proposals"))
    );
    assert!(
        client
            .get("/proposals")
            .await
            .body
            .contains("callout bad flash")
    );

    // remove c
    let answer = client
        .act("/devices", "/devices/remove", &[("name", "c")])
        .await;
    assert_eq!(
        (answer.status, answer.header("location")),
        (303, Some("/devices"))
    );
    assert!(node.log().await.unwrap().head_spec().device("c").is_none());

    // invite d: the answer to the post shows the secret once; the page shows only what is open
    let answer = client
        .act("/invite", "/invite", &[("name", "d"), ("folder", "photos")])
        .await;
    assert_eq!(answer.status, 200, "{}", answer.body);
    assert!(answer.body.contains("syncroh://join?"), "{}", answer.body);
    assert!(answer.body.contains("<svg"), "the QR code is inline SVG");
    assert!(answer.body.contains("id=\"invite-words\""));
    assert!(answer.body.contains("data-expires=\""));
    let page = client.get("/invite").await;
    assert!(!page.body.contains("syncroh://join?"), "{}", page.body);
    assert!(!page.body.contains("<svg"), "{}", page.body);
    assert!(!page.body.contains("id=\"invite-words\""), "{}", page.body);
    assert!(page.body.contains("Invite d"), "{}", page.body);
    assert!(page.body.contains("data-expires=\""), "{}", page.body);
    assert!(
        page.body.contains("href=\"/invite?new=1\""),
        "{}",
        page.body
    );
    drop(node);
    node_b.stop().await.unwrap();
    served.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_event_stream_reports_a_change() {
    let (a, b) = (Device::new("a", 73), Device::new("b", 74));
    let (_, served, photos) = admin_with_ui(&a, &b).await;
    sync(&served.node).await;
    let client = served.client().await;
    let mut stream = client.send("GET", "/events", None).await;
    let mut seen = String::new();
    let mut buffer = [0u8; 4096];
    // The headers arrive first; then the change.
    let read = tokio::time::timeout(WAIT, stream.read(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    seen.push_str(&String::from_utf8_lossy(&buffer[..read]));
    assert!(seen.starts_with("HTTP/1.1 200"), "{seen}");
    assert!(
        seen.to_lowercase()
            .contains("content-type: text/event-stream"),
        "{seen}"
    );

    std::fs::write(photos.join("new.txt"), b"new").unwrap();
    sync(&served.node).await;
    let deadline = Instant::now() + WAIT;
    while !seen.contains("data: folder:photos") {
        let left = deadline.saturating_duration_since(Instant::now());
        let read = tokio::time::timeout(left, stream.read(&mut buffer))
            .await
            .expect("an event in time")
            .unwrap();
        assert!(read > 0, "the stream ended: {seen}");
        seen.push_str(&String::from_utf8_lossy(&buffer[..read]));
    }
    drop(stream);
    served.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn join_page_shows_only_without_a_cluster_and_joins_by_link() {
    let (a, b) = (Device::new("a", 75), Device::new("b", 76));
    let cluster = Cluster::with_admins(1, &[a.member()], &[("docs", &["a"])], &[("a", &a)]);
    let docs = folder_dir(&a, "docs");
    let text = config("a", Some(&cluster.root_fp()), &[("docs", &docs)], UI_ON);
    std::fs::write(a.config_path(), text).unwrap();
    let inviter = serve(&a, a.start(&cluster).await.unwrap()).await;
    std::fs::write(b.config_path(), config("b", None, &[], UI_ON)).unwrap();
    let joiner = serve(&b, b.launch().await.unwrap()).await;

    let member = inviter.client().await;
    let answer = member.get("/join").await;
    assert_eq!((answer.status, answer.header("location")), (303, Some("/")));

    let newcomer = joiner.client().await;
    let answer = newcomer.get("/").await;
    assert_eq!(
        (answer.status, answer.header("location")),
        (303, Some("/join"))
    );
    let page = newcomer.get("/join").await;
    assert_eq!(page.status, 200);
    assert!(page.body.contains("Join a cluster") && page.body.contains("name=\"link\""));

    let invite = inviter
        .node
        .create_invite("b", &["docs".to_owned()])
        .await
        .unwrap();
    let answer = newcomer
        .act("/join", "/join", &[("link", &invite.link)])
        .await;
    assert_eq!(
        (answer.status, answer.header("location")),
        (303, Some("/")),
        "{answer:?}"
    );
    assert!(joiner.node.in_cluster());
    let node = joiner.node.clone();
    eventually("b enrolls", async || node.status().await.unwrap().enrolled).await;
    let overview = newcomer.get("/").await;
    assert_eq!(overview.status, 200);
    assert!(
        overview.body.contains("Joined the cluster"),
        "{}",
        overview.body
    );
    drop(node);
    joiner.stop().await;
    inviter.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disabled_ui_opens_no_port() {
    let a = Device::new("a", 77);
    let cluster = Cluster::new(&[&a], &[]);
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let extra = format!("\n[ui]\nenable = false\naddress = \"127.0.0.1:{port}\"\n");
    std::fs::write(
        a.config_path(),
        config("a", Some(&cluster.root_fp()), &[], &extra),
    )
    .unwrap();
    let served = serve(&a, a.start(&cluster).await.unwrap()).await;
    assert_eq!(served.ui.address(), None);
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    let refused = served.login_url().await.unwrap_err();
    assert!(refused.contains("enable = false"), "{refused}");
    served.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_taken_ui_address_is_a_status_warning() {
    let a = Device::new("a", 78);
    let cluster = Cluster::new(&[&a], &[]);
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let extra = format!("\n[ui]\naddress = \"{}\"\n", taken.local_addr().unwrap());
    std::fs::write(
        a.config_path(),
        config("a", Some(&cluster.root_fp()), &[], &extra),
    )
    .unwrap();
    let served = serve(&a, a.start(&cluster).await.unwrap()).await;
    assert_eq!(served.ui.address(), None);
    let socket = served.socket.clone();
    let status = tokio::task::spawn_blocking(move || api::call(&socket, Command::Status))
        .await
        .unwrap()
        .unwrap();
    let Reply::Status(status) = status else {
        panic!("unexpected {status:?}");
    };
    let warning = status.ui_warning.expect("a warning");
    assert!(warning.contains("could not listen"), "{warning}");
    served.stop().await;
    drop(taken);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_non_loopback_ui_address_is_refused_at_start() {
    let a = Device::new("a", 79);
    let cluster = Cluster::new(&[&a], &[]);
    let extra = "\n[ui]\naddress = \"0.0.0.0:7317\"\n";
    std::fs::write(
        a.config_path(),
        config("a", Some(&cluster.root_fp()), &[], extra),
    )
    .unwrap();
    let error = a.start(&cluster).await.err().expect("refused");
    let text = format!("{error:?}");
    assert!(text.contains("not a loopback address"), "{text}");
}

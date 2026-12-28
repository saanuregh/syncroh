// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which directory a folder runs in: the `.syncroh/identity` binding, and nested folder paths.

mod node_support;

use std::path::Path;

use node_support::*;
use syncroh_node::config::Config;

/// `syncroh.toml` for device `a` with these folders, by id and path.
fn config_with_paths(device: &Device, root: &Fingerprint, folders: &[(&str, &Path)]) -> String {
    let mut text = format!(
        "[device]\nname = {:?}\n\n[cluster]\nroot = \"sha384:{root}\"\n\n[network]\n\
         local_discovery = false\n",
        device.name
    );
    for (id, path) in folders {
        text += &format!(
            "\n[[folder]]\nid = {id:?}\npath = {:?}\n",
            path.to_str().unwrap()
        );
    }
    text
}

async fn folder_state(node: &Node, id: &str) -> FolderState {
    let status = node.status().await.unwrap();
    let folder = status
        .folders
        .iter()
        .find(|folder| folder.id == id)
        .unwrap();
    folder.state.clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_run_makes_the_marker_and_identity() {
    let a = Device::new("a", 91);
    let cluster = Cluster::new(&[&a], &[("photos", &[&a])]);
    let root = a.dir.path().join("plain");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("note.txt"), b"hello").unwrap();
    let text = config_with_paths(&a, &cluster.root_fp(), &[("photos", &root)]);
    std::fs::write(a.config_path(), text).unwrap();

    let node = a.start(&cluster).await.unwrap();
    sync(&node).await;
    assert_eq!(folder_state(&node, "photos").await, FolderState::Running);
    assert!(root.join(".syncroh").is_dir());
    let identity = std::fs::read_to_string(root.join(".syncroh/identity")).unwrap();
    assert!(identity.contains("folder photos\n"), "{identity}");
    let path = NfcPath::parse("note.txt").unwrap();
    assert!(node.index_entry("photos", &path).await.unwrap().is_some());
    node.stop().await.unwrap();
}

/// Regression: a folder with saved state pointed at an empty directory holding a bare marker
/// restored its index there and published a delete for every file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_with_saved_state_refuses_a_directory_it_is_not_bound_to() {
    let a = Device::new("a", 92);
    let cluster = Cluster::new(&[&a], &[("photos", &[&a])]);
    let real = a.dir.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::write(real.join("keep.txt"), b"keep").unwrap();
    let write_config = |path: &Path| {
        let text = config_with_paths(&a, &cluster.root_fp(), &[("photos", path)]);
        std::fs::write(a.config_path(), text).unwrap();
    };
    write_config(&real);
    let node = a.start(&cluster).await.unwrap();
    sync(&node).await;
    node.stop().await.unwrap();

    // A bare marker, as on an unmounted disk's mount point, and another folder's marker.
    let bare = a.dir.path().join("bare");
    std::fs::create_dir_all(bare.join(".syncroh")).unwrap();
    let other = a.dir.path().join("other");
    std::fs::create_dir_all(other.join(".syncroh")).unwrap();
    std::fs::write(
        other.join(".syncroh/identity"),
        format!(
            "syncroh folder identity 1\nfolder photos\nstore {}\n",
            "00".repeat(16)
        ),
    )
    .unwrap();
    for wrong in [&bare, &other] {
        write_config(wrong);
        let node = a.launch().await.unwrap();
        assert_eq!(
            folder_state(&node, "photos").await,
            FolderState::IdentityMismatch
        );
        sync(&node).await;
        node.stop().await.unwrap();
    }
    assert!(!bare.join(".syncroh/identity").exists());

    // Back in its own directory, nothing was deleted and the folder runs.
    write_config(&real);
    let node = a.launch().await.unwrap();
    sync(&node).await;
    assert_eq!(folder_state(&node, "photos").await, FolderState::Running);
    let path = NfcPath::parse("keep.txt").unwrap();
    let entry = node.index_entry("photos", &path).await.unwrap().unwrap();
    assert!(!entry.record.deleted);
    assert_eq!(std::fs::read(real.join("keep.txt")).unwrap(), b"keep");
    node.stop().await.unwrap();
}

/// A folder with saved state whose directory lost its marker is not given a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folder_with_saved_state_never_gets_a_new_marker() {
    let a = Device::new("a", 93);
    let cluster = Cluster::new(&[&a], &[("photos", &[&a])]);
    let root = a.dir.path().join("photos");
    std::fs::create_dir(&root).unwrap();
    let text = config_with_paths(&a, &cluster.root_fp(), &[("photos", &root)]);
    std::fs::write(a.config_path(), text).unwrap();
    a.start(&cluster).await.unwrap().stop().await.unwrap();
    std::fs::remove_dir_all(root.join(".syncroh")).unwrap();

    let node = a.launch().await.unwrap();
    assert!(matches!(
        folder_state(&node, "photos").await,
        FolderState::Paused(_)
    ));
    assert!(!root.join(".syncroh").exists());
    node.stop().await.unwrap();
}

/// iOS moves an app's directories on updates: a folder below `NodeOptions::folder_base` is
/// stored relative to it and keeps its state when the base moves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn folders_below_the_base_move_with_it() {
    let a = Device::new("a", 95);
    let cluster = Cluster::new(&[&a], &[("photos", &[&a])]);
    let (old, new) = (a.dir.path().join("old"), a.dir.path().join("new"));
    std::fs::create_dir(&old).unwrap();
    std::fs::write(
        a.config_path(),
        config_with_paths(&a, &cluster.root_fp(), &[]),
    )
    .unwrap();
    a.start(&cluster).await.unwrap().stop().await.unwrap();
    let below = |base: &Path| {
        let base = base.to_owned();
        a.launch_with(move |options| options.folder_base = Some(base))
    };

    let node = below(&old).await.unwrap();
    let outside = FolderConfig::new("photos", a.dir.path().join("elsewhere"));
    let error = node.add_folder(outside).await.unwrap_err().to_string();
    assert!(error.contains("not below"), "{error}");
    assert!(!a.dir.path().join("elsewhere").exists());
    node.add_folder(FolderConfig::new("photos", old.join("My Photos")))
        .await
        .unwrap();
    std::fs::write(old.join("My Photos/keep.txt"), b"keep").unwrap();
    sync(&node).await;
    node.stop().await.unwrap();
    let text = std::fs::read_to_string(a.config_path()).unwrap();
    assert!(text.contains("path = \"My Photos\""), "{text}");

    std::fs::rename(&old, &new).unwrap();
    let node = below(&new).await.unwrap();
    sync(&node).await;
    assert_eq!(folder_state(&node, "photos").await, FolderState::Running);
    assert_eq!(
        node.status().await.unwrap().folders[0].path,
        new.join("My Photos")
    );
    let path = NfcPath::parse("keep.txt").unwrap();
    let entry = node.index_entry("photos", &path).await.unwrap().unwrap();
    assert!(!entry.record.deleted);
    node.remove_folder("photos").await.unwrap();
    node.stop().await.unwrap();
}

/// Regression: an outer folder indexed an inner folder's files and sent them to its own
/// members.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nested_folder_paths_are_refused() {
    let a = Device::new("a", 94);
    let cluster = Cluster::new(&[&a], &[("outer", &[&a]), ("inner", &[&a])]);
    let outer = a.dir.path().join("outer");
    let spellings = [
        outer.join("inner"),
        outer.join("./x/../inner/"),
        outer.clone(),
        a.dir.path().join("outer/."),
    ];
    for inner in &spellings {
        let text = config_with_paths(
            &a,
            &cluster.root_fp(),
            &[("outer", &outer), ("inner", inner)],
        );
        std::fs::write(a.config_path(), text).unwrap();
        let error = Config::load(&a.config_path()).unwrap_err().to_string();
        assert!(error.contains("may not nest"), "{inner:?}: {error}");
    }

    // A link hides the nesting from the config; opening compares resolved paths.
    std::fs::create_dir_all(outer.join("inner")).unwrap();
    let link = a.dir.path().join("link");
    link_dir(&outer.join("inner"), &link);
    let text = config_with_paths(
        &a,
        &cluster.root_fp(),
        &[("outer", &outer), ("inner", &link)],
    );
    std::fs::write(a.config_path(), text).unwrap();
    let node = a.start(&cluster).await.unwrap();
    let states = [
        folder_state(&node, "outer").await,
        folder_state(&node, "inner").await,
    ];
    let failed: Vec<&FolderState> = states
        .iter()
        .filter(|state| matches!(state, FolderState::Failed(reason) if reason.contains("nested")))
        .collect();
    assert_eq!(failed.len(), 1, "{states:?}");
    node.stop().await.unwrap();
}

// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The command line: noun, then verb (decision 20).

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use syncroh_node::paths::Given;

#[derive(Debug, Parser)]
#[command(
    name = "syncroh",
    version,
    about = "Post-quantum peer-to-peer folder sync",
    after_help = "Every command except `init`, `service`, `device keygen` and `config check` talks \
                  to the running daemon (`syncroh run`) over its local socket; `device key` reads the \
                  key itself when no daemon runs."
)]
pub struct Cli {
    #[command(flatten)]
    pub paths: PathOptions,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Args)]
pub struct PathOptions {
    /// syncroh.toml [default: <config dir>/syncroh/syncroh.toml; --system: /etc/syncroh/syncroh.toml]
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,
    /// Index and device key [default: <local data dir>/syncroh; --system: /var/lib/syncroh]
    #[arg(long, global = true, value_name = "DIR")]
    pub state_dir: Option<PathBuf>,
    /// Daemon API socket [default: $XDG_RUNTIME_DIR/syncroh/api.sock; --system: /run/syncroh/api.sock]
    #[cfg_attr(
        windows,
        arg(
            help = "Names the daemon's API pipe: a \\\\.\\pipe\\ name, or any path, which only \
                    identifies it [default: <state dir>\\api.sock]"
        )
    )]
    #[arg(long, global = true, value_name = "PATH")]
    pub socket: Option<PathBuf>,
    /// Use the system service's default paths
    #[arg(long, global = true)]
    pub system: bool,
}

impl PathOptions {
    pub fn given(&self) -> Given {
        Given {
            config: self.config.clone(),
            state_dir: self.state_dir.clone(),
            socket: self.socket.clone(),
            system: self.system,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Create a new cluster with this device as its first admin; shows the recovery words once
    Init {
        /// Read the recovery words from this file instead of generating new ones (automation)
        #[arg(long, value_name = "FILE")]
        words_file: Option<PathBuf>,
        /// This device's name, when no syncroh.toml exists yet [default: the host name]
        #[arg(long)]
        name: Option<String>,
        /// The cluster's name, recorded in its first log entry
        #[arg(long, default_value = "home")]
        cluster_name: String,
    },
    /// Run the daemon: sync folders and serve the local API
    Run {
        /// Write the log to a new file in this directory each day, keeping 7, instead of to
        /// stderr or the journal
        #[arg(long, value_name = "DIR")]
        log_dir: Option<PathBuf>,
    },
    #[command(subcommand)]
    Service(ServiceCommand),
    /// Show this device, its peers and folders
    Status {
        /// Also list each folder's held deletes, unsent, waiting and out-of-sync edits in detail
        #[arg(short, long)]
        verbose: bool,
        /// Keep showing the status, refreshed on each change, until Ctrl-C or the daemon stops
        #[arg(short, long)]
        watch: bool,
    },
    /// Scan every folder, pull from every connected peer, and wait until that work is done
    Sync,
    /// Pause syncing on this device, across restarts too: nothing is sent, fetched or served
    /// until `unpause`; changes to the cluster still arrive
    Pause,
    /// Continue syncing on this device after `pause`; for held deletes see `folder resume`
    Unpause,
    /// Open the daemon's web UI in a browser with a one-time login link (one use, 2 minutes)
    Ui {
        /// Only print the link, for a browser elsewhere, such as through an ssh tunnel to the
        /// UI's port
        #[arg(long)]
        print: bool,
    },
    #[command(subcommand)]
    Device(DeviceCommand),
    #[command(subcommand)]
    Folder(FolderCommand),
    #[command(subcommand)]
    Cluster(ClusterCommand),
    #[command(subcommand)]
    Admin(AdminCommand),
    #[command(subcommand)]
    Root(RootCommand),
    #[command(subcommand)]
    Config(ConfigCommand),
    #[command(subcommand)]
    Conflict(ConflictCommand),
    #[command(subcommand)]
    Trash(TrashCommand),
    #[command(subcommand)]
    Store(StoreCommand),
}

/// Run the daemon in the background whenever you are logged in: a systemd user service on
/// Linux, a launchd agent on macOS, a logon task on Windows
#[derive(Debug, Subcommand)]
pub enum ServiceCommand {
    /// Start the daemon now and at every login, with the --config, --state-dir and --socket
    /// given here; run it again to change them
    Install,
    /// Stop the daemon and remove the service; your folders, config, keys and state stay
    Uninstall,
    /// Start the installed service
    Start,
    /// Stop the daemon until the next login or `service start`
    Stop,
    /// Stop the daemon and start it again
    Restart,
    /// Show whether the service is installed, who installed it, and whether it runs
    Status,
}

/// Devices in the cluster
#[derive(Debug, Subcommand)]
pub enum DeviceCommand {
    /// Print this device's [[device]] entry for cluster.toml
    Key {
        #[command(subcommand)]
        command: Option<KeyCommand>,
    },
    /// Write a new device key file (for sops, agenix or systemd credentials)
    Keygen {
        file: PathBuf,
        /// The name to print in the [[device]] entry
        #[arg(long)]
        name: Option<String>,
    },
    /// List the devices in the cluster spec
    List,
    /// Remove a device from the cluster spec and apply it
    Remove { name: String },
    /// Invite a new device by name (admin only): prints a link, 12 words and a QR code,
    /// valid for one use within 10 minutes
    Invite {
        /// The new device's name in the cluster spec
        name: String,
        /// A folder to share with the new device; repeat for more
        #[arg(long = "folder", value_name = "ID")]
        folders: Vec<String>,
    },
    /// Join a cluster with an invite from an admin device, on a device in no cluster yet
    #[command(group = clap::ArgGroup::new("invite").required(true).args(["link", "words"]))]
    Join {
        /// The invite link (syncroh://join?...)
        link: Option<String>,
        /// Type the 12 invite words instead (not shown); then confirm the cluster's root
        #[arg(long)]
        words: bool,
        /// With --words: the root fingerprint (sha384:...) to accept without asking
        #[arg(long, requires = "words", value_name = "FINGERPRINT")]
        root: Option<String>,
    },
}

/// What to do with the device key instead of printing its entry
#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// Move the key from the state directory into the OS keychain (the daemon must run)
    StoreInKeychain,
}

/// Folders on this device
#[derive(Debug, Subcommand)]
pub enum FolderCommand {
    /// Add a folder to syncroh.toml and start it
    Add {
        id: String,
        path: PathBuf,
        /// A gitignore-style pattern to leave unsynced; repeat for more
        #[arg(long, value_name = "PATTERN")]
        ignore: Vec<String>,
    },
    /// List this device's folders
    List,
    /// Remove a folder from syncroh.toml; its files stay
    Remove { id: String },
    /// Share a folder with devices in the cluster spec and apply it; a folder new to the spec
    /// also lists this device when it holds the folder
    Share {
        id: String,
        #[arg(required = true)]
        devices: Vec<String>,
    },
    /// Confirm the deletes a folder's delete guard holds
    Resume { id: String },
    /// Undo the deletes a folder's delete guard holds: files deleted here come back from peers,
    /// files deleted on other devices are kept and sent back to them
    Reject { id: String },
    /// On a send-only device, push this device's version of every out-of-sync path: its files
    /// replace the other devices' versions, and files it does not have are deleted there,
    /// under the delete guard
    Override { id: String },
    /// Bind a folder stopped by an identity mismatch to the directory at its path, keeping its
    /// saved index: files missing there are deleted on every device, under the delete guard
    Rebind {
        id: String,
        /// Rebind without asking (automation)
        #[arg(long)]
        yes: bool,
    },
}

/// The cluster spec and membership log
#[derive(Debug, Subcommand)]
pub enum ClusterCommand {
    /// Show what applying a spec directory would change, and record the log head it is based on
    Diff {
        dir: PathBuf,
        /// Record the head even when applying the spec would undo changes made since it was
        /// exported
        #[arg(long)]
        rebase: bool,
    },
    /// Sign a spec directory and append it to the membership log; a change that needs more
    /// admins' approvals (the spec's `approvals`) becomes a proposal for other admins
    Apply {
        dir: PathBuf,
        /// Read the recovery words from this file when the spec adds an admin; with
        /// approvals above 1, the recovery words then sign the change instead of other admins
        #[arg(long, value_name = "FILE")]
        words_file: Option<PathBuf>,
    },
    /// List the open proposals: changes that wait for more admins' approvals
    Proposals,
    /// Show an open proposal's changes and add this device's approval; the change is applied
    /// once it has every approval it needs
    Approve {
        /// The proposal's id, or the start of it, as `cluster proposals` shows it
        id: String,
    },
    /// Write the current spec to a directory
    Export {
        dir: PathBuf,
        /// Overwrite existing files
        #[arg(long)]
        force: bool,
    },
    /// Show the membership log head and the spec it holds
    Status,
    /// Sign a snapshot of the membership log head with the recovery words, so every device
    /// prunes the entries before it
    Snapshot {
        /// Read the recovery words from this file instead of asking (automation)
        #[arg(long, value_name = "FILE")]
        words_file: Option<PathBuf>,
    },
}

/// Admin roles; adding an admin needs the recovery words
#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Make a device an admin; needs the recovery words, and the device must have connected to
    /// this one at least once (or run this on that device)
    Promote {
        name: String,
        #[arg(long, value_name = "FILE")]
        words_file: Option<PathBuf>,
    },
    /// Take a device's admin role away
    Demote { name: String },
}

/// The cluster's root key, held as the 24 recovery words
#[derive(Debug, Subcommand)]
pub enum RootCommand {
    /// Replace the root key: signs a rotation with the current and new recovery words, shows
    /// the new words once, and re-pins this device's syncroh.toml when it is writable
    Rotate {
        /// Read the current recovery words from this file instead of asking (automation)
        #[arg(long, value_name = "FILE")]
        words_file: Option<PathBuf>,
        /// Read the new recovery words from this file instead of generating them (automation)
        #[arg(long, value_name = "FILE")]
        new_words_file: Option<PathBuf>,
    },
}

/// Configuration files
#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Check syncroh.toml and, if given, a spec directory, offline
    Check {
        /// A cluster spec directory (cluster.toml and *.cedar)
        spec_dir: Option<PathBuf>,
    },
}

/// Conflict copies
#[derive(Debug, Subcommand)]
pub enum ConflictCommand {
    /// List the conflict copies in this device's shared folders, read from their index
    List,
}

/// Replaced and deleted files kept in a folder's .syncroh/trash
#[derive(Debug, Subcommand)]
pub enum TrashCommand {
    /// List a folder's trash
    List { folder: String },
    /// Put a trash entry back, by its id or its path (the newest entry for that path)
    Restore { folder: String, entry: String },
}

/// The daemon's index store
#[derive(Debug, Subcommand)]
pub enum StoreCommand {
    /// Delete the log entries and batches that snapshots and compaction replaced
    Vacuum,
}

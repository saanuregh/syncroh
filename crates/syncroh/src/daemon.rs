// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `syncroh run`: the daemon. It takes the state directory's lock, binds the API socket,
//! starts the node, then tells systemd it is ready (`Type=notify`). SIGTERM or SIGINT stops it
//! gracefully; SIGHUP, or a change to `syncroh.toml` seen by a debounced file watcher,
//! re-reads it (decision 19). Logs go to journald when systemd connected
//! stderr to the journal (`JOURNAL_STREAM` names stderr's device and inode; a child that
//! inherited the variable but redirected stderr logs to stderr), otherwise to stderr; with
//! `--log-dir`, to daily files instead, for launchd, which keeps no log. `SYNCROH_LOG`
//! sets the level (error, warn, info, debug or trace; info by default).

use std::path::Path;
#[cfg(unix)]
use std::sync::Arc;

use anyhow::{Context, Result};
use tracing::error;
use tracing::level_filters::LevelFilter;
#[cfg(unix)]
use tracing::{info, warn};
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::paths::Paths;

/// How many daily files `--log-dir` keeps.
const LOG_FILES: usize = 7;

pub fn run(paths: &Paths, log_dir: Option<&Path>) -> Result<()> {
    init_logging(log_dir)?;
    let result = run_daemon(paths);
    // The caller prints it to stderr, which nobody sees when the log goes to files.
    if let (Some(_), Err(error)) = (log_dir, &result) {
        error!("{error:#}");
    }
    result
}

fn run_daemon(paths: &Paths) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?;
    runtime.block_on(daemon(paths))
}

fn init_logging(log_dir: Option<&Path>) -> Result<()> {
    let level = std::env::var("SYNCROH_LOG")
        .ok()
        .and_then(|level| level.parse::<LevelFilter>().ok())
        .unwrap_or(LevelFilter::INFO);
    let files = log_dir.map(open_log).transpose()?.map(|writer| {
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(writer)
            .with_filter(level)
    });
    let journald = (files.is_none() && stderr_is_journal())
        .then(|| tracing_journald::layer().ok())
        .flatten()
        .map(|layer| layer.with_filter(level));
    let stderr = (files.is_none() && journald.is_none()).then(|| {
        tracing_subscriber::fmt::layer()
            .with_writer(std::io::stderr)
            .with_filter(level)
    });
    tracing_subscriber::registry()
        .with(journald)
        .with(stderr)
        .with(files)
        .init();
    if log_dir.is_some() {
        // A panic is printed to stderr too.
        let print = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |panic| {
            error!("{panic}");
            print(panic);
        }));
    }
    Ok(())
}

/// Opens today's `syncroh.log.<date>` (UTC) in `dir`, created for the owner only: the log names
/// the user's files.
fn open_log(dir: &Path) -> Result<RollingFileAppender> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(dir)
        .with_context(|| format!("creating the log directory {}", dir.display()))?;
    RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix("syncroh.log")
        .max_log_files(LOG_FILES)
        .build(dir)
        .with_context(|| format!("opening the log in {}", dir.display()))
}

/// Whether `JOURNAL_STREAM` (`<device>:<inode>`) is stderr, as systemd's documentation asks
/// services to check.
#[cfg(unix)]
fn stderr_is_journal() -> bool {
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;
    let Some(stream) = std::env::var("JOURNAL_STREAM").ok() else {
        return false;
    };
    let Some((device, inode)) = stream.split_once(':') else {
        return false;
    };
    let stderr = std::io::stderr()
        .as_fd()
        .try_clone_to_owned()
        .map(std::fs::File::from)
        .and_then(|file| file.metadata());
    stderr.is_ok_and(|meta| device.parse() == Ok(meta.dev()) && inode.parse() == Ok(meta.ino()))
}

#[cfg(not(unix))]
fn stderr_is_journal() -> bool {
    false
}

#[cfg(unix)]
async fn daemon(paths: &Paths) -> Result<()> {
    use syncroh_node::api::{ApiListener, lock_state_dir, serve};
    use syncroh_node::keys::Keychain;
    use syncroh_node::node::create_state_dir;
    use syncroh_node::{Node, NodeOptions};
    use tokio::signal::unix::{SignalKind, signal};

    create_state_dir(&paths.state_dir)?;
    let lock = lock_state_dir(&paths.state_dir)?;
    let listener = ApiListener::bind(&paths.socket, &lock).await?;
    let mut options = NodeOptions::new(&paths.config, &paths.state_dir);
    options.keychain = Arc::new(Keychain::platform());
    let node = Node::start(options).await.context("starting the node")?;
    // Before READY, after which the NixOS module deletes a plain key the TPM now holds. A
    // failure leaves the old backend recorded, which the next start records again.
    if let Err(error) = node.confirm_key_backend().await {
        warn!(error = %syncroh_node::text::error_chain(&error), "recording the device key backend");
    }
    let node = Arc::new(node);
    let ui = syncroh_node::ui::start(&node).await;
    info!(
        device = %node.device(),
        endpoint = %node.endpoint_id(),
        socket = %listener.path().display(),
        "syncroh is running"
    );
    notify(&[sd_notify::NotifyState::Ready]);

    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut hangup = signal(SignalKind::hangup())?;
    let (_watcher, mut config_changed) = watch_config(&paths.config);
    let signals = async {
        loop {
            tokio::select! {
                _ = terminate.recv() => break,
                _ = interrupt.recv() => break,
                _ = hangup.recv() => reload(&node).await,
                Some(()) = config_changed.recv() => reload(&node).await,
            }
        }
    };
    serve(&listener, node.clone(), signals).await;

    info!("stopping");
    ui.stop().await;
    notify(&[sd_notify::NotifyState::Stopping]);
    drop(listener);
    match Arc::try_unwrap(node) {
        Ok(node) => node.stop().await.context("stopping the node")?,
        Err(_) => warn!("the node was still in use at shutdown; stopped without a final save"),
    }
    drop(lock);
    Ok(())
}

/// How long the config must stay unchanged before it is reloaded, so an editor's several
/// writes cause one reload.
#[cfg(unix)]
const CONFIG_SETTLE: std::time::Duration = std::time::Duration::from_millis(500);

/// Watches the directories holding the config file and, when it is a symlink, its target, and
/// sends one message per settled change to the file. Editors and Nix replace the file or the
/// link rather than writing in place, so the directory is watched, not the file. Without a
/// watcher (it failed to start) the daemon still reloads on SIGHUP.
#[cfg(unix)]
fn watch_config(
    config: &Path,
) -> (
    Option<
        notify_debouncer_full::Debouncer<
            notify_debouncer_full::notify::RecommendedWatcher,
            notify_debouncer_full::RecommendedCache,
        >,
    >,
    tokio::sync::mpsc::UnboundedReceiver<()>,
) {
    use notify_debouncer_full::notify::RecursiveMode;
    use notify_debouncer_full::{DebounceEventResult, new_debouncer};

    let (changed, receiver) = tokio::sync::mpsc::unbounded_channel();
    let mut names = vec![config.to_owned()];
    if let Ok(target) = std::fs::canonicalize(config)
        && target != config
    {
        names.push(target);
    }
    let watched: Vec<_> = names.clone();
    let handler = move |result: DebounceEventResult| {
        let Ok(events) = result else { return };
        let touches_config = events.iter().any(|event| {
            event.paths.iter().any(|path| {
                watched
                    .iter()
                    .any(|name| path.file_name() == name.file_name())
            })
        });
        if touches_config {
            let _ = changed.send(());
        }
    };
    let mut debouncer = match new_debouncer(CONFIG_SETTLE, None, handler) {
        Ok(debouncer) => debouncer,
        Err(error) => {
            warn!(%error, "not watching syncroh.toml for changes; reload with SIGHUP");
            return (None, receiver);
        }
    };
    for name in &names {
        let dir = match name.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        if let Err(error) = debouncer.watch(dir, RecursiveMode::NonRecursive) {
            warn!(%error, dir = %dir.display(), "not watching for config changes");
        }
    }
    (Some(debouncer), receiver)
}

#[cfg(not(unix))]
async fn daemon(_: &Paths) -> Result<()> {
    anyhow::bail!("the daemon needs Unix sockets for its API; Windows support comes later")
}

#[cfg(unix)]
async fn reload(node: &syncroh_node::Node) {
    let mut reloading = vec![sd_notify::NotifyState::Reloading];
    if let Ok(now) = sd_notify::NotifyState::monotonic_usec_now() {
        reloading.push(now);
    }
    notify(&reloading);
    match node.reload().await {
        Ok(outcome) => info!(?outcome, "reloaded syncroh.toml"),
        Err(error) => {
            warn!(error = %syncroh_node::text::error_chain(&error), "reloading syncroh.toml")
        }
    }
    notify(&[sd_notify::NotifyState::Ready]);
}

#[cfg(unix)]
fn notify(states: &[sd_notify::NotifyState]) {
    if let Err(error) = sd_notify::notify(states) {
        warn!(%error, "notifying systemd");
    }
}

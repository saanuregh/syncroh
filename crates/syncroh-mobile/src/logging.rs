// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The engine's log files, which the user can export.

use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

use tracing::level_filters::LevelFilter;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::SubscriberExt;

use crate::error::AppError;

static LOG_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Writes the engine's log to daily files `syncroh.log.<date>` in the directory `dir`, which is
/// created if needed, and deletes files older than a week. Call it once, before
/// [`SyncApp::start`](crate::SyncApp::start); later calls in the same process do nothing. The log names the user's
/// files, so keep the directory private to the app.
pub fn init_logging(dir: PathBuf) -> Result<(), AppError> {
    let mut log_dir = LOG_DIR.lock().unwrap_or_else(PoisonError::into_inner);
    if log_dir.is_some() {
        return Ok(());
    }
    let writer = syncroh_node::log_files::open(&dir)
        .map_err(|error| AppError::new(format!("opening the log in {}: {error}", dir.display())))?;
    let files = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_writer(writer)
        .with_filter(LevelFilter::INFO);
    // Not `try_init`, which fails where the app has a logger for the `log` crate, as NSH does.
    tracing::subscriber::set_global_default(tracing_subscriber::registry().with(files))
        .map_err(|error| AppError::from_error(&error))?;
    let print = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        tracing::error!("{panic}");
        print(panic);
    }));
    *log_dir = Some(dir);
    Ok(())
}

/// The directory [`init_logging`] writes to, for exporting its files; nothing before that call.
pub fn log_dir() -> Option<PathBuf> {
    LOG_DIR
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

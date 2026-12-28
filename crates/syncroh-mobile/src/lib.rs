// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the Android and iOS apps call: the engine of `syncroh-node`, in the app's process.
//!
//! [`SyncApp`] runs one node and answers through the API handlers the CLI and the web UI use,
//! so a phone behaves like every other device. Whatever both apps must decide the same way
//! ([`run_decision`], the words of an [`Overview`]) is decided here or in the engine; the apps
//! hold screens and calls to their system. Doc comments become the Kotlin and Swift docs, so
//! they are written for the developers of the apps and use the names seen there, `syncOnce` for
//! `sync_once`.

mod app;
mod error;
mod logging;
mod overview;
mod run_conditions;
mod vault;

#[cfg(target_os = "android")]
mod android;

pub use app::{JoinStep, StartOptions, SyncApp, suggested_device_name};
pub use error::AppError;
pub use logging::{init_logging, log_dir};
pub use overview::{FolderOverview, Health, Need, NeedKind, Overview, OverviewListener, SyncState};
pub use run_conditions::{
    DeviceConditions, NetworkKind, RunDecision, RunSettings, WaitReason, default_run_settings,
    run_decision,
};
pub use vault::{KeyVault, VaultError};

uniffi::setup_scaffolding!();

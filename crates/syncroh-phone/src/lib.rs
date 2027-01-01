// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The phone app without its screens: the engine of `syncroh-node` in the app's process.
//!
//! [`SyncApp`] runs one node and answers through the API handlers the CLI and the web UI use, so a
//! phone behaves like every other device. [`phone`] decides when it runs. `apps/phone` has the
//! screens and the calls to Android and iOS.

mod app;
mod error;
mod logging;
mod overview;
pub mod phone;
mod run_conditions;
mod vault;

pub use app::{JoinStep, StartOptions, SyncApp};
pub use error::AppError;
pub use logging::{init_logging, log_dir};
pub use overview::OverviewListener;
pub use run_conditions::{NetworkKind, RunSettings};
pub use syncroh_node::api::{FolderOverview, Health, Need, NeedKind, Overview, State, folder_page};
pub use vault::{KeyVault, VaultError};

// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the phone's system does for the app.

use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::watch;

use crate::phone::status::Status;
use crate::run_conditions::NetworkKind;
use crate::vault::KeyVault;

/// Implemented once for Android and once for iOS. The methods return at once and may be called
/// from any thread.
pub trait System: Send + Sync + 'static {
    /// A directory only this app reads, which is in no backup and outlives updates of the app.
    fn home(&self) -> PathBuf;

    /// What the phone calls itself.
    fn phone_name(&self) -> String;

    fn vault(&self) -> Arc<dyn KeyVault>;

    /// See `StartOptions::folder_base`.
    fn folder_base(&self) -> Option<PathBuf>;

    /// See `StartOptions::watch_files`.
    fn watch_files(&self) -> bool;

    /// Whether the system stops the app's threads soon after it leaves the screen. The engine then
    /// runs only during a [`Turn`](crate::phone::Turn), which the system's part of the app takes.
    fn suspends(&self) -> bool;

    /// What the user allows now. No system tells when that changes, so it is asked often.
    fn allowed(&self) -> Allowed;

    /// The network and the battery, now and after every change.
    fn conditions(&self) -> watch::Receiver<Conditions>;

    /// Lets the engine hear other devices on the local network, or stops that to save power.
    fn hear_local_network(&self, on: bool);

    /// Keeps the processor running, for at most [`AWAKE_LIMIT`] unless asked again.
    fn keep_awake(&self, on: bool);

    /// Keeps the app running without a screen, or lets the system end it.
    fn run_in_background(&self, on: bool);

    /// Shows `status` where the system wants a sign of an app that runs in the background.
    fn show_status(&self, status: &Status);

    /// Notifies the user of something that waits for them.
    fn needs_you(&self, title: &str, text: &str);

    /// Takes that notification away.
    fn nothing_needs_you(&self);
}

/// Ends the lock if the app dies with it.
pub const AWAKE_LIMIT: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// What the user has allowed the app.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Allowed {
    pub files: bool,
    pub notifications: bool,
    pub local_network: bool,
    /// Whether the app may work while the phone sleeps.
    pub battery: bool,
}

/// What the system reports about the phone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Conditions {
    /// Tells two networks of one kind apart.
    pub network_id: Option<i64>,
    pub network: NetworkKind,
    pub metered: bool,
    pub charging: bool,
    pub battery_saver: bool,
}

impl Conditions {
    /// Before the system said anything.
    pub const UNKNOWN: Conditions = Conditions {
        network_id: None,
        network: NetworkKind::NoNetwork,
        metered: false,
        charging: false,
        battery_saver: false,
    };
}

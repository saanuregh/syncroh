// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What differs between the systems the app runs on. Each has a [`System`] for the shared logic,
//! and the functions below for the screens.

use std::sync::{Arc, OnceLock};

use syncroh_phone::phone::{Phone, System};
use tracing::error;

#[cfg(target_os = "android")]
mod android;
#[cfg(not(target_os = "android"))]
mod computer;
// Its rules are only text, so their tests run on a computer too.
#[cfg(all(test, not(target_os = "android")))]
#[path = "android/storage_paths.rs"]
mod storage_paths;

#[cfg(target_os = "android")]
use android as system;
#[cfg(not(target_os = "android"))]
use computer as system;

#[cfg(target_os = "android")]
pub(crate) use android::scanner;
pub(crate) use system::{
    allow, choose_folder, folder_for, hear_notifications, never_fill_in, open_battery_limits,
    refusal, save_log, short_path, web_page_closed, web_page_opened,
};

/// Something the app asks the user to allow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Permission {
    Files,
    Notifications,
    LocalNetwork,
    Battery,
    Camera,
}

/// The app, which starts with the first call, whether a screen or the system makes it.
pub(crate) fn phone() -> Result<&'static Arc<Phone>, &'static str> {
    static PHONE: OnceLock<Result<Arc<Phone>, String>> = OnceLock::new();
    PHONE
        .get_or_init(|| {
            let system: Arc<dyn System> = system::start()?;
            let logs = system.home().join("logs");
            if let Err(error) = syncroh_phone::init_logging(logs) {
                error!(%error, "no log files");
            }
            Phone::start(system).map_err(|error| error.to_string())
        })
        .as_ref()
        .map_err(String::as_str)
}

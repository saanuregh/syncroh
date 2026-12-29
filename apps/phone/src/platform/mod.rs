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
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod computer;
#[cfg(target_os = "ios")]
mod ios;
// Their rules are only text, so the tests run on a computer.
#[cfg(all(test, not(target_os = "ios")))]
#[path = "ios/folder_names.rs"]
mod folder_names;
#[cfg(all(test, not(target_os = "android")))]
#[path = "android/storage_paths.rs"]
mod storage_paths;

#[cfg(target_os = "android")]
use android as system;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use computer as system;
#[cfg(target_os = "ios")]
use ios as system;

#[cfg(any(target_os = "android", target_os = "ios"))]
pub(crate) use system::scanner;
pub(crate) use system::{
    CAN_CHOOSE_FOLDER, allow, choose_folder, files_at, folder_for, never_fill_in,
    open_battery_limits, prepare, refusal, save_log, short_path, to_the_end, web_page_closed,
    web_page_opened,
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

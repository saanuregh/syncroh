// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Android. What needs a class of its own, or many calls, is in `android/java`; this calls it.

mod calls_from_java;
mod folders;
mod java;
mod log_file;
mod notifications;
mod permissions;
mod picker;
pub(crate) mod scanner;
mod storage_paths;
mod system;
mod vault;
mod views;

pub(crate) use folders::{
    CAN_CHOOSE_FOLDER, choose_folder, files_at, folder_for, refusal, short_path,
};
pub(crate) use log_file::save_log;
pub(crate) use notifications::prepare;
pub(crate) use permissions::{allow, open_battery_limits};
pub(super) use system::start;
pub(crate) use views::{never_fill_in, web_page_closed, web_page_opened};

/// The service keeps the app running.
pub(crate) async fn to_the_end<T>(work: impl Future<Output = T>) -> T {
    work.await
}

const STRING: &str = "Ljava/lang/String;";
const CONTEXT: &str = "Landroid/content/Context;";
const INTENT: &str = "Landroid/content/Intent;";

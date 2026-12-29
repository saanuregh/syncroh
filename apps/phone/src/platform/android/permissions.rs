// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the user allows, and the settings where they do.

use nsh::permissions;
use tracing::error;

use super::java::attempt;
use crate::platform::Permission;

/// Asks the user to allow something, and says whether it is allowed now. Android asks in the app
/// itself for some; for the others this opens a page of the settings, and the answer is there
/// when the user comes back.
pub(crate) async fn allow(permission: Permission) -> bool {
    let name = match permission {
        Permission::Files => {
            open("openFiles");
            return false;
        }
        Permission::Battery => {
            open("openBattery");
            return false;
        }
        Permission::Notifications => "android.permission.POST_NOTIFICATIONS",
        Permission::LocalNetwork => "android.permission.ACCESS_LOCAL_NETWORK",
        Permission::Camera => "android.permission.CAMERA",
    };
    match permissions::request(&[name]).await {
        Ok(answers) if answers == [permissions::Permission::Granted] => true,
        Ok(_) => {
            // A second refusal answers at once, without a question; the settings are left then.
            // The camera has another way: the screen offers the link and the words.
            if permission != Permission::Camera {
                open("openOwn");
            }
            false
        }
        Err(error) => {
            error!(%error, "cannot ask for a permission");
            false
        }
    }
}

pub(crate) fn open_battery_limits() {
    open("openBattery");
}

fn open(page: &str) {
    attempt("cannot open the system's settings", |java| {
        java.run("Access", page, "", &[])
    });
}

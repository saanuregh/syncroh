// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the user allows, and the settings where they do.

use std::ptr::NonNull;
use std::sync::{Mutex, PoisonError};

use block2::RcBlock;
use objc2::MainThreadMarker;
use objc2::runtime::Bool;
use objc2_av_foundation::{AVAuthorizationStatus, AVCaptureDevice, AVMediaTypeVideo};
use objc2_foundation::{NSDictionary, NSError, NSURL};
use objc2_ui_kit::{
    UIApplication, UIApplicationBackgroundRefreshStatusDidChangeNotification,
    UIApplicationDidBecomeActiveNotification, UIApplicationOpenSettingsURLString,
    UIBackgroundRefreshStatus,
};
use objc2_user_notifications::{
    UNAuthorizationOptions, UNAuthorizationStatus, UNNotificationSettings, UNUserNotificationCenter,
};
use syncroh_phone::phone::Allowed;
use tokio::sync::oneshot;

use super::main_thread::{on_main, whenever};
use crate::platform::{Permission, phone};

/// What iOS said last. It answers later, or only on the main thread.
static ALLOWED: Mutex<Allowed> = Mutex::new(Allowed {
    // Its own folder is the app's anyway.
    files: true,
    notifications: false,
    // Of use only to an app that may listen to multicast.
    local_network: false,
    battery: false,
});

pub(super) fn allowed() -> Allowed {
    *ALLOWED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Follows what the user changes, also in the settings.
pub(super) fn watch(main: MainThreadMarker) {
    // SAFETY: the system's own names, set when UIKit loads.
    unsafe {
        whenever(UIApplicationDidBecomeActiveNotification, read);
        whenever(
            UIApplicationBackgroundRefreshStatusDidChangeNotification,
            read,
        );
    }
    read(main);
}

fn read(main: MainThreadMarker) {
    let refresh = UIApplication::sharedApplication(main).backgroundRefreshStatus();
    learn(|allowed| allowed.battery = refresh == UIBackgroundRefreshStatus::Available);
    let answered = RcBlock::new(|settings: NonNull<UNNotificationSettings>| {
        // SAFETY: iOS gives the settings for the length of this call.
        let status = unsafe { settings.as_ref() }.authorizationStatus();
        learn(|allowed| allowed.notifications = shows(status));
    });
    UNUserNotificationCenter::currentNotificationCenter()
        .getNotificationSettingsWithCompletionHandler(&answered);
}

fn shows(status: UNAuthorizationStatus) -> bool {
    status != UNAuthorizationStatus::NotDetermined && status != UNAuthorizationStatus::Denied
}

fn learn(change: impl FnOnce(&mut Allowed)) {
    let changed = {
        let mut allowed = ALLOWED.lock().unwrap_or_else(PoisonError::into_inner);
        let before = *allowed;
        change(&mut allowed);
        *allowed != before
    };
    if changed && let Ok(phone) = phone() {
        phone.check();
    }
}

/// Asks the user to allow something, and says whether it is allowed now. iOS asks once; after a
/// refusal this opens the settings, and the answer is there when the user comes back.
pub(crate) async fn allow(permission: Permission) -> bool {
    match permission {
        Permission::Files | Permission::LocalNetwork => true,
        Permission::Battery => {
            open_settings();
            false
        }
        Permission::Notifications => allow_notifications().await,
        Permission::Camera => allow_camera().await,
    }
}

pub(crate) fn open_battery_limits() {
    open_settings();
}

/// The app's page in the settings.
fn open_settings() {
    on_main(|main| {
        // SAFETY: the system's own address, set when UIKit loads.
        let address = unsafe { UIApplicationOpenSettingsURLString };
        if let Some(url) = NSURL::URLWithString(address) {
            // SAFETY: no options, so none of a wrong type.
            unsafe {
                UIApplication::sharedApplication(main).openURL_options_completionHandler(
                    &url,
                    &NSDictionary::new(),
                    None,
                );
            }
        }
    });
}

async fn allow_notifications() -> bool {
    let (answer, answered) = answer_once();
    let block = RcBlock::new(move |settings: NonNull<UNNotificationSettings>| {
        // SAFETY: iOS gives the settings for the length of this call.
        answer(unsafe { settings.as_ref() }.authorizationStatus());
    });
    UNUserNotificationCenter::currentNotificationCenter()
        .getNotificationSettingsWithCompletionHandler(&block);
    drop(block);
    let given = match answered.await {
        Ok(UNAuthorizationStatus::NotDetermined) => ask_for_notifications().await,
        Ok(UNAuthorizationStatus::Denied) => {
            open_settings();
            false
        }
        answer => answer.is_ok(),
    };
    learn(|allowed| allowed.notifications = given);
    given
}

async fn ask_for_notifications() -> bool {
    let (answer, answered) = answer_once();
    let block = RcBlock::new(move |given: Bool, _: *mut NSError| answer(given.as_bool()));
    UNUserNotificationCenter::currentNotificationCenter()
        .requestAuthorizationWithOptions_completionHandler(
            UNAuthorizationOptions::Alert | UNAuthorizationOptions::Sound,
            &block,
        );
    drop(block);
    answered.await.unwrap_or(false)
}

async fn allow_camera() -> bool {
    // SAFETY: the system's own name for the kind of a camera, set when AVFoundation loads.
    let Some(video) = (unsafe { AVMediaTypeVideo }) else {
        return false;
    };
    // SAFETY: a documented function for this kind.
    let status = unsafe { AVCaptureDevice::authorizationStatusForMediaType(video) };
    if status != AVAuthorizationStatus::NotDetermined {
        // The screen offers the link and the words.
        return status == AVAuthorizationStatus::Authorized;
    }
    let (answer, answered) = answer_once();
    let block = RcBlock::new(move |given: Bool| answer(given.as_bool()));
    // SAFETY: a documented function for this kind; the block may run on any thread.
    unsafe { AVCaptureDevice::requestAccessForMediaType_completionHandler(video, &block) };
    drop(block);
    answered.await.unwrap_or(false)
}

/// A function that a block may call, whose first call is the answer.
fn answer_once<T: Send>() -> (impl Fn(T), oneshot::Receiver<T>) {
    let (sender, answered) = oneshot::channel();
    let sender = Mutex::new(Some(sender));
    let answer = move |value| {
        let sender = sender.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(sender) = sender {
            let _ = sender.send(value);
        }
    };
    (answer, answered)
}

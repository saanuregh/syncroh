// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The functions that `android/java` declares `native`, without the scanner's.

use nsh::jni::JNIEnv;
use nsh::jni::objects::{JClass, JObject, JString};
use nsh::jni::sys::{jboolean, jint, jlong};
use syncroh_phone::NetworkKind;
use syncroh_phone::phone::Conditions;
use tracing::error;

use super::system::CONDITIONS;
use crate::platform::phone;

#[unsafe(no_mangle)]
extern "system" fn Java_io_github_saanuregh_syncroh_App_nativeWake(_: JNIEnv, _: JClass) {
    match phone() {
        Ok(phone) => phone.check(),
        Err(error) => error!(%error, "the app cannot start"),
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_io_github_saanuregh_syncroh_SyncService_nativeSwitchOff(
    _: JNIEnv,
    _: JClass,
) {
    if let Ok(phone) = phone() {
        phone.change(|choices| choices.switched_on = false);
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_io_github_saanuregh_syncroh_SyncTile_nativeToggle(_: JNIEnv, _: JClass) {
    if let Ok(phone) = phone() {
        phone.change(|choices| choices.switched_on = !choices.switched_on);
        phone.check();
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_io_github_saanuregh_syncroh_SyncTile_nativeTitle<'local>(
    env: JNIEnv<'local>,
    _: JClass,
) -> JString<'local> {
    let title = phone().ok().and_then(|phone| {
        let choices = *phone.choices().borrow();
        choices.set_up.then(|| {
            if choices.switched_on {
                phone.status().title
            } else {
                String::new()
            }
        })
    });
    title
        .and_then(|title| env.new_string(title).ok())
        .unwrap_or_else(|| JObject::null().into())
}

#[unsafe(no_mangle)]
extern "system" fn Java_io_github_saanuregh_syncroh_Phone_nativeNetwork(
    _: JNIEnv,
    _: JClass,
    id: jlong,
    kind: jint,
    metered: jboolean,
) {
    let network = match kind {
        0 => NetworkKind::NoNetwork,
        1 => NetworkKind::Wifi,
        2 => NetworkKind::Ethernet,
        3 => NetworkKind::Cellular,
        _ => NetworkKind::Other,
    };
    change(|now| {
        now.network_id = (network != NetworkKind::NoNetwork).then_some(id);
        now.network = network;
        now.metered = metered != 0;
    });
}

#[unsafe(no_mangle)]
extern "system" fn Java_io_github_saanuregh_syncroh_Phone_nativePower(
    _: JNIEnv,
    _: JClass,
    charging: jboolean,
    saver: jboolean,
) {
    change(|now| {
        now.charging = charging != 0;
        now.battery_saver = saver != 0;
    });
}

fn change(change: impl FnOnce(&mut Conditions)) {
    CONDITIONS.send_if_modified(|now| {
        let before = *now;
        change(now);
        *now != before
    });
}

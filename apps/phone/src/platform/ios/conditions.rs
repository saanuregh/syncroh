// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The network and the battery.

use std::sync::LazyLock;
use std::sync::atomic::{AtomicI64, Ordering};

use nsh_core::platform::NetworkKind as Link;
use nsh_platform_apple::network;
use objc2::MainThreadMarker;
use objc2_foundation::{NSProcessInfo, NSProcessInfoPowerStateDidChangeNotification};
use objc2_ui_kit::{UIDevice, UIDeviceBatteryState, UIDeviceBatteryStateDidChangeNotification};
use syncroh_phone::NetworkKind;
use syncroh_phone::phone::Conditions;
use tokio::sync::watch;

use super::main_thread::whenever;

static CONDITIONS: LazyLock<watch::Sender<Conditions>> =
    LazyLock::new(|| watch::Sender::new(Conditions::UNKNOWN));
/// iOS has no number for a network, so each change counts as another one.
static NETWORK: AtomicI64 = AtomicI64::new(1);

pub(super) fn subscribe() -> watch::Receiver<Conditions> {
    CONDITIONS.subscribe()
}

pub(super) fn watch(main: MainThreadMarker) {
    UIDevice::currentDevice(main).setBatteryMonitoringEnabled(true);
    whenever(&network::changed_name(), |main| {
        NETWORK.fetch_add(1, Ordering::Relaxed);
        read(main);
    });
    // SAFETY: the system's own names, set when their frameworks load.
    unsafe {
        whenever(UIDeviceBatteryStateDidChangeNotification, read);
        whenever(NSProcessInfoPowerStateDidChangeNotification, read);
    }
    read(main);
}

fn read(main: MainThreadMarker) {
    let link = network::network(main);
    let network = match link.kind {
        // `Unknown` is before the first answer, which comes at once.
        Link::None | Link::Unknown => NetworkKind::NoNetwork,
        Link::Wifi => NetworkKind::Wifi,
        Link::Wired => NetworkKind::Ethernet,
        Link::Cellular => NetworkKind::Cellular,
        _ => NetworkKind::Other,
    };
    let battery = UIDevice::currentDevice(main).batteryState();
    let now = Conditions {
        network_id: (network != NetworkKind::NoNetwork).then(|| NETWORK.load(Ordering::Relaxed)),
        network,
        metered: link.expensive || link.constrained,
        charging: battery == UIDeviceBatteryState::Charging
            || battery == UIDeviceBatteryState::Full,
        battery_saver: NSProcessInfo::processInfo().isLowPowerModeEnabled(),
    };
    CONDITIONS.send_if_modified(|old| {
        let changed = *old != now;
        *old = now;
        changed
    });
}

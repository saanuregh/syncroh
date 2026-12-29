// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! When a phone may sync, decided the same way in both apps.

/// How the phone reaches the network now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum NetworkKind {
    NoNetwork,
    Wifi,
    Ethernet,
    Cellular,
    /// A VPN, or a kind the system does not name.
    Other,
}

/// What the phone's system reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DeviceConditions {
    pub network: NetworkKind,
    /// Whether the system says data on this network is limited or paid for.
    pub metered: bool,
    pub charging: bool,
    /// Whether the system's battery saver (Low Power Mode on iOS) is on.
    pub battery_saver: bool,
    /// The user's own switch for syncing in the app.
    pub switched_on: bool,
    /// Whether a screen is open that works only while syncing runs, such as joining a cluster or
    /// the web UI. The user asked for that, so nothing else counts then.
    pub needed_now: bool,
}

/// What the user allows. `defaultRunSettings` has the values for a new installation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct RunSettings {
    /// Never on cellular data.
    pub only_wifi: bool,
    pub allow_metered: bool,
    pub only_charging: bool,
    pub stop_in_battery_saver: bool,
}

impl Default for RunSettings {
    fn default() -> RunSettings {
        RunSettings {
            only_wifi: true,
            allow_metered: false,
            only_charging: false,
            stop_in_battery_saver: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RunDecision {
    /// Keep a `SyncApp` running.
    Run,
    /// Stop it, because even an idle one uses data and battery. `text` is a sentence to show.
    Wait { reason: WaitReason, text: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum WaitReason {
    SwitchedOff,
    BatterySaver,
    NotCharging,
    NoNetwork,
    NotWifi,
    Metered,
}

impl WaitReason {
    fn text(self) -> &'static str {
        match self {
            WaitReason::SwitchedOff => "Syncing is switched off.",
            WaitReason::BatterySaver => "Waiting until battery saver is off.",
            WaitReason::NotCharging => "Waiting for a charger.",
            WaitReason::NoNetwork => "Waiting for a network.",
            WaitReason::NotWifi => "Waiting for Wi-Fi.",
            WaitReason::Metered => "Waiting for a network without a data limit.",
        }
    }
}

/// The settings of a new installation: only on Wi-Fi or a cable, not on a metered network, not
/// in battery saver.
#[uniffi::export]
pub fn default_run_settings() -> RunSettings {
    RunSettings::default()
}

/// Whether to sync now. Ask again whenever a condition or a setting changes.
#[uniffi::export]
pub fn run_decision(conditions: DeviceConditions, settings: RunSettings) -> RunDecision {
    match wait_reason(conditions, settings) {
        None => RunDecision::Run,
        Some(reason) => RunDecision::Wait {
            reason,
            text: reason.text().to_owned(),
        },
    }
}

/// The first reason to wait, unless the app is needed now: what the user chose, then the battery, then the network.
fn wait_reason(conditions: DeviceConditions, settings: RunSettings) -> Option<WaitReason> {
    if conditions.needed_now {
        return None;
    }
    if !conditions.switched_on {
        return Some(WaitReason::SwitchedOff);
    }
    if conditions.battery_saver && settings.stop_in_battery_saver {
        return Some(WaitReason::BatterySaver);
    }
    if !conditions.charging && settings.only_charging {
        return Some(WaitReason::NotCharging);
    }
    let cellular = match conditions.network {
        NetworkKind::NoNetwork => return Some(WaitReason::NoNetwork),
        NetworkKind::Wifi | NetworkKind::Ethernet => false,
        NetworkKind::Cellular => true,
        // A VPN hides what is below it, but cellular data is nearly always metered.
        NetworkKind::Other => conditions.metered,
    };
    if cellular && settings.only_wifi {
        return Some(WaitReason::NotWifi);
    }
    if conditions.metered && !settings.allow_metered {
        return Some(WaitReason::Metered);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: DeviceConditions = DeviceConditions {
        network: NetworkKind::Wifi,
        metered: false,
        charging: false,
        battery_saver: false,
        switched_on: true,
        needed_now: false,
    };

    #[test]
    fn run_decisions() {
        use NetworkKind as Net;
        use WaitReason as Why;
        let default = RunSettings::default();
        let on = |network, metered| DeviceConditions {
            network,
            metered,
            ..GOOD
        };
        let saver = DeviceConditions {
            battery_saver: true,
            ..GOOD
        };
        let off = DeviceConditions {
            switched_on: false,
            ..on(Net::NoNetwork, false)
        };
        let any_network = RunSettings {
            only_wifi: false,
            ..default
        };
        let metered_wifi = RunSettings {
            allow_metered: true,
            ..default
        };
        let everything = RunSettings {
            only_wifi: false,
            allow_metered: true,
            only_charging: false,
            stop_in_battery_saver: false,
        };
        let charging_only = RunSettings {
            only_charging: true,
            ..default
        };
        let plugged_in = DeviceConditions {
            charging: true,
            ..GOOD
        };
        let needed = DeviceConditions {
            needed_now: true,
            ..off
        };
        let cases = [
            (GOOD, default, None),
            (on(Net::Ethernet, false), default, None),
            (on(Net::Other, false), default, None),
            (on(Net::Wifi, true), default, Some(Why::Metered)),
            (on(Net::Other, true), default, Some(Why::NotWifi)),
            (on(Net::Cellular, true), default, Some(Why::NotWifi)),
            (on(Net::Cellular, false), default, Some(Why::NotWifi)),
            (on(Net::NoNetwork, false), default, Some(Why::NoNetwork)),
            (saver, default, Some(Why::BatterySaver)),
            (off, default, Some(Why::SwitchedOff)),
            (on(Net::Cellular, true), any_network, Some(Why::Metered)),
            (on(Net::Cellular, false), any_network, None),
            (on(Net::Wifi, true), metered_wifi, None),
            (on(Net::Cellular, true), metered_wifi, Some(Why::NotWifi)),
            (on(Net::Cellular, true), everything, None),
            (saver, everything, None),
            (off, everything, Some(Why::SwitchedOff)),
            (on(Net::NoNetwork, false), everything, Some(Why::NoNetwork)),
            (GOOD, charging_only, Some(Why::NotCharging)),
            (plugged_in, charging_only, None),
            (needed, charging_only, None),
        ];
        for (conditions, settings, expected) in cases {
            let expected = expected.map_or(RunDecision::Run, |reason| RunDecision::Wait {
                reason,
                text: reason.text().to_owned(),
            });
            assert_eq!(
                run_decision(conditions, settings),
                expected,
                "{conditions:?} {settings:?}"
            );
        }
    }
}

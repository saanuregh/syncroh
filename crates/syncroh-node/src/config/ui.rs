// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `[ui]`: the web UI the daemon serves (M3 decisions 3 and 4). It listens on a loopback
//! address only; any other address is refused when the config is read, so `config check` and
//! the daemon's start both refuse it.

use std::net::SocketAddr;

use serde::Deserialize;

/// The default `[ui] address`.
pub const DEFAULT_UI_ADDRESS: &str = "127.0.0.1:7317";

/// The `[ui]` settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiSettings {
    /// `enable`: whether the daemon serves the web UI.
    pub enable: bool,
    /// `address`: a loopback `ip:port`; port 0 picks a free one at start.
    pub address: SocketAddr,
}

impl Default for UiSettings {
    fn default() -> UiSettings {
        UiSettings {
            enable: true,
            address: DEFAULT_UI_ADDRESS
                .parse()
                .expect("the default UI address parses"),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawUi {
    #[serde(default = "default_enable")]
    enable: bool,
    #[serde(default = "default_address")]
    address: String,
}

impl Default for RawUi {
    fn default() -> RawUi {
        RawUi {
            enable: default_enable(),
            address: default_address(),
        }
    }
}

fn default_enable() -> bool {
    true
}

fn default_address() -> String {
    DEFAULT_UI_ADDRESS.to_owned()
}

impl RawUi {
    /// The settings, or the message for `ConfigError::Invalid`.
    pub(super) fn validate(self) -> Result<UiSettings, String> {
        let address: SocketAddr = self.address.parse().map_err(|_| {
            format!(
                "ui.address: {:?} is not an ip:port address, such as {DEFAULT_UI_ADDRESS:?}",
                self.address
            )
        })?;
        if !address.ip().is_loopback() {
            return Err(format!(
                "ui.address: {address} is not a loopback address; the web UI listens only on \
                 this machine (127.0.0.1 or ::1), reach it from elsewhere through an ssh tunnel"
            ));
        }
        Ok(UiSettings {
            enable: self.enable,
            address,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::config::Config;

    fn parse(ui: &str) -> Result<Config, crate::config::ConfigError> {
        let text = format!("[device]\nname = \"a\"\n\n[ui]\n{ui}");
        Config::parse(&text, Path::new("syncroh.toml"))
    }

    #[test]
    fn ui_is_on_at_the_default_loopback_address() {
        let none = Config::parse("[device]\nname = \"a\"\n", Path::new("syncroh.toml")).unwrap();
        assert_eq!(none.ui, UiSettings::default());
        assert!(none.ui.enable);
        assert_eq!(none.ui.address.to_string(), DEFAULT_UI_ADDRESS);

        let off = parse("enable = false\n").unwrap();
        assert!(!off.ui.enable);
        let v6 = parse("address = \"[::1]:8000\"\n").unwrap();
        assert_eq!(v6.ui.address.to_string(), "[::1]:8000");
    }

    #[test]
    fn non_loopback_ui_addresses_are_refused() {
        for address in ["0.0.0.0:7317", "192.168.1.2:7317", "[::]:7317"] {
            let error = parse(&format!("address = {address:?}\n")).unwrap_err();
            assert!(
                error.to_string().contains("not a loopback address"),
                "{address}: {error}"
            );
        }
        let error = parse("address = \"localhost:7317\"\n").unwrap_err();
        assert!(error.to_string().contains("ip:port"), "{error}");
        let error = crate::text::error_chain(&parse("port = 1\n").unwrap_err());
        assert!(error.contains("unknown field `port`"), "{error}");
    }
}

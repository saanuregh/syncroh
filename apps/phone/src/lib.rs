// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The app for Android and iOS. `syncroh_phone::phone` decides everything; this crate shows it
//! with NSH and asks each system for what only that can do (`platform`).

mod parts;
mod platform;
mod root;
mod screens;
#[cfg(test)]
mod tests;

use nsh_core::prelude::*;

pub use root::App;

/// What `nsh` builds the app from; `nsh.json` names the root.
#[native_module("syncroh/native")]
fn native(registry: &mut Registry) {
    // Here and not in `Registry::setup`, which runs off the UI thread.
    platform::prepare(root::open_from_notification);
    registry.register::<App>();
}

#[cfg(target_os = "android")]
#[native_components(android)]
fn components(components: &nsh::Components) {
    platform::scanner::register(components);
}

#[cfg(target_os = "ios")]
#[native_components(ios)]
fn components(components: &nsh_platform_ios::Components) {
    platform::scanner::register(components);
}

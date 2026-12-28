// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Generates the Kotlin bindings (and any other language UniFFI knows) from the built library.

fn main() {
    uniffi::uniffi_bindgen_main();
}

// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Generates the Swift sources, C header and module map from the built library.

fn main() {
    uniffi::uniffi_bindgen_swift();
}

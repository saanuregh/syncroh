// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What Android's own views need besides what NSH does with them.

use super::java::attempt;

/// To be called once the web page is on the screen.
pub(crate) fn web_page_opened() {
    attempt("cannot show the web page", |java| {
        java.run("Views", "showWebPage", "", &[])
    });
}

pub(crate) fn web_page_closed() {
    attempt("cannot sign the web page out", |java| {
        java.run("Views", "forgetWebPage", "", &[])
    });
}

/// To be called when a field for a secret is on the screen.
pub(crate) fn never_fill_in() {
    attempt("cannot switch off autofill", |java| {
        java.run("Views", "neverFillIn", "", &[])
    });
}

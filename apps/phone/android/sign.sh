#!/bin/sh
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# sign.sh IN OUT : signs a package with the key `syncroh` of $KEYSTORE, whose password is in
# $KEYSTORE_PASSWORD, in place of the debug key it was built with, and checks the result.
set -eu
tools=$(echo "$ANDROID_HOME"/build-tools/*)
"$tools/apksigner" sign --ks "$KEYSTORE" --ks-key-alias syncroh --ks-pass env:KEYSTORE_PASSWORD --out "$2" "$1"
"$tools/apksigner" verify --print-certs "$2"
"$tools/zipalign" -c -P 16 4 "$2"

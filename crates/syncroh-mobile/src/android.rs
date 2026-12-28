// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Android's application context for iroh, which reads the phone's DNS servers through it.

use std::sync::{Mutex, PoisonError};

use jni::EnvUnowned;
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JClass, JObject};

static INSTALLED: Mutex<bool> = Mutex::new(false);

pub(crate) fn context_installed() -> bool {
    *INSTALLED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `NativeContext.install`, to be called once from `Application.onCreate`, before
/// `SyncApp.start`, which refuses to run without it. Later calls do nothing. The app declares:
///
/// ```kotlin
/// package io.github.saanuregh.syncroh
///
/// object NativeContext {
///     // UniFFI loads the library through JNA, which hides it from `external` functions.
///     init { System.loadLibrary("syncroh_mobile") }
///
///     /** `context` must be the application context, which lives as long as the process. */
///     @JvmStatic external fun install(context: Context)
/// }
/// ```
///
/// Loading the library twice is safe: the system returns the one it already has.
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_saanuregh_syncroh_NativeContext_install<'local>(
    mut env: EnvUnowned<'local>,
    _class: JClass<'local>,
    context: JObject<'local>,
) {
    env.with_env(|env| -> jni::errors::Result<()> {
        let mut installed = INSTALLED.lock().unwrap_or_else(PoisonError::into_inner);
        if *installed {
            return Ok(());
        }
        let vm = env.get_java_vm()?;
        let context = env.new_global_ref(&context)?.into_raw();
        // SAFETY: both pointers must stay valid until the process exits. Android never
        // destroys the Java VM of an app, and `into_raw` gave up the global reference without
        // deleting it, so it keeps the context alive. The lock above makes this the only call,
        // which iroh requires too.
        unsafe { iroh::dns::install_android_jni_context(vm.get_raw().cast(), context.cast()) };
        *installed = true;
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>();
}

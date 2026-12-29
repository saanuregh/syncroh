// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Calls to the classes in `android/java`.

use std::sync::OnceLock;

use nsh::jni::JNIEnv;
use nsh::jni::errors::{Error, Result};
use nsh::jni::objects::{GlobalRef, JClass, JObject, JString, JThrowable, JValue, JValueOwned};
use tracing::error;

const PACKAGE: &str = "io.github.saanuregh.syncroh";

/// Java from the current thread. References live until [`java`] returns.
pub(super) struct Java<'env, 'local> {
    pub(super) env: &'env mut JNIEnv<'local>,
}

/// Runs `work` with Java. An exception becomes its message.
pub(super) fn java<T>(
    work: impl FnOnce(&mut Java<'_, '_>) -> Result<T>,
) -> std::result::Result<T, String> {
    nsh::with_env(|env| {
        let done = work(&mut Java { env });
        Ok(match done {
            Ok(value) => Ok(value),
            Err(Error::JavaException) => Err(message(env)?),
            Err(error) => Err(error.to_string()),
        })
    })
    .unwrap_or_else(|error| Err(error.to_string()))
}

/// Calls Java for something whose failure the app can live with.
pub(super) fn attempt(what: &str, work: impl FnOnce(&mut Java<'_, '_>) -> Result<()>) {
    if let Err(error) = java(work) {
        error!(%error, "{what}");
    }
}

/// The message of the exception under way, which ends.
fn message(env: &mut JNIEnv<'_>) -> Result<String> {
    let thrown: JThrowable<'_> = env.exception_occurred()?;
    env.exception_clear()?;
    let mut read = |object: &JObject<'_>, method: &str| -> Result<Option<String>> {
        let text = env
            .call_method(object, method, "()Ljava/lang/String;", &[])?
            .l()?;
        if text.is_null() {
            return Ok(None);
        }
        Ok(Some(env.get_string(&JString::from(text))?.into()))
    };
    if let Some(message) = read(&thrown, "getMessage")? {
        return Ok(message);
    }
    Ok(read(&thrown, "toString")?.unwrap_or_default())
}

impl<'local> Java<'_, 'local> {
    /// The app's context, which lives as long as the process.
    pub(super) fn context(&self) -> JObject<'local> {
        // SAFETY: NSH sets the context before any code of the app runs, to a global reference of
        // the application that it never deletes.
        unsafe { JObject::from_raw(ndk_context::android_context().context().cast()) }
    }

    /// A class of the app. Threads that Rust starts find only the system's by name.
    pub(super) fn class(&mut self, name: &str) -> Result<JClass<'local>> {
        static LOADER: OnceLock<GlobalRef> = OnceLock::new();
        let loader = match LOADER.get() {
            Some(loader) => loader,
            None => {
                let context = self.context();
                let loader = self
                    .env
                    .call_method(context, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
                    .l()?;
                let loader = self.env.new_global_ref(loader)?;
                LOADER.get_or_init(|| loader)
            }
        };
        let name = self.env.new_string(format!("{PACKAGE}.{name}"))?;
        let class = self.env.call_method(
            loader,
            "loadClass",
            "(Ljava/lang/String;)Ljava/lang/Class;",
            &[JValue::Object(&name)],
        )?;
        Ok(class.l()?.into())
    }

    fn call(
        &mut self,
        class: &str,
        method: &str,
        parameters: &str,
        answer: &str,
        arguments: &[JValue<'_, '_>],
    ) -> Result<JValueOwned<'local>> {
        let class = self.class(class)?;
        let signature = format!("({parameters}){answer}");
        self.env
            .call_static_method(class, method, signature, arguments)
    }

    /// Calls a static method without an answer.
    pub(super) fn run(
        &mut self,
        class: &str,
        method: &str,
        parameters: &str,
        arguments: &[JValue<'_, '_>],
    ) -> Result<()> {
        self.call(class, method, parameters, "V", arguments)?.v()
    }

    /// Calls a static method that answers with an object of the type `answer`.
    pub(super) fn get(
        &mut self,
        class: &str,
        method: &str,
        parameters: &str,
        answer: &str,
        arguments: &[JValue<'_, '_>],
    ) -> Result<JObject<'local>> {
        self.call(class, method, parameters, answer, arguments)?.l()
    }

    /// Asks a static method without parameters something that is true or false.
    pub(super) fn ask(&mut self, class: &str, method: &str) -> Result<bool> {
        self.call(class, method, "", "Z", &[])?.z()
    }

    pub(super) fn string(&mut self, text: &str) -> Result<JObject<'local>> {
        Ok(self.env.new_string(text)?.into())
    }

    /// The text of a string from Java, unless it is null.
    pub(super) fn text(&mut self, text: JObject<'_>) -> Result<Option<String>> {
        if text.is_null() {
            return Ok(None);
        }
        Ok(Some(self.env.get_string(&JString::from(text))?.into()))
    }
}

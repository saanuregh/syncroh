// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The camera that reads an invite's code, as the native element `syncroh.scanner`: the event
//! `code` has the text of a code it sees, and `problem` says why it does not work.

use std::collections::HashMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{LazyLock, Mutex, PoisonError};

use nsh::jni::JNIEnv;
use nsh::jni::objects::{GlobalRef, JClass, JString};
use nsh::jni::sys::jlong;
use nsh::{ComponentContext, Components, NativeComponent};
use nsh_core::JsonValue;
use tracing::error;

use super::CONTEXT;
use super::java::java;

/// The cameras on the screen, by the number their Java view got.
static SHOWN: LazyLock<Mutex<HashMap<i64, ComponentContext>>> = LazyLock::new(Mutex::default);

struct Scanner {
    id: i64,
    view: GlobalRef,
}

pub(crate) fn register(components: &Components) {
    components.register(
        crate::screens::SCANNER,
        Rc::new(|context| -> Box<dyn NativeComponent> { Box::new(Scanner::new(context)) }),
    );
}

impl Scanner {
    fn new(context: ComponentContext) -> Scanner {
        static NEXT: AtomicI64 = AtomicI64::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let made = java(|java| {
            let class = java.class("Scanner")?;
            let arguments = [context.android_context().as_obj().into(), id.into()];
            let view = java
                .env
                .new_object(class, format!("({CONTEXT}J)V"), &arguments)?;
            java.env.new_global_ref(view)
        });
        let view = made.unwrap_or_else(|problem| {
            tell(&context, "problem", problem);
            // Something must fill the element; its own context makes the simplest view.
            context
                .with_env(|env| {
                    let context = context.android_context().as_obj();
                    let view = env.new_object(
                        "android/view/View",
                        format!("({CONTEXT})V"),
                        &[context.into()],
                    )?;
                    env.new_global_ref(view)
                })
                .expect("Android makes a plain view")
        });
        shown().insert(id, context);
        Scanner { id, view }
    }
}

impl NativeComponent for Scanner {
    fn view(&self) -> &GlobalRef {
        &self.view
    }

    fn set_prop(&mut self, _env: &mut JNIEnv<'_>, _name: &str, _value: Option<&JsonValue>) {}

    fn destroy(&mut self, _env: &mut JNIEnv<'_>) {
        shown().remove(&self.id);
    }
}

fn shown() -> std::sync::MutexGuard<'static, HashMap<i64, ComponentContext>> {
    SHOWN.lock().unwrap_or_else(PoisonError::into_inner)
}

fn tell(context: &ComponentContext, event: &str, text: String) {
    context.emit(event, JsonValue::String(text));
}

fn tell_from_java(env: &mut JNIEnv<'_>, id: i64, event: &str, text: &JString<'_>) {
    let text = match env.get_string(text) {
        Ok(text) => text.into(),
        Err(error) => {
            error!(%error, "cannot read what the camera says");
            return;
        }
    };
    if let Some(context) = shown().get(&id) {
        tell(context, event, text);
    }
}

#[unsafe(no_mangle)]
extern "system" fn Java_io_github_saanuregh_syncroh_Scanner_nativeFound(
    mut env: JNIEnv,
    _: JClass,
    id: jlong,
    text: JString,
) {
    tell_from_java(&mut env, id, "code", &text);
}

#[unsafe(no_mangle)]
extern "system" fn Java_io_github_saanuregh_syncroh_Scanner_nativeFailed(
    mut env: JNIEnv,
    _: JClass,
    id: jlong,
    why: JString,
) {
    tell_from_java(&mut env, id, "problem", &why);
}

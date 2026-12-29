// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Android. What needs a class of its own, or many calls, is in `android/java`; this calls it.

pub(crate) mod scanner;

mod java;

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, LazyLock};

use nsh::activity::{self, ActivityError, ActivityResult, RESULT_OK};
use nsh::jni::objects::{GlobalRef, JByteArray, JObject, JString};
use nsh::permissions;
use syncroh_mobile::phone::{AWAKE_LIMIT, Allowed, Conditions, Look, Status, System};
use syncroh_mobile::{KeyVault, NetworkKind, VaultError, log_dir};
use tokio::sync::{oneshot, watch};
use tracing::error;

use crate::platform::Permission;
use crate::platform::storage_paths::{path_of_document, refusal_of};
use java::{Java, java};

const STRING: &str = "Ljava/lang/String;";
const CONTEXT: &str = "Landroid/content/Context;";
const INTENT: &str = "Landroid/content/Intent;";

static CONDITIONS: LazyLock<watch::Sender<Conditions>> =
    LazyLock::new(|| watch::Sender::new(Conditions::UNKNOWN));

struct Android {
    home: PathBuf,
}

pub(super) fn start() -> Result<Arc<dyn System>, String> {
    let home = java(|java| {
        let dir = java.context();
        let dir = java
            .env
            .call_method(dir, "getNoBackupFilesDir", "()Ljava/io/File;", &[])?
            .l()?;
        let path = java
            .env
            .call_method(&dir, "getPath", format!("(){STRING}"), &[])?
            .l()?;
        java.text(path)
    })?;
    java(|java| {
        let context = java.context();
        java.run("Phone", "start", CONTEXT, &[(&context).into()])
    })?;
    Ok(Arc::new(Android {
        home: PathBuf::from(home.unwrap_or_default()),
    }))
}

/// Calls Java for something whose failure the app can live with.
fn attempt(what: &str, work: impl FnOnce(&mut Java<'_, '_>) -> nsh::jni::errors::Result<()>) {
    if let Err(error) = java(work) {
        error!(%error, "{what}");
    }
}

fn is(method: &str) -> bool {
    java(|java| java.ask("Access", method)).unwrap_or_else(|error| {
        error!(%error, "cannot ask what the user allows");
        false
    })
}

impl System for Android {
    fn home(&self) -> PathBuf {
        self.home.clone()
    }

    fn phone_name(&self) -> String {
        let name = java(|java| {
            let name = java.get("Phone", "name", "", STRING, &[])?;
            java.text(name)
        });
        name.ok().flatten().unwrap_or_default()
    }

    fn vault(&self) -> Arc<dyn KeyVault> {
        Arc::new(Vault)
    }

    fn folder_base(&self) -> Option<PathBuf> {
        None
    }

    fn watch_files(&self) -> bool {
        true
    }

    fn allowed(&self) -> Allowed {
        Allowed {
            files: is("files"),
            notifications: is("notifications"),
            local_network: is("localNetwork"),
            battery: is("battery"),
        }
    }

    fn conditions(&self) -> watch::Receiver<Conditions> {
        CONDITIONS.subscribe()
    }

    fn hear_local_network(&self, on: bool) {
        attempt("cannot listen on the local network", |java| {
            java.run("Phone", "hearLocalNetwork", "Z", &[on.into()])
        });
    }

    fn keep_awake(&self, on: bool) {
        let limit = i64::try_from(AWAKE_LIMIT.as_millis()).unwrap_or(i64::MAX);
        attempt("cannot keep the phone awake", |java| {
            java.run("Phone", "keepAwake", "ZJ", &[on.into(), limit.into()])
        });
    }

    fn run_in_background(&self, on: bool) {
        attempt("cannot run in the background", |java| {
            java.run("Phone", "runInBackground", "Z", &[on.into()])
        });
    }

    fn show_status(&self, status: &Status) {
        let icon = match status.look {
            Look::Synced => "ic_synced",
            Look::Syncing => "ic_syncing",
            Look::Paused => "ic_paused",
            Look::Off => "ic_off",
            Look::NeedsYou => "ic_needs_you",
            Look::Broken => "ic_broken",
        };
        attempt("cannot show the state", |java| {
            let title = java.string(&status.title)?;
            let detail = match &status.detail {
                Some(detail) => java.string(detail)?,
                None => JObject::null(),
            };
            let icon = java.string(icon)?;
            java.run(
                "Notes",
                "setStatus",
                &format!("{STRING}{STRING}{STRING}"),
                &[(&title).into(), (&detail).into(), (&icon).into()],
            )
        });
    }

    fn needs_you(&self, title: &str, text: &str) {
        attempt("cannot notify the user", |java| {
            let (title, text) = (java.string(title)?, java.string(text)?);
            java.run(
                "Notes",
                "needsYou",
                &format!("{STRING}{STRING}"),
                &[(&title).into(), (&text).into()],
            )
        });
    }

    fn nothing_needs_you(&self) {
        attempt("cannot take a notification away", |java| {
            java.run("Notes", "nothingNeedsYou", "", &[])
        });
    }
}

struct Vault;

impl KeyVault for Vault {
    fn load(&self) -> Result<Option<Vec<u8>>, VaultError> {
        java(|java| {
            let secret = java.get("Vault", "load", "", "[B", &[])?;
            if secret.is_null() {
                return Ok(None);
            }
            java.env
                .convert_byte_array(JByteArray::from(secret))
                .map(Some)
        })
        .map_err(VaultError)
    }

    fn store(&self, secret: &[u8]) -> Result<(), VaultError> {
        java(|java| {
            let secret = java.env.byte_array_from_slice(secret)?;
            java.run("Vault", "store", "[B", &[(&secret).into()])
        })
        .map_err(VaultError)
    }
}

/// Asks the user to allow something, and says whether it is allowed now. Android asks in the app
/// itself for some; for the others this opens a page of the settings, and the answer is there
/// when the user comes back.
pub(crate) async fn allow(permission: Permission) -> bool {
    let name = match permission {
        Permission::Files => {
            open("openFiles");
            return false;
        }
        Permission::Battery => {
            open("openBattery");
            return false;
        }
        Permission::Notifications => "android.permission.POST_NOTIFICATIONS",
        Permission::LocalNetwork => "android.permission.ACCESS_LOCAL_NETWORK",
        Permission::Camera => "android.permission.CAMERA",
    };
    match permissions::request(&[name]).await {
        Ok(answers) if answers == [permissions::Permission::Granted] => true,
        Ok(_) => {
            // A second refusal answers at once, without a question; the settings are left then.
            // The camera has another way: the screen offers the link and the words.
            if permission != Permission::Camera {
                open("openOwn");
            }
            false
        }
        Err(error) => {
            error!(%error, "cannot ask for a permission");
            false
        }
    }
}

pub(crate) fn open_battery_limits() {
    open("openBattery");
}

fn open(page: &str) {
    attempt("cannot open the system's settings", |java| {
        java.run("Access", page, "", &[])
    });
}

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

fn storage() -> &'static str {
    static STORAGE: LazyLock<String> = LazyLock::new(|| {
        java(|java| {
            let path = java.get("Access", "storage", "", STRING, &[])?;
            java.text(path)
        })
        .ok()
        .flatten()
        .unwrap_or_else(|| "/storage/emulated/0".to_owned())
    });
    &STORAGE
}

pub(crate) fn folder_for(id: &str) -> String {
    format!("{}/{id}", storage())
}

pub(crate) fn refusal(path: &str) -> Option<String> {
    refusal_of(path, storage())
}

/// `path` without the part that every folder of the phone shares.
pub(crate) fn short_path(path: &str) -> &str {
    path.strip_prefix(storage())
        .and_then(|below| below.strip_prefix('/'))
        .unwrap_or(path)
}

type Answer = Pin<Box<dyn Future<Output = Result<ActivityResult, ActivityError>> + Send>>;

/// Starts another app's screen with the intent `Access.<picker>` makes; nothing when the user
/// went back.
async fn pick(picker: &str) -> Result<Option<GlobalRef>, ActivityError> {
    let asked = java(|java| {
        let intent = java.get("Access", picker, "", INTENT, &[])?;
        let answer: Answer = Box::pin(activity::start_for_result(java.env, &intent));
        Ok(answer)
    });
    let answer = asked.map_err(ActivityError::Failed)?.await?;
    Ok(answer.data.filter(|_| answer.code == RESULT_OK))
}

/// Lets the user pick a folder in the system's picker.
pub(crate) async fn choose_folder() -> Result<Option<String>, String> {
    let picked = match pick("folderPicker").await {
        Ok(Some(picked)) => picked,
        Ok(None) => return Ok(None),
        Err(ActivityError::NotFound) => {
            return Err("This phone has no folder picker; type the path.".to_owned());
        }
        Err(error) => return Err(error.to_string()),
    };
    let id = java(|java| {
        let id = java.get(
            "Access",
            "pickedFolder",
            INTENT,
            STRING,
            &[picked.as_obj().into()],
        )?;
        java.text(id)
    })?;
    id.and_then(|id| path_of_document(&id, storage()))
        .map(Some)
        .ok_or_else(|| {
            "Choose a folder in the phone’s own storage or on its memory card.".to_owned()
        })
}

/// Saves the log where the user wants it; false when they went back.
pub(crate) async fn save_log() -> Result<bool, String> {
    let Some(picked) = pick("logPicker").await.map_err(|error| error.to_string())? else {
        return Ok(false);
    };
    let logs = log_dir().unwrap_or_default();
    // Not on this thread, which draws the screens: the place may be slow, such as in a cloud.
    let (done, saved) = oneshot::channel();
    std::thread::spawn(move || {
        let _ = done.send(java(|java| {
            let logs = java.string(&logs.to_string_lossy())?;
            java.run(
                "Access",
                "saveLog",
                &format!("{INTENT}{STRING}"),
                &[picked.as_obj().into(), (&logs).into()],
            )
        }));
    });
    saved.await.map_err(|error| error.to_string())??;
    Ok(true)
}

/// The functions that `android/java` declares `native`.
mod called_from_java {
    use nsh::jni::JNIEnv;
    use nsh::jni::objects::JClass;
    use nsh::jni::sys::{jboolean, jint, jlong};

    use super::*;
    use crate::platform::phone;

    #[unsafe(no_mangle)]
    extern "system" fn Java_io_github_saanuregh_syncroh_App_nativeWake(_: JNIEnv, _: JClass) {
        match phone() {
            Ok(phone) => phone.check(),
            Err(error) => error!(%error, "the app cannot start"),
        }
    }

    #[unsafe(no_mangle)]
    extern "system" fn Java_io_github_saanuregh_syncroh_SyncService_nativeSwitchOff(
        _: JNIEnv,
        _: JClass,
    ) {
        if let Ok(phone) = phone() {
            phone.change(|choices| choices.switched_on = false);
        }
    }

    #[unsafe(no_mangle)]
    extern "system" fn Java_io_github_saanuregh_syncroh_SyncTile_nativeToggle(
        _: JNIEnv,
        _: JClass,
    ) {
        if let Ok(phone) = phone() {
            phone.change(|choices| choices.switched_on = !choices.switched_on);
            phone.check();
        }
    }

    #[unsafe(no_mangle)]
    extern "system" fn Java_io_github_saanuregh_syncroh_SyncTile_nativeTitle<'local>(
        env: JNIEnv<'local>,
        _: JClass,
    ) -> JString<'local> {
        let title = phone().ok().and_then(|phone| {
            let choices = *phone.choices().borrow();
            choices.set_up.then(|| {
                if choices.switched_on {
                    phone.status().title
                } else {
                    String::new()
                }
            })
        });
        title
            .and_then(|title| env.new_string(title).ok())
            .unwrap_or_else(|| JObject::null().into())
    }

    #[unsafe(no_mangle)]
    extern "system" fn Java_io_github_saanuregh_syncroh_Phone_nativeNetwork(
        _: JNIEnv,
        _: JClass,
        id: jlong,
        kind: jint,
        metered: jboolean,
    ) {
        let network = match kind {
            0 => NetworkKind::NoNetwork,
            1 => NetworkKind::Wifi,
            2 => NetworkKind::Ethernet,
            3 => NetworkKind::Cellular,
            _ => NetworkKind::Other,
        };
        change(|now| {
            now.network_id = (network != NetworkKind::NoNetwork).then_some(id);
            now.network = network;
            now.metered = metered != 0;
        });
    }

    #[unsafe(no_mangle)]
    extern "system" fn Java_io_github_saanuregh_syncroh_Phone_nativePower(
        _: JNIEnv,
        _: JClass,
        charging: jboolean,
        saver: jboolean,
    ) {
        change(|now| {
            now.charging = charging != 0;
            now.battery_saver = saver != 0;
        });
    }

    fn change(change: impl FnOnce(&mut Conditions)) {
        CONDITIONS.send_if_modified(|now| {
            let before = *now;
            change(now);
            *now != before
        });
    }
}

// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The log as a file of the user.

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr::NonNull;

use block2::StackBlock;
use nsh_core::prelude::run_on_main_thread;
use nsh_platform_ios::presenting_controller;
use objc2::rc::Retained;
use objc2::runtime::ProtocolObject;
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send};
use objc2_foundation::{
    NSArray, NSFileCoordinator, NSFileCoordinatorReadingOptions, NSObject, NSObjectProtocol,
    NSString, NSURL,
};
use objc2_ui_kit::{UIDocumentPickerDelegate, UIDocumentPickerViewController};
use syncroh_phone::log_dir;
use tokio::sync::oneshot;

/// Saves the log where the user wants it; false when they went back.
pub(crate) async fn save_log() -> Result<bool, String> {
    let logs = log_dir().unwrap_or_default();
    let (done, zipped) = oneshot::channel();
    // Not on this thread, which draws the screens.
    std::thread::spawn(move || done.send(zip(&logs)));
    let zipped = zipped.await.map_err(|error| error.to_string())??;
    let (answer, answered) = oneshot::channel();
    let file = zipped.clone();
    run_on_main_thread(move || ask_where(&file, answer))
        .await
        .map_err(|error| error.to_string())??;
    let saved = answered.await.unwrap_or(false);
    // The picker made its own copy.
    let _ = fs::remove_file(zipped);
    Ok(saved)
}

/// Packs `dir` into a file, as iOS does with a folder that is sent somewhere.
fn zip(dir: &Path) -> Result<PathBuf, String> {
    let url = NSURL::fileURLWithPath(&NSString::from_str(&dir.to_string_lossy()));
    let target = std::env::temp_dir().join("syncroh-log.zip");
    let copied = RefCell::new(Err("iOS did not pack it".to_owned()));
    let take = |packed: NonNull<NSURL>| {
        // SAFETY: iOS gives the packed file for the length of this call.
        let packed = unsafe { packed.as_ref() }.path();
        *copied.borrow_mut() = packed
            .ok_or_else(|| "iOS packed it nowhere".to_owned())
            .and_then(|from| {
                fs::copy(from.to_string(), &target).map_err(|error| error.to_string())
            });
    };
    let mut failed = None;
    // This runs the block before it returns.
    NSFileCoordinator::new().coordinateReadingItemAtURL_options_error_byAccessor(
        &url,
        NSFileCoordinatorReadingOptions::ForUploading,
        Some(&mut failed),
        &StackBlock::new(take),
    );
    if let Some(error) = failed {
        return Err(error.localizedDescription().to_string());
    }
    copied.into_inner().map(|_| target)
}

type Answer = oneshot::Sender<bool>;

thread_local! {
    /// Of the picker on the screen, which does not keep it.
    static SHOWN: RefCell<Option<Retained<Delegate>>> = const { RefCell::new(None) };
}

fn ask_where(file: &Path, answer: Answer) -> Result<(), String> {
    let main = MainThreadMarker::new().ok_or("this is not the main thread")?;
    let over = presenting_controller(main).ok_or("no window is open")?;
    let url = NSURL::fileURLWithPath(&NSString::from_str(&file.to_string_lossy()));
    let picker = UIDocumentPickerViewController::initForExportingURLs_asCopy(
        UIDocumentPickerViewController::alloc(main),
        &NSArray::from_retained_slice(&[url]),
        true,
    );
    let delegate = Delegate::new(main, answer);
    picker.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    SHOWN.set(Some(delegate));
    over.presentViewController_animated_completion(&picker, true, None);
    Ok(())
}

define_class!(
    /// Hears what the user does with the picker.
    // SAFETY: `NSObject` has no rules for its subclasses, and this has no `Drop`.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = RefCell<Option<Answer>>]
    struct Delegate;

    // SAFETY: the protocol asks for nothing.
    unsafe impl NSObjectProtocol for Delegate {}

    // SAFETY: the methods have the types of the protocol.
    unsafe impl UIDocumentPickerDelegate for Delegate {
        #[unsafe(method(documentPicker:didPickDocumentsAtURLs:))]
        fn picked(&self, _picker: &UIDocumentPickerViewController, _urls: &NSArray<NSURL>) {
            self.answer(true);
        }

        #[unsafe(method(documentPickerWasCancelled:))]
        fn cancelled(&self, _picker: &UIDocumentPickerViewController) {
            self.answer(false);
        }
    }
);

impl Delegate {
    fn new(main: MainThreadMarker, answer: Answer) -> Retained<Delegate> {
        let this = Delegate::alloc(main).set_ivars(RefCell::new(Some(answer)));
        // SAFETY: `NSObject`'s own initializer.
        unsafe { msg_send![super(this), init] }
    }

    fn answer(&self, saved: bool) {
        if let Some(answer) = self.ivars().take() {
            let _ = answer.send(saved);
        }
        SHOWN.take();
    }
}

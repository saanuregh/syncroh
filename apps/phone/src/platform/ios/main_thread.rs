// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What may happen only on the main thread, asked for from any other.

use std::ptr::NonNull;

use block2::RcBlock;
use dispatch2::DispatchQueue;
use objc2::MainThreadMarker;
use objc2_foundation::{
    NSNotification, NSNotificationCenter, NSNotificationName, NSOperationQueue,
};

/// Runs `work` on the main thread, later.
pub(super) fn on_main(work: impl FnOnce(MainThreadMarker) + Send + 'static) {
    DispatchQueue::main().exec_async(|| {
        work(MainThreadMarker::new().expect("the main queue is on the main thread"));
    });
}

/// Runs `then` on the main thread whenever the system posts `name`, as long as the app lives.
pub(super) fn whenever(name: &NSNotificationName, then: impl Fn(MainThreadMarker) + 'static) {
    let block = RcBlock::new(move |_: NonNull<NSNotification>| {
        then(MainThreadMarker::new().expect("the main queue is on the main thread"));
    });
    // SAFETY: the block runs on the main queue, on whose thread this is called too, so what it
    // holds stays on one thread. The center keeps it.
    unsafe {
        NSNotificationCenter::defaultCenter().addObserverForName_object_queue_usingBlock(
            Some(name),
            None,
            Some(&NSOperationQueue::mainQueue()),
            &block,
        );
    }
}

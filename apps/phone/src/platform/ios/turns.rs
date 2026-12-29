// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The time iOS gives the app: while it is on the screen, some seconds after that, and now and
//! then while it is closed. The engine has let go of its files when a turn ends, because iOS ends
//! an app that is suspended with a locked file.

use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use block2::RcBlock;
use objc2::rc::Retained;
use objc2::{AllocAnyThread, MainThreadMarker, Message, available};
use objc2_background_tasks::{
    BGAppRefreshTaskRequest, BGContinuedProcessingTask, BGContinuedProcessingTaskRequest,
    BGProcessingTaskRequest, BGTask, BGTaskRequest, BGTaskScheduler,
};
use objc2_foundation::{NSDate, NSProgressReporting, NSString, ns_string};
use objc2_ui_kit::{
    UIApplication, UIApplicationDidBecomeActiveNotification,
    UIApplicationDidEnterBackgroundNotification, UIApplicationWillEnterForegroundNotification,
    UIApplicationWillResignActiveNotification,
};
use syncroh_phone::phone::{Phone, Turn};
use tokio::sync::{Notify, watch};
use tokio::time::sleep;
use tracing::{error, info};

use super::main_thread::{on_main, whenever};
use super::notifications::{never_remind, remind_in_a_day};
use crate::platform::phone;

// `nsh.json` has the same names.
const REFRESH: &str = "io.github.saanuregh.syncroh.refresh";
const PROCESSING: &str = "io.github.saanuregh.syncroh.processing";
const SYNC_NOW: &str = "io.github.saanuregh.syncroh.sync-now";

/// iOS gives 30 seconds, and the engine needs up to 8 to stop.
const SHORT: Duration = Duration::from_secs(18);
/// iOS ends it earlier when it wants the phone back.
const LONG: Duration = Duration::from_secs(15 * 60);
/// iOS decides when, at the earliest after this. A longer turn has no such time: asking again,
/// which happens often, would put it off for ever.
const NEXT_REFRESH_S: f64 = 30.0 * 60.0;
/// A sync shorter than this needs no sign that it goes on after the user left.
const WORTH_A_SIGN: Duration = Duration::from_secs(3);

/// The turn while the app is on the screen.
static ON_SCREEN: Mutex<Option<Turn>> = Mutex::new(None);
/// How many syncs the user asked for go on now.
static ASKED_FOR: LazyLock<watch::Sender<usize>> = LazyLock::new(|| watch::Sender::new(0));
/// Whether iOS knows that they should go on without a screen.
static ASKED: AtomicBool = AtomicBool::new(false);

/// To be called on the main thread, before the launch ends.
pub(super) fn register() {
    on_turn(REFRESH, |task| sync(task, SHORT));
    on_turn(PROCESSING, |task| sync(task, LONG));
    on_turn(SYNC_NOW, go_on);
    // SAFETY: the system's own names, set when UIKit loads.
    unsafe {
        whenever(UIApplicationWillEnterForegroundNotification, |_| opened());
        whenever(UIApplicationDidBecomeActiveNotification, |_| opened());
        whenever(UIApplicationDidEnterBackgroundNotification, left);
        // The last moment in which iOS takes a wish to go on.
        whenever(UIApplicationWillResignActiveNotification, |_| {
            if *ASKED_FOR.borrow() > 0 {
                ask_to_go_on();
            }
        });
    }
}

fn opened() {
    let Ok(phone) = phone() else { return };
    let mut on_screen = ON_SCREEN.lock().unwrap_or_else(PoisonError::into_inner);
    on_screen.get_or_insert_with(|| phone.turn());
    never_remind();
}

/// Syncs what changed last, in the seconds that iOS still gives.
fn left(main: MainThreadMarker) {
    let turn = ON_SCREEN
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    let (Some(turn), Ok(phone)) = (turn, phone()) else {
        return;
    };
    info!("the user left syncroh");
    remind(phone);
    let over = Arc::new(Notify::new());
    let block = {
        let over = over.clone();
        RcBlock::new(move || over.notify_one())
    };
    let task = UIApplication::sharedApplication(main)
        .beginBackgroundTaskWithName_expirationHandler(Some(ns_string!("sync")), Some(&block));
    phone.spawn(async move {
        sync_in(phone, turn, SHORT, &over).await;
        on_main(move |main| UIApplication::sharedApplication(main).endBackgroundTask(task));
    });
}

async fn sync_in(phone: &Arc<Phone>, turn: Turn, limit: Duration, over: &Notify) -> bool {
    let over = async {
        tokio::select! {
            () = sleep(limit) => info!("the time for this turn is over"),
            () = over.notified() => info!("iOS wants the phone back"),
        }
    };
    let synced = phone.sync_and_end(turn, over).await;
    info!(synced, "the turn has ended");
    if synced {
        remind(phone);
    }
    synced
}

/// Counts the day without a sync from now on.
fn remind(phone: &Phone) {
    let choices = *phone.choices().borrow();
    if choices.joined && choices.background() {
        remind_in_a_day();
    }
}

/// Asks iOS for turns while the app is closed, or for none.
pub(super) fn ask(on: bool) {
    if !on {
        // SAFETY: a documented function of the app's scheduler.
        unsafe {
            let scheduler = BGTaskScheduler::sharedScheduler();
            for name in [REFRESH, PROCESSING] {
                scheduler.cancelTaskRequestWithIdentifier(&NSString::from_str(name));
            }
        }
        never_remind();
        return;
    }
    // SAFETY: requests under the names that `nsh.json` permits.
    unsafe {
        let refresh = BGAppRefreshTaskRequest::initWithIdentifier(
            BGAppRefreshTaskRequest::alloc(),
            &NSString::from_str(REFRESH),
        );
        submit(&refresh, Some(NEXT_REFRESH_S));
        let processing = BGProcessingTaskRequest::initWithIdentifier(
            BGProcessingTaskRequest::alloc(),
            &NSString::from_str(PROCESSING),
        );
        processing.setRequiresNetworkConnectivity(true);
        submit(&processing, None);
    }
}

/// A request replaces the one of the same name.
fn submit(request: &BGTaskRequest, after_s: Option<f64>) {
    // SAFETY: a request made above, and the app's scheduler, which any thread may use.
    let sent = unsafe {
        let earliest = after_s.map(NSDate::dateWithTimeIntervalSinceNow);
        request.setEarliestBeginDate(earliest.as_deref());
        BGTaskScheduler::sharedScheduler().submitTaskRequest_error(request)
    };
    if let Err(error) = sent {
        // The simulator has no such turns, and the user may have switched them off.
        info!(%error, "iOS gives syncroh no time while it is closed");
    }
}

/// A turn that iOS gives while the app is closed.
struct Task {
    task: Retained<BGTask>,
    /// iOS wants the phone back.
    over: Arc<Notify>,
}

// SAFETY: iOS starts a task on a queue of its own and lets any thread complete it.
unsafe impl Send for Task {}
// SAFETY: as above.
unsafe impl Sync for Task {}

impl Task {
    fn done(&self, well: bool) {
        // SAFETY: a documented function, called once for each task.
        unsafe { self.task.setTaskCompletedWithSuccess(well) };
    }

    /// Shows in the system's sign for this task that something went on.
    fn show(&self, steps: i64, title: &str, detail: &str) {
        let Some(task) = self.task.downcast_ref::<BGContinuedProcessingTask>() else {
            return;
        };
        let progress = task.progress();
        // How much is left is not known, so the bar fills ever more slowly.
        progress.setTotalUnitCount(steps + 1);
        progress.setCompletedUnitCount(steps);
        // SAFETY: a documented function of the task that runs.
        unsafe {
            task.updateTitle_subtitle(&NSString::from_str(title), &NSString::from_str(detail));
        }
    }
}

fn on_turn(name: &str, run: fn(Task)) {
    let block = RcBlock::new(move |task: NonNull<BGTask>| {
        let over = Arc::new(Notify::new());
        let expired = {
            let over = over.clone();
            RcBlock::new(move || over.notify_one())
        };
        // SAFETY: iOS gives a task that lives at least as long as this call.
        let task = unsafe { task.as_ref() }.retain();
        // SAFETY: the block only wakes a waiting task, from any thread.
        unsafe { task.setExpirationHandler(Some(&expired)) };
        run(Task { task, over });
    });
    // SAFETY: called before the launch ends, once for each name. The block may run on any thread.
    let known = unsafe {
        BGTaskScheduler::sharedScheduler().registerForTaskWithIdentifier_usingQueue_launchHandler(
            &NSString::from_str(name),
            None,
            &block,
        )
    };
    if !known {
        error!("nsh.json does not permit the background task {name}");
    }
}

fn sync(task: Task, limit: Duration) {
    let phone = match phone() {
        Ok(phone) => phone,
        Err(error) => {
            error!(%error, "the app cannot start");
            task.done(false);
            return;
        }
    };
    if !phone.choices().borrow().background() {
        task.done(true);
        return;
    }
    let turn = phone.turn();
    phone.spawn(async move {
        // Each turn is asked for again.
        ask(true);
        let synced = sync_in(phone, turn, limit, &task.over).await;
        task.done(synced);
    });
}

/// Runs `work`, which the user asked for, to its end, also when they leave the app meanwhile. iOS
/// 26 and later do that, and show it while it lasts.
pub(crate) async fn to_the_end<T>(work: impl Future<Output = T>) -> T {
    let mut work = std::pin::pin!(work);
    let _going_on = GoingOn::new();
    tokio::select! {
        done = &mut work => return done,
        () = sleep(WORTH_A_SIGN) => ask_to_go_on(),
    }
    work.await
}

struct GoingOn;

impl GoingOn {
    fn new() -> GoingOn {
        ASKED_FOR.send_modify(|asked| *asked += 1);
        GoingOn
    }
}

impl Drop for GoingOn {
    fn drop(&mut self) {
        ASKED_FOR.send_modify(|asked| *asked -= 1);
        if *ASKED_FOR.borrow() == 0 {
            ASKED.store(false, Ordering::Relaxed);
        }
    }
}

/// Once for all that goes on now.
fn ask_to_go_on() {
    if !available!(ios = 26.0) || ASKED.swap(true, Ordering::Relaxed) {
        return;
    }
    // SAFETY: the class is there from iOS 26 on.
    let sent = unsafe {
        let request = BGContinuedProcessingTaskRequest::initWithIdentifier_title_subtitle(
            BGContinuedProcessingTaskRequest::alloc(),
            &NSString::from_str(SYNC_NOW),
            ns_string!("Syncing"),
            ns_string!("syncroh"),
        );
        BGTaskScheduler::sharedScheduler().submitTaskRequest_error(&request)
    };
    if let Err(error) = sent {
        info!(%error, "the sync ends when the user leaves the app");
    }
}

/// Keeps the engine running until what the user asked for is done.
fn go_on(task: Task) {
    let Ok(phone) = phone() else {
        task.done(false);
        return;
    };
    // It came late: that is done already, or iOS has ended the app meanwhile.
    if *ASKED_FOR.borrow() == 0 {
        task.done(true);
        return;
    }
    let turn = phone.turn();
    phone.spawn(async move {
        let mut asked_for = ASKED_FOR.subscribe();
        let done = tokio::select! {
            _ = asked_for.wait_for(|asked| *asked == 0) => true,
            () = task.over.notified() => false,
            () = show(phone, &task) => false,
        };
        if done {
            remind(phone);
        }
        phone.end(turn).await;
        task.done(done);
    });
}

async fn show(phone: &Phone, task: &Task) {
    let mut overview = phone.overview();
    let mut steps = 0;
    loop {
        steps += 1;
        let status = phone.status();
        task.show(
            steps,
            &status.title,
            status.detail.as_deref().unwrap_or_default(),
        );
        if overview.changed().await.is_err() {
            return;
        }
    }
}

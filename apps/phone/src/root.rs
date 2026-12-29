// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Chooses the screen: what must be settled first, or the one the user opened.

use std::sync::Arc;

use nsh_base::{nav_stack, theme};
use nsh_core::element::{Lifecycle, NavPage, View};
use nsh_core::prelude::*;
use syncroh_mobile::Overview;
use syncroh_mobile::phone::{EngineState, JoinState, Needed, Phone, Status};
use tokio::sync::watch;

use crate::parts::{body, page, problem};
use crate::platform::phone;
use crate::screens::{add_folder, folder, home, join, manage, settings, setup};

/// The screens above the first one.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Route {
    Settings,
    Manage,
    Folder(String),
    AddFolder(String),
}

/// The screen a pressed notification asks for, until a window shows it.
static ASKED: std::sync::LazyLock<watch::Sender<Option<Route>>> =
    std::sync::LazyLock::new(|| watch::Sender::new(None));

#[cfg(target_os = "android")]
pub(crate) fn hear_notifications() {
    struct Pressed;
    impl nsh::notifications::ForeignNotificationHandler for Pressed {
        fn pressed(&self, pressed: &nsh::notifications::ForeignNotification) {
            if pressed.extras["screen"] == "manage" {
                ASKED.send_replace(Some(Route::Manage));
            }
        }
    }
    nsh::notifications::set_foreign_handler(Pressed);
}

/// A signal that follows what the app's logic tells.
pub(crate) fn follow<S: 'static, T: Clone + PartialEq + 'static>(
    mut news: watch::Receiver<S>,
    read: impl Fn(&S) -> T + 'static,
) -> Signal<T> {
    let first = read(&news.borrow_and_update());
    let current = signal(first);
    spawn(async move {
        while news.changed().await.is_ok() {
            let next = read(&news.borrow_and_update());
            current.set(next);
        }
    });
    current
}

/// Keeps the engine running while `wanted`, and only while the app is on the screen.
pub(crate) fn keep_engine(phone: &'static Arc<Phone>, wanted: impl Fn() -> bool + 'static) {
    let needed = stored(None::<Needed>);
    let on = computed(move || wanted() && lifecycle() != Lifecycle::Background);
    effect(move || {
        needed.replace(on.get().then(|| phone.needed()));
    });
}

#[component]
pub fn App() -> impl IntoElement {
    let content: AnyElement = match phone() {
        Ok(phone) => shell(phone).into_element(),
        Err(why) => nav_stack()
            .flex_1()
            .child(page(
                "syncroh",
                problem(format!("syncroh cannot start: {why}")),
                view(),
            ))
            .into_element(),
    };
    view()
        .flex_1()
        .bg(move || theme().background)
        .child(content)
}

fn shell(phone: &'static Arc<Phone>) -> View {
    let choices = follow(phone.choices(), |choices| *choices);
    let allowed = follow(phone.allowed(), |allowed| *allowed);
    let joining = follow(phone.joining(), Clone::clone);
    let overview = follow(phone.overview(), Clone::clone);
    let state = follow_state(phone);
    let routes = signal(Vec::<Route>::new());
    let message = messages(phone);

    // The user may come back from the system's settings.
    effect(move || {
        if lifecycle() == Lifecycle::Active {
            phone.check();
        }
    });
    let set_up = computed(move || choices.get().set_up && allowed.get().files);
    let joined = computed(move || {
        choices.get().joined && !matches!(joining.get(), JoinState::Confirm { .. })
    });
    keep_engine(phone, move || set_up.get() && !joined.get());

    let asked = follow(ASKED.subscribe(), Clone::clone);
    effect(move || {
        if let Some(route) = asked.get()
            && joined.get()
        {
            routes.update(|routes| {
                if routes.last() != Some(&route) {
                    routes.push(route);
                }
            });
            ASKED.send_replace(None);
        }
    });

    let open = move |route| routes.update(|routes: &mut Vec<Route>| routes.push(route));
    let first = move || -> AnyElement {
        if !set_up.get() {
            return setup::screen(phone, allowed).into_element();
        }
        if !joined.get() {
            return join::screen(phone, joining, move || {
                state.with(|state| state.failed.clone())
            })
            .into_element();
        }
        home::screen(phone, state, overview, open).into_element()
    };
    let shown = move || {
        if set_up.get() && joined.get() {
            routes.get()
        } else {
            Vec::new()
        }
    };
    let above = move |route: ReadSignal<Route>, at: ReadSignal<usize>| -> NavPage {
        let page = match route.get_untracked() {
            Route::Settings => settings::screen(phone, choices, allowed, open),
            Route::Manage => manage::screen(phone, move || {
                routes.update(|routes| routes.truncate(at.get_untracked()));
            }),
            Route::Folder(id) => folder::screen(phone, id, overview, routes, open),
            Route::AddFolder(id) => add_folder::screen(phone, id, routes),
        };
        // The system pops the page itself; what is above it goes with it.
        page.on_dismiss(move || routes.update(|routes| routes.truncate(at.get_untracked())))
    };
    view()
        .flex_1()
        .child(
            nav_stack()
                .flex_1()
                .child(each(
                    // One page at the bottom, made again when another one is due.
                    move || vec![(set_up.get(), joined.get())],
                    |which| *which,
                    move |_, _| untracked(first),
                ))
                .child(each(shown, Clone::clone, above)),
        )
        .child(when(
            move || message.with(Option::is_some),
            move || toast(message),
        ))
}

/// What the home screen shows of the engine.
#[derive(Clone, PartialEq)]
pub(crate) struct Shown {
    pub(crate) status: Status,
    pub(crate) running: bool,
    pub(crate) failed: Option<String>,
}

impl Shown {
    pub(crate) fn of(state: &EngineState, overview: Option<&Overview>) -> Shown {
        Shown {
            status: Status::of(state, overview),
            running: matches!(state, EngineState::Running(_)),
            failed: match state {
                EngineState::Failed(why) => Some(why.clone()),
                _ => None,
            },
        }
    }
}

fn follow_state(phone: &'static Arc<Phone>) -> Signal<Shown> {
    let (mut engine, mut overview) = (phone.engine(), phone.overview());
    let mut read = move || {
        let engine = engine.borrow_and_update().clone();
        Shown::of(&engine, overview.borrow_and_update().as_ref())
    };
    let shown = signal(read());
    let (mut engine, mut overview) = (phone.engine(), phone.overview());
    spawn(async move {
        loop {
            let changed = tokio::select! {
                changed = engine.changed() => changed,
                changed = overview.changed() => changed,
            };
            if changed.is_err() {
                return;
            }
            shown.set(read());
        }
    });
    shown
}

/// How long a message stays.
const READING: std::time::Duration = std::time::Duration::from_secs(5);

/// The last thing that failed, for a few seconds.
fn messages(phone: &'static Arc<Phone>) -> Signal<Option<SharedString>> {
    let shown = signal(None::<SharedString>);
    let mut news = phone.messages();
    spawn(async move {
        loop {
            match news.recv().await {
                Ok(message) => shown.set(Some(message.into())),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            }
        }
    });
    effect(move || {
        if let Some(message) = shown.get() {
            announce_for_accessibility(message.to_string());
            spawn(async move {
                timer(READING).await;
                shown.set(None);
            });
        }
    });
    shown
}

fn toast(message: Signal<Option<SharedString>>) -> impl IntoElement {
    overlay()
        .left(px(16.0))
        .right(px(16.0))
        .bottom(px(16.0))
        .pb_safe_area_plus(px(0.0))
        .child(
            view()
                .rounded(px(12.0))
                .bg(move || theme().foreground)
                .p_4()
                .child(
                    body(move || message.get().unwrap_or_default())
                        .text_color(move || theme().background),
                ),
        )
}

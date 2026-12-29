// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The tray icon of syncroh: a client of the daemon with a native menu. Syncing never depends
//! on it, so it can be quit or crash without harm.
//!
//! - [`daemon`] follows the daemon and reports its state;
//! - [`model`] turns that into an icon and a menu, and [`render`] draws them;
//! - [`actions`] does what the menu's lines say, mostly by running the `syncroh` command.

// Without a console window on Windows.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod actions;
mod autostart;
mod daemon;
mod icons;
mod model;
mod notify;
mod render;

use std::fs::{File, TryLockError};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::Parser;
use syncroh_node::news::{News, Note};
use syncroh_node::paths::{Given, Paths};
use syncroh_node::text::capitalized;
use tray_icon::menu::{MenuEvent, MenuId};
use tray_icon::{MouseButton, MouseButtonState, TrayIconEvent};

use actions::{Actions, Cli};
use autostart::Autostart;
use model::{Action, Link};
use render::Renderer;

/// The app's name for the desktop: its `.desktop` file, its icon, its notifications.
const APP_ID: &str = "io.github.saanuregh.syncroh";

/// The icon waits this long for the daemon's first answer, so it does not start as "off" only
/// to change at once.
const FIRST_ANSWER: Duration = Duration::from_millis(300);
/// Two clicks within this time are a double click, which opens the web UI once.
const DOUBLE_CLICK: Duration = Duration::from_millis(600);
/// The event that asks the tray of this login session to quit.
#[cfg(windows)]
const QUIT_EVENT: &str = "io.github.saanuregh.syncroh.tray.quit";

/// Show syncroh's state in the system tray, with a menu to pause it and open its folders
#[derive(Debug, Parser)]
#[command(name = "syncroh-tray", version)]
struct Args {
    /// Open the web UI and exit, without a tray icon
    #[arg(long)]
    open: bool,
    /// Ask the running tray icon to quit and exit, as the installer does before an update
    #[cfg(windows)]
    #[arg(long, conflicts_with = "open")]
    quit: bool,
    /// The daemon's syncroh.toml, when it is not the default one
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
    /// The daemon's state directory, when it is not the default one
    #[arg(long, value_name = "DIR")]
    state_dir: Option<PathBuf>,
    /// The daemon's API socket, when it is not the default one
    #[arg(long, value_name = "PATH")]
    socket: Option<PathBuf>,
}

enum Message {
    Link(Link),
    Menu(MenuId),
    LeftClick,
    #[cfg(windows)]
    Quit,
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> Result<()> {
    #[cfg(windows)]
    if args.quit {
        syncroh_windows::event::signal(QUIT_EVENT).context("asking the tray icon to quit")?;
        return Ok(());
    }
    // Asked for once and early: on Linux the answer is wrong after an update replaced the file.
    let program = std::env::current_exe().context("finding this program")?;
    let absolute = |path: Option<PathBuf>| path.map(std::path::absolute).transpose();
    let given = Given {
        config: absolute(args.config)?,
        state_dir: absolute(args.state_dir)?,
        socket: absolute(args.socket)?,
        system: false,
    };
    let cli = Cli::new(&program, given.clone());
    if args.open {
        return open(&cli);
    }
    let Some(_only) = lock(&given)? else {
        eprintln!("the syncroh tray icon is already running");
        return Ok(());
    };
    let socket = Paths::resolve(&given)?.socket;
    let autostart = Autostart::new(&program, &given);
    event_loop(move |send| {
        let refresh = daemon::follow(socket.clone(), {
            let send = Arc::clone(&send);
            move |link| send(Message::Link(link))
        });
        #[cfg(windows)]
        quit_when_asked(Arc::clone(&send));
        send_events(send);
        App {
            renderer: None,
            link: Link::Connecting,
            autostart,
            news: News::default(),
            actions: Actions::new(cli, socket, refresh),
            clicked: None,
        }
    })
}

/// The launcher in the applications menu, for desktops that show no tray icons. Nobody sees its
/// output there, so a failure is a notification as well.
fn open(cli: &Cli) -> Result<()> {
    cli.open_ui().inspect_err(|error| {
        let note = Note {
            title: "Could not open syncroh".to_owned(),
            body: capitalized(&format!("{error:#}")),
        };
        if let Err(error) = notify::show_and_wait(&note) {
            eprintln!("showing a notification: {error}");
        }
    })
}

/// Holds a lock for as long as this program runs, one for each user; `None` when another tray
/// has it. The file lies beside the user's default socket, whatever paths were given.
fn lock(given: &Given) -> Result<Option<File>> {
    let socket = match Paths::resolve(&Given::default()) {
        Ok(paths) => paths.socket,
        Err(_) => Paths::resolve(given)?.socket,
    };
    let path = socket.with_file_name("tray.lock");
    if let Some(dir) = path.parent() {
        syncroh_node::paths::create_dir_owner_only(dir)
            .with_context(|| format!("creating {}", dir.display()))?;
    }
    let file = File::options()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => {
            Err(error).with_context(|| format!("locking {}", path.display()))
        }
    }
}

/// The options that give a `syncroh` program the paths this one got.
fn given_flags(given: &Given) -> impl Iterator<Item = (&'static str, &Path)> {
    [
        ("--config", &given.config),
        ("--state-dir", &given.state_dir),
        ("--socket", &given.socket),
    ]
    .into_iter()
    .filter_map(|(flag, path)| Some((flag, path.as_deref()?)))
}

type Sender = Arc<dyn Fn(Message) + Send + Sync>;

/// Without this the installer could only end the process, and a dead icon would stay behind.
#[cfg(windows)]
fn quit_when_asked(send: Sender) {
    std::thread::spawn(move || {
        let asked =
            syncroh_windows::event::Event::create(QUIT_EVENT).and_then(|event| event.wait());
        match asked {
            Ok(()) => send(Message::Quit),
            Err(error) => eprintln!("waiting to be asked to quit: {error}"),
        }
    });
}

fn send_events(send: Sender) {
    let menu = Arc::clone(&send);
    MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
        menu(Message::Menu(event.id));
    })));
    TrayIconEvent::set_event_handler(Some(move |event| {
        // On macOS the click has opened the menu.
        if cfg!(not(target_os = "macos"))
            && let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
        {
            send(Message::LeftClick);
        }
    }));
}

struct App {
    renderer: Option<Renderer>,
    link: Link,
    autostart: Option<Autostart>,
    news: News,
    actions: Actions,
    clicked: Option<Instant>,
}

impl App {
    /// Returns false once the user quit.
    fn handle(&mut self, message: Message) -> Result<bool> {
        match message {
            Message::Link(link) => {
                if let Link::Up(overview) = &link
                    && let Some(note) = self.news.next(&overview.needs, Instant::now())
                {
                    notify::show(note);
                }
                self.link = link;
            }
            Message::LeftClick => {
                let double = self.clicked.is_some_and(|at| at.elapsed() < DOUBLE_CLICK);
                self.clicked = Some(Instant::now());
                if !double {
                    self.actions.run(Action::OpenUi);
                }
            }
            Message::Menu(id) => {
                let action = self.renderer.as_ref().and_then(|menu| menu.action(&id));
                match action {
                    Some(Action::Quit) => return Ok(false),
                    Some(Action::SetAutostart(on)) => self.set_autostart(on),
                    Some(action) => self.actions.run(action),
                    None => {}
                }
            }
            #[cfg(windows)]
            Message::Quit => return Ok(false),
        }
        self.show()?;
        Ok(true)
    }

    fn set_autostart(&mut self, on: bool) {
        if let Some(autostart) = &self.autostart
            && let Err(error) = autostart.set(on)
        {
            notify::failure("Could not change the start at login", &format!("{error:#}"));
        }
        if let Some(renderer) = &mut self.renderer {
            renderer.forget();
        }
    }

    /// Draws the state, and puts the icon into the panel the first time.
    fn show(&mut self) -> Result<()> {
        let autostart = self.autostart.as_ref().and_then(Autostart::state);
        let model = model::model(&self.link, autostart);
        match &mut self.renderer {
            Some(renderer) => renderer.show(&model),
            None => {
                self.renderer = Some(Renderer::new(&model)?);
                Ok(())
            }
        }
    }
}

/// Runs until the user quits. On Linux the icon has a thread of its own, and this one only
/// waits for messages.
#[cfg(target_os = "linux")]
fn event_loop(start: impl FnOnce(Sender) -> App) -> Result<()> {
    let (sender, messages) = std::sync::mpsc::channel();
    let mut app = start(Arc::new(move |message| {
        // The receiver lives until the program ends.
        let _ = sender.send(message);
    }));
    if let Ok(first) = messages.recv_timeout(FIRST_ANSWER) {
        app.handle(first)?;
    }
    app.show()?;
    for message in messages {
        if !app.handle(message)? {
            break;
        }
    }
    Ok(())
}

/// Runs until the user quits. macOS and Windows deliver the icon's events to the event loop of
/// the main thread, and the icon may exist only once that runs.
#[cfg(any(target_os = "macos", windows))]
fn event_loop(start: impl FnOnce(Sender) -> App) -> Result<()> {
    use winit::application::ApplicationHandler;
    use winit::event::{StartCause, WindowEvent};
    use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
    use winit::window::WindowId;

    struct Loop {
        app: App,
        result: Result<()>,
    }

    impl Loop {
        fn after(&mut self, event_loop: &ActiveEventLoop, step: Result<bool>) {
            match step {
                Ok(true) => {}
                Ok(false) => event_loop.exit(),
                Err(error) => {
                    self.result = Err(error);
                    event_loop.exit();
                }
            }
        }
    }

    impl ApplicationHandler<Message> for Loop {
        fn new_events(&mut self, event_loop: &ActiveEventLoop, cause: StartCause) {
            match cause {
                StartCause::Init => {
                    let until = Instant::now() + FIRST_ANSWER;
                    event_loop.set_control_flow(ControlFlow::WaitUntil(until));
                }
                StartCause::ResumeTimeReached { .. } => {
                    event_loop.set_control_flow(ControlFlow::Wait);
                    let shown = self.app.show().map(|()| true);
                    self.after(event_loop, shown);
                }
                _ => {}
            }
        }

        fn user_event(&mut self, event_loop: &ActiveEventLoop, message: Message) {
            let step = self.app.handle(message);
            self.after(event_loop, step);
        }

        fn resumed(&mut self, _: &ActiveEventLoop) {}

        fn window_event(&mut self, _: &ActiveEventLoop, _: WindowId, _: WindowEvent) {}
    }

    let mut builder = EventLoop::<Message>::with_user_event();
    #[cfg(target_os = "macos")]
    {
        use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
        // No icon in the Dock and no menu bar of its own.
        builder
            .with_activation_policy(ActivationPolicy::Accessory)
            .with_default_menu(false);
    }
    let event_loop = builder.build().context("starting the event loop")?;
    let proxy = event_loop.create_proxy();
    let mut state = Loop {
        app: start(Arc::new(move |message| {
            // Fails only once the event loop has ended.
            let _ = proxy.send_event(message);
        })),
        result: Ok(()),
    };
    event_loop.run_app(&mut state).context("the event loop")?;
    state.result
}

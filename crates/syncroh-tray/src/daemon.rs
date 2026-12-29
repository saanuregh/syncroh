// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The thread that follows the daemon: it subscribes to its events, asks for the overview after
//! each one, and connects again whenever the daemon went away.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::Duration;

use syncroh_node::api::{self, ApiError, ClientError, Command, Overview, Reply};

use crate::model::Link;

/// Events come in bursts while files sync; one question answers all of a burst.
const COALESCE: Duration = Duration::from_millis(200);
/// Asked this often without any event too, so that nothing shown can stay out of date.
const REFRESH: Duration = Duration::from_secs(60);
/// A daemon that takes longer hangs, and what is shown would go out of date without a word.
const ANSWER_LIMIT: Duration = Duration::from_secs(15);
const FIRST_RETRY: Duration = Duration::from_millis(500);
const LAST_RETRY: Duration = Duration::from_secs(10);

enum Wake {
    /// Something may have changed, or someone wants to know now.
    Ask,
    /// The subscription with this number ended.
    Ended(u64),
}

/// Makes the thread ask at once instead of at its next turn.
#[derive(Clone)]
pub struct Refresh(Sender<Wake>);

impl Refresh {
    pub fn now(&self) {
        // The thread ends only with the process.
        let _ = self.0.send(Wake::Ask);
    }
}

/// Follows the daemon at `socket` and hands every state to `publish`.
pub fn follow(socket: PathBuf, publish: impl Fn(Link) + Send + 'static) -> Refresh {
    let (sender, wakes) = mpsc::channel();
    let refresh = Refresh(sender.clone());
    thread::spawn(move || {
        let mut follower = Follower {
            socket,
            publish,
            sender,
            wakes,
            current: Arc::default(),
        };
        let mut retry = FIRST_RETRY;
        loop {
            let answered = match follower.subscription() {
                Ok(()) => true,
                Err((answered, error)) => {
                    (follower.publish)(link_of(&error));
                    answered
                }
            };
            if answered {
                retry = FIRST_RETRY;
            }
            // A wake here means "try now", such as after the user started the daemon.
            let _ = follower.wakes.recv_timeout(retry);
            retry = (retry * 2).min(LAST_RETRY);
        }
    });
    refresh
}

struct Follower<P> {
    socket: PathBuf,
    publish: P,
    sender: Sender<Wake>,
    wakes: Receiver<Wake>,
    /// The number of the latest subscription.
    current: Arc<AtomicU64>,
}

impl<P: Fn(Link)> Follower<P> {
    /// Follows the daemon until it goes away, or until it cannot be asked: then the error comes
    /// with whether it had answered before.
    fn subscription(&mut self) -> Result<(), (bool, ClientError)> {
        let number = self.current.fetch_add(1, Ordering::Relaxed) + 1;
        // Before the first question, so that no change falls between the two.
        let mut events = self.ask(api::subscribe).map_err(|error| (false, error))?;
        let sender = self.sender.clone();
        let current = Arc::clone(&self.current);
        thread::spawn(move || {
            while let Ok(Some(_)) = events.next_event() {
                // The next event ends the thread, and its connection, of a subscription that
                // was given up.
                if current.load(Ordering::Relaxed) != number || sender.send(Wake::Ask).is_err() {
                    return;
                }
            }
            let _ = sender.send(Wake::Ended(number));
        });
        let mut answered = false;
        loop {
            let overview = self.overview().map_err(|error| (answered, error))?;
            answered = true;
            (self.publish)(Link::Up(overview));
            match self.wakes.recv_timeout(REFRESH) {
                Ok(wake) => {
                    if self.settle(wake, number) {
                        return Ok(());
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => unreachable!("this thread holds a sender"),
            }
        }
    }

    /// Lets a burst of events pass; true when subscription `number` ended meanwhile.
    fn settle(&self, first: Wake, number: u64) -> bool {
        let ended = |wake: &Wake| matches!(wake, Wake::Ended(ended) if *ended == number);
        if ended(&first) {
            return true;
        }
        thread::sleep(COALESCE);
        self.wakes.try_iter().any(|wake| ended(&wake))
    }

    /// Runs `question`, and says so when the daemon takes too long. It then waits on, since a
    /// second question would only hang as well.
    fn ask<T: Send + 'static>(
        &self,
        question: impl FnOnce(&Path) -> Result<T, ClientError> + Send + 'static,
    ) -> Result<T, ClientError> {
        let socket = self.socket.clone();
        let (sender, answer) = mpsc::channel();
        thread::spawn(move || sender.send(question(&socket)));
        let answer = answer.recv_timeout(ANSWER_LIMIT).or_else(|_| {
            (self.publish)(Link::Failed("the daemon does not answer".to_owned()));
            answer.recv()
        });
        answer.unwrap_or_else(|_| {
            let error = ApiError::new("asking the daemon failed");
            Err(ClientError::Daemon(error))
        })
    }

    fn overview(&self) -> Result<Overview, ClientError> {
        match self.ask(|socket| api::call(socket, Command::Overview))? {
            Reply::Overview(overview) => Ok(overview),
            other => Err(ClientError::Daemon(ApiError::new(format!(
                "expected Overview, got {other:?}"
            )))),
        }
    }
}

fn link_of(error: &ClientError) -> Link {
    match error {
        ClientError::NotRunning { .. } => Link::NotRunning,
        ClientError::Daemon(refusal) => match version_mismatch(&refusal.message) {
            Some(daemon_newer) => Link::WrongVersion { daemon_newer },
            None => Link::Failed(refusal.message.clone()),
        },
        other => Link::Failed(ApiError::from_error(other).message),
    }
}

/// Reads the daemon's refusal of another API version: whether the daemon is the newer side, or
/// `Some(None)` when it could not even read the request, as with a command it does not know.
fn version_mismatch(message: &str) -> Option<Option<bool>> {
    if message.starts_with("bad request: ") {
        return Some(None);
    }
    let rest = message.strip_prefix("this daemon speaks API version ")?;
    let digits = rest.split(|c: char| !c.is_ascii_digit()).next()?;
    Some(
        digits
            .parse::<u32>()
            .ok()
            .map(|theirs| theirs > api::API_VERSION),
    )
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::time::Instant;

    use syncroh_node::api::{
        API_VERSION, Event, Health, Request, Response, State, read_frame, write_frame,
    };

    use super::*;

    const LIMIT: Duration = Duration::from_secs(20);

    /// A daemon that speaks the real framing but says what the test tells it to: its overview's
    /// `others` counts the questions, so a test sees each one.
    struct Daemon {
        listener: UnixListener,
        questions: usize,
    }

    impl Daemon {
        fn start(socket: &Path) -> Daemon {
            let _ = fs::remove_file(socket);
            Daemon {
                listener: UnixListener::bind(socket).unwrap(),
                questions: 0,
            }
        }

        fn answer(&mut self, expected: &str, response: Response) -> UnixStream {
            let (mut stream, _) = self.listener.accept().unwrap();
            let request: Request = read_frame(&mut stream).unwrap();
            assert_eq!(format!("{:?}", request.command), expected);
            write_frame(&mut stream, &response).unwrap();
            stream
        }

        fn subscriber(&mut self) -> UnixStream {
            self.answer("Subscribe", Ok(Reply::Subscribed))
        }

        fn overview(&mut self) {
            self.questions += 1;
            let overview = Overview {
                device: "laptop".to_owned(),
                state: State {
                    health: Health::Synced,
                    label: "all synced".to_owned(),
                    detail: String::new(),
                },
                paused: false,
                others: self.questions,
                others_online: 0,
                folders: Vec::new(),
                offered: Vec::new(),
                needs: Vec::new(),
            };
            self.answer("Overview", Ok(Reply::Overview(overview)));
        }

        /// Whether nobody asks anything for a second, longer than a burst takes.
        fn quiet(&self) -> bool {
            thread::sleep(Duration::from_secs(1));
            self.listener.set_nonblocking(true).unwrap();
            let quiet = self.listener.accept().is_err();
            self.listener.set_nonblocking(false).unwrap();
            quiet
        }
    }

    fn send(stream: &mut UnixStream, event: Event) {
        let event: Response = Ok(Reply::Event(event));
        write_frame(stream, &event).unwrap();
    }

    fn questions(links: &Receiver<Link>) -> usize {
        match links.recv_timeout(LIMIT).unwrap() {
            Link::Up(overview) => overview.others,
            other => panic!("{other:?}"),
        }
    }

    /// Waits past repeats for a link other than `than`.
    fn next_other(links: &Receiver<Link>, than: &Link) -> Link {
        loop {
            let link = links.recv_timeout(LIMIT).unwrap();
            if link != *than {
                return link;
            }
        }
    }

    #[test]
    fn follows_the_daemon_through_bursts_restarts_and_updates() {
        let dir = std::env::temp_dir().join(format!("syncroh-tray-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("api.sock");
        let (sender, links) = mpsc::channel();
        let refresh = follow(socket.clone(), move |link| sender.send(link).unwrap());
        assert_eq!(links.recv_timeout(LIMIT).unwrap(), Link::NotRunning);

        // It finds the daemon by itself.
        let mut daemon = Daemon::start(&socket);
        let mut events = daemon.subscriber();
        daemon.overview();
        assert!(matches!(
            next_other(&links, &Link::NotRunning),
            Link::Up(overview) if overview.others == 1
        ));

        // A burst leads to one question, and so does having missed events.
        for _ in 0..50 {
            send(&mut events, Event::Folder("photos".to_owned()));
        }
        daemon.overview();
        assert_eq!(questions(&links), 2);
        assert!(daemon.quiet());
        send(&mut events, Event::Lagged);
        daemon.overview();
        assert_eq!(questions(&links), 3);
        refresh.now();
        daemon.overview();
        assert_eq!(questions(&links), 4);

        // The daemon stops, and `now` cuts the wait for it to come back short.
        drop((events, daemon));
        assert_eq!(links.recv_timeout(LIMIT).unwrap(), Link::NotRunning);
        thread::sleep(Duration::from_secs(2));
        let mut daemon = Daemon::start(&socket);
        let started = Instant::now();
        refresh.now();
        let events = daemon.subscriber();
        daemon.overview();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(matches!(
            next_other(&links, &Link::NotRunning),
            Link::Up(overview) if overview.others == 1
        ));

        // It comes back as another version, then refuses for another reason.
        drop(events);
        let refusal = |message: String| Err(ApiError::new(message));
        daemon.answer(
            "Subscribe",
            refusal(format!(
                "this daemon speaks API version {}, not {API_VERSION}; use a matching syncroh",
                API_VERSION + 1
            )),
        );
        let newer = Link::WrongVersion {
            daemon_newer: Some(true),
        };
        assert_eq!(links.recv_timeout(LIMIT).unwrap(), newer);
        daemon.answer("Subscribe", refusal("the store is gone".to_owned()));
        assert_eq!(
            next_other(&links, &newer),
            Link::Failed("the store is gone".to_owned())
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_version_refusal_says_which_side_is_newer() {
        let refusal = |version: u32| {
            version_mismatch(&format!(
                "this daemon speaks API version {version}, not {API_VERSION}; use a matching syncroh"
            ))
        };
        assert_eq!(refusal(API_VERSION - 1), Some(Some(false)));
        assert_eq!(refusal(API_VERSION + 1), Some(Some(true)));
        assert_eq!(version_mismatch("bad request: enum"), Some(None));
        assert_eq!(version_mismatch("the store is gone"), None);
    }
}

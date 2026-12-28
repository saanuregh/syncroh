// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Named pipes only their owner can open.
//!
//! Pipe names are shared by all users of a computer, and anyone may create a name that is free.
//! So the server insists on being the first with its name and lets in this user alone, and the
//! client checks that this user owns the pipe before it sends anything.

use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io;
use std::mem;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::{Duration, Instant};

pub use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::net::windows::named_pipe::ServerOptions;
use tokio::sync::Mutex;
use windows_sys::Win32::Foundation::{ERROR_PIPE_BUSY, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};

use crate::security::{Descriptor, Sid, check, pipe_owner};

/// How long a client waits for a free instance. The server keeps one ready, so all are taken only
/// for the moment between two clients.
const BUSY_LIMIT: Duration = Duration::from_secs(5);
const BUSY_PAUSE: Duration = Duration::from_millis(10);
/// The pause after no new instance could be made, so an accept loop does not spin.
const FAILURE_PAUSE: Duration = Duration::from_millis(100);

/// A pipe that takes one client after another.
#[derive(Debug)]
pub struct PipeListener {
    name: OsString,
    /// The instance the next client gets.
    ready: Mutex<NamedPipeServer>,
}

impl PipeListener {
    /// Creates the pipe `name` (`\\.\pipe\...`). Fails with `PermissionDenied` when a pipe of
    /// that name exists, whoever made it. Needs a tokio runtime.
    pub fn bind(name: &OsStr) -> io::Result<PipeListener> {
        Ok(PipeListener {
            name: name.to_owned(),
            ready: Mutex::new(instance(name, true)?),
        })
    }

    /// Waits for the next client. Cancel safe.
    pub async fn accept(&self) -> io::Result<NamedPipeServer> {
        let mut ready = self.ready.lock().await;
        let connected = ready.connect().await;
        // Made before the other is handed out: without any instance the name would be gone for
        // the next client, and free for another user to take.
        let next = match instance(&self.name, false) {
            Ok(next) => next,
            Err(error) => {
                // The client keeps its instance, which the next call finds connected.
                tokio::time::sleep(FAILURE_PAUSE).await;
                return Err(error);
            }
        };
        let taken = mem::replace(&mut *ready, next);
        connected.map(|()| taken)
    }
}

/// One instance of the pipe. The access list lets in this user alone, so Windows itself refuses
/// everyone else, administrators and SYSTEM included, and nobody else can add an instance.
/// Without it everyone could read. The owner is set because clients check it.
fn instance(name: &OsStr, first: bool) -> io::Result<NamedPipeServer> {
    let user = Sid::current_user()?;
    let descriptor = Descriptor::parse(&format!("O:{user}D:P(A;;GA;;;{user})"))?;
    let mut attributes = descriptor.attributes();
    // SAFETY: the attributes and the descriptor they point to are valid and outlive the call.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(name, (&raw mut attributes).cast())
    }
}

#[derive(Debug)]
pub enum ConnectError {
    /// Another user made the pipe. Nothing was sent.
    WrongOwner {
        owner: Sid,
        user: Sid,
    },
    Io(io::Error),
}

impl From<io::Error> for ConnectError {
    fn from(error: io::Error) -> ConnectError {
        ConnectError::Io(error)
    }
}

/// Opens the pipe `name` for reading and writing after checking that this user owns it. Blocks
/// for up to 5 s while the pipe has no free instance.
pub fn connect(name: &OsStr) -> Result<File, ConnectError> {
    let deadline = Instant::now() + BUSY_LIMIT;
    let pipe = loop {
        let opened = OpenOptions::new()
            .read(true)
            .write(true)
            // The server may learn who we are but not act as us, which the default would let the
            // maker of a planted pipe do before the owner is checked.
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(name);
        match opened {
            Err(error)
                if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(BUSY_PAUSE);
            }
            opened => break opened?,
        }
    };
    let (owner, user) = (pipe_owner(&pipe)?, Sid::current_user()?);
    if owner != user {
        return Err(ConnectError::WrongOwner { owner, user });
    }
    Ok(pipe)
}

/// The process at the server's end of a pipe.
#[derive(Debug)]
pub struct ServerProcess {
    id: u32,
    handle: OwnedHandle,
}

impl ServerProcess {
    pub fn of(pipe: &impl AsHandle) -> io::Result<ServerProcess> {
        let mut id = 0;
        // SAFETY: the handle is open while `pipe` is borrowed, and `id` is writable.
        check(unsafe { GetNamedPipeServerProcessId(pipe.as_handle().as_raw_handle(), &mut id) })?;
        // SAFETY: the call takes only numbers.
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, id) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the call succeeded, so this is an open handle nobody else owns.
        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
        Ok(ServerProcess { id, handle })
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    /// Waits until the process ended; `false` when it still runs after `limit`.
    pub fn wait(&self, limit: Duration) -> io::Result<bool> {
        // `u32::MAX` would wait forever.
        let limit =
            u32::try_from(limit.as_millis()).map_or(u32::MAX - 1, |ms| ms.min(u32::MAX - 1));
        // SAFETY: the handle is open while `self` lives and allows waiting.
        match unsafe { WaitForSingleObject(self.handle.as_raw_handle(), limit) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicU32, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use windows_sys::Win32::Security::{ImpersonateAnonymousToken, RevertToSelf};
    use windows_sys::Win32::System::Threading::GetCurrentThread;

    use super::*;

    fn unique_name() -> OsString {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        format!(
            r"\\.\pipe\syncroh-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
        .into()
    }

    /// A pipe with the access list `entries`, which takes one client.
    fn pipe_with(name: &OsStr, entries: &str) -> NamedPipeServer {
        let descriptor = Descriptor::parse(&format!("D:P{entries}")).unwrap();
        let mut attributes = descriptor.attributes();
        // SAFETY: the attributes and the descriptor they point to are valid and outlive the
        // call.
        unsafe {
            ServerOptions::new()
                .create_with_security_attributes_raw(name, (&raw mut attributes).cast())
        }
        .unwrap()
    }

    #[tokio::test]
    async fn many_clients_at_once_are_all_served() {
        const CLIENTS: usize = 40;
        let name = unique_name();
        let listener = PipeListener::bind(&name).unwrap();
        let clients: Vec<_> = (0..CLIENTS)
            .map(|index| {
                let name = name.clone();
                std::thread::spawn(move || {
                    let mut pipe = connect(&name).unwrap();
                    pipe.write_all(&[index as u8]).unwrap();
                    let mut answer = Vec::new();
                    // The server closes the pipe after its answer, which reads as the end.
                    pipe.read_to_end(&mut answer).unwrap();
                    assert_eq!(answer, [index as u8, 1]);
                })
            })
            .collect();
        for _ in 0..CLIENTS {
            let mut pipe = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let byte = pipe.read_u8().await.unwrap();
                pipe.write_all(&[byte, 1]).await.unwrap();
            });
        }
        while clients.iter().any(|client| !client.is_finished()) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        for client in clients {
            client.join().unwrap();
        }
    }

    #[tokio::test]
    async fn a_client_that_leaves_at_once_does_not_stop_the_listener() {
        let name = unique_name();
        let listener = PipeListener::bind(&name).unwrap();
        drop(connect(&name).unwrap());
        let mut gone = listener.accept().await.unwrap();
        assert_eq!(gone.read(&mut [0]).await.unwrap(), 0);
        let mut client = connect(&name).unwrap();
        let mut pipe = listener.accept().await.unwrap();
        client.write_all(b"x").unwrap();
        assert_eq!(pipe.read_u8().await.unwrap(), b'x');
    }

    #[tokio::test]
    async fn a_name_is_bound_once_and_free_again_after_the_listener() {
        let name = unique_name();
        let missing = connect(&name).unwrap_err();
        assert!(
            matches!(&missing, ConnectError::Io(error) if error.kind() == io::ErrorKind::NotFound),
            "{missing:?}"
        );
        let listener = PipeListener::bind(&name).unwrap();
        let taken = PipeListener::bind(&name).unwrap_err();
        assert_eq!(taken.kind(), io::ErrorKind::PermissionDenied, "{taken}");
        drop(listener);
        PipeListener::bind(&name).unwrap();
    }

    #[tokio::test]
    async fn the_server_process_is_known() {
        let name = unique_name();
        let _listener = PipeListener::bind(&name).unwrap();
        let process = ServerProcess::of(&connect(&name).unwrap()).unwrap();
        assert_eq!(process.id(), std::process::id());
        assert!(!process.wait(Duration::from_millis(1)).unwrap());
    }

    /// Only a process with administrator rights, as on CI, can give a pipe another owner.
    #[tokio::test]
    async fn a_pipe_of_another_owner_is_refused_by_the_client() {
        let name = unique_name();
        let descriptor = Descriptor::parse("O:BAD:P(A;;GA;;;WD)").unwrap();
        let mut attributes = descriptor.attributes();
        // SAFETY: the attributes and the descriptor they point to are valid and outlive the
        // call.
        let pipe = unsafe {
            ServerOptions::new()
                .create_with_security_attributes_raw(&name, (&raw mut attributes).cast())
        };
        let Ok(_pipe) = pipe else {
            eprintln!("skipped: this process may not make a pipe for the Administrators group");
            return;
        };
        let refused = connect(&name).unwrap_err();
        assert!(
            matches!(&refused, ConnectError::WrongOwner { owner, .. }
                if owner.to_string() == "S-1-5-32-544"),
            "{refused:?}"
        );
    }

    /// Opens `name` as the anonymous user, who stands for any other user.
    fn open_as_another_user(name: &OsStr) -> io::Result<File> {
        // SAFETY: the pseudo handle of this thread needs no closing.
        check(unsafe { ImpersonateAnonymousToken(GetCurrentThread()) }).unwrap();
        let opened = OpenOptions::new().read(true).open(name);
        // SAFETY: the call has no preconditions.
        check(unsafe { RevertToSelf() }).unwrap();
        opened
    }

    #[tokio::test]
    async fn another_user_cannot_open_the_pipe() {
        // Shows that the refusal below comes from the access list.
        let open = unique_name();
        let _open = pipe_with(&open, "(A;;GA;;;WD)(A;;GA;;;AN)");
        open_as_another_user(&open).unwrap();

        let name = unique_name();
        let _listener = PipeListener::bind(&name).unwrap();
        let refused = open_as_another_user(&name).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied, "{refused}");
        connect(&name).unwrap();
    }
}

//! One Wayland client per task, each on a thread of its own.
//!
//! The window toolkit has its own connection and does not share it, and the
//! protocols used here (idle, clipboard, virtual keyboard, window list) need no window.

use std::{
    os::{
        fd::{AsFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::PathBuf,
    sync::{Arc, mpsc},
    time::Instant,
};

use rustix::{
    event::{EventfdFlags, PollFd, PollFlags, Timespec, eventfd, poll},
    io::Errno,
};
use tokio::sync::oneshot;
use wayland_client::{
    Connection, Dispatch, EventQueue, QueueHandle,
    backend::WaylandError as BackendError,
    globals::{GlobalList, GlobalListContents, registry_queue_init},
    protocol::wl_registry::WlRegistry,
};

pub mod active_window;
pub mod idle;

#[derive(Debug, thiserror::Error)]
pub enum WaylandError {
    #[error("no Wayland display: {0}")]
    NoDisplay(String),
    /// The compositor lacks the protocol, or refuses it to this program.
    #[error("the compositor does not offer {0}")]
    Unsupported(&'static str),
    #[error("the Wayland connection failed: {0}")]
    Connection(String),
}

impl WaylandError {
    pub(crate) fn connection(error: impl std::fmt::Display) -> Self {
        Self::Connection(error.to_string())
    }
}

/// Which compositor to talk to.
#[derive(Clone, Debug)]
pub struct WaylandDisplay {
    socket: PathBuf,
}

impl WaylandDisplay {
    /// The compositor of this session, from `WAYLAND_DISPLAY`.
    pub fn from_env() -> Result<Self, WaylandError> {
        let name = std::env::var_os("WAYLAND_DISPLAY").filter(|name| !name.is_empty());
        let name = PathBuf::from(
            name.ok_or_else(|| WaylandError::NoDisplay("WAYLAND_DISPLAY is not set".into()))?,
        );
        if name.is_absolute() {
            return Ok(Self { socket: name });
        }
        let runtime = std::env::var_os("XDG_RUNTIME_DIR")
            .ok_or_else(|| WaylandError::NoDisplay("XDG_RUNTIME_DIR is not set".into()))?;
        Ok(Self {
            socket: PathBuf::from(runtime).join(name),
        })
    }

    pub fn at(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    fn connect(&self) -> Result<Connection, WaylandError> {
        let stream = UnixStream::connect(&self.socket).map_err(|error| {
            WaylandError::NoDisplay(format!("{}: {error}", self.socket.display()))
        })?;
        Connection::from_socket(stream).map_err(WaylandError::connection)
    }
}

/// The state of one connection, driven by its [`Worker`].
pub(crate) trait Client: Dispatch<WlRegistry, GlobalListContents> + Sized + 'static {
    type Command: Send + 'static;

    fn command(&mut self, command: Self::Command, queue: &QueueHandle<Self>);

    /// Runs after each batch of events.
    fn settle(&mut self) {}

    /// When [`Self::expired`] should run.
    fn deadline(&self) -> Option<Instant> {
        None
    }

    fn expired(&mut self) {}

    /// Runs when the worker is dropped.
    fn stop(&mut self) {}
}

/// The handle of a Wayland thread. Dropping it stops the thread and waits for it,
/// so that what [`Client::stop`] sends has arrived.
pub(crate) struct Worker<C> {
    commands: Option<mpsc::Sender<C>>,
    wake: Arc<OwnedFd>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl<C: Send + 'static> Worker<C> {
    /// Connects and builds the client with `setup`, both on the new thread.
    pub async fn start<S, F>(
        name: &str,
        display: &WaylandDisplay,
        setup: F,
    ) -> Result<Self, WaylandError>
    where
        S: Client<Command = C>,
        F: FnOnce(&Connection, &GlobalList, &QueueHandle<S>) -> Result<S, WaylandError>
            + Send
            + 'static,
    {
        let wake = Arc::new(
            eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)
                .map_err(WaylandError::connection)?,
        );
        let (commands, receiver) = mpsc::channel();
        let (ready, started) = oneshot::channel();
        let (display, thread_wake) = (display.clone(), wake.clone());
        let thread = std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                let connected = display.connect().and_then(|connection| {
                    let (globals, queue) =
                        registry_queue_init::<S>(&connection).map_err(WaylandError::connection)?;
                    let client = setup(&connection, &globals, &queue.handle())?;
                    Ok((queue, client))
                });
                match connected {
                    Ok((queue, client)) => {
                        let _ = ready.send(Ok(()));
                        if let Err(error) = run(queue, client, &receiver, &thread_wake) {
                            tracing::warn!(%error, "a Wayland connection ended");
                        }
                    }
                    Err(error) => {
                        let _ = ready.send(Err(error));
                    }
                }
            });
        let thread = thread.map_err(WaylandError::connection)?;
        started
            .await
            .map_err(|_| WaylandError::Connection("the thread died".into()))??;
        Ok(Self {
            commands: Some(commands),
            wake,
            thread: Some(thread),
        })
    }

    /// Fails once the compositor is gone.
    pub fn send(&self, command: C) -> Result<(), WaylandError> {
        let sent = self
            .commands
            .as_ref()
            .is_some_and(|commands| commands.send(command).is_ok());
        self.wake();
        if sent {
            Ok(())
        } else {
            Err(WaylandError::Connection("the compositor is gone".into()))
        }
    }

    fn wake(&self) {
        // This only fails when the counter is full, and then the thread wakes anyway.
        let _ = rustix::io::write(&*self.wake, &1u64.to_ne_bytes());
    }
}

impl<C> std::fmt::Debug for Worker<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Worker").finish_non_exhaustive()
    }
}

impl<C> Drop for Worker<C> {
    fn drop(&mut self) {
        self.commands = None;
        let _ = rustix::io::write(&*self.wake, &1u64.to_ne_bytes());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn run<S: Client>(
    mut queue: EventQueue<S>,
    mut client: S,
    commands: &mpsc::Receiver<S::Command>,
    wake: &OwnedFd,
) -> Result<(), WaylandError> {
    let handle = queue.handle();
    loop {
        queue
            .dispatch_pending(&mut client)
            .map_err(WaylandError::connection)?;
        client.settle();
        loop {
            match commands.try_recv() {
                Ok(command) => client.command(command, &handle),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    client.stop();
                    queue
                        .roundtrip(&mut client)
                        .map_err(WaylandError::connection)?;
                    return Ok(());
                }
            }
        }
        let now = Instant::now();
        let deadline = client.deadline();
        if deadline.is_some_and(|deadline| deadline <= now) {
            client.expired();
            continue;
        }
        let mut interest = PollFlags::IN;
        match queue.flush() {
            Ok(()) => {}
            Err(BackendError::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock => {
                interest |= PollFlags::OUT;
            }
            Err(error) => return Err(WaylandError::connection(error)),
        }
        let Some(guard) = queue.prepare_read() else {
            continue;
        };
        let timeout = deadline.map(|deadline| {
            Timespec::try_from(deadline - now).unwrap_or(Timespec {
                tv_sec: 60,
                tv_nsec: 0,
            })
        });
        let connection_fd = guard.connection_fd();
        let mut fds = [
            PollFd::from_borrowed_fd(connection_fd, interest),
            PollFd::from_borrowed_fd(wake.as_fd(), PollFlags::IN),
        ];
        match poll(&mut fds, timeout.as_ref()) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(error) => return Err(WaylandError::connection(error)),
        }
        let (readable, woken) = (
            !(fds[0].revents() - PollFlags::OUT).is_empty(),
            !fds[1].revents().is_empty(),
        );
        if readable {
            match guard.read() {
                Ok(_) => {}
                Err(BackendError::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(WaylandError::connection(error)),
            }
        } else {
            drop(guard);
        }
        if woken {
            let _ = rustix::io::read(wake, &mut [0u8; 8]);
        }
    }
}

/// The registry is only read once, at the start.
macro_rules! ignore_registry {
    ($state:ty) => {
        impl
            wayland_client::Dispatch<
                wayland_client::protocol::wl_registry::WlRegistry,
                wayland_client::globals::GlobalListContents,
            > for $state
        {
            fn event(
                _: &mut Self,
                _: &wayland_client::protocol::wl_registry::WlRegistry,
                _: wayland_client::protocol::wl_registry::Event,
                _: &wayland_client::globals::GlobalListContents,
                _: &wayland_client::Connection,
                _: &wayland_client::QueueHandle<Self>,
            ) {
            }
        }
        wayland_client::delegate_noop!($state: ignore wayland_client::protocol::wl_seat::WlSeat);
    };
}
pub(crate) use ignore_registry;

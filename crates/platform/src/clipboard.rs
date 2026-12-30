//! Copying secrets.
//!
//! The text is marked as a password, so that clipboard managers do not store it,
//! and it is removed again if the clipboard still holds it by then.
//!
//! This uses the data-control protocols, which work without a focused window.
//! Compositors without them (GNOME) need [`Clipboard::with_fallback`], where the
//! app copies through its window.

use std::{
    os::fd::{AsFd, OwnedFd},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use futures_util::future::BoxFuture;
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    io::Errno,
    pipe::{PipeFlags, pipe_with},
};
use subtle::ConstantTimeEq;
use tokio::{
    sync::{mpsc, oneshot, watch},
    time::sleep_until,
};
use wayland_client::{
    Connection, Dispatch, Proxy as _, QueueHandle, delegate_noop, event_created_child,
    protocol::wl_seat::WlSeat,
};
use zeroize::Zeroizing;

use crate::wayland::{Client, Worker, ignore_registry};
pub use crate::wayland::{WaylandDisplay, WaylandError};

const HINT: &str = "x-kde-passwordManagerHint";
const TEXT_TYPES: [&str; 5] = [
    "text/plain;charset=utf-8",
    "text/plain",
    "UTF8_STRING",
    "STRING",
    "TEXT",
];

/// How long another program may take to hand over or to accept a text.
const TRANSFER_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CopyOptions {
    pub clear_after: Option<Duration>,
    /// Clears after the first paste. A clipboard manager that reads each copy
    /// counts as a paste. The fallback cannot see pastes and ignores this.
    pub paste_once: bool,
}

/// The clipboard as the app's window can reach it.
pub trait WindowClipboard: Send + Sync + 'static {
    /// An empty text clears the clipboard.
    fn write(&self, text: Zeroizing<String>) -> BoxFuture<'_, ()>;
    /// `None` when there is no text, or the window may not read it now.
    fn read(&self) -> BoxFuture<'_, Option<Zeroizing<String>>>;
}

/// Copies texts, and clears what it copied when dropped. With the fallback,
/// call [`Self::clear`] before the app exits instead.
pub struct Clipboard {
    way: Way,
    holding: watch::Receiver<bool>,
}

enum Way {
    DataControl(Worker<Command>),
    Window(mpsc::UnboundedSender<Command>),
}

enum Command {
    Copy(Zeroizing<String>, CopyOptions),
    Clear(oneshot::Sender<()>),
}

impl Clipboard {
    /// Fails with [`WaylandError::Unsupported`] when the fallback is needed.
    pub async fn start(display: &WaylandDisplay) -> Result<Self, WaylandError> {
        let (status, holding) = watch::channel(false);
        let ext_status = status.clone();
        let ext = Worker::start(
            "fastwarden-clipboard",
            display,
            |connection, globals, queue| ext::State::new(connection, globals, queue, ext_status),
        );
        let worker = match ext.await {
            Err(WaylandError::Unsupported(_)) => {
                Worker::start(
                    "fastwarden-clipboard",
                    display,
                    |connection, globals, queue| {
                        wlr::State::new(connection, globals, queue, status)
                    },
                )
                .await?
            }
            other => other?,
        };
        Ok(Self {
            way: Way::DataControl(worker),
            holding,
        })
    }

    /// Copies through the app. Must run inside a tokio runtime.
    pub fn with_fallback(window: impl WindowClipboard) -> Self {
        let (status, holding) = watch::channel(false);
        let (commands, receiver) = mpsc::unbounded_channel();
        tokio::spawn(run_window(window, receiver, status));
        Self {
            way: Way::Window(commands),
            holding,
        }
    }

    pub fn copy(&self, text: Zeroizing<String>, options: CopyOptions) -> Result<(), WaylandError> {
        self.send(Command::Copy(text, options))
    }

    /// Removes our text now, if the clipboard still holds it. For locking and exit.
    pub async fn clear(&self) -> Result<(), WaylandError> {
        let (done, cleared) = oneshot::channel();
        self.send(Command::Clear(done))?;
        cleared
            .await
            .map_err(|_| WaylandError::Connection("the clipboard is gone".into()))
    }

    /// Like [`Clipboard::clear`], without waiting for it.
    pub fn request_clear(&self) -> Result<(), WaylandError> {
        self.send(Command::Clear(oneshot::channel().0))
    }

    /// Whether the clipboard holds our text, as far as we know.
    pub fn holding(&self) -> watch::Receiver<bool> {
        self.holding.clone()
    }

    fn send(&self, command: Command) -> Result<(), WaylandError> {
        match &self.way {
            Way::DataControl(worker) => worker.send(command),
            Way::Window(commands) => commands
                .send(command)
                .map_err(|_| WaylandError::Connection("the clipboard is gone".into())),
        }
    }
}

impl std::fmt::Debug for Clipboard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Clipboard")
            .field("holding", &*self.holding.borrow())
            .finish_non_exhaustive()
    }
}

struct Held {
    text: Arc<Zeroizing<String>>,
    clear_at: Option<Instant>,
    paste_once: bool,
}

impl Held {
    fn new(text: Zeroizing<String>, options: CopyOptions) -> Self {
        Self {
            text: Arc::new(text),
            clear_at: options
                .clear_after
                .and_then(|delay| Instant::now().checked_add(delay)),
            paste_once: options.paste_once,
        }
    }

    fn is(&self, other: &[u8]) -> bool {
        self.text.as_bytes().ct_eq(other).into()
    }
}

async fn run_window(
    window: impl WindowClipboard,
    mut commands: mpsc::UnboundedReceiver<Command>,
    status: watch::Sender<bool>,
) {
    let mut held: Option<Held> = None;
    loop {
        let clear_at = held.as_ref().and_then(|held| held.clear_at);
        let expired = async {
            match clear_at {
                Some(at) => sleep_until(at.into()).await,
                None => std::future::pending().await,
            }
        };
        let done = tokio::select! {
            command = commands.recv() => match command {
                Some(Command::Copy(text, options)) => {
                    window.write(text.clone()).await;
                    held = Some(Held::new(text, options));
                    status.send_replace(true);
                    continue;
                }
                Some(Command::Clear(done)) => Some(done),
                None => None,
            },
            () = expired => None,
        };
        if let Some(held) = held.take() {
            // When the window may not read, the secret is more likely still there
            // than not, and losing another text is the smaller harm.
            if window
                .read()
                .await
                .is_none_or(|now| held.is(now.as_bytes()))
            {
                window.write(Zeroizing::new(String::new())).await;
            }
            status.send_replace(false);
        }
        if let Some(done) = done {
            let _ = done.send(());
        } else if commands.is_closed() {
            return;
        }
    }
}

/// The two data-control protocols differ only in their names.
macro_rules! data_control {
    ($name:ident, $protocol:path, $global:literal,
     $manager_mod:ident::$manager:ident, $device_mod:ident::$device:ident,
     $source_mod:ident::$source:ident, $offer_mod:ident::$offer:ident) => {
        mod $name {
            use $protocol::{
                $device_mod::{self, $device},
                $manager_mod::$manager,
                $offer_mod::{self, $offer},
                $source_mod::{self, $source},
            };

            use super::*;

            pub(super) struct State {
                connection: Connection,
                manager: $manager,
                device: $device,
                /// What another program, or we, put into the clipboard.
                offer: Option<$offer>,
                /// The clipboard changed since the last look.
                changed: bool,
                /// Ours, for as long as it is the clipboard.
                source: Option<$source>,
                held: Option<Held>,
                status: watch::Sender<bool>,
            }

            impl State {
                pub(super) fn new(
                    connection: &Connection,
                    globals: &wayland_client::globals::GlobalList,
                    queue: &QueueHandle<Self>,
                    status: watch::Sender<bool>,
                ) -> Result<Self, WaylandError> {
                    let manager: $manager =
                        globals.bind(queue, 1..=1, ()).map_err(|_| WaylandError::Unsupported($global))?;
                    let seat: WlSeat =
                        globals.bind(queue, 1..=1, ()).map_err(|_| WaylandError::Unsupported("wl_seat"))?;
                    let device = manager.get_data_device(&seat, queue, ());
                    Ok(Self {
                        connection: connection.clone(),
                        manager,
                        device,
                        offer: None,
                        changed: false,
                        source: None,
                        held: None,
                        status,
                    })
                }

                fn copy(&mut self, text: Zeroizing<String>, options: CopyOptions, queue: &QueueHandle<Self>) {
                    let held = Held::new(text, options);
                    let source = self.manager.create_data_source(queue, held.text.clone());
                    for mime in TEXT_TYPES.into_iter().chain([HINT]) {
                        source.offer(mime.to_owned());
                    }
                    self.device.set_selection(Some(&source));
                    if let Some(old) = self.source.replace(source) {
                        old.destroy();
                    }
                    self.held = Some(held);
                    self.status.send_replace(true);
                }

                fn clear(&mut self) {
                    let held = self.held.take();
                    if let Some(source) = self.source.take() {
                        // Destroying it empties the clipboard, and cannot hit a text
                        // that another program copied in this moment.
                        source.destroy();
                    } else if let Some(held) = held
                        && self.holds(&held)
                    {
                        self.device.set_selection(None);
                    }
                    self.status.send_replace(false);
                }

                /// Whether another program, such as a clipboard manager, took over
                /// our text.
                fn holds(&self, held: &Held) -> bool {
                    let Some(offer) = &self.offer else { return false };
                    let Some(types) = offer.data::<Mutex<Vec<String>>>() else { return false };
                    let types = types.lock().unwrap_or_else(PoisonError::into_inner);
                    let Some(mime) = TEXT_TYPES.into_iter().find(|mime| types.iter().any(|t| t == mime)) else {
                        return false;
                    };
                    let Ok((read, write)) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK) else {
                        return false;
                    };
                    offer.receive(mime.to_owned(), write.as_fd());
                    drop(write);
                    self.connection.flush().is_ok()
                        && receive(&read, held.text.len() + 1).is_some_and(|text| held.is(&text))
                }
            }

            impl Client for State {
                type Command = Command;

                fn command(&mut self, command: Command, queue: &QueueHandle<Self>) {
                    match command {
                        Command::Copy(text, options) => self.copy(text, options, queue),
                        Command::Clear(done) => {
                            self.clear();
                            let _ = self.connection.flush();
                            let _ = done.send(());
                        }
                    }
                }

                fn settle(&mut self) {
                    if self.source.is_some() || !std::mem::take(&mut self.changed) {
                        return;
                    }
                    // Someone replaced our text. Forget it, unless it is still there.
                    if let Some(held) = self.held.take() {
                        if self.holds(&held) {
                            self.held = Some(held);
                        } else {
                            self.status.send_replace(false);
                        }
                    }
                }

                fn deadline(&self) -> Option<Instant> {
                    self.held.as_ref()?.clear_at
                }

                fn expired(&mut self) {
                    self.clear();
                }

                fn stop(&mut self) {
                    self.clear();
                }
            }

            ignore_registry!(State);
            delegate_noop!(State: $manager);

            impl Dispatch<$device, ()> for State {
                fn event(
                    state: &mut Self,
                    _: &$device,
                    event: $device_mod::Event,
                    (): &(),
                    _: &Connection,
                    _: &QueueHandle<Self>,
                ) {
                    match event {
                        $device_mod::Event::Selection { id } => {
                            if let Some(old) = std::mem::replace(&mut state.offer, id) {
                                old.destroy();
                            }
                            state.changed = true;
                        }
                        $device_mod::Event::PrimarySelection { id: Some(offer) } => offer.destroy(),
                        _ => {}
                    }
                }

                event_created_child!(State, $device, [
                    $device_mod::EVT_DATA_OFFER_OPCODE => ($offer, Mutex::new(Vec::new())),
                ]);
            }

            impl Dispatch<$offer, Mutex<Vec<String>>> for State {
                fn event(
                    _: &mut Self,
                    _: &$offer,
                    event: $offer_mod::Event,
                    types: &Mutex<Vec<String>>,
                    _: &Connection,
                    _: &QueueHandle<Self>,
                ) {
                    if let $offer_mod::Event::Offer { mime_type } = event {
                        types.lock().unwrap_or_else(PoisonError::into_inner).push(mime_type);
                    }
                }
            }

            impl Dispatch<$source, Arc<Zeroizing<String>>> for State {
                fn event(
                    state: &mut Self,
                    source: &$source,
                    event: $source_mod::Event,
                    text: &Arc<Zeroizing<String>>,
                    _: &Connection,
                    _: &QueueHandle<Self>,
                ) {
                    let current = state.source.as_ref() == Some(source);
                    match event {
                        $source_mod::Event::Send { mime_type, fd } if mime_type == HINT => {
                            send(&fd, b"secret");
                        }
                        $source_mod::Event::Send { fd, .. } => {
                            let sent = send(&fd, text.as_bytes());
                            if sent && current && state.held.as_ref().is_some_and(|held| held.paste_once) {
                                state.clear();
                            }
                        }
                        $source_mod::Event::Cancelled => {
                            source.destroy();
                            if current {
                                state.source = None;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    };
}

data_control!(
    ext,
    wayland_protocols::ext::data_control::v1::client,
    "ext_data_control_manager_v1",
    ext_data_control_manager_v1::ExtDataControlManagerV1,
    ext_data_control_device_v1::ExtDataControlDeviceV1,
    ext_data_control_source_v1::ExtDataControlSourceV1,
    ext_data_control_offer_v1::ExtDataControlOfferV1
);
data_control!(
    wlr,
    wayland_protocols_wlr::data_control::v1::client,
    "a data-control protocol",
    zwlr_data_control_manager_v1::ZwlrDataControlManagerV1,
    zwlr_data_control_device_v1::ZwlrDataControlDeviceV1,
    zwlr_data_control_source_v1::ZwlrDataControlSourceV1,
    zwlr_data_control_offer_v1::ZwlrDataControlOfferV1
);

/// Waits until `fd` is ready, at most until `deadline`.
fn wait(fd: &OwnedFd, flags: PollFlags, deadline: Instant) -> bool {
    let left = deadline.saturating_duration_since(Instant::now());
    let Ok(left) = Timespec::try_from(left) else {
        return false;
    };
    match poll(&mut [PollFd::new(fd, flags)], Some(&left)) {
        Ok(ready) => ready > 0,
        Err(Errno::INTR) => true,
        Err(_) => false,
    }
}

/// Writes everything, or gives up on a program that does not read.
fn send(fd: &OwnedFd, mut data: &[u8]) -> bool {
    let nonblocking = rustix::fs::fcntl_getfl(fd)
        .and_then(|flags| rustix::fs::fcntl_setfl(fd, flags | rustix::fs::OFlags::NONBLOCK));
    let deadline = Instant::now() + TRANSFER_TIMEOUT;
    while nonblocking.is_ok() && !data.is_empty() {
        match rustix::io::write(fd, data) {
            Ok(written) => data = &data[written..],
            Err(Errno::INTR) => {}
            Err(Errno::AGAIN) if wait(fd, PollFlags::OUT, deadline) => {}
            Err(_) => return false,
        }
    }
    data.is_empty()
}

/// Reads up to `limit` bytes, or nothing if the other program is too slow.
fn receive(fd: &OwnedFd, limit: usize) -> Option<Zeroizing<Vec<u8>>> {
    let deadline = Instant::now() + TRANSFER_TIMEOUT;
    let mut data = Zeroizing::new(vec![0; limit]);
    let mut filled = 0;
    while filled < limit {
        match rustix::io::read(fd, &mut data[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(Errno::INTR) => {}
            Err(Errno::AGAIN) if wait(fd, PollFlags::IN, deadline) => {}
            Err(_) => return None,
        }
    }
    data.truncate(filled);
    Some(data)
}

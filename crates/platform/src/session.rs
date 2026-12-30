//! What happens to the desktop session: sleep, screen lock, idling, logout.

use futures_util::{Stream, StreamExt, stream::SelectAll};
use tokio::{sync::mpsc, task::JoinHandle};
use zbus::{Connection, OwnedFd, OwnedObjectPath, proxy};

pub use crate::wayland::{
    WaylandDisplay, WaylandError,
    idle::{IdleEvent, IdleMonitor},
};

#[proxy(
    interface = "org.freedesktop.login1.Manager",
    default_service = "org.freedesktop.login1",
    default_path = "/org/freedesktop/login1"
)]
trait LoginManager {
    fn inhibit(&self, what: &str, who: &str, why: &str, mode: &str) -> zbus::Result<OwnedFd>;
    fn get_session(&self, id: &str) -> zbus::Result<OwnedObjectPath>;
    fn get_user(&self, uid: u32) -> zbus::Result<OwnedObjectPath>;

    #[zbus(signal)]
    fn prepare_for_sleep(&self, start: bool) -> zbus::Result<()>;
    #[zbus(signal)]
    fn prepare_for_shutdown(&self, start: bool) -> zbus::Result<()>;
    #[zbus(signal)]
    fn session_removed(&self, id: &str, path: OwnedObjectPath) -> zbus::Result<()>;
}

#[proxy(
    interface = "org.freedesktop.login1.User",
    default_service = "org.freedesktop.login1"
)]
trait LoginUser {
    #[zbus(property)]
    fn display(&self) -> zbus::Result<(String, OwnedObjectPath)>;
}

#[proxy(
    interface = "org.freedesktop.login1.Session",
    default_service = "org.freedesktop.login1"
)]
trait LoginSession {
    #[zbus(property)]
    fn locked_hint(&self) -> zbus::Result<bool>;
    #[zbus(signal)]
    fn lock(&self) -> zbus::Result<()>;
    #[zbus(signal)]
    fn unlock(&self) -> zbus::Result<()>;
}

#[derive(Debug)]
pub enum SessionEvent {
    /// The computer is about to sleep. It waits until the value is dropped, or
    /// for as long as logind allows, 5 seconds by default.
    Sleep(SleepDelay),
    Wake,
    /// The screen was locked. Can arrive more than once for one lock, because
    /// several services report it.
    ScreenLocked,
    ScreenUnlocked,
    /// The user logs out or the computer shuts down.
    Logout,
}

/// Holds off sleep until it is dropped. Drop it once the vault is locked.
#[derive(Debug)]
pub struct SleepDelay {
    _inhibitor: Option<OwnedFd>,
}

/// Watches the session until it is dropped.
#[derive(Debug)]
pub struct SessionWatcher {
    task: JoinHandle<()>,
}

/// The screen savers that report on the session bus, as service, path and interface.
const SCREEN_SAVERS: [(&str, &str, &str); 3] = [
    // KDE and most others. KDE exports the object at both paths.
    (
        "org.freedesktop.ScreenSaver",
        "/org/freedesktop/ScreenSaver",
        "org.freedesktop.ScreenSaver",
    ),
    (
        "org.freedesktop.ScreenSaver",
        "/ScreenSaver",
        "org.freedesktop.ScreenSaver",
    ),
    (
        "org.gnome.ScreenSaver",
        "/org/gnome/ScreenSaver",
        "org.gnome.ScreenSaver",
    ),
];

enum Signal {
    Sleep(bool),
    Locked(bool),
    Logout,
}

type Signals = SelectAll<std::pin::Pin<Box<dyn Stream<Item = Signal> + Send>>>;

impl SessionWatcher {
    /// Watches with whatever this system offers. A missing logind or session bus
    /// is logged, and the other sources still work.
    pub async fn start() -> (Self, mpsc::UnboundedReceiver<SessionEvent>) {
        let log =
            |bus: &'static str| move |error: &zbus::Error| tracing::warn!(%error, "no {bus} bus");
        let system = Connection::system().await.inspect_err(log("system")).ok();
        let session = Connection::session().await.inspect_err(log("session")).ok();
        Self::start_on(system, session).await
    }

    /// Watches on the given buses.
    pub async fn start_on(
        system: Option<Connection>,
        session: Option<Connection>,
    ) -> (Self, mpsc::UnboundedReceiver<SessionEvent>) {
        let mut signals = Signals::new();
        let mut manager = None;
        if let Some(system) = system {
            match watch_login(&system, &mut signals).await {
                Ok(proxy) => manager = Some(proxy),
                Err(error) => {
                    tracing::warn!(%error, "logind does not report sleep and screen locks")
                }
            }
        }
        if let Some(session) = session {
            for saver in SCREEN_SAVERS {
                if let Err(error) = watch_screen_saver(&session, saver, &mut signals).await {
                    tracing::warn!(%error, service = saver.0, "a screen saver cannot be watched");
                }
            }
        }
        // Taken before returning, so a sleep right after the start is held off.
        let inhibitor = inhibit(manager.as_ref()).await;
        let (sender, receiver) = mpsc::unbounded_channel();
        let task = tokio::spawn(run(signals, manager, inhibitor, sender));
        (Self { task }, receiver)
    }
}

impl Drop for SessionWatcher {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn watch_login(
    system: &Connection,
    signals: &mut Signals,
) -> zbus::Result<LoginManagerProxy<'static>> {
    let manager: LoginManagerProxy<'static> = LoginManagerProxy::new(system).await?;
    let sleep = manager.receive_prepare_for_sleep().await?;
    signals.push(Box::pin(
        sleep.filter_map(async |s| Some(Signal::Sleep(s.args().ok()?.start))),
    ));
    let shutdown = manager.receive_prepare_for_shutdown().await?;
    signals.push(Box::pin(shutdown.filter_map(async |s| {
        s.args().ok()?.start.then_some(Signal::Logout)
    })));

    // A failure here leaves sleep and shutdown working.
    if let Err(error) = watch_login_session(system, &manager, signals).await {
        tracing::warn!(%error, "logind does not report screen locks");
    }
    Ok(manager)
}

async fn watch_login_session(
    system: &Connection,
    manager: &LoginManagerProxy<'static>,
    signals: &mut Signals,
) -> zbus::Result<()> {
    let path = session_path(system, manager).await?;
    let session: LoginSessionProxy<'static> = LoginSessionProxy::builder(system)
        .path(path.clone())
        .build()
        .await?;
    let lock = session.receive_lock().await?;
    signals.push(Box::pin(lock.map(|_| Signal::Locked(true))));
    let unlock = session.receive_unlock().await?;
    signals.push(Box::pin(unlock.map(|_| Signal::Locked(false))));
    // The first value is the state from before we looked.
    let mut last = session.locked_hint().await.unwrap_or(false);
    let hint = session
        .receive_locked_hint_changed()
        .await
        .filter_map(async |change| change.get().await.ok());
    let hint = hint.filter_map(move |now| {
        let changed = std::mem::replace(&mut last, now) != now;
        std::future::ready(changed.then_some(Signal::Locked(now)))
    });
    signals.push(Box::pin(hint));
    let removed = manager.receive_session_removed().await?;
    let removed = removed.filter_map(move |s| {
        std::future::ready(
            s.args()
                .ok()
                .filter(|args| args.path == path)
                .map(|_| Signal::Logout),
        )
    });
    signals.push(Box::pin(removed));
    Ok(())
}

/// The graphical session of this user. A systemd user service belongs to no
/// session itself, so asking for "our" session would fail.
async fn session_path(
    system: &Connection,
    manager: &LoginManagerProxy<'_>,
) -> zbus::Result<OwnedObjectPath> {
    if let Ok(id) = std::env::var("XDG_SESSION_ID")
        && let Ok(path) = manager.get_session(&id).await
    {
        return Ok(path);
    }
    let user = manager.get_user(rustix::process::getuid().as_raw()).await?;
    let user: LoginUserProxy<'_> = LoginUserProxy::builder(system).path(user).build().await?;
    Ok(user.display().await?.1)
}

async fn watch_screen_saver(
    session: &Connection,
    (service, path, interface): (&'static str, &'static str, &'static str),
    signals: &mut Signals,
) -> zbus::Result<()> {
    let proxy: zbus::Proxy<'static> = zbus::Proxy::new(session, service, path, interface).await?;
    let changes = proxy.receive_signal("ActiveChanged").await?;
    signals.push(Box::pin(changes.filter_map(async |m| {
        Some(Signal::Locked(m.body().deserialize().ok()?))
    })));
    Ok(())
}

async fn inhibit(manager: Option<&LoginManagerProxy<'_>>) -> Option<OwnedFd> {
    let inhibitor = manager?
        .inhibit(
            "sleep",
            "Fastwarden",
            "Lock the vault before sleep",
            "delay",
        )
        .await;
    inhibitor
        .inspect_err(|error| tracing::warn!(%error, "sleep cannot be held off"))
        .ok()
}

async fn run(
    mut signals: Signals,
    manager: Option<LoginManagerProxy<'static>>,
    mut inhibitor: Option<OwnedFd>,
    events: mpsc::UnboundedSender<SessionEvent>,
) {
    while let Some(signal) = signals.next().await {
        let event = match signal {
            Signal::Sleep(true) => SessionEvent::Sleep(SleepDelay {
                _inhibitor: inhibitor.take(),
            }),
            Signal::Sleep(false) => {
                inhibitor = inhibit(manager.as_ref()).await;
                SessionEvent::Wake
            }
            Signal::Locked(true) => SessionEvent::ScreenLocked,
            Signal::Locked(false) => SessionEvent::ScreenUnlocked,
            Signal::Logout => SessionEvent::Logout,
        };
        if events.send(event).is_err() {
            return;
        }
    }
    // Keeps the inhibitor for as long as someone listens.
    events.closed().await;
}

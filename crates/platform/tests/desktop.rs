//! The desktop modules on a private D-Bus and a headless Sway.
//!
//! The services that a test bus cannot have (logind, polkit, a tray host, the
//! portals) are small stand-ins here. The clipboard, idling and typing run against
//! the real Sway, `wl-copy`, `wl-paste` and the terminal foot. Tests are skipped,
//! with a message, where a program is missing.

use std::{
    collections::HashMap,
    fs,
    io::{BufRead, BufReader},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use fastwarden_platform::{
    autostart::{AutostartUnit, UnitState},
    autotype::{self, ActiveWindow, Autotype, Method},
    browser_profiles::{find_profiles, safe_storage_secret_on},
    clipboard::{Clipboard, CopyOptions, WindowClipboard},
    polkit::{Availability, Outcome, Polkit, PolkitError, UNLOCK_ACTION},
    portal::{Portal, PortalError, Shortcut, ShortcutEvent},
    session::{IdleEvent, IdleMonitor, SessionEvent, SessionWatcher, WaylandDisplay, WaylandError},
    tray::{Tray, TrayAccount, TrayEvent, TrayIcon, TrayIcons, TrayLabels, TrayState},
};
use futures_util::future::BoxFuture;
use tempfile::TempDir;
use tokio::{sync::mpsc, time::timeout};
use zbus::{
    Connection, ObjectPath, OwnedFd, OwnedObjectPath, OwnedVariant, Variant, connection, fdo,
    interface, message::Header, object_server::SignalEmitter,
};
use zeroize::Zeroizing;

const SOON: Duration = Duration::from_secs(5);

fn have(programs: &[&str]) -> bool {
    let path = std::env::var_os("PATH").unwrap_or_default();
    programs.iter().all(|program| {
        let found = std::env::split_paths(&path).any(|dir| dir.join(program).exists());
        if !found {
            eprintln!("skipped: {program} is not installed");
        }
        found
    })
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A bus of our own, which starts no services.
struct Bus {
    address: String,
    _daemon: Running,
    _dir: TempDir,
}

impl Bus {
    fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("bus.conf");
        let socket = dir.path().join("bus");
        fs::write(
            &config,
            format!(
                r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>session</type><listen>unix:path={}</listen><auth>EXTERNAL</auth>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy>
</busconfig>"#,
                socket.display()
            ),
        )
        .unwrap();
        let mut daemon = Command::new("dbus-daemon")
            .args(["--nofork", "--print-address", "--config-file"])
            .arg(&config)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut address = String::new();
        BufReader::new(daemon.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        Self {
            address: address.trim().to_owned(),
            _daemon: Running(daemon),
            _dir: dir,
        }
    }

    fn builder(&self) -> connection::Builder<'static> {
        connection::Builder::address(self.address.as_str())
    }

    async fn connect(&self) -> Connection {
        self.builder().build().await.unwrap()
    }
}

async fn next<T>(events: &mut mpsc::UnboundedReceiver<T>) -> T {
    timeout(SOON, events.recv())
        .await
        .expect("no event came")
        .expect("the events ended")
}

async fn eventually(what: &str, mut check: impl AsyncFnMut() -> bool) {
    let start = Instant::now();
    while !check().await {
        assert!(start.elapsed() < SOON, "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// polkit

type Action = (
    String,
    String,
    String,
    String,
    String,
    String,
    u32,
    u32,
    u32,
    HashMap<String, String>,
);

#[derive(Default)]
struct FakePolkit {
    installed: bool,
    answer: (bool, bool, HashMap<String, String>),
    hang: bool,
    subjects: Arc<Mutex<Vec<(String, bool)>>>,
    cancelled: Arc<Mutex<Vec<String>>>,
}

#[interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl FakePolkit {
    fn enumerate_actions(&self, _locale: &str) -> Vec<Action> {
        let id = if self.installed {
            UNLOCK_ACTION
        } else {
            "org.example.other"
        };
        let empty = String::new;
        vec![(
            id.into(),
            empty(),
            empty(),
            empty(),
            empty(),
            empty(),
            0,
            0,
            2,
            HashMap::new(),
        )]
    }

    async fn check_authorization(
        &self,
        #[zbus(header)] header: Header<'_>,
        subject: (String, HashMap<String, OwnedVariant>),
        action_id: &str,
        _details: HashMap<String, String>,
        flags: u32,
        _cancellation_id: &str,
    ) -> fdo::Result<(bool, bool, HashMap<String, String>)> {
        if !self.installed {
            return Err(fdo::Error::Failed(format!(
                "Action {action_id} is not registered"
            )));
        }
        let name = subject.1["name"].downcast_ref::<&str>().unwrap().to_owned();
        let is_sender = subject.0 == "system-bus-name" && header.sender().unwrap().as_str() == name;
        self.subjects
            .lock()
            .unwrap()
            .push((action_id.to_owned(), is_sender && flags == 1));
        if self.hang {
            std::future::pending::<()>().await;
        }
        Ok(self.answer.clone())
    }

    fn cancel_check_authorization(&self, cancellation_id: String) {
        self.cancelled.lock().unwrap().push(cancellation_id);
    }
}

async fn with_polkit(fake: FakePolkit) -> (Bus, Connection, Polkit) {
    let bus = Bus::start();
    let service = bus
        .builder()
        .serve_at("/org/freedesktop/PolicyKit1/Authority", fake)
        .name("org.freedesktop.PolicyKit1")
        .build()
        .await
        .unwrap();
    let polkit = Polkit::with_connection(bus.connect().await);
    (bus, service, polkit)
}

#[tokio::test]
async fn polkit_answers() {
    if !have(&["dbus-daemon"]) {
        return;
    }
    let details = |key: &str| HashMap::from([(key.to_owned(), "true".to_owned())]);
    for (answer, expected) in [
        ((true, false, HashMap::new()), Outcome::Authorized),
        ((false, false, HashMap::new()), Outcome::Denied),
        (
            (false, false, details("polkit.dismissed")),
            Outcome::Dismissed,
        ),
        ((false, true, HashMap::new()), Outcome::NoAgent),
    ] {
        let fake = FakePolkit {
            installed: true,
            answer,
            ..Default::default()
        };
        let subjects = fake.subjects.clone();
        let (_bus, _service, polkit) = with_polkit(fake).await;
        assert_eq!(polkit.availability().await, Availability::Available);
        assert_eq!(polkit.authorize().await.unwrap(), expected);
        assert_eq!(
            *subjects.lock().unwrap(),
            [(UNLOCK_ACTION.to_owned(), true)]
        );
    }
}

#[tokio::test]
async fn polkit_reports_a_missing_policy_or_service() {
    if !have(&["dbus-daemon"]) {
        return;
    }
    let (_bus, _service, polkit) = with_polkit(FakePolkit::default()).await;
    assert_eq!(
        polkit.availability().await,
        Availability::PolicyNotInstalled
    );
    assert!(matches!(
        polkit.authorize().await,
        Err(PolkitError::PolicyNotInstalled)
    ));

    let bus = Bus::start();
    let polkit = Polkit::with_connection(bus.connect().await);
    assert_eq!(polkit.availability().await, Availability::NoPolkit);
}

#[tokio::test]
async fn polkit_dialog_closes_when_nobody_waits() {
    if !have(&["dbus-daemon"]) {
        return;
    }
    let fake = FakePolkit {
        installed: true,
        hang: true,
        ..Default::default()
    };
    let cancelled = fake.cancelled.clone();
    let (_bus, _service, polkit) = with_polkit(fake).await;
    assert!(
        timeout(Duration::from_millis(300), polkit.authorize())
            .await
            .is_err()
    );
    eventually("polkit was not told", async || {
        cancelled.lock().unwrap().len() == 1
    })
    .await;
}

// tray

struct FakeWatcher(mpsc::UnboundedSender<String>);

#[interface(name = "org.kde.StatusNotifierWatcher")]
impl FakeWatcher {
    fn register_status_notifier_item(&self, service: String) {
        self.0.send(service).unwrap();
    }
}

type Layout = (i32, HashMap<String, OwnedVariant>, Vec<OwnedVariant>);

/// The menu as a tray host reads it: id, label, enabled.
async fn menu(host: &Connection, item: &str) -> Vec<(i32, String, bool)> {
    let reply = host
        .call_method(
            Some(item),
            "/MenuBar",
            Some("com.canonical.dbusmenu"),
            "GetLayout",
            &(0, -1, Vec::<String>::new()),
        )
        .await
        .unwrap();
    let (_, (root, properties, children)): (u32, Layout) = reply.body().deserialize().unwrap();
    assert_eq!(root, 0);
    assert_eq!(
        properties["children-display"]
            .downcast_ref::<&str>()
            .unwrap(),
        "submenu"
    );
    let children = children
        .into_iter()
        .map(|child| Layout::try_from(child).unwrap());
    children
        .filter(|(_, p, _)| !p.contains_key("type"))
        .map(|(id, p, _)| {
            (
                id,
                p["label"].downcast_ref::<&str>().unwrap().into(),
                p["enabled"].downcast_ref().unwrap(),
            )
        })
        .collect()
}

async fn icon(host: &Connection, item: &str) -> String {
    let proxy = zbus::Proxy::new(
        host,
        item.to_owned(),
        "/StatusNotifierItem",
        "org.kde.StatusNotifierItem",
    );
    let proxy: zbus::Proxy<'_> = proxy.await.unwrap();
    proxy.get_property("IconName").await.unwrap()
}

#[tokio::test]
async fn tray_survives_its_host_and_reports_clicks() {
    if !have(&["dbus-daemon"]) {
        return;
    }
    let bus = Bus::start();
    let named = |name: &str| TrayIcon {
        name: name.into(),
        pixmaps: Vec::new(),
    };
    let icons = TrayIcons {
        locked: named("fastwarden-locked"),
        unlocked: named("fastwarden"),
    };
    let account = |id: &str, locked| TrayAccount {
        id: id.into(),
        label: format!("{id}_x@example.com"),
        locked,
    };
    let state = TrayState {
        locked: true,
        accounts: vec![account("a", true)],
        ..Default::default()
    };
    let (tray, mut events) = Tray::start_on(bus.builder(), icons, TrayLabels::default(), state)
        .await
        .unwrap();
    assert!(!*tray.hosted().borrow());

    // The host appears late, goes away and comes back.
    let (sender, mut registered) = mpsc::unbounded_channel();
    let mut host = None;
    let mut item = String::new();
    for _ in 0..2 {
        drop(host.take());
        eventually("the tray missed that its host left", async || {
            !*tray.hosted().borrow()
        })
        .await;
        let started = bus
            .builder()
            .serve_at("/StatusNotifierWatcher", FakeWatcher(sender.clone()))
            .name("org.kde.StatusNotifierWatcher")
            .build();
        host = Some(started.await.unwrap());
        item = next(&mut registered).await;
        eventually("the tray does not know its host", async || {
            *tray.hosted().borrow()
        })
        .await;
    }
    let host = host.unwrap();
    assert_eq!(icon(&host, &item).await, "fastwarden-locked");
    let labels: Vec<_> = menu(&host, &item)
        .await
        .into_iter()
        .map(|(_, label, on)| (label, on))
        .collect();
    let expected = [
        ("Show Fastwarden", true),
        ("Quick access", true),
        ("Lock all", false),
        ("Password generator", true),
        ("Quit", true),
    ];
    assert_eq!(labels, expected.map(|(label, on)| (label.to_owned(), on)));

    let accounts = vec![account("a", true), account("b", false)];
    tray.update(TrayState {
        locked: false,
        accounts,
        ..Default::default()
    });
    eventually("the icon did not change", async || {
        icon(&host, &item).await == "fastwarden"
    })
    .await;
    let items = menu(&host, &item).await;
    let second = items
        .iter()
        .find(|(_, label, _)| label == "Lock b__x@example.com")
        .unwrap();
    assert!(second.2);
    assert!(
        !items
            .iter()
            .find(|(_, label, _)| label == "Lock a__x@example.com")
            .unwrap()
            .2
    );

    let click = async |id: i32| {
        let click = (id, "clicked", Variant::from(0), 0u32);
        host.call_method(
            Some(item.as_str()),
            "/MenuBar",
            Some("com.canonical.dbusmenu"),
            "Event",
            &click,
        )
        .await
        .unwrap();
    };
    click(second.0).await;
    assert_eq!(next(&mut events).await, TrayEvent::LockAccount("b".into()));
    click(items.last().unwrap().0).await;
    assert_eq!(next(&mut events).await, TrayEvent::Quit);
    let to_item = async |method: &str, x: Option<&str>| {
        let (path, interface) = ("/StatusNotifierItem", Some("org.kde.StatusNotifierItem"));
        match x {
            Some(token) => host
                .call_method(Some(item.as_str()), path, interface, method, &token)
                .await
                .unwrap(),
            None => host
                .call_method(Some(item.as_str()), path, interface, method, &(1, 2))
                .await
                .unwrap(),
        };
    };
    to_item("ProvideXdgActivationToken", Some("token")).await;
    to_item("Activate", None).await;
    assert_eq!(
        next(&mut events).await,
        TrayEvent::Show {
            activation_token: Some("token".into())
        }
    );
}

// session

struct FakeLogin {
    inhibitors: mpsc::UnboundedSender<(String, std::os::unix::net::UnixStream)>,
}

const LOGIN_SESSION: &str = "/org/freedesktop/login1/session/_31";

#[interface(name = "org.freedesktop.login1.Manager")]
impl FakeLogin {
    fn inhibit(&self, what: &str, _who: &str, _why: &str, mode: &str) -> OwnedFd {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        self.inhibitors
            .send((format!("{what} {mode}"), ours))
            .unwrap();
        std::os::fd::OwnedFd::from(theirs).into()
    }

    fn get_session(&self, _id: &str) -> OwnedObjectPath {
        ObjectPath::try_from(LOGIN_SESSION).unwrap().into()
    }

    fn get_user(&self, _uid: u32) -> OwnedObjectPath {
        ObjectPath::try_from("/org/freedesktop/login1/user/me")
            .unwrap()
            .into()
    }

    #[zbus(signal)]
    async fn prepare_for_sleep(emitter: &SignalEmitter<'_>, start: bool) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn prepare_for_shutdown(emitter: &SignalEmitter<'_>, start: bool) -> zbus::Result<()>;
}

struct FakeLoginUser;

#[interface(name = "org.freedesktop.login1.User")]
impl FakeLoginUser {
    #[zbus(property)]
    fn display(&self) -> (String, OwnedObjectPath) {
        (
            "1".into(),
            ObjectPath::try_from(LOGIN_SESSION).unwrap().into(),
        )
    }
}

struct FakeLoginSession {
    locked: bool,
}

#[interface(name = "org.freedesktop.login1.Session")]
impl FakeLoginSession {
    #[zbus(property)]
    fn locked_hint(&self) -> bool {
        self.locked
    }

    #[zbus(signal)]
    async fn lock(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn unlock(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

/// Whether the other end still holds the inhibitor.
fn held(inhibitor: &std::os::unix::net::UnixStream) -> bool {
    inhibitor.set_nonblocking(true).unwrap();
    std::io::Read::read(&mut &*inhibitor, &mut [0]).is_err()
}

#[tokio::test]
async fn session_reports_sleep_and_locks() {
    if !have(&["dbus-daemon"]) {
        return;
    }
    let bus = Bus::start();
    let (sender, mut inhibitors) = mpsc::unbounded_channel();
    let login = bus
        .builder()
        .serve_at("/org/freedesktop/login1", FakeLogin { inhibitors: sender })
        .serve_at("/org/freedesktop/login1/user/me", FakeLoginUser)
        .serve_at(LOGIN_SESSION, FakeLoginSession { locked: false })
        .name("org.freedesktop.login1")
        .build()
        .await
        .unwrap();
    let savers = bus
        .builder()
        .name("org.freedesktop.ScreenSaver")
        .name("org.gnome.ScreenSaver")
        .build();
    let savers = savers.await.unwrap();
    let (watcher, mut events) =
        SessionWatcher::start_on(Some(bus.connect().await), Some(bus.connect().await)).await;

    // Sleep waits for us, and the next sleep does too.
    let manager = SignalEmitter::new(&login, "/org/freedesktop/login1").unwrap();
    let mut inhibitor = next(&mut inhibitors).await;
    for _ in 0..2 {
        assert_eq!(inhibitor.0, "sleep delay");
        assert!(held(&inhibitor.1));
        FakeLogin::prepare_for_sleep(&manager, true).await.unwrap();
        let SessionEvent::Sleep(delay) = next(&mut events).await else {
            panic!("not a sleep")
        };
        assert!(held(&inhibitor.1));
        drop(delay);
        // A program that another test just starts has a copy for a moment.
        eventually("sleep is still held off", async || !held(&inhibitor.1)).await;
        FakeLogin::prepare_for_sleep(&manager, false).await.unwrap();
        assert!(matches!(next(&mut events).await, SessionEvent::Wake));
        inhibitor = next(&mut inhibitors).await;
    }

    let session = SignalEmitter::new(&login, LOGIN_SESSION).unwrap();
    FakeLoginSession::lock(&session).await.unwrap();
    assert!(matches!(
        next(&mut events).await,
        SessionEvent::ScreenLocked
    ));
    FakeLoginSession::unlock(&session).await.unwrap();
    assert!(matches!(
        next(&mut events).await,
        SessionEvent::ScreenUnlocked
    ));

    let hint = login
        .object_server()
        .interface::<_, FakeLoginSession>(LOGIN_SESSION)
        .await
        .unwrap();
    for locked in [true, false] {
        hint.get_mut().await.locked = locked;
        hint.get()
            .await
            .locked_hint_changed(hint.signal_emitter())
            .await
            .unwrap();
        let event = next(&mut events).await;
        assert_eq!(
            matches!(event, SessionEvent::ScreenLocked),
            locked,
            "{event:?}"
        );
    }

    for (path, interface) in [
        (
            "/org/freedesktop/ScreenSaver",
            "org.freedesktop.ScreenSaver",
        ),
        ("/ScreenSaver", "org.freedesktop.ScreenSaver"),
        ("/org/gnome/ScreenSaver", "org.gnome.ScreenSaver"),
    ] {
        savers
            .emit_signal(None::<&str>, path, interface, "ActiveChanged", &true)
            .await
            .unwrap();
        assert!(
            matches!(next(&mut events).await, SessionEvent::ScreenLocked),
            "{path}"
        );
    }

    FakeLogin::prepare_for_shutdown(&manager, true)
        .await
        .unwrap();
    assert!(matches!(next(&mut events).await, SessionEvent::Logout));
    assert!(held(&inhibitor.1));
    drop(watcher);
    eventually("the inhibitor stayed", async || !held(&inhibitor.1)).await;
}

#[tokio::test]
async fn session_works_without_any_service() {
    if !have(&["dbus-daemon"]) {
        return;
    }
    let bus = Bus::start();
    let (_watcher, mut events) =
        SessionWatcher::start_on(Some(bus.connect().await), Some(bus.connect().await)).await;
    assert!(
        timeout(Duration::from_millis(100), events.recv())
            .await
            .is_err()
    );
}

// portal

struct FakeShortcuts {
    refuse: bool,
}

type ShortcutList = Vec<(String, HashMap<String, OwnedVariant>)>;

impl FakeShortcuts {
    /// Answers through the request object, as portals do.
    async fn respond(
        connection: &Connection,
        header: &Header<'_>,
        options: &HashMap<String, OwnedVariant>,
        code: u32,
        results: HashMap<&str, Variant<'_>>,
    ) -> OwnedObjectPath {
        let sender = header
            .sender()
            .unwrap()
            .trim_start_matches(':')
            .replace('.', "_");
        let token = options["handle_token"].downcast_ref::<&str>().unwrap();
        let path = format!("/org/freedesktop/portal/desktop/request/{sender}/{token}");
        let path = ObjectPath::try_from(path).unwrap();
        connection
            .emit_signal(
                header.sender(),
                &path,
                "org.freedesktop.portal.Request",
                "Response",
                &(code, results),
            )
            .await
            .unwrap();
        path.into()
    }
}

#[interface(name = "org.freedesktop.portal.GlobalShortcuts")]
impl FakeShortcuts {
    async fn create_session(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        options: HashMap<String, OwnedVariant>,
    ) -> OwnedObjectPath {
        let sender = header
            .sender()
            .unwrap()
            .trim_start_matches(':')
            .replace('.', "_");
        let token = options["session_handle_token"]
            .downcast_ref::<&str>()
            .unwrap();
        let session = format!("/org/freedesktop/portal/desktop/session/{sender}/{token}");
        let results = HashMap::from([("session_handle", Variant::from(session))]);
        Self::respond(connection, &header, &options, 0, results).await
    }

    async fn bind_shortcuts(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        session: ObjectPath<'_>,
        shortcuts: ShortcutList,
        _parent: &str,
        options: HashMap<String, OwnedVariant>,
    ) -> OwnedObjectPath {
        let bound: Vec<_> = shortcuts
            .iter()
            .map(|(id, info)| {
                let description = info["description"].downcast_ref::<&str>().unwrap();
                let keys = info["preferred_trigger"].downcast_ref::<&str>().unwrap();
                let info = [
                    ("description", Variant::from(description)),
                    ("trigger_description", Variant::from(keys)),
                ];
                (id.as_str(), HashMap::from(info))
            })
            .collect();
        let results = HashMap::from([("shortcuts", Variant::from(bound))]);
        let path = Self::respond(
            connection,
            &header,
            &options,
            u32::from(self.refuse),
            results,
        )
        .await;
        if !self.refuse {
            let emitter =
                SignalEmitter::new(connection, "/org/freedesktop/portal/desktop").unwrap();
            let token = Variant::from("focus").try_into_owned().unwrap();
            let options = HashMap::from([("activation_token".to_owned(), token)]);
            Self::activated(&emitter, session, "quick-access", 1, options)
                .await
                .unwrap();
        }
        path
    }

    #[zbus(property)]
    fn version(&self) -> u32 {
        1
    }

    #[zbus(signal)]
    async fn activated(
        emitter: &SignalEmitter<'_>,
        session: ObjectPath<'_>,
        id: &str,
        timestamp: u64,
        options: HashMap<String, OwnedVariant>,
    ) -> zbus::Result<()>;
}

async fn bind(refuse: bool) -> Result<(String, ShortcutEvent), PortalError> {
    let bus = Bus::start();
    let _service = bus
        .builder()
        .serve_at("/org/freedesktop/portal/desktop", FakeShortcuts { refuse })
        .name("org.freedesktop.portal.Desktop")
        .build()
        .await
        .unwrap();
    let portal = Portal::with_connection(bus.connect().await).await;
    let shortcut = Shortcut {
        id: "quick-access".into(),
        description: "Search the vault".into(),
        trigger: Some("CTRL+ALT+space".into()),
    };
    let (bound, mut events) = portal.bind_shortcuts(&[shortcut]).await?;
    Ok((bound.triggers()[0].keys.clone(), next(&mut events).await))
}

#[tokio::test]
async fn portal_shortcuts() {
    if !have(&["dbus-daemon"]) {
        return;
    }
    let (keys, event) = bind(false).await.unwrap();
    assert_eq!(keys, "CTRL+ALT+space");
    let pressed = ShortcutEvent::Pressed {
        id: "quick-access".into(),
        activation_token: Some("focus".into()),
    };
    assert_eq!(event, pressed);
    assert!(matches!(bind(true).await, Err(PortalError::Refused)));

    let bus = Bus::start();
    let portal = Portal::with_connection(bus.connect().await).await;
    assert!(matches!(
        portal.bind_shortcuts(&[]).await,
        Err(PortalError::Unavailable(_))
    ));
}

// keyring

/// Lets a real Chromium save its key in a real GNOME keyring, both in a temporary
/// home, and finds it again.
#[tokio::test(flavor = "multi_thread")]
async fn reads_the_key_of_chromium() {
    if !have(&["dbus-daemon", "gnome-keyring-daemon", "chromium"]) {
        return;
    }
    let bus = Bus::start();
    let home = tempfile::tempdir().unwrap();
    let runtime = home.path().join("run");
    fs::create_dir(&runtime).unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    let command = |program: &str| {
        let mut command = Sway::environment(Command::new(program), home.path());
        command
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("XDG_DATA_HOME", home.path().join("data"))
            .env("XDG_CONFIG_HOME", home.path().join(".config"))
            .env("DBUS_SESSION_BUS_ADDRESS", &bus.address)
            .env("DBUS_SYSTEM_BUS_ADDRESS", &bus.address)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    };
    let mut keyring = command("gnome-keyring-daemon");
    let keyring = keyring
        .args(["--foreground", "--unlock", "--components=secrets"])
        .stdin(Stdio::piped());
    let mut keyring = Running(keyring.spawn().unwrap());
    std::io::Write::write_all(&mut keyring.0.stdin.take().unwrap(), b"password").unwrap();
    let session = bus.connect().await;
    let dbus = fdo::DBusProxy::new(&session).await.unwrap();
    eventually("no keyring", async || {
        dbus.name_has_owner("org.freedesktop.secrets".try_into().unwrap())
            .await
            .unwrap()
    })
    .await;

    let data = home.path().join(".config/chromium");
    let mut chromium = command("chromium");
    chromium.args([
        "--headless=new",
        "--no-first-run",
        "--password-store=gnome-libsecret",
        "about:blank",
    ]);
    let _chromium = Running(
        chromium
            .arg(format!("--user-data-dir={}", data.display()))
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    let profiles = loop {
        let profiles = find_profiles(home.path());
        if !profiles.is_empty() || start.elapsed() > SOON * 4 {
            break profiles;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(profiles.len(), 1, "{profiles:?}");
    assert_eq!(profiles[0].browser, "Chromium");
    let storage = profiles[0].safe_storage.unwrap();
    let mut secret = None;
    while secret.is_none() && start.elapsed() < SOON * 4 {
        secret = safe_storage_secret_on(&session, storage).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Chromium makes 16 random bytes and saves them as base64.
    let secret = secret.expect("no secret");
    assert_eq!((secret.len(), secret.ends_with(b"==")), (24, true));
}

struct FakeKWallet;

#[interface(name = "org.kde.KWallet")]
impl FakeKWallet {
    #[zbus(name = "networkWallet")]
    fn network_wallet(&self) -> &str {
        "kdewallet"
    }
    #[zbus(name = "open")]
    fn open(&self, wallet: &str, _window: i64, _app: &str) -> i32 {
        if wallet == "kdewallet" { 7 } else { -1 }
    }
    #[zbus(name = "hasEntry")]
    fn has_entry(&self, handle: i32, folder: &str, key: &str, _app: &str) -> bool {
        (handle, folder, key) == (7, "Chromium Keys", "Chromium Safe Storage")
    }
    #[zbus(name = "readPassword")]
    fn read_password(&self, _handle: i32, _folder: &str, _key: &str, _app: &str) -> &str {
        "from the wallet"
    }
    #[zbus(name = "close")]
    fn close(&self, _handle: i32, _force: bool, _app: &str) -> i32 {
        0
    }
}

#[tokio::test]
async fn falls_back_to_kwallet() {
    if !have(&["dbus-daemon"]) {
        return;
    }
    let bus = Bus::start();
    let service = bus
        .builder()
        .serve_at("/modules/kwalletd6", FakeKWallet)
        .name("org.kde.kwalletd6");
    let _service = service.build().await.unwrap();
    let home = tempfile::tempdir().unwrap();
    for browser in ["chromium", "google-chrome"] {
        let profile = home.path().join(".config").join(browser).join("Default");
        fs::create_dir_all(&profile).unwrap();
        fs::write(profile.join("Login Data"), "").unwrap();
    }
    let session = bus.connect().await;
    let profiles = find_profiles(home.path());
    let chrome = safe_storage_secret_on(&session, profiles[0].safe_storage.unwrap()).await;
    assert!(
        chrome.is_err(),
        "there is neither an entry nor a Secret Service"
    );
    let chromium = safe_storage_secret_on(&session, profiles[1].safe_storage.unwrap())
        .await
        .unwrap();
    assert_eq!(chromium.unwrap().as_slice(), b"from the wallet");
}

// The real services of this computer

/// Only looks: no dialog, no change. Run it with `--ignored --nocapture`.
#[tokio::test]
#[ignore = "talks to the services of the real session"]
async fn looks_at_the_real_session() {
    // The portals have to accept a protected process.
    println!(
        "protection: {:?}",
        fastwarden_platform::hardening::protect_process().unwrap()
    );
    println!(
        "polkit: {:?}",
        Polkit::new().await.unwrap().availability().await
    );
    let session = Connection::session().await.unwrap();
    let state = AutostartUnit::new(&session)
        .await
        .unwrap()
        .state()
        .await
        .unwrap();
    println!("unit: {state:?}");
    assert!(matches!(
        state,
        UnitState::NotInstalled | UnitState::Disabled | UnitState::Enabled | UnitState::Managed
    ));
    let (_watcher, mut events) = SessionWatcher::start().await;
    let inhibitors = Command::new("systemd-inhibit")
        .args(["--list", "--no-pager"])
        .output()
        .unwrap();
    let inhibitors = String::from_utf8_lossy(&inhibitors.stdout).into_owned();
    println!(
        "{}",
        inhibitors
            .lines()
            .find(|line| line.contains("Fastwarden"))
            .expect("no inhibitor")
    );
    assert!(events.try_recv().is_err());
    let shortcuts =
        ashpd::desktop::global_shortcuts::GlobalShortcuts::with_connection(session).await;
    match shortcuts {
        Ok(portal) => println!(
            "portal session: {:?}",
            portal.create_session(Default::default()).await.map(drop)
        ),
        Err(error) => println!("no portal: {error}"),
    }
}

// Wayland

/// A Sway without a screen, in a runtime directory of its own.
struct Sway {
    dir: TempDir,
    socket: PathBuf,
    _process: Running,
}

impl Sway {
    fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let config = dir.path().join("config");
        fs::write(
            &config,
            "xwayland disable\nfocus_on_window_activation focus\n",
        )
        .unwrap();
        let process = Self::environment(Command::new("sway"), dir.path())
            .args(["--unsupported-gpu", "-c"])
            .arg(&config)
            .envs([
                ("WLR_BACKENDS", "headless"),
                ("WLR_RENDERER", "pixman"),
                ("WLR_LIBINPUT_NO_DEVICES", "1"),
            ])
            .stdout(Stdio::null())
            .stderr(fs::File::create(dir.path().join("log")).unwrap())
            .spawn()
            .unwrap();
        let process = Running(process);
        let start = Instant::now();
        let socket = loop {
            let mut names = fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| entry.unwrap().path());
            let is_socket = |path: &PathBuf| {
                let name = path.file_name().unwrap().to_str().unwrap();
                name.starts_with("wayland-") && !name.ends_with(".lock")
            };
            if let Some(socket) = names.find(is_socket)
                && std::os::unix::net::UnixStream::connect(&socket).is_ok()
            {
                break socket;
            }
            let log = || fs::read_to_string(dir.path().join("log")).unwrap_or_default();
            assert!(start.elapsed() < SOON * 2, "sway did not start: {}", log());
            std::thread::sleep(Duration::from_millis(50));
        };
        Self {
            dir,
            socket,
            _process: process,
        }
    }

    /// Leaves no way back to the real desktop.
    fn environment(mut command: Command, dir: &Path) -> Command {
        for name in [
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "SWAYSOCK",
            "DBUS_SESSION_BUS_ADDRESS",
            "HYPRLAND_INSTANCE_SIGNATURE",
        ] {
            command.env_remove(name);
        }
        command.envs(
            [
                "XDG_RUNTIME_DIR",
                "HOME",
                "XDG_CONFIG_HOME",
                "XDG_CACHE_HOME",
                "XDG_STATE_HOME",
            ]
            .map(|n| (n, dir)),
        );
        command
    }

    fn display(&self) -> WaylandDisplay {
        WaylandDisplay::at(&self.socket)
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Self::environment(Command::new(program), self.dir.path());
        command.env("WAYLAND_DISPLAY", &self.socket);
        command
    }

    fn run(&self, program: &str, args: &[&str]) -> Output {
        self.command(program).args(args).output().unwrap()
    }

    /// The text in the clipboard, as a pasting program gets it.
    fn paste(&self) -> Option<String> {
        let output = self.run("wl-paste", &["--no-newline"]);
        output
            .status
            .success()
            .then(|| String::from_utf8(output.stdout).unwrap())
    }

    fn copy_elsewhere(&self, text: &str) {
        // wl-copy stays in the background to serve the text, so it must not
        // inherit a pipe that someone waits on.
        let mut command = self.command("wl-copy");
        command
            .arg(text)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        assert!(command.status().unwrap().success());
    }
}

fn secret(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn clipboard_is_marked_and_cleared() {
    if !have(&["sway", "wl-copy", "wl-paste"]) {
        return;
    }
    let sway = Sway::start();
    let clipboard = Clipboard::start(&sway.display()).await.unwrap();
    let holding = clipboard.holding();

    clipboard
        .copy(secret("hunter2 é"), CopyOptions::default())
        .unwrap();
    eventually("not copied", async || {
        sway.paste().as_deref() == Some("hunter2 é")
    })
    .await;
    let types = String::from_utf8(sway.run("wl-paste", &["--list-types"]).stdout).unwrap();
    assert!(
        types.lines().any(|t| t == "x-kde-passwordManagerHint"),
        "{types}"
    );
    assert!(
        types.lines().any(|t| t == "text/plain;charset=utf-8"),
        "{types}"
    );
    let hint = sway.run(
        "wl-paste",
        &["--no-newline", "--type", "x-kde-passwordManagerHint"],
    );
    assert_eq!(hint.stdout, b"secret");
    clipboard.clear().await.unwrap();
    assert!(!*holding.borrow());
    eventually("not cleared", async || sway.paste().is_none()).await;

    // After the delay.
    let short = CopyOptions {
        clear_after: Some(Duration::from_millis(700)),
        paste_once: false,
    };
    clipboard.copy(secret("one"), short).unwrap();
    eventually("not copied", async || {
        sway.paste().as_deref() == Some("one")
    })
    .await;
    eventually("not cleared by the timer", async || sway.paste().is_none()).await;

    // Another text in between stays.
    clipboard.copy(secret("two"), short).unwrap();
    eventually("not copied", async || {
        sway.paste().as_deref() == Some("two")
    })
    .await;
    sway.copy_elsewhere("mine");
    eventually("the secret was kept", async || !*holding.borrow()).await;
    clipboard.clear().await.unwrap();
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(sway.paste().as_deref(), Some("mine"));

    // A clipboard manager that takes over our text does not save it.
    clipboard
        .copy(secret("three"), CopyOptions::default())
        .unwrap();
    eventually("not copied", async || {
        sway.paste().as_deref() == Some("three")
    })
    .await;
    sway.copy_elsewhere("three");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(*holding.borrow());
    clipboard.clear().await.unwrap();
    eventually("the copy of the manager stayed", async || {
        sway.paste().is_none()
    })
    .await;

    // Larger than a pipe.
    let long = "x".repeat(300_000);
    clipboard
        .copy(secret(&long), CopyOptions::default())
        .unwrap();
    eventually("not copied", async || {
        sway.paste().as_deref() == Some(&*long)
    })
    .await;

    // Once.
    let once = CopyOptions {
        clear_after: None,
        paste_once: true,
    };
    clipboard.copy(secret("four"), once).unwrap();
    eventually("not copied", async || {
        sway.paste().as_deref() == Some("four")
    })
    .await;
    assert_eq!(sway.paste(), None);

    // At exit.
    clipboard
        .copy(secret("five"), CopyOptions::default())
        .unwrap();
    eventually("not copied", async || {
        sway.paste().as_deref() == Some("five")
    })
    .await;
    drop(clipboard);
    assert_eq!(sway.paste(), None);
}

#[derive(Clone, Default)]
struct FakeWindow(Arc<Mutex<String>>);

impl WindowClipboard for FakeWindow {
    fn write(&self, text: Zeroizing<String>) -> BoxFuture<'_, ()> {
        self.0.lock().unwrap().clone_from(&text);
        Box::pin(async {})
    }
    fn read(&self) -> BoxFuture<'_, Option<Zeroizing<String>>> {
        let text = secret(&self.0.lock().unwrap());
        Box::pin(async { Some(text) })
    }
}

#[tokio::test]
async fn clipboard_fallback_clears_only_our_text() {
    let window = FakeWindow::default();
    let now = || window.0.lock().unwrap().clone();
    let clipboard = Clipboard::with_fallback(window.clone());
    let short = CopyOptions {
        clear_after: Some(Duration::from_millis(100)),
        paste_once: false,
    };
    clipboard.copy(secret("one"), short).unwrap();
    eventually("not copied", async || now() == "one").await;
    eventually("not cleared", async || now().is_empty()).await;
    clipboard.copy(secret("two"), short).unwrap();
    eventually("not copied", async || now() == "two").await;
    *window.0.lock().unwrap() = "mine".into();
    clipboard.clear().await.unwrap();
    assert_eq!(now(), "mine");
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_and_back() {
    if !have(&["sway", "wtype"]) {
        return;
    }
    let sway = Sway::start();
    let (monitor, mut events) = IdleMonitor::start(&sway.display(), Duration::from_millis(500))
        .await
        .unwrap();
    assert_eq!(next(&mut events).await, IdleEvent::Idle);
    assert!(sway.run("wtype", &["a"]).status.success());
    assert_eq!(next(&mut events).await, IdleEvent::Active);
    assert_eq!(next(&mut events).await, IdleEvent::Idle);
    monitor.set_timeout(Duration::from_secs(3600)).unwrap();
    assert_eq!(next(&mut events).await, IdleEvent::Active);
    assert!(
        timeout(Duration::from_millis(900), events.recv())
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn types_a_login_into_the_focused_window() {
    if !have(&["sway", "foot"]) {
        return;
    }
    let sway = Sway::start();
    let typed = sway.dir.path().join("typed");
    let ready = sway.dir.path().join("ready");
    // -icanon hands over each key at once, and -icrnl tells Enter from a newline.
    let script = format!(
        "stty -icanon -icrnl -echo; touch {}; exec cat > {}",
        ready.display(),
        typed.display()
    );
    // A busy machine can need more than one try right after the start.
    eventually("sway gave no answer", async || {
        matches!(ActiveWindow::find(&sway.display()).await, Ok(None))
    })
    .await;
    let _foot = Running(
        sway.command("foot")
            .env("LC_ALL", "C.UTF-8")
            .args(["--title=A page", "sh", "-c", &script])
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    eventually("foot did not start", async || ready.exists()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let window = ActiveWindow::find(&sway.display()).await.unwrap().unwrap();
    assert_eq!(
        (window.app_id.as_str(), window.title.as_str()),
        ("foot", "A page")
    );

    let autotype = Autotype::start(&sway.display(), None).await.unwrap();
    assert_eq!(autotype.method(), Method::VirtualKeyboard);
    // More different characters than one keymap holds, from several scripts.
    let every: String = (' '..='~').chain("éßñ€жλ中😀".chars()).collect();
    let text = autotype::login_text("me@example.com", &every, true);
    let expected = text.replace('\n', "\r");
    autotype.type_text(text).await.unwrap();
    let now = || fs::read_to_string(&typed).unwrap_or_default();
    let start = Instant::now();
    while now() != expected && start.elapsed() < SOON {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(now(), expected);
}

#[tokio::test]
async fn a_missing_compositor_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let display = WaylandDisplay::at(dir.path().join("wayland-0"));
    assert!(matches!(
        Clipboard::start(&display).await,
        Err(WaylandError::NoDisplay(_))
    ));
}

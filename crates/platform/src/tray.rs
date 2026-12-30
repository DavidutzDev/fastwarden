//! The tray icon: StatusNotifierItem and com.canonical.dbusmenu.
//!
//! The icon registers with the tray host whenever one appears, so it survives a
//! bar that starts late or restarts.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use futures_util::StreamExt;
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
};
use zbus::{
    Connection, ObjectPath, OwnedVariant, Variant, connection, fdo, interface, names::BusName,
    object_server::SignalEmitter, proxy,
};

const WATCHER: &str = "org.kde.StatusNotifierWatcher";
const ITEM_PATH: &str = "/StatusNotifierItem";
const MENU_PATH: &str = "/MenuBar";

/// An image in the format of the tray protocol.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pixmap {
    pub width: i32,
    pub height: i32,
    /// Four bytes per pixel: alpha, red, green, blue.
    pub argb: Vec<u8>,
}

/// An icon by name, by image, or both. Hosts prefer the name when their theme has it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrayIcon {
    pub name: String,
    pub pixmaps: Vec<Pixmap>,
}

#[derive(Clone, Debug)]
pub struct TrayIcons {
    pub locked: TrayIcon,
    pub unlocked: TrayIcon,
}

/// The texts of the menu.
#[derive(Clone, Debug)]
pub struct TrayLabels {
    pub show: String,
    pub quick_access: String,
    /// Locks every account.
    pub lock: String,
    /// `{}` stands for the account.
    pub lock_account: String,
    pub generator: String,
    pub quit: String,
}

impl Default for TrayLabels {
    fn default() -> Self {
        Self {
            show: "Show Fastwarden".into(),
            quick_access: "Quick access".into(),
            lock: "Lock all".into(),
            lock_account: "Lock {}".into(),
            generator: "Password generator".into(),
            quit: "Quit".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrayAccount {
    pub id: String,
    pub label: String,
    pub locked: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrayState {
    /// No account is unlocked.
    pub locked: bool,
    pub tooltip: String,
    /// Listed in the menu when there are at least two.
    pub accounts: Vec<TrayAccount>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrayEvent {
    /// The icon was clicked, or "Show" was chosen.
    Show {
        /// Lets the window take the focus on Wayland. Few hosts send one.
        activation_token: Option<String>,
    },
    QuickAccess {
        activation_token: Option<String>,
    },
    Lock,
    LockAccount(String),
    Generator,
    Quit,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Show,
    QuickAccess,
    Lock,
    Generator,
    Quit,
}

const SEPARATOR_ABOVE: i32 = 10;
const SEPARATOR_BELOW: i32 = 11;
const FIRST_ACCOUNT: i32 = 100;

struct Inner {
    icons: TrayIcons,
    labels: TrayLabels,
    state: TrayState,
    /// Counts menu layouts.
    revision: u32,
    /// Menu ids of accounts. An account keeps its id for good, so a click that
    /// crosses an update cannot lock another one.
    account_ids: HashMap<String, i32>,
    activation_token: Option<String>,
    events: mpsc::UnboundedSender<TrayEvent>,
}

type Properties = HashMap<String, OwnedVariant>;

/// `(ia{sv}av)`, where the last part holds further layouts.
type Layout = (i32, Properties, Vec<OwnedVariant>);

impl Inner {
    fn icon(&self) -> &TrayIcon {
        if self.state.locked {
            &self.icons.locked
        } else {
            &self.icons.unlocked
        }
    }

    fn set_state(&mut self, state: TrayState) {
        for account in &state.accounts {
            let next = FIRST_ACCOUNT + i32::try_from(self.account_ids.len()).unwrap_or(0);
            self.account_ids.entry(account.id.clone()).or_insert(next);
        }
        self.state = state;
        self.revision = self.revision.wrapping_add(1);
    }

    fn items(&self) -> Vec<(i32, Properties)> {
        let item = |id: i32, label: &str, enabled: bool| {
            // An underscore marks the access key, and mail addresses have them.
            let label = label.replace('_', "__");
            (
                id,
                properties([("label", label.into()), ("enabled", enabled.into())]),
            )
        };
        let separator = |id| (id, properties([("type", "separator".into())]));
        let labels = &self.labels;

        let mut items = vec![
            item(Action::Show.id(), &labels.show, true),
            item(Action::QuickAccess.id(), &labels.quick_access, true),
            separator(SEPARATOR_ABOVE),
        ];
        items.push(item(Action::Lock.id(), &labels.lock, !self.state.locked));
        if self.state.accounts.len() > 1 {
            for account in &self.state.accounts {
                let label = labels.lock_account.replace("{}", &account.label);
                items.push(item(self.account_ids[&account.id], &label, !account.locked));
            }
        }
        items.push(item(Action::Generator.id(), &labels.generator, true));
        items.push(separator(SEPARATOR_BELOW));
        items.push(item(Action::Quit.id(), &labels.quit, true));
        items
    }

    fn click(&mut self, id: i32) {
        let event = match Action::from_id(id) {
            Some(Action::Show) => TrayEvent::Show {
                activation_token: self.activation_token.take(),
            },
            Some(Action::QuickAccess) => TrayEvent::QuickAccess {
                activation_token: self.activation_token.take(),
            },
            Some(Action::Lock) => TrayEvent::Lock,
            Some(Action::Generator) => TrayEvent::Generator,
            Some(Action::Quit) => TrayEvent::Quit,
            None => match self.account_ids.iter().find(|(_, menu)| **menu == id) {
                Some((account, _)) => TrayEvent::LockAccount(account.clone()),
                None => return,
            },
        };
        let _ = self.events.send(event);
    }
}

impl Action {
    fn id(self) -> i32 {
        self as i32 + 1
    }

    fn from_id(id: i32) -> Option<Self> {
        [
            Self::Show,
            Self::QuickAccess,
            Self::Lock,
            Self::Generator,
            Self::Quit,
        ]
        .into_iter()
        .find(|action| action.id() == id)
    }
}

fn properties<const N: usize>(entries: [(&str, Variant<'static>); N]) -> Properties {
    // Only file descriptors can fail to convert, and there are none.
    entries
        .into_iter()
        .filter_map(|(k, v)| Some((k.to_owned(), v.try_into_owned().ok()?)))
        .collect()
}

#[derive(Clone)]
struct Shared(Arc<Mutex<Inner>>);

impl Shared {
    fn get(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Item(Shared);

type PixmapTuple = (i32, i32, Vec<u8>);

fn pixmaps(icon: &TrayIcon) -> Vec<PixmapTuple> {
    icon.pixmaps
        .iter()
        .map(|p| (p.width, p.height, p.argb.clone()))
        .collect()
}

#[interface(name = "org.kde.StatusNotifierItem")]
impl Item {
    fn activate(&self, _x: i32, _y: i32) {
        self.0.get().click(Action::Show.id());
    }

    fn secondary_activate(&self, _x: i32, _y: i32) {
        self.0.get().click(Action::Show.id());
    }

    fn context_menu(&self, _x: i32, _y: i32) {}

    fn scroll(&self, _delta: i32, _orientation: &str) {}

    fn provide_xdg_activation_token(&self, token: String) {
        self.0.get().activation_token = Some(token);
    }

    #[zbus(property)]
    fn category(&self) -> &str {
        "ApplicationStatus"
    }

    #[zbus(property)]
    fn id(&self) -> &str {
        crate::APP_ID
    }

    #[zbus(property)]
    fn title(&self) -> &str {
        "Fastwarden"
    }

    #[zbus(property)]
    fn status(&self) -> &str {
        "Active"
    }

    #[zbus(property)]
    fn window_id(&self) -> i32 {
        0
    }

    #[zbus(property)]
    fn icon_name(&self) -> String {
        self.0.get().icon().name.clone()
    }

    #[zbus(property)]
    fn icon_pixmap(&self) -> Vec<PixmapTuple> {
        pixmaps(self.0.get().icon())
    }

    #[zbus(property)]
    fn overlay_icon_name(&self) -> &str {
        ""
    }

    #[zbus(property)]
    fn overlay_icon_pixmap(&self) -> Vec<PixmapTuple> {
        Vec::new()
    }

    #[zbus(property)]
    fn attention_icon_name(&self) -> &str {
        ""
    }

    #[zbus(property)]
    fn attention_icon_pixmap(&self) -> Vec<PixmapTuple> {
        Vec::new()
    }

    #[zbus(property)]
    fn attention_movie_name(&self) -> &str {
        ""
    }

    #[zbus(property)]
    fn tool_tip(&self) -> (String, Vec<PixmapTuple>, String, String) {
        (
            String::new(),
            Vec::new(),
            "Fastwarden".into(),
            self.0.get().state.tooltip.clone(),
        )
    }

    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn menu(&self) -> ObjectPath<'_> {
        ObjectPath::from_static_str_unchecked(MENU_PATH)
    }

    #[zbus(signal)]
    async fn new_icon(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_tool_tip(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

struct Menu(Shared);

#[interface(name = "com.canonical.dbusmenu")]
impl Menu {
    fn get_layout(
        &self,
        parent_id: i32,
        recursion_depth: i32,
        property_names: Vec<String>,
    ) -> fdo::Result<(u32, Layout)> {
        let inner = self.0.get();
        let items = inner.items();
        if parent_id != 0 {
            let (id, all) = items
                .into_iter()
                .find(|(id, _)| *id == parent_id)
                .ok_or_else(|| fdo::Error::InvalidArgs("no such menu item".into()))?;
            return Ok((inner.revision, (id, only(all, &property_names), Vec::new())));
        }
        let children = if recursion_depth == 0 {
            Vec::new()
        } else {
            items
        };
        let children = children
            .into_iter()
            .filter_map(|(id, all)| {
                let layout: Layout = (id, only(all, &property_names), Vec::new());
                Variant::from(layout).try_into_owned().ok()
            })
            .collect();
        let root = properties([("children-display", "submenu".into())]);
        Ok((inner.revision, (0, root, children)))
    }

    fn get_group_properties(
        &self,
        ids: Vec<i32>,
        property_names: Vec<String>,
    ) -> Vec<(i32, Properties)> {
        let items = self.0.get().items();
        let wanted = items
            .into_iter()
            .filter(|(id, _)| ids.is_empty() || ids.contains(id));
        wanted
            .map(|(id, all)| (id, only(all, &property_names)))
            .collect()
    }

    fn get_property(&self, id: i32, name: &str) -> fdo::Result<OwnedVariant> {
        let items = self.0.get().items();
        let found = items
            .into_iter()
            .find(|(item, _)| *item == id)
            .and_then(|(_, mut all)| all.remove(name));
        found.ok_or_else(|| fdo::Error::InvalidArgs("no such property".into()))
    }

    fn event(&self, id: i32, event_id: &str, _data: Variant<'_>, _timestamp: u32) {
        if event_id == "clicked" {
            self.0.get().click(id);
        }
    }

    fn event_group(&self, events: Vec<(i32, String, OwnedVariant, u32)>) -> Vec<i32> {
        for (id, event_id, _, _) in events {
            if event_id == "clicked" {
                self.0.get().click(id);
            }
        }
        Vec::new()
    }

    fn about_to_show(&self, _id: i32) -> bool {
        false
    }

    #[zbus(out_args("updates_needed", "id_errors"))]
    fn about_to_show_group(&self, _ids: Vec<i32>) -> (Vec<i32>, Vec<i32>) {
        (Vec::new(), Vec::new())
    }

    #[zbus(property)]
    fn version(&self) -> u32 {
        3
    }

    #[zbus(property)]
    fn text_direction(&self) -> &str {
        "ltr"
    }

    #[zbus(property)]
    fn status(&self) -> &str {
        "normal"
    }

    #[zbus(property)]
    fn icon_theme_path(&self) -> Vec<String> {
        Vec::new()
    }

    #[zbus(signal)]
    async fn layout_updated(
        emitter: &SignalEmitter<'_>,
        revision: u32,
        parent: i32,
    ) -> zbus::Result<()>;
}

fn only(mut all: Properties, names: &[String]) -> Properties {
    if !names.is_empty() {
        all.retain(|name, _| names.contains(name));
    }
    all
}

#[proxy(
    interface = "org.kde.StatusNotifierWatcher",
    default_service = "org.kde.StatusNotifierWatcher",
    default_path = "/StatusNotifierWatcher"
)]
trait StatusNotifierWatcher {
    fn register_status_notifier_item(&self, service: &str) -> zbus::Result<()>;
}

/// The icon. It disappears when this is dropped.
#[derive(Debug)]
pub struct Tray {
    updates: mpsc::UnboundedSender<TrayState>,
    hosted: watch::Receiver<bool>,
    task: JoinHandle<()>,
}

impl Tray {
    /// Shows the icon on the session bus.
    pub async fn start(
        icons: TrayIcons,
        labels: TrayLabels,
        state: TrayState,
    ) -> zbus::Result<(Self, mpsc::UnboundedReceiver<TrayEvent>)> {
        Self::start_on(connection::Builder::session(), icons, labels, state).await
    }

    /// Shows the icon on another bus.
    pub async fn start_on(
        bus: connection::Builder<'_>,
        icons: TrayIcons,
        labels: TrayLabels,
        state: TrayState,
    ) -> zbus::Result<(Self, mpsc::UnboundedReceiver<TrayEvent>)> {
        let (events, receiver) = mpsc::unbounded_channel();
        let mut inner = Inner {
            icons,
            labels,
            state: TrayState::default(),
            revision: 0,
            account_ids: HashMap::new(),
            activation_token: None,
            events,
        };
        inner.set_state(state);
        let shared = Shared(Arc::new(Mutex::new(inner)));
        // The name is part of the protocol: some hosts read the pid out of it.
        let name = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
        let connection = bus
            .serve_at(ITEM_PATH, Item(shared.clone()))
            .serve_at(MENU_PATH, Menu(shared.clone()))
            .name(name.clone())
            .build()
            .await?;
        let dbus = fdo::DBusProxy::new(&connection).await?;
        let owners = dbus
            .receive_name_owner_changed_with_args(&[(0, WATCHER)])
            .await?;
        let present = dbus.name_has_owner(BusName::try_from(WATCHER)?).await?;

        let (hosted_sender, hosted) = watch::channel(false);
        if present {
            hosted_sender.send_replace(register(&connection, &name).await);
        }
        let (updates, update_receiver) = mpsc::unbounded_channel();
        let task = tokio::spawn(run(
            connection,
            name,
            shared,
            owners,
            hosted_sender,
            update_receiver,
        ));
        Ok((
            Self {
                updates,
                hosted,
                task,
            },
            receiver,
        ))
    }

    /// Changes the icon and the menu.
    pub fn update(&self, state: TrayState) {
        let _ = self.updates.send(state);
    }

    /// Whether a tray host shows the icon right now. Without one, closing the
    /// window leaves no visible way back.
    pub fn hosted(&self) -> watch::Receiver<bool> {
        self.hosted.clone()
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn register(connection: &Connection, name: &str) -> bool {
    let registered = async {
        let watcher: StatusNotifierWatcherProxy<'_> =
            StatusNotifierWatcherProxy::new(connection).await?;
        watcher.register_status_notifier_item(name).await
    };
    registered
        .await
        .inspect_err(|error| tracing::warn!(%error, "the tray refused the icon"))
        .is_ok()
}

async fn run(
    connection: Connection,
    name: String,
    shared: Shared,
    mut owners: fdo::NameOwnerChangedStream,
    hosted: watch::Sender<bool>,
    mut updates: mpsc::UnboundedReceiver<TrayState>,
) {
    loop {
        tokio::select! {
            Some(change) = owners.next() => {
                let present = change.args().is_ok_and(|args| args.new_owner().is_some());
                hosted.send_replace(present && register(&connection, &name).await);
            }
            Some(state) = updates.recv() => {
                let revision = {
                    let mut inner = shared.get();
                    if inner.state == state {
                        continue;
                    }
                    inner.set_state(state);
                    inner.revision
                };
                if let Err(error) = announce(&connection, revision).await {
                    tracing::warn!(%error, "the tray icon could not be updated");
                }
            }
            else => return,
        }
    }
}

async fn announce(connection: &Connection, revision: u32) -> zbus::Result<()> {
    let item = SignalEmitter::new(connection, ITEM_PATH)?;
    Item::new_icon(&item).await?;
    Item::new_tool_tip(&item).await?;
    let menu = SignalEmitter::new(connection, MENU_PATH)?;
    Menu::layout_updated(&menu, revision, 0).await
}

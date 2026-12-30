//! The tray icon: open or locked, and what its menu does.

use fastwarden_core::LockState;
use fastwarden_platform::tray::{
    Pixmap, Tray, TrayAccount, TrayEvent, TrayIcon, TrayIcons, TrayLabels, TrayState,
};
use gpui_kit::*;

use crate::{
    app, quick_access,
    shell::{Page, Shell},
    system::on_runtime,
    tr,
};

/// Readable on light and on dark panels, for hosts that do not recolor.
const GRAY: &str = "#8a8f98";

pub struct TrayLink {
    shell: Entity<Shell>,
    /// The language of the menu while the icon is on. A change needs a new icon:
    /// the texts are fixed at the start.
    language: Option<Option<String>>,
    start: usize,
    tray: Option<Tray>,
    _follows: Subscription,
}

fn icon(name: &str, svg: &str, cx: &App) -> TrayIcon {
    // As in the file, for hosts without our icon theme.
    let svg = svg.replace("#2e3436", GRAY);
    let pixmaps = [1.5, 3.]
        .into_iter()
        .filter_map(|scale| {
            let image = cx
                .svg_renderer()
                .render_single_frame(svg.as_bytes(), scale)
                .inspect_err(|error| tracing::warn!("tray icon: {error}"))
                .ok()?;
            let size = image.size(0);
            Some(Pixmap {
                width: size.width.0,
                height: size.height.0,
                // From blue, green, red, alpha.
                argb: image
                    .as_bytes(0)?
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .flat_map(|pixel| [pixel[3], pixel[2], pixel[1], pixel[0]])
                    .collect(),
            })
        })
        .collect();
    TrayIcon {
        name: name.into(),
        pixmaps,
    }
}

fn icons(cx: &App) -> TrayIcons {
    macro_rules! file {
        ($name:literal) => {
            icon(
                $name,
                include_str!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../assets/logo/",
                    $name,
                    ".svg"
                )),
                cx,
            )
        };
    }
    TrayIcons {
        locked: file!("org.fastwarden.Fastwarden-locked-symbolic"),
        unlocked: file!("org.fastwarden.Fastwarden-unlocked-symbolic"),
    }
}

fn labels() -> TrayLabels {
    TrayLabels {
        show: tr!("tray-show").to_string(),
        quick_access: tr!("quick-access").to_string(),
        lock: tr!("lock-all").to_string(),
        lock_account: tr!("tray-lock-account", account = "{}").to_string(),
        generator: tr!("tray-generator").to_string(),
        quit: tr!("quit").to_string(),
    }
}

impl TrayLink {
    pub fn new(cx: &mut Context<Self>) -> Self {
        let shell = Shell::global(cx);
        let mut link = Self {
            _follows: cx.observe(&shell, |this, _, cx| this.follow(cx)),
            shell,
            language: None,
            start: 0,
            tray: None,
        };
        link.follow(cx);
        link
    }

    fn state(&self, cx: &App) -> TrayState {
        let accounts = &self.shell.read(cx).accounts;
        let locked = !accounts
            .iter()
            .any(|account| account.state == LockState::Unlocked);
        TrayState {
            locked,
            tooltip: if locked {
                tr!("tray-locked").to_string()
            } else {
                tr!("tray-unlocked").to_string()
            },
            accounts: accounts
                .iter()
                .filter(|account| account.state != LockState::SignedOut)
                .map(|account| TrayAccount {
                    id: account.id.to_string(),
                    label: account.email.clone(),
                    locked: account.state == LockState::Locked,
                })
                .collect(),
        }
    }

    fn follow(&mut self, cx: &mut Context<Self>) {
        let settings = &self.shell.read(cx).settings;
        let wanted = settings.tray_icon.then(|| settings.language.clone());
        if wanted != self.language {
            self.language = wanted.clone();
            self.start += 1;
            self.tray = None;
            if wanted.is_some() {
                self.show(cx);
            }
        } else if let Some(tray) = &self.tray {
            tray.update(self.state(cx));
        }
    }

    fn show(&mut self, cx: &mut Context<Self>) {
        let (start, icons, labels, state) = (self.start, icons(cx), labels(), self.state(cx));
        cx.spawn(async move |this, cx| {
            let started = on_runtime(Tray::start(icons, labels, state)).await;
            let events = this.update(cx, |this, cx| {
                if this.start != start {
                    return None;
                }
                match started {
                    Ok((tray, events)) => {
                        // It may have changed since.
                        tray.update(this.state(cx));
                        this.tray = Some(tray);
                        Some(events)
                    }
                    Err(error) => {
                        tracing::warn!("no tray icon: {error}");
                        None
                    }
                }
            });
            let Ok(Some(mut events)) = events else { return };
            while let Some(event) = events.recv().await {
                cx.update(|cx| obey(event, cx));
            }
        })
        .detach();
    }
}

fn obey(event: TrayEvent, cx: &mut App) {
    let shell = Shell::global(cx);
    let backend = shell.read(cx).backend.clone();
    match event {
        TrayEvent::Show { activation_token } => app::show_window(activation_token, cx),
        TrayEvent::QuickAccess { .. } => quick_access::toggle(cx),
        TrayEvent::Lock => cx
            .background_spawn(async move {
                if let Err(error) = backend.lock_all().await {
                    tracing::warn!("lock from the tray: {error}");
                }
            })
            .detach(),
        TrayEvent::LockAccount(id) => {
            let account = shell
                .read(cx)
                .accounts
                .iter()
                .find(|account| account.id.to_string() == id)
                .map(|account| account.id);
            if let Some(account) = account {
                cx.background_spawn(async move {
                    if let Err(error) = backend.lock(account).await {
                        tracing::warn!("lock from the tray: {error}");
                    }
                })
                .detach();
            }
        }
        TrayEvent::Generator => {
            shell.update(cx, |shell, cx| shell.go(Some(Page::Generator), cx));
            app::show_window(None, cx);
        }
        // An item with changes asks first.
        TrayEvent::Quit => cx.dispatch_action(&app::Quit),
    }
}

//! Settings. The Account section is about the active account, the others are the
//! same for every account.
//!
//! Each section is a function that gives groups of rows; the page draws one
//! section, or during a search the rows of all of them that match. Changes go
//! through `Shell::update_settings` and come back as an event, so the page keeps
//! no copy of them.

mod about;
mod account;
mod dialogs;
mod general;
mod integrations;
mod rows;
mod security;

use std::path::{Path, PathBuf};

use fastwarden_core::{AppSettings, Device, Error, LoginRequest};
use fastwarden_platform::browser::{Browser, ManifestState};
use gpui_kit::{
    component::{
        Sizable as _,
        input::{Input, InputEvent, InputState},
        scroll::ScrollableElement as _,
    },
    prelude::FluentBuilder as _,
    *,
};

use self::rows::{Change, Group, found};
use crate::{
    clipboard,
    kit::{Icon, TextScale as _, field, input, u},
    page_frame,
    shell::{COPIED, Page, Shell},
    system::{System, startup},
    theme::p,
    tr,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Section {
    #[default]
    Account,
    Security,
    General,
    Integrations,
    About,
}

impl Section {
    pub const ALL: [Self; 5] = [
        Self::Account,
        Self::Security,
        Self::General,
        Self::Integrations,
        Self::About,
    ];

    pub fn icon(self) -> Icon {
        match self {
            Self::Account => Icon::User,
            Self::Security => Icon::ShieldCheck,
            Self::General => Icon::Sliders,
            Self::Integrations => Icon::Plugs,
            Self::About => Icon::Info,
        }
    }

    pub fn label(self) -> SharedString {
        match self {
            Self::Account => tr!("settings-account"),
            Self::Security => tr!("settings-security"),
            Self::General => tr!("settings-general"),
            Self::Integrations => tr!("settings-integrations"),
            Self::About => tr!("settings-about"),
        }
    }
}

/// The section to open. Outside the page, so that it outlives the window.
#[derive(Default)]
struct Chosen {
    section: Section,
    /// Asked for from outside the page, so the focus has to come here.
    focus: bool,
}
impl Global for Chosen {}

/// Opens the settings at `section`.
pub fn show(section: Section, cx: &mut App) {
    cx.set_global(Chosen {
        section,
        focus: true,
    });
    Shell::global(cx).update(cx, |shell, cx| shell.go(Some(Page::Settings), cx));
}

actions!(settings, [FindSetting, OpenSettings]);

pub fn bind(cx: &mut App) {
    cx.bind_keys([KeyBinding::new("ctrl-,", OpenSettings, None)]);
    cx.on_action(|_: &OpenSettings, cx| {
        let shell = Shell::global(cx);
        if shell.read(cx).is_unlocked() {
            shell.update(cx, |shell, cx| shell.go(Some(Page::Settings), cx));
        }
    });
    cx.bind_keys(
        ["Settings", "Settings > Input"]
            .map(|context| KeyBinding::new("ctrl-f", FindSetting, Some(context))),
    );
}

/// What the server knows about the account's devices.
enum Devices {
    Loading,
    Failed(Error),
    Known(Vec<Device>, Vec<LoginRequest>),
}

enum Test {
    None,
    Running,
    Done(std::result::Result<crate::system::agent::Answer, SharedString>),
}

pub struct SettingsPage {
    shell: Entity<Shell>,
    search: Entity<InputState>,
    scroll: ScrollHandle,
    /// Why nothing of the app's settings can change here, if so.
    read_only: Option<PathBuf>,
    startup: Option<startup::Startup>,
    startup_error: Option<SharedString>,
    devices: Devices,
    browsers: Vec<(Browser, ManifestState)>,
    browser_error: Option<(Browser, SharedString)>,
    test: Test,
    /// Which snippet shows a check.
    copied: Option<&'static str>,
    /// Waiting for polkit.
    confirming: bool,
    _subscriptions: Vec<Subscription>,
}

impl SettingsPage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let shell = Shell::global(cx);
        let search = input::text(tr!("settings-search"), window, cx);
        search.update(cx, |search, cx| search.focus(window, cx));
        let system = System::get(cx);
        let demo = system.demo;
        let (agent, browser, shortcuts, requests, local) = (
            system.agent.clone(),
            system.browser.clone(),
            system.shortcuts.clone(),
            system.requests.clone(),
            system.local.clone(),
        );
        let mut page = Self {
            _subscriptions: vec![
                cx.observe_in(&shell, window, |this, _, window, cx| {
                    this.search.update(cx, |search, cx| {
                        search.set_placeholder(tr!("settings-search"), window, cx);
                    });
                    cx.notify();
                }),
                cx.observe_global_in::<Chosen>(window, |this, window, cx| {
                    if cx.global::<Chosen>().focus {
                        this.search
                            .update(cx, |search, cx| search.focus(window, cx));
                    }
                    this.scroll.set_offset(Point::default());
                    cx.notify();
                }),
                cx.subscribe(&search, |_, _, event, cx| {
                    if matches!(event, InputEvent::Change) {
                        cx.notify();
                    }
                }),
                cx.observe(&agent, |_, _, cx| cx.notify()),
                cx.observe(&local, |_, _, cx| cx.notify()),
                cx.observe(&browser, |this, _, cx| this.look_at_browsers(cx)),
                cx.observe(&shortcuts, |_, _, cx| cx.notify()),
                // An answered request changes the list.
                cx.observe(&requests, |this, _, cx| this.load_devices(cx)),
            ],
            shell,
            search,
            scroll: ScrollHandle::new(),
            read_only: crate::system::settings_file(demo).filter(|file| is_read_only(file)),
            startup: None,
            startup_error: None,
            devices: Devices::Loading,
            browsers: Vec::new(),
            browser_error: None,
            test: Test::None,
            copied: None,
            confirming: false,
        };
        page.look_at_startup(cx);
        page.look_at_browsers(cx);
        page.load_devices(cx);
        page
    }

    fn look_at_startup(&mut self, cx: &mut Context<Self>) {
        let demo = System::get(cx).demo;
        cx.spawn(async move |this, cx| {
            let state = crate::system::on_runtime(startup::state(demo)).await;
            let _ = this.update(cx, |this, cx| {
                this.startup = Some(state);
                cx.notify();
            });
        })
        .detach();
    }

    fn look_at_browsers(&mut self, cx: &mut Context<Self>) {
        self.browsers = System::get(cx).browser.read(cx).states();
        cx.notify();
    }

    fn load_devices(&mut self, cx: &mut Context<Self>) {
        let backend = self.shell.read(cx).backend.clone();
        cx.spawn(async move |this, cx| {
            let devices = backend.devices().await;
            // The list still helps when only this fails.
            let requests = backend.login_requests().await.unwrap_or_default();
            let _ = this.update(cx, |this, cx| {
                this.devices = match devices {
                    Ok(devices) => Devices::Known(devices, requests),
                    Err(error) => Devices::Failed(error),
                };
                cx.notify();
            });
        })
        .detach();
    }

    /// The change behind a switch, or `None` while the file is read-only.
    fn setting(&self, change: fn(&mut AppSettings, bool)) -> Option<Change> {
        self.read_only.is_none().then(|| {
            Box::new(move |on: bool, _: &mut Window, cx: &mut App| {
                Shell::global(cx)
                    .read(cx)
                    .update_settings(|settings| change(settings, on));
            }) as Change
        })
    }

    /// Copies a snippet. It is no secret, so it stays in the clipboard.
    fn copier(
        &self,
        id: &'static str,
        cx: &Context<Self>,
    ) -> impl Fn(&SharedString, &mut Window, &mut App) + use<> {
        let this = cx.entity();
        move |lines, _, cx| {
            clipboard::put_plain(lines, cx);
            this.update(cx, |this, cx| {
                this.copied = Some(id);
                cx.notify();
                cx.spawn(async move |this, cx| {
                    cx.background_executor().timer(COPIED).await;
                    let _ = this.update(cx, |this, cx| {
                        if this.copied == Some(id) {
                            this.copied = None;
                            cx.notify();
                        }
                    });
                })
                .detach();
            });
        }
    }

    fn groups(&self, section: Section, width: f32, cx: &Context<Self>) -> Vec<Group> {
        match section {
            Section::Account => account::groups(self, width, cx),
            Section::Security => security::groups(self, width, cx),
            Section::General => general::groups(self, width, cx),
            Section::Integrations => integrations::groups(self, width, cx),
            Section::About => about::groups(self, width, cx),
        }
    }

    fn tabs(&self, chosen: Option<Section>, small: bool, cx: &Context<Self>) -> Stateful<Div> {
        let palette = p(cx);
        div()
            .id("sections")
            .role(Role::TabList)
            .flex()
            .flex_wrap()
            .gap(u(4.))
            .children(Section::ALL.map(|section| {
                let on = chosen == Some(section);
                crate::kit::button::painted(
                    ("section", section as usize),
                    crate::kit::button::Look {
                        back: if on {
                            palette.surface_active.into()
                        } else {
                            transparent_black()
                        },
                        front: if on { palette.text } else { palette.secondary },
                        hover: palette.surface_hover,
                        hover_front: palette.text,
                    },
                    cx,
                )
                .role(Role::Tab)
                .aria_selected(on)
                .accessibility_label(section.label())
                .h(u(36.))
                .px(u(if small { 9. } else { 12. }))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(u(8.))
                        .body()
                        .font_weight(FontWeight::MEDIUM)
                        .when(!small, |line| {
                            line.child(section.icon().draw_state(on, 18.))
                        })
                        .child(section.label()),
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.search
                        .update(cx, |search, cx| search.set_value("", window, cx));
                    cx.set_global(Chosen {
                        section,
                        focus: false,
                    });
                }))
            }))
    }
}

/// Whether the settings file cannot be written, as the link into the Nix store
/// that home-manager makes. Writing beside the link would replace it, and the
/// next switch would throw the changes away.
fn is_read_only(file: &Path) -> bool {
    use std::io::ErrorKind;
    match std::fs::OpenOptions::new().write(true).open(file) {
        Err(error) => matches!(
            error.kind(),
            ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
        ),
        Ok(_) => false,
    }
}

impl Render for SettingsPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = p(cx);
        let page = page_frame::page_width(window, cx);
        let small = page < 480.;
        let side = if small { 12. } else { 16. };
        let width = page - 2. * side;
        let query = self.search.read(cx).value();
        let searching = !query.trim().is_empty();
        let chosen = cx
            .try_global::<Chosen>()
            .map_or_else(Section::default, |c| c.section);

        let mut groups = Vec::new();
        if searching {
            for section in Section::ALL {
                for mut group in self.groups(section, width, cx) {
                    // The name of a group finds all of it.
                    if !found(&group.title, &query) {
                        let title = group.title.clone();
                        group
                            .rows
                            .retain(|row| found(&format!("{title} {}", row.words), &query));
                    }
                    if !group.rows.is_empty() {
                        group.title = tr!(
                            "settings-found-in",
                            section = section.label(),
                            group = group.title
                        );
                        groups.push(group);
                    }
                }
            }
        } else {
            groups = self.groups(chosen, width, cx);
        }
        let nothing = groups.is_empty();
        let cards: Vec<_> = groups
            .into_iter()
            .map(|group| {
                field::card(
                    group.title,
                    group.rows.into_iter().map(|row| row.element),
                    cx,
                )
            })
            .collect();

        div()
            .key_context("Settings")
            .size_full()
            .flex()
            .flex_col()
            .bg(palette.window)
            .on_action(cx.listener(|this, _: &FindSetting, window, cx| {
                this.search.update(cx, |search, cx| {
                    search.focus(window, cx);
                    search.select_all(window, cx);
                });
            }))
            .child(page_frame::header(tr!("settings"), [], window, cx))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_none()
                    .gap(u(10.))
                    .px(u(side))
                    .pb(u(12.))
                    .child(
                        Input::new(&self.search)
                            .large()
                            .aria_label(tr!("settings-search"))
                            .prefix(Icon::Search.draw(18.).text_color(palette.secondary))
                            .cleanable(true)
                            .h(u(42.))
                            .bg(palette.surface)
                            .text_size(u(14.)),
                    )
                    .child(self.tabs((!searching).then_some(chosen), small, cx)),
            )
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .child(
                        div()
                            .id("settings")
                            .size_full()
                            .overflow_y_scroll()
                            .track_scroll(&self.scroll)
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(u(24.))
                                    .px(u(side))
                                    .pb(u(32.))
                                    .children(self.read_only.as_ref().map(|file| {
                                        div()
                                            .rounded(u(8.))
                                            .bg(palette.surface)
                                            .p(u(14.))
                                            .flex()
                                            .gap(u(10.))
                                            .child(
                                                Icon::Lock.draw(18.).text_color(palette.secondary),
                                            )
                                            .child(div().flex_1().min_w_0().body().child(tr!(
                                                "settings-read-only",
                                                file = file.display().to_string()
                                            )))
                                    }))
                                    .children(cards)
                                    .when(nothing, |list| {
                                        list.child(
                                            div()
                                                .py(u(24.))
                                                .body()
                                                .text_color(palette.secondary)
                                                .child(tr!(
                                                    "settings-nothing",
                                                    query = query.as_ref()
                                                )),
                                        )
                                    }),
                            ),
                    )
                    .vertical_scrollbar(&self.scroll),
            )
    }
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use super::*;

    #[test]
    fn a_link_into_a_read_only_place_is_seen() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let (real, link) = (dir.path().join("real"), dir.path().join("settings.json"));
        assert!(!is_read_only(&link), "a missing file will be made");
        std::fs::write(&real, "{}").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(!is_read_only(&link));
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o444)).unwrap();
        assert!(is_read_only(&link));
    }
}

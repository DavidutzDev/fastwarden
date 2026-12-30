//! Search from anywhere. One view, [`Finder`], in two places: a small window of
//! its own behind the global shortcut, which copies or types and goes away, and
//! the dialog behind Ctrl+K in the vault window, which knows commands too.

use std::time::{Duration, Instant};

use fastwarden_core::model::{Cipher, Uuid};
use fastwarden_platform::autotype::ActiveWindow;
use fastwarden_transfer::search::fold;
use gpui_kit::{
    component::{
        WindowExt as _,
        input::{Input, InputEvent, InputState},
    },
    prelude::FluentBuilder as _,
    *,
};

use crate::{
    app, clipboard,
    icons::Icons,
    kit::{
        Icon, TextScale as _, Tone, button, dialog,
        input::{self, error_line},
        states, u,
    },
    settings::{self, Section},
    shell::{Page, Route, Shell},
    suggest::Target,
    system::{
        float::{self, Place},
        typing,
    },
    theme::p,
    tr,
    vault::{Part, RowInfo, VaultModel, guarded, tile_of},
};

/// More than anyone reads. The search narrows the rest.
const LIMIT: usize = 40;
const SUGGESTIONS: usize = 8;
const WIDTH: f32 = 600.;
/// How long an unlock may take and still lead back to quick access.
const RESUME: Duration = Duration::from_secs(120);
/// How long the focus may be gone without the window closing.
const BLINK: Duration = Duration::from_millis(200);
/// When the system never tells that Ctrl is up.
const KEYS_UP: Duration = Duration::from_millis(1500);

actions!(
    finder,
    [
        /// Copies the password, or runs the command.
        Accept,
        /// Types the login, or opens the item.
        AcceptOther,
        FinderUsername,
        FinderPassword,
        FinderCode,
        Up,
        Down,
        Dismiss,
        /// Search and commands over the vault window.
        OpenPalette
    ]
);

pub fn bind(cx: &mut App) {
    let mut keys = vec![KeyBinding::new("ctrl-k", OpenPalette, None)];
    for context in ["Finder", "Finder > Input"] {
        keys.extend([
            KeyBinding::new("enter", Accept, Some(context)),
            KeyBinding::new("ctrl-enter", AcceptOther, Some(context)),
            KeyBinding::new("ctrl-p", FinderPassword, Some(context)),
            KeyBinding::new("ctrl-u", FinderUsername, Some(context)),
            KeyBinding::new("ctrl-t", FinderCode, Some(context)),
            KeyBinding::new("up", Up, Some(context)),
            KeyBinding::new("down", Down, Some(context)),
            KeyBinding::new("escape", Dismiss, Some(context)),
        ]);
    }
    cx.bind_keys(keys);
    cx.on_action(|_: &OpenPalette, cx| {
        app::with_window(cx, |window, cx| {
            if Shell::global(cx).read(cx).is_unlocked() && !window.has_active_dialog(cx) {
                let finder = cx.new(|cx| Finder::new(None, Purpose::default(), window, cx));
                dialog::open(finder, WIDTH, window, cx);
            }
        });
    });
}

/// What the small window is for.
#[derive(Clone, Default)]
struct Purpose {
    /// Its keys type into the window below, instead of copying.
    fill: bool,
    /// The window below, when the compositor tells.
    below: Option<ActiveWindow>,
}

/// What [`Finder::type_it`] types.
#[derive(Clone, Copy)]
enum Typed {
    Login,
    Only(Part),
}

/// The small window, while there is one.
#[derive(Default)]
struct Quick {
    window: Option<AnyWindowHandle>,
    opening: bool,
    /// Waits for the unlock that quick access asked for.
    resume: Option<Subscription>,
}
impl Global for Quick {}

/// Opens quick access, or closes it when it is open.
pub fn toggle(cx: &mut App) {
    toggle_for(false, cx);
}

/// The same for typing into the window that has the focus.
pub fn toggle_fill(cx: &mut App) {
    toggle_for(true, cx);
}

fn toggle_for(fill: bool, cx: &mut App) {
    if let Some(window) = cx.default_global::<Quick>().window.take()
        && window
            .update(cx, |_, window, _| window.remove_window())
            .is_ok()
    {
        return;
    }
    open(Purpose { fill, below: None }, cx, |_, _| {});
}

/// Opens quick access and runs `then` in its window.
pub fn open_with(cx: &mut App, then: impl FnOnce(&mut Window, &mut App) + 'static) {
    open(Purpose::default(), cx, then);
}

fn open(mut purpose: Purpose, cx: &mut App, then: impl FnOnce(&mut Window, &mut App) + 'static) {
    let quick = cx.default_global::<Quick>();
    quick.resume = None;
    if quick.opening {
        return;
    }
    quick.opening = true;
    cx.spawn(async move |cx| {
        if purpose.below.is_none() {
            purpose.below = typing::target().await;
        }
        let opening = cx.update(|cx| {
            float::open(
                tr!("quick-access"),
                (WIDTH, 460.),
                cx,
                move |place, window, cx| {
                    let purpose = purpose.clone();
                    cx.new(|cx| Finder::new(Some(place), purpose, window, cx))
                },
            )
        });
        let opened = opening.await;
        cx.update(|cx| {
            let quick = cx.default_global::<Quick>();
            quick.opening = false;
            match opened {
                Ok(window) => {
                    quick.window = Some(window);
                    let _ = window.update(cx, |_, window, cx| then(window, cx));
                }
                Err(error) => tracing::error!("quick access did not open: {error:#}"),
            }
        });
    })
    .detach();
}

/// Shows the lock screen, and comes back here once the vault is open.
fn unlock_first(purpose: Purpose, cx: &mut App) {
    let (had_window, asked) = (app::has_window(cx), Instant::now());
    let shell = Shell::global(cx);
    let resume = cx.observe(&shell, move |shell, cx| {
        if asked.elapsed() > RESUME {
            cx.default_global::<Quick>().resume = None;
        } else if shell.read(cx).is_unlocked() {
            cx.default_global::<Quick>().resume = None;
            // Typing needs the other window to have the focus again.
            if (!had_window || purpose.fill) && shell.read(cx).settings.run_in_background {
                app::with_window(cx, app::close_window);
            }
            let purpose = purpose.clone();
            cx.defer(|cx| open(purpose, cx, |_, _| {}));
        }
    });
    cx.default_global::<Quick>().resume = Some(resume);
    // Compositors give the focus to a new window, but not to an old one that has
    // no token. The master password would go to whatever has it.
    if had_window && Shell::global(cx).read(cx).settings.run_in_background {
        app::with_window(cx, app::close_window);
    }
    cx.defer(|cx| app::show_window(None, cx));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Command {
    Vault,
    Generator,
    Send,
    Import,
    Export,
    Reports,
    Settings(Section),
    Sync,
    Lock,
    LockAll,
    QuickAccess,
    Quit,
}

impl Command {
    const ALL: [Self; 16] = [
        Self::Vault,
        Self::Generator,
        Self::Send,
        Self::Import,
        Self::Export,
        Self::Reports,
        Self::Sync,
        Self::Lock,
        Self::LockAll,
        Self::Settings(Section::Account),
        Self::Settings(Section::Security),
        Self::Settings(Section::General),
        Self::Settings(Section::Integrations),
        Self::Settings(Section::About),
        Self::QuickAccess,
        Self::Quit,
    ];

    fn icon(self) -> Icon {
        match self {
            Self::Vault => Icon::Vault,
            Self::Generator => Icon::Dice,
            Self::Send => Icon::PaperPlane,
            Self::Import => Icon::Download,
            Self::Export => Icon::Upload,
            Self::Reports => Icon::Clipboard,
            Self::Settings(section) => section.icon(),
            Self::Sync => Icon::Sync,
            Self::Lock | Self::LockAll => Icon::Lock,
            Self::QuickAccess => Icon::Search,
            Self::Quit => Icon::SignOut,
        }
    }

    fn label(self) -> SharedString {
        match self {
            Self::Vault => tr!("command-vault"),
            Self::Generator => tr!("command-generator"),
            Self::Send => tr!("command-send"),
            Self::Import => tr!("import"),
            Self::Export => tr!("export"),
            Self::Reports => tr!("reports"),
            Self::Settings(section) => tr!("command-settings", section = section.label()),
            Self::Sync => tr!("sync-now"),
            Self::Lock => tr!("lock-now"),
            Self::LockAll => tr!("lock-all"),
            Self::QuickAccess => tr!("quick-access-open"),
            Self::Quit => tr!("quit"),
        }
    }

    fn run(self, window: &mut Window, cx: &mut App) {
        let go = |page: Option<Page>, cx: &mut App| {
            Shell::global(cx).update(cx, |shell, cx| shell.go(page, cx));
        };
        match self {
            Self::Vault => go(None, cx),
            Self::Generator => go(Some(Page::Generator), cx),
            Self::Send => go(Some(Page::Send), cx),
            Self::Import => go(Some(Page::Import), cx),
            Self::Export => go(Some(Page::Export), cx),
            Self::Reports => go(Some(Page::Reports), cx),
            Self::Settings(section) => settings::show(section, cx),
            Self::Sync => window.dispatch_action(Box::new(app::SyncNow), cx),
            Self::Lock => window.dispatch_action(Box::new(app::LockVault), cx),
            Self::LockAll => {
                let backend = Shell::global(cx).read(cx).backend.clone();
                crate::shell::act(async move { backend.lock_all().await }, None, window, cx);
            }
            Self::QuickAccess => cx.defer(toggle),
            Self::Quit => window.dispatch_action(Box::new(app::Quit), cx),
        }
    }
}

/// Every word of `query` starts a word of `label`.
fn matches(label: &str, query: &str) -> bool {
    let label = fold(label);
    fold(query).split_whitespace().all(|word| {
        label
            .split(|c: char| !c.is_alphanumeric())
            .any(|other| other.starts_with(word))
    })
}

enum Hit {
    Command(Command),
    Item(RowInfo),
}

pub struct Finder {
    /// `None` in the dialog of the vault window.
    place: Option<Place>,
    purpose: Purpose,
    target: Option<Target>,
    /// How many of the first hits fit the window below.
    suggested: usize,
    shell: Entity<Shell>,
    model: Entity<VaultModel>,
    icons: Entity<Icons>,
    query: Entity<InputState>,
    hits: Vec<Hit>,
    at: usize,
    error: Option<SharedString>,
    scroll: ScrollHandle,
    unlock: FocusHandle,
    was_unlocked: bool,
    was_active: bool,
    /// The login to type as soon as the user lets go of Ctrl.
    typing: Option<(Cipher, Typed)>,
    _subscriptions: Vec<Subscription>,
}

impl Finder {
    fn new(
        place: Option<Place>,
        purpose: Purpose,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let shell = Shell::global(cx);
        let (model, icons) = (shell.read(cx).vault.clone(), shell.read(cx).icons.clone());
        let hint = if purpose.fill {
            tr!("fill-search")
        } else if place.is_some() {
            tr!("quick-search")
        } else {
            tr!("palette-search")
        };
        let query = input::text(hint, window, cx);
        let mut subscriptions = vec![
            cx.subscribe(&query, |this, _, event, cx| {
                if matches!(event, InputEvent::Change) {
                    this.at = 0;
                    this.error = None;
                    this.scroll.scroll_to_item(0);
                    this.search(cx);
                }
            }),
            cx.observe(&model, |this, _, cx| this.search(cx)),
            cx.observe(&icons, |_, _, cx| cx.notify()),
            cx.observe_in(&shell, window, |this, _, window, cx| {
                this.search(cx);
                this.focus_main(window, cx);
            }),
        ];
        if place.is_some() {
            subscriptions.push(cx.observe_window_activation(window, |this, window, cx| {
                if window.is_window_active() {
                    this.was_active = true;
                } else if this.was_active {
                    // The user went to another window. Compositors also take the
                    // focus away for a moment when a keyboard comes or goes.
                    cx.spawn_in(window, async move |_, cx| {
                        cx.background_executor().timer(BLINK).await;
                        let _ = cx.update(|window, _| {
                            if !window.is_window_active() {
                                window.remove_window();
                            }
                        });
                    })
                    .detach();
                }
            }));
        }
        let mut finder = Self {
            place,
            target: purpose.below.as_ref().and_then(Target::new),
            purpose,
            suggested: 0,
            was_unlocked: shell.read(cx).is_unlocked(),
            shell,
            model,
            icons,
            query,
            hits: Vec::new(),
            at: 0,
            error: None,
            scroll: ScrollHandle::new(),
            unlock: cx.focus_handle(),
            was_active: false,
            typing: None,
            _subscriptions: subscriptions,
        };
        finder.search(cx);
        finder.focus_handle(cx).focus(window, cx);
        finder
    }

    fn focus_main(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let unlocked = self.shell.read(cx).is_unlocked();
        if std::mem::replace(&mut self.was_unlocked, unlocked) != unlocked {
            self.focus_handle(cx).focus(window, cx);
        }
    }

    fn search(&mut self, cx: &mut Context<Self>) {
        self.hits.clear();
        self.suggested = 0;
        if self.shell.read(cx).is_unlocked() {
            let query = self.query.read(cx).value();
            if self.place.is_none() {
                self.hits.extend(
                    Command::ALL
                        .into_iter()
                        .filter(|command| matches(&command.label(), &query))
                        .map(Hit::Command),
                );
            }
            // With nothing typed, the dialog is a list of what can be done.
            if query.trim().is_empty()
                && let Some(target) = &self.target
            {
                let (suggested, items) = self.model.read(cx).suggest(target, SUGGESTIONS, LIMIT);
                self.suggested = suggested;
                self.hits.extend(items.into_iter().map(Hit::Item));
            } else if self.place.is_some() || !query.trim().is_empty() {
                let items = self.model.read(cx).find(&query, LIMIT);
                self.hits
                    .extend(items.into_iter().filter(|row| !row.broken).map(Hit::Item));
            }
        }
        self.at = self.at.min(self.hits.len().saturating_sub(1));
        cx.notify();
    }

    fn step(&mut self, down: bool, cx: &mut Context<Self>) {
        if self.hits.is_empty() {
            return;
        }
        let last = self.hits.len() - 1;
        self.at = match (down, self.at) {
            (true, at) if at == last => 0,
            (true, at) => at + 1,
            (false, 0) => last,
            (false, at) => at - 1,
        };
        self.scroll.scroll_to_item(self.at);
        cx.notify();
    }

    fn item(&self, cx: &App) -> Option<Cipher> {
        match self.hits.get(self.at)? {
            Hit::Item(row) => self.model.read(cx).vault.cipher(row.id).cloned(),
            Hit::Command(_) => None,
        }
    }

    fn close(&self, window: &mut Window, cx: &mut App) {
        match self.place {
            Some(_) => window.remove_window(),
            None => window.close_dialog(cx),
        }
    }

    fn fail(&mut self, error: SharedString, cx: &mut Context<Self>) {
        self.error = Some(error);
        cx.notify();
    }

    fn accept(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(Hit::Command(command)) = self.hits.get(self.at) {
            let command = *command;
            self.close(window, cx);
            window.defer(cx, move |window, cx| command.run(window, cx));
        } else if self.purpose.fill {
            let part = self.item(cx).and_then(|cipher| Part::main(&cipher));
            match part {
                None | Some(Part::Password) => self.type_soon(Typed::Login, window, cx),
                Some(part) => self.type_soon(Typed::Only(part), window, cx),
            }
        } else if let Some(cipher) = self.item(cx) {
            match Part::main(&cipher) {
                Some(part) => self.copy(&cipher, part, window, cx),
                None => self.fail(tr!("nothing-to-copy"), cx),
            }
        }
    }

    fn copy_other(&mut self, part: Part, window: &mut Window, cx: &mut Context<Self>) {
        let Some(cipher) = self.item(cx) else { return };
        if self.purpose.fill {
            return self.type_soon(Typed::Only(part), window, cx);
        }
        if part.is_in(&cipher) {
            self.copy(&cipher, part, window, cx);
        } else {
            self.fail(
                match part {
                    Part::Username => tr!("no-username"),
                    Part::Password => tr!("no-password"),
                    _ => tr!("no-code"),
                },
                cx,
            );
        }
    }

    /// Ctrl+P copies what Enter does, and types only the password.
    fn password(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.purpose.fill {
            self.type_soon(Typed::Only(Part::Password), window, cx);
        } else {
            self.accept(window, cx);
        }
    }

    fn copy(&mut self, cipher: &Cipher, part: Part, window: &mut Window, cx: &mut Context<Self>) {
        if self.place.is_none() {
            self.close(window, cx);
            let cipher = cipher.clone();
            return window.defer(cx, move |window, cx| {
                crate::vault::copy_part(&cipher, part, window, cx);
            });
        }
        let (this, item) = (cx.entity(), cipher.clone());
        let copy = move |window: &mut Window, cx: &mut App| match part.value(&item) {
            Some(value) => {
                clipboard::put(&value, cx);
                window.remove_window();
            }
            None => this.update(cx, |this, cx| this.fail(tr!("code-unreadable"), cx)),
        };
        if part.is_secret() {
            guarded(cipher, window, cx, copy);
        } else {
            window.defer(cx, copy);
        }
    }

    fn accept_other(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(cipher) = self.item(cx) else { return };
        if self.place.is_none() {
            let (model, id) = (self.model.clone(), cipher.id.unwrap_or_default());
            self.close(window, cx);
            return window.defer(cx, move |_, cx| open_item(&model, id, cx));
        }
        self.type_soon(Typed::Login, window, cx);
    }

    fn type_soon(&mut self, typed: Typed, window: &mut Window, cx: &mut Context<Self>) {
        let Some(cipher) = self.item(cx) else { return };
        if !typing::is_offered(cx) {
            return self.fail(tr!("typing-unavailable"), cx);
        }
        let part = match typed {
            Typed::Login => Part::Password,
            Typed::Only(part) => part,
        };
        if !part.is_in(&cipher) {
            return self.fail(
                match part {
                    Part::Username => tr!("no-username"),
                    Part::Code => tr!("no-code"),
                    _ => tr!("no-password"),
                },
                cx,
            );
        }
        let (this, item) = (cx.entity(), cipher.clone());
        let start = move |window: &mut Window, cx: &mut App| {
            this.update(cx, |this, cx| {
                this.typing = Some((item, typed));
                if !window.modifiers().modified() {
                    return this.type_it(window, cx);
                }
                cx.spawn_in(window, async move |this, cx| {
                    cx.background_executor().timer(KEYS_UP).await;
                    let _ = this.update_in(cx, |this, window, cx| this.type_it(window, cx));
                })
                .detach();
            });
        };
        if part.is_secret() {
            guarded(&cipher, window, cx, start);
        } else {
            window.defer(cx, start);
        }
    }

    /// Only once Ctrl is up: together with typed letters it would be shortcuts.
    fn type_it(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((cipher, typed)) = self.typing.take() else {
            return;
        };
        let part = |part: Part| part.value(&cipher).unwrap_or_default();
        let (username, password) = match typed {
            Typed::Login => (part(Part::Username), part(Part::Password)),
            Typed::Only(only) => match only.value(&cipher) {
                Some(value) => (Default::default(), value),
                None => return self.fail(tr!("code-unreadable"), cx),
            },
        };
        window.remove_window();
        typing::login(&username, &password, cx);
    }

    fn row(&self, at: usize, hit: &Hit, cx: &mut Context<Self>) -> AnyElement {
        let palette = p(cx);
        let selected = at == self.at;
        let (glyph, name, second) = match hit {
            Hit::Command(command) => (
                div()
                    .size(u(36.))
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(command.icon().draw(20.).text_color(palette.secondary))
                    .into_any_element(),
                command.label(),
                None,
            ),
            Hit::Item(row) => {
                let show_icons = self.shell.read(cx).settings.show_website_icons;
                (
                    tile_of(row, &self.icons, show_icons, cx)
                        .size(36.)
                        .into_any_element(),
                    if row.name.is_empty() {
                        tr!("no-name")
                    } else {
                        row.name.clone()
                    },
                    Some(row.subtitle.clone()).filter(|text| !text.is_empty()),
                )
            }
        };
        div()
            .id(("hit", at))
            .role(Role::ListBoxOption)
            .aria_label(name.clone())
            .aria_selected(selected)
            .flex()
            .flex_none()
            .items_center()
            .gap(u(12.))
            .h(u(if second.is_some() || matches!(hit, Hit::Item(_)) {
                52.
            } else {
                44.
            }))
            .px(u(10.))
            .rounded(u(8.))
            .when(selected, |row| row.bg(palette.surface_active))
            .when(!selected, |row| {
                row.hover(|style| style.bg(palette.surface_hover))
            })
            .on_click(cx.listener(move |this, _, window, cx| {
                this.at = at;
                this.accept(window, cx);
            }))
            .child(glyph)
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(div().body().one_line().child(name))
                    .children(second.map(|text| div().second_line(cx).one_line().child(text))),
            )
            .into_any_element()
    }

    /// What the keys do with the selected row. They are buttons too.
    fn keys(&self, cx: &Context<Self>) -> Div {
        type Run = fn(&mut Finder, &mut Window, &mut Context<Finder>);
        let mut keys: Vec<(&'static str, SharedString, Run)> = Vec::new();
        if let Some(cipher) = self.item(cx).filter(|_| self.purpose.fill) {
            match Part::main(&cipher) {
                Some(Part::Password) => keys.push(("↵", tr!("type-it"), Self::accept)),
                Some(part) => keys.push(("↵", part.name(), Self::accept)),
                None => {}
            }
            let only: [(_, _, Run); 3] = [
                ("Ctrl U", Part::Username, |this, window, cx| {
                    this.copy_other(Part::Username, window, cx)
                }),
                ("Ctrl P", Part::Password, Self::password),
                ("Ctrl T", Part::Code, |this, window, cx| {
                    this.copy_other(Part::Code, window, cx)
                }),
            ];
            keys.extend(
                only.into_iter()
                    .filter(|(_, part, _)| part.is_in(&cipher))
                    .map(|(key, part, run)| (key, part.name(), run)),
            );
        } else if let Some(cipher) = self.item(cx) {
            if let Some(part) = Part::main(&cipher) {
                keys.push(("↵", part.copy_label(), Self::accept));
            }
            if Part::Username.is_in(&cipher) && Part::main(&cipher) != Some(Part::Username) {
                keys.push(("Ctrl U", Part::Username.copy_label(), |this, window, cx| {
                    this.copy_other(Part::Username, window, cx)
                }));
            }
            if Part::Code.is_in(&cipher) && Part::main(&cipher) != Some(Part::Code) {
                keys.push(("Ctrl T", Part::Code.copy_label(), |this, window, cx| {
                    this.copy_other(Part::Code, window, cx)
                }));
            }
            if self.place.is_none() {
                keys.push(("Ctrl ↵", tr!("open-item"), Self::accept_other));
            } else if typing::is_offered(cx) && Part::Password.is_in(&cipher) {
                keys.push(("Ctrl ↵", tr!("type-it"), Self::accept_other));
            }
        } else if !self.hits.is_empty() {
            keys.push(("↵", tr!("run-command"), Self::accept));
        }
        let palette = p(cx);
        div()
            .flex()
            .flex_wrap()
            .gap_x(u(4.))
            .px(u(8.))
            .py(u(6.))
            .border_t_1()
            .border_color(palette.outline)
            .children(keys.into_iter().enumerate().map(|(at, (key, label, run))| {
                crate::kit::button::bare(("key", at), label.clone(), cx)
                    .w_auto()
                    .px(u(8.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(u(7.))
                            .second_line(cx)
                            .child(
                                div()
                                    .px(u(5.))
                                    .rounded(u(5.))
                                    .border_1()
                                    .border_color(palette.control)
                                    .text_color(palette.text)
                                    .child(key),
                            )
                            .child(label),
                    )
                    .on_click(cx.listener(move |this, _, window, cx| run(this, window, cx)))
            }))
    }

    fn locked(&self, cx: &Context<Self>) -> Div {
        let sign_in = self.shell.read(cx).route() == Route::SignIn;
        let (title, action) = if sign_in {
            (tr!("quick-signed-out"), tr!("tray-show"))
        } else {
            (tr!("quick-locked"), tr!("unlock"))
        };
        div()
            .p(u(20.))
            .flex()
            .flex_wrap()
            .items_center()
            .gap(u(14.))
            .child(crate::app::mark(40., cx))
            .child(div().flex_1().min_w(u(160.)).body().child(title))
            .child(
                button("unlock", action, Tone::Primary, cx)
                    .track_focus(&self.unlock)
                    .on_click(cx.listener(|this, _, window, cx| this.unlock(window, cx))),
            )
    }

    fn unlock(&self, window: &mut Window, cx: &mut App) {
        let purpose = self.purpose.clone();
        window.remove_window();
        cx.defer(|cx| unlock_first(purpose, cx));
    }

    /// Stands above the first hit of each part of the list.
    fn heading(&self, at: usize, cx: &App) -> Option<Div> {
        let target = self.target.as_ref().filter(|_| self.suggested > 0)?;
        let text = match at {
            0 => tr!("quick-for", title = target.label.as_str()),
            at if at == self.suggested => tr!("quick-others"),
            _ => return None,
        };
        Some(
            div()
                .flex_none()
                .px(u(10.))
                .pt(u(if at == 0 { 2. } else { 10. }))
                .pb(u(6.))
                .second_line(cx)
                .one_line()
                .child(text),
        )
    }

    fn found(&self, cx: &mut Context<Self>) -> Div {
        let palette = p(cx);
        let ready = self.model.read(cx).is_ready();
        let typed = self.query.read(cx).value();
        let rows: Vec<_> = self
            .hits
            .iter()
            .enumerate()
            .map(|(at, hit)| {
                // One child for both, because the scrolling counts children.
                div()
                    .flex()
                    .flex_none()
                    .flex_col()
                    .children(self.heading(at, cx))
                    .child(self.row(at, hit, cx))
            })
            .collect();
        let nothing = rows.is_empty().then(|| {
            if !ready {
                states::waiting(tr!("vault-opening"), cx)
            } else if typed.trim().is_empty() {
                div().second_line(cx).child(tr!("quick-empty"))
            } else {
                div()
                    .second_line(cx)
                    .child(tr!("quick-nothing", query = typed.as_ref()))
            }
        });
        div()
            .flex()
            .flex_col()
            .min_h_0()
            .child(
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap(u(10.))
                    .h(u(56.))
                    .px(u(16.))
                    .border_b_1()
                    .border_color(palette.outline)
                    .child(Icon::Search.draw(20.).text_color(palette.secondary))
                    .child(
                        div().flex_1().min_w_0().child(
                            Input::new(&self.query)
                                .appearance(false)
                                .aria_label(tr!("quick-search"))
                                .text_size(u(16.)),
                        ),
                    ),
            )
            .children(
                self.error
                    .clone()
                    .map(|error| error_line(error, cx).px(u(16.)).pt(u(10.))),
            )
            .child(
                div()
                    .id("hits")
                    .role(Role::ListBox)
                    .track_scroll(&self.scroll)
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .max_h(u(356.))
                    .p(u(8.))
                    .children(rows)
                    .children(nothing.map(|text| div().p(u(12.)).child(text))),
            )
            .children((!self.hits.is_empty()).then(|| self.keys(cx)))
    }
}

/// Goes to the vault with the item open.
fn open_item(model: &Entity<VaultModel>, id: Uuid, cx: &mut App) {
    Shell::global(cx).update(cx, |shell, cx| shell.go(None, cx));
    model.update(cx, |model, cx| model.reveal(id, cx));
}

impl Focusable for Finder {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        if self.shell.read(cx).is_unlocked() {
            self.query.focus_handle(cx)
        } else {
            self.unlock.clone()
        }
    }
}

impl Render for Finder {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let unlocked = self.shell.read(cx).is_unlocked();
        let content = if unlocked {
            self.found(cx)
        } else {
            self.locked(cx)
        };
        let content = content
            .key_context("Finder")
            .on_action(cx.listener(|this, _: &Accept, window, cx| {
                // The button of the lock notice answers to Enter itself.
                if this.was_unlocked {
                    this.accept(window, cx);
                } else {
                    this.unlock(window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &AcceptOther, window, cx| {
                this.accept_other(window, cx);
            }))
            .on_action(cx.listener(|this, _: &FinderUsername, window, cx| {
                this.copy_other(Part::Username, window, cx);
            }))
            .on_action(cx.listener(|this, _: &FinderPassword, window, cx| {
                this.password(window, cx);
            }))
            .on_action(cx.listener(|this, _: &FinderCode, window, cx| {
                this.copy_other(Part::Code, window, cx);
            }))
            .on_action(cx.listener(|this, _: &Up, _, cx| this.step(false, cx)))
            .on_action(cx.listener(|this, _: &Down, _, cx| this.step(true, cx)))
            .on_action(cx.listener(|this, _: &Dismiss, window, cx| this.close(window, cx)))
            .on_modifiers_changed(cx.listener(
                |this, event: &ModifiersChangedEvent, window, cx| {
                    if !event.modifiers.modified() {
                        this.type_it(window, cx);
                    }
                },
            ));
        match self.place {
            None => content.into_any_element(),
            Some(place) => {
                let card = content
                    .id("card")
                    .occlude()
                    .on_mouse_down_out(|_, window, cx| {
                        // A dialog over the card is not outside of it.
                        if !window.has_active_dialog(cx) {
                            window.remove_window();
                        }
                    });
                float::surface(place, WIDTH, Some(0.18), card, cx).into_any_element()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use super::matches;

    #[test]
    fn commands_match_by_the_start_of_words() {
        assert!(matches("Settings, Security", "sec"));
        assert!(matches("Settings, Security", "sett sec"));
        assert!(matches("Verrouiller tout", "TOUT"));
        assert!(matches("Paramètres, Sécurité", "secu"));
        assert!(!matches("Settings, Security", "ecurity"));
        assert!(matches("Lock", ""));
    }
}

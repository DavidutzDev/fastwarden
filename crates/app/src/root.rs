//! The window's content: one screen at a time, by the route.

use gpui_kit::{component::TitleBar, prelude::FluentBuilder as _, *};

use crate::{
    generator::GeneratorPage,
    kit::{Icon, TextScale as _, states, toast},
    lock::LockView,
    page_frame::PageFrame,
    reports::ReportsPage,
    send::SendPage,
    settings::SettingsPage,
    shell::{Page, Route, Shell},
    signin::SignInView,
    theme::{self, p},
    tr,
    transfer::{ExportPage, ImportPage},
    vault::VaultView,
};

pub struct RootView {
    shell: Entity<Shell>,
    route: Route,
    screen: Screen,
    _subscriptions: [Subscription; 4],
}

enum Screen {
    Failed(SharedString),
    SignIn(Entity<SignInView>),
    Lock(Entity<LockView>),
    Vault(Entity<VaultView>),
    Page(Entity<PageFrame>),
}

impl RootView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let shell = Shell::global(cx);
        let route = shell.read(cx).route();
        let screen = Screen::open(&route, window, cx);
        let subscriptions = [
            cx.observe_in(&shell, window, |this, shell, window, cx| {
                let route = shell.read(cx).route();
                if route != this.route {
                    if matches!(route, Route::Vault) {
                        toast::vault_opened(window, cx);
                    }
                    this.screen = Screen::open(&route, window, cx);
                    this.route = route;
                    cx.notify();
                }
            }),
            cx.observe_window_appearance(window, |_, _, cx| theme::apply(cx)),
            cx.observe_window_activation(window, |this, _, cx| this.shell.read(cx).backend.touch()),
            cx.intercept_keystrokes(|_, _, cx| touch(cx)),
        ];
        Self {
            shell,
            route,
            screen,
            _subscriptions: subscriptions,
        }
    }
}

impl Screen {
    fn open(route: &Route, window: &mut Window, cx: &mut Context<RootView>) -> Self {
        if matches!(route, Route::Vault | Route::Page(_)) {
            crate::lock::start_is_over(cx);
        }
        match route {
            Route::Failed(why) => Self::Failed(why.clone()),
            Route::SignIn => Self::SignIn(cx.new(|cx| SignInView::new(window, cx))),
            Route::Lock(account) => Self::Lock(cx.new(|cx| LockView::new(*account, window, cx))),
            Route::Vault => Self::Vault(cx.new(|cx| VaultView::new(window, cx))),
            Route::Page(page) => {
                let content = match page {
                    Page::Generator => cx.new(|cx| GeneratorPage::new(window, cx)).into(),
                    Page::Send => cx.new(|cx| SendPage::new(window, cx)).into(),
                    Page::Import => cx.new(|cx| ImportPage::new(window, cx)).into(),
                    Page::Export => cx.new(|cx| ExportPage::new(window, cx)).into(),
                    Page::Reports => cx.new(|cx| ReportsPage::new(window, cx)).into(),
                    Page::Settings => cx.new(|cx| SettingsPage::new(window, cx)).into(),
                };
                Self::Page(cx.new(|cx| PageFrame::new(content, window, cx)))
            }
        }
    }
}

/// The engine counts idle time from the last touch.
fn touch(cx: &App) {
    Shell::global(cx).read(cx).backend.touch();
}

/// Counts every use of the pointer. It listens to the whole window, because
/// handlers on an element miss what happens in the dialogs and menus above it.
fn pointer_watch() -> impl IntoElement {
    canvas(
        |_, _, _| (),
        |_, (), window, _| {
            window.on_mouse_event(|_: &MouseDownEvent, phase, _, cx| {
                if phase == DispatchPhase::Capture {
                    touch(cx);
                }
            });
            window.on_mouse_event(|_: &MouseMoveEvent, phase, _, cx| {
                if phase == DispatchPhase::Capture {
                    touch(cx);
                }
            });
            window.on_mouse_event(|_: &ScrollEvent, phase, _, cx| {
                if phase == DispatchPhase::Capture {
                    touch(cx);
                }
            });
        },
    )
    .absolute()
    .size_0()
}

impl Render for RootView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = p(cx);
        // Only desktops that leave the title bar to the app, such as GNOME.
        let own_bar = matches!(window.window_decorations(), Decorations::Client { .. });
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(palette.window)
            .text_color(palette.text)
            .font_family(theme::SANS)
            .body()
            .child(pointer_watch())
            .when(own_bar, |column| {
                column.child(TitleBar::new().child(tr!("app-name")))
            })
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .map(|area| match &self.screen {
                        Screen::Failed(why) => area.child(states::empty(
                            Icon::HardDrives,
                            tr!("failed-title"),
                            tr!("failed-hint", reason = why.as_ref()),
                            None,
                            cx,
                        )),
                        Screen::SignIn(view) => area.child(view.clone()),
                        Screen::Lock(view) => area.child(view.clone()),
                        Screen::Vault(view) => area.child(view.clone()),
                        Screen::Page(view) => area.child(view.clone()),
                    }),
            )
    }
}

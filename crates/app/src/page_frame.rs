//! The frame of every page beside the vault: the same sidebar, and the page
//! right of it. A page draws only its own content.

use gpui_kit::{prelude::FluentBuilder as _, *};

use crate::{
    account_menu,
    kit::{TextScale as _, split, split::Edge, u, width_of},
    shell::Shell,
    theme::p,
    vault::{Back, FULL_SIDEBAR, RAIL, Sidebar, ToggleSidebar, VaultModel},
};

/// The keys a page needs whatever it shows. `Back` reaches a page's own
/// handler only while the drawer is closed.
pub fn bind(cx: &mut App) {
    cx.bind_keys(["Page", "Page > Input"].into_iter().flat_map(|context| {
        [
            KeyBinding::new("ctrl-b", ToggleSidebar, Some(context)),
            KeyBinding::new("escape", Back, Some(context)),
        ]
    }));
}

pub struct PageFrame {
    shell: Entity<Shell>,
    model: Entity<VaultModel>,
    sidebar: Entity<Sidebar>,
    content: AnyView,
    /// The whole sidebar over the page, in a narrow window.
    drawer: bool,
    focus: FocusHandle,
    _subscriptions: [Subscription; 2],
}

fn sidebar_width(window: &Window, cx: &App) -> (f32, bool) {
    let shell = Shell::global(cx).read(cx);
    let width = width_of(window);
    if width < FULL_SIDEBAR || shell.settings.sidebar_collapsed {
        (RAIL, true)
    } else {
        (shell.vault.read(cx).sidebar_width.min(width * 0.4), false)
    }
}

/// The width a page has for itself, in design pixels.
pub fn page_width(window: &Window, cx: &App) -> f32 {
    width_of(window) - sidebar_width(window, cx).0
}

/// The first line of a page: its title, its buttons, the account.
pub fn header(
    title: SharedString,
    actions: impl IntoIterator<Item = AnyElement>,
    window: &Window,
    cx: &App,
) -> Div {
    let small = page_width(window, cx) < 420.;
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap(u(12.))
        .h(u(60.))
        .px(u(if small { 12. } else { 16. }))
        .pt(u(16.))
        .pb(u(8.))
        .child(
            div()
                .flex_1()
                .page_title()
                .when(small, |title| title.text_size(u(22.)))
                .one_line()
                .child(title),
        )
        .children(actions)
        .child(account_menu::button(cx))
}

impl PageFrame {
    pub fn new(content: AnyView, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let shell = Shell::global(cx);
        let model = shell.read(cx).vault.clone();
        let focus = cx.focus_handle();
        // The focus was on something of the last screen. Without one, no key
        // would reach this page. A page that focused a field keeps it.
        let handle = focus.clone();
        window.defer(cx, move |window, cx| {
            if window.focused(cx).is_none() {
                handle.focus(window, cx);
            }
        });
        Self {
            sidebar: cx.new(|cx| Sidebar::new(window, cx)),
            _subscriptions: [
                cx.observe(&shell, |_, _, cx| cx.notify()),
                cx.observe(&model, |_, _, cx| cx.notify()),
            ],
            shell,
            model,
            content,
            drawer: false,
            focus,
        }
    }
}

impl Render for PageFrame {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (width, rail) = sidebar_width(window, cx);
        let drawer = self.drawer && width_of(window) < FULL_SIDEBAR;
        self.sidebar
            .update(cx, |sidebar, cx| sidebar.set_rail(rail && !drawer, cx));
        let fill = || StyleRefinement::default().size_full();
        div()
            .id("page")
            .key_context("Page")
            .track_focus(&self.focus)
            .size_full()
            .relative()
            .flex()
            .capture_action(cx.listener(|this, _: &Back, _, cx| {
                if this.drawer {
                    this.drawer = false;
                    cx.stop_propagation();
                    cx.notify();
                }
            }))
            // Reached when the page itself has nothing to go back from.
            .on_action(cx.listener(|this, _: &Back, _, cx| {
                this.shell.update(cx, |shell, cx| shell.go(None, cx));
            }))
            .on_action(cx.listener(|this, _: &ToggleSidebar, window, cx| {
                if width_of(window) < FULL_SIDEBAR {
                    this.drawer = !this.drawer;
                    cx.notify();
                } else {
                    this.shell.read(cx).update_settings(|settings| {
                        settings.sidebar_collapsed = !settings.sidebar_collapsed
                    });
                }
            }))
            .on_drag_move(
                cx.listener(|this, event: &DragMoveEvent<Edge>, window, cx| {
                    if matches!(event.drag(cx), Edge::Sidebar) {
                        let at = event.event.position.x / window.rem_size() * 16.;
                        this.model.update(cx, |model, cx| {
                            model.sidebar_width = at.clamp(180., 380.);
                            cx.notify();
                        });
                    }
                }),
            )
            .child(
                div()
                    .h_full()
                    .w(u(width))
                    .flex_none()
                    .when(!drawer, |area| {
                        area.child(AnyView::from(self.sidebar.clone()).cached(fill()))
                    })
                    .when(drawer, |area| area.bg(p(cx).panel)),
            )
            .child(split::handle(Edge::Sidebar, !rail, cx))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .child(self.content.clone()),
            )
            .when(drawer, |row| {
                row.child(
                    div()
                        .id("scrim")
                        .absolute()
                        .inset_0()
                        .occlude()
                        .bg(hsla(0., 0., 0., 0.5))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.drawer = false;
                            cx.notify();
                        })),
                )
                .child(
                    div()
                        .absolute()
                        .left_0()
                        .top_0()
                        .bottom_0()
                        .w(u(280.))
                        .occlude()
                        .shadow_lg()
                        .child(AnyView::from(self.sidebar.clone()).cached(fill())),
                )
            })
    }
}

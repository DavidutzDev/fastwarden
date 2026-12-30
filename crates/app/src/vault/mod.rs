//! The vault: sidebar, list, detail pane.
//!
//! `model` is the state. `sidebar`, `list` and `detail` are views of their
//! own, so a change in one does not draw the others. This file lays them out
//! and owns the search field and the shortcuts.

mod actions;
mod assign;
mod bulk;
mod detail;
mod filters;
mod folders;
mod list;
mod menu;
mod model;
mod reprompt;
mod sidebar;
mod tree;

use fastwarden_core::model::CipherKind;
use gpui_kit::{
    component::input::{InputEvent, InputState},
    prelude::FluentBuilder as _,
    *,
};

pub use actions::{Part, copy_part, guarded};
pub use detail::{TotpCode, account_type, note, percent};
pub use list::tile_of;
pub use menu::MenuHost;
pub use model::{RowInfo, Scope, VaultModel};
pub use sidebar::{Sidebar, kind_icon};

use self::{detail::DetailPane, list::ItemList};
use crate::{
    editor,
    kit::{input, split, split::Edge, u, width_of},
    shell::Shell,
    theme::p,
    tr,
};

/// Below this the detail pane covers the list.
const SIDE_BY_SIDE: f32 = 900.;
/// Below this the sidebar is a rail of icons.
pub const FULL_SIDEBAR: f32 = 640.;
pub const RAIL: f32 = 60.;
/// The list never gets narrower than this beside an open item.
const LIST_MINIMUM: f32 = 320.;

actions!(
    vault,
    [
        FocusSearch,
        CopyMain,
        CopyUsername,
        CopyPassword,
        CopyCode,
        OpenWebsite,
        ToggleSidebar,
        Previous,
        Next,
        PageBack,
        PageForward,
        First,
        Last,
        ExtendUp,
        ExtendDown,
        ToggleSelected,
        SelectAll,
        OpenItem,
        ShowMenu,
        Remove,
        Back
    ]
);

pub fn bind(cx: &mut App) {
    // The search field has the focus most of the time, so what moves in the
    // list works from there too. `Input` has bindings of its own; these come
    // later and win.
    const SEARCH: &str = "VaultSearch > Input";
    const LIST: &str = "VaultList";
    let mut keys = Vec::new();
    for context in ["Vault", SEARCH] {
        keys.extend([
            KeyBinding::new("ctrl-f", FocusSearch, Some(context)),
            KeyBinding::new("ctrl-u", CopyUsername, Some(context)),
            KeyBinding::new("ctrl-p", CopyPassword, Some(context)),
            KeyBinding::new("ctrl-t", CopyCode, Some(context)),
            KeyBinding::new("ctrl-o", OpenWebsite, Some(context)),
            KeyBinding::new("ctrl-b", ToggleSidebar, Some(context)),
            KeyBinding::new("escape", Back, Some(context)),
        ]);
    }
    for context in [LIST, SEARCH] {
        keys.extend([
            KeyBinding::new("up", Previous, Some(context)),
            KeyBinding::new("down", Next, Some(context)),
            KeyBinding::new("pageup", PageBack, Some(context)),
            KeyBinding::new("pagedown", PageForward, Some(context)),
            KeyBinding::new("shift-up", ExtendUp, Some(context)),
            KeyBinding::new("shift-down", ExtendDown, Some(context)),
            KeyBinding::new("enter", CopyMain, Some(context)),
            KeyBinding::new("ctrl-enter", OpenItem, Some(context)),
            KeyBinding::new("shift-f10", ShowMenu, Some(context)),
            KeyBinding::new("menu", ShowMenu, Some(context)),
        ]);
    }
    keys.extend([
        KeyBinding::new("home", First, Some(LIST)),
        KeyBinding::new("end", Last, Some(LIST)),
        KeyBinding::new("space", ToggleSelected, Some(LIST)),
        KeyBinding::new("ctrl-a", SelectAll, Some(LIST)),
        KeyBinding::new("right", OpenItem, Some(LIST)),
        KeyBinding::new("delete", Remove, Some(LIST)),
    ]);
    cx.bind_keys(keys);
}

pub struct VaultView {
    shell: Entity<Shell>,
    model: Entity<VaultModel>,
    search: Entity<InputState>,
    sidebar: Entity<Sidebar>,
    list: Entity<ItemList>,
    detail: Entity<DetailPane>,
    detail_width: f32,
    /// The whole sidebar over the list, in a narrow window.
    drawer: bool,
    /// Whether the last frame had the detail pane over the list.
    covering: bool,
    focus: FocusHandle,
    _subscriptions: Vec<Subscription>,
}

impl VaultView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let shell = Shell::global(cx);
        let model = shell.read(cx).vault.clone();
        let search = input::text(tr!("search-vault"), window, cx);
        let query = model.read(cx).query.clone();
        search.update(cx, |search, cx| {
            search.set_value(query, window, cx);
            search.focus(window, cx);
        });
        let list = cx.new(|cx| ItemList::new(search.clone(), window, cx));
        let sidebar = cx.new(|cx| Sidebar::new(window, cx));
        let mut shown_scope = model.read(cx).scope;
        let mut had_draft = model.read(cx).draft.is_some();
        let subscriptions = vec![
            cx.subscribe_in(&search, window, |this, search, event, _, cx| {
                if matches!(event, InputEvent::Change) {
                    let query = search.read(cx).value();
                    this.model
                        .update(cx, |model, cx| model.set_query(&query, cx));
                }
            }),
            cx.observe_in(&model, window, move |this, model, window, cx| {
                // The model clears the query itself, on Escape for example.
                let query = model.read(cx).query.clone();
                if this.search.read(cx).value() != query.as_str() {
                    this.search
                        .update(cx, |search, cx| search.set_value(query, window, cx));
                }
                let scope = model.read(cx).scope;
                if scope != shown_scope {
                    shown_scope = scope;
                    this.drawer = false;
                }
                let has_draft = model.read(cx).draft.is_some();
                if had_draft && !has_draft {
                    // The focus was in the form, which is gone.
                    let (root, list) = (this.focus.clone(), this.list.focus_handle(cx));
                    let side_by_side = width_of(window) >= SIDE_BY_SIDE;
                    window.defer(cx, move |window, cx| {
                        // Locking ends a draft too, and has a field of its own.
                        if !Shell::global(cx).read(cx).is_unlocked() {
                            return;
                        }
                        let next = if side_by_side { list } else { root };
                        next.focus(window, cx);
                    });
                }
                had_draft = has_draft;
                cx.notify();
            }),
            cx.observe(&shell, |_, _, cx| cx.notify()),
        ];
        Self {
            detail: cx.new(|cx| DetailPane::new(window, cx)),
            shell,
            model,
            search,
            sidebar,
            list,
            detail_width: 420.,
            drawer: false,
            covering: false,
            focus: cx.focus_handle(),
            _subscriptions: subscriptions,
        }
    }

    fn copy(&mut self, part: Option<Part>, window: &mut Window, cx: &mut Context<Self>) {
        let Some(cipher) = self.model.read(cx).target().cloned() else {
            return;
        };
        if let Some(part) = part
            .or_else(|| Part::main(&cipher))
            .filter(|part| part.is_in(&cipher))
        {
            actions::copy_part(&cipher, part, window, cx);
        }
    }

    fn step(&mut self, by: isize, extend: bool, window: &mut Window, cx: &mut Context<Self>) {
        let model = self.model.clone();
        editor::leave(window, cx, move |_, cx| {
            model.update(cx, |model, cx| model.step(by, extend, cx));
        });
    }

    fn edit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(cipher) = self.model.read(cx).target().cloned() {
            editor::edit(&cipher, window, cx);
        }
    }

    fn create(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let kind = match self.model.read(cx).scope {
            Scope::Kind(kind) => kind,
            _ => CipherKind::Login,
        };
        editor::create(kind, window, cx);
    }

    fn search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (model, search) = (self.model.clone(), self.search.clone());
        let show = move |window: &mut Window, cx: &mut App| {
            model.update(cx, |model, cx| {
                model.covering = false;
                cx.notify();
            });
            search.update(cx, |search, cx| {
                search.focus(window, cx);
                search.select_all(window, cx);
            });
        };
        // Beside the list, a form can stay open while the user looks around.
        if self.covering {
            editor::leave(window, cx, show);
        } else {
            show(window, cx);
        }
    }

    fn toggle_sidebar(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if width_of(window) < FULL_SIDEBAR {
            self.drawer = !self.drawer;
            cx.notify();
        } else {
            self.shell.read(cx).update_settings(|settings| {
                settings.sidebar_collapsed = !settings.sidebar_collapsed
            });
        }
    }

    fn back(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.drawer {
            self.drawer = false;
            return cx.notify();
        }
        if self.model.read(cx).draft.is_some() {
            return editor::leave(window, cx, |_, _| {});
        }
        let narrow = width_of(window) < SIDE_BY_SIDE;
        self.model.update(cx, |model, cx| model.back(narrow, cx));
        if self.covering {
            // Back on the row it came from, so the arrows go on from there.
            return self.list.focus_handle(cx).focus(window, cx);
        }
        self.search
            .update(cx, |search, cx| search.focus(window, cx));
    }

    /// Typing anywhere searches.
    fn type_to_search(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // A key that misses a field of the form must not lead away from it.
        if self.model.read(cx).draft.is_some() {
            return;
        }
        let key = &event.keystroke;
        let modified = key.modifiers.control || key.modifiers.alt || key.modifiers.platform;
        let Some(text) = key
            .key_char
            .as_ref()
            .filter(|text| !modified && !text.trim().is_empty())
        else {
            return;
        };
        if text.chars().any(char::is_control) || self.search.focus_handle(cx).is_focused(window) {
            return;
        }
        self.model.update(cx, |model, _| model.covering = false);
        self.search.update(cx, |search, cx| {
            search.focus(window, cx);
            search.insert(text.clone(), window, cx);
        });
        cx.stop_propagation();
    }
}

impl Render for VaultView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = p(cx);
        let width = width_of(window);
        let rail = width < FULL_SIDEBAR || self.shell.read(cx).settings.sidebar_collapsed;
        let sidebar_width = if rail {
            RAIL
        } else {
            self.model.read(cx).sidebar_width.min(width * 0.4)
        };
        let model = self.model.read(cx);
        let open = model.open_item().is_some() || model.draft.is_some();
        let side_by_side = width >= SIDE_BY_SIDE;
        let covering = open && !side_by_side && model.covering;
        let detail_width = self.detail_width.min(width - sidebar_width - LIST_MINIMUM);
        let drawer = self.drawer && width < FULL_SIDEBAR;
        self.sidebar
            .update(cx, |sidebar, cx| sidebar.set_rail(rail && !drawer, cx));
        self.list.update(cx, |list, cx| {
            let taken = if open && side_by_side {
                detail_width
            } else {
                0.
            };
            list.set_width(width - sidebar_width - taken, cx);
        });
        self.detail.update(cx, |detail, cx| {
            detail.set_covering(covering, cx);
            detail.set_width(
                if side_by_side {
                    detail_width
                } else {
                    width - sidebar_width
                },
                cx,
            );
        });
        if covering && !self.covering {
            // Keys go nowhere while the focus is on something out of sight.
            let hidden = [self.list.focus_handle(cx), self.search.focus_handle(cx)];
            let focus = self.focus.clone();
            window.defer(cx, move |window, cx| {
                if hidden
                    .iter()
                    .any(|handle| handle.contains_focused(window, cx))
                    || window.focused(cx).is_none()
                {
                    focus.focus(window, cx);
                }
            });
        }
        self.covering = covering;
        // Drawn again only when they change themselves.
        let fill = || StyleRefinement::default().size_full();

        div()
            .id("vault")
            .key_context("Vault")
            .track_focus(&self.focus)
            .size_full()
            .relative()
            .flex()
            .on_action(cx.listener(|this, _: &FocusSearch, window, cx| this.search(window, cx)))
            .on_action(cx.listener(|this, _: &editor::NewItem, window, cx| this.create(window, cx)))
            .on_action(cx.listener(|this, _: &editor::EditItem, window, cx| this.edit(window, cx)))
            .on_action(cx.listener(|this, _: &CopyMain, window, cx| this.copy(None, window, cx)))
            .on_action(cx.listener(|this, _: &CopyUsername, window, cx| {
                this.copy(Some(Part::Username), window, cx)
            }))
            .on_action(cx.listener(|this, _: &CopyPassword, window, cx| {
                this.copy(Some(Part::Password), window, cx)
            }))
            .on_action(
                cx.listener(|this, _: &CopyCode, window, cx| {
                    this.copy(Some(Part::Code), window, cx)
                }),
            )
            .on_action(cx.listener(|this, _: &OpenWebsite, _, cx| {
                if let Some(url) = this.model.read(cx).target().and_then(actions::website) {
                    cx.open_url(&url);
                }
            }))
            .on_action(
                cx.listener(|this, _: &ToggleSidebar, window, cx| this.toggle_sidebar(window, cx)),
            )
            .on_action(cx.listener(|this, _: &Back, window, cx| this.back(window, cx)))
            .on_action(cx.listener(|this, _: &Previous, w, cx| this.step(-1, false, w, cx)))
            .on_action(cx.listener(|this, _: &Next, w, cx| this.step(1, false, w, cx)))
            .on_action(cx.listener(|this, _: &PageBack, w, cx| this.step(-10, false, w, cx)))
            .on_action(cx.listener(|this, _: &PageForward, w, cx| this.step(10, false, w, cx)))
            .on_action(cx.listener(|this, _: &First, w, cx| this.step(isize::MIN, false, w, cx)))
            .on_action(cx.listener(|this, _: &Last, w, cx| this.step(isize::MAX, false, w, cx)))
            .on_action(cx.listener(|this, _: &ExtendUp, w, cx| this.step(-1, true, w, cx)))
            .on_action(cx.listener(|this, _: &ExtendDown, w, cx| this.step(1, true, w, cx)))
            .on_action(cx.listener(|this, _: &SelectAll, _, cx| {
                this.model.update(cx, |model, cx| model.select_all(cx));
            }))
            .on_action(cx.listener(|this, _: &ToggleSelected, _, cx| {
                this.model.update(cx, |model, cx| {
                    if let Some(id) = model.cursor {
                        model.toggle_selected(id, cx);
                    }
                });
            }))
            .on_action(cx.listener(|this, _: &OpenItem, _, cx| {
                this.model.update(cx, |model, cx| {
                    if let Some(id) = model.target().and_then(|cipher| cipher.id) {
                        model.open(id, cx);
                    }
                });
            }))
            .on_action(cx.listener(|this, _: &Remove, window, cx| {
                let model = this.model.read(cx);
                let ids = if model.selected.is_empty() {
                    model.cursor.into_iter().collect()
                } else {
                    model.selection()
                };
                actions::remove(ids, window, cx);
            }))
            .on_action(cx.listener(|this, _: &ShowMenu, window, cx| {
                this.list
                    .update(cx, |list, cx| list.menu_at_cursor(window, cx));
            }))
            .on_key_down(cx.listener(Self::type_to_search))
            .on_drag_move(
                cx.listener(|this, event: &DragMoveEvent<Edge>, window, cx| {
                    let at = event.event.position.x / window.rem_size() * 16.;
                    match event.drag(cx) {
                        Edge::Sidebar => this.model.update(cx, |model, _| {
                            model.sidebar_width = at.clamp(180., 380.);
                        }),
                        Edge::Detail => {
                            this.detail_width = (width_of(window) - at).clamp(320., 640.)
                        }
                    }
                    cx.notify();
                }),
            )
            .child(
                div()
                    .h_full()
                    .w(u(sidebar_width))
                    .flex_none()
                    // The rail and the drawer are the same view. It cannot be
                    // in two places at once.
                    .when(!drawer, |area| {
                        area.child(AnyView::from(self.sidebar.clone()).cached(fill()))
                    })
                    .when(drawer, |area| area.bg(palette.panel)),
            )
            .child(split::handle(Edge::Sidebar, !rail, cx))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .when(!covering, |area| {
                        area.child(AnyView::from(self.list.clone()).cached(fill()))
                    })
                    .when(covering, |area| {
                        area.child(AnyView::from(self.detail.clone()).cached(fill()))
                    }),
            )
            .when(open && side_by_side, |row| {
                row.child(split::handle(Edge::Detail, true, cx)).child(
                    div()
                        .h_full()
                        .w(u(detail_width))
                        .flex_none()
                        .child(AnyView::from(self.detail.clone()).cached(fill())),
                )
            })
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

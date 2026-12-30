//! The list: title, search, chips, and the rows on screen.

use std::ops::Range;

use fastwarden_core::model::Uuid;
use gpui_kit::{
    component::{
        input::{Input, InputState},
        menu::DropdownMenu as _,
        scroll::ScrollableElement as _,
    },
    prelude::FluentBuilder as _,
    *,
};

use super::{
    actions::{self, Part},
    bulk, filters, folders,
    menu::{self, MenuHost},
    model::{RowInfo, Scope, VaultModel},
    sidebar::{kind_icon, scope_name},
};
use crate::{
    account_menu, editor,
    icons::Icons,
    kit::{
        Icon, TextScale as _, Tile, TileKind, Tone, button,
        button::{bare, icon_button},
        check,
        menu::{Rows as _, entry, sized},
        states, u,
    },
    shell::{Page, Shell},
    theme::p,
    tr,
};

/// Wide enough to show the folder and owner of each row in a column.
const COLUMNS: f32 = 760.;

pub struct ItemList {
    shell: Entity<Shell>,
    model: Entity<VaultModel>,
    icons: Entity<Icons>,
    search: Entity<InputState>,
    /// Its width in design pixels, set by the parent.
    width: f32,
    hovered: Option<Uuid>,
    menu: MenuHost,
    /// The row an open menu belongs to. It keeps its hover look.
    menu_row: Option<Uuid>,
    focus: FocusHandle,
    _subscriptions: Vec<Subscription>,
}

/// The tile of an item, wherever it is drawn.
pub fn tile_of(row: &RowInfo, icons: &Entity<Icons>, show_icons: bool, cx: &mut App) -> Tile {
    let icon = row
        .host
        .as_ref()
        .filter(|_| show_icons)
        .and_then(|host| Icons::get(icons, host, cx));
    if row.broken {
        return Tile {
            kind: TileKind::Glyph(Icon::LinkBreak),
            color: p(cx).control,
            size: 40.,
        };
    }
    match icon {
        Some(icon) => Tile {
            kind: TileKind::Image {
                path: icon.path,
                ground: icon.ground,
            },
            color: icon.color.unwrap_or(row.color),
            size: 40.,
        },
        None if row.kind == fastwarden_core::model::CipherKind::Login => Tile::letters(&row.name),
        None => Tile::glyph(kind_icon(row.kind), &row.name),
    }
}

impl ItemList {
    pub fn new(search: Entity<InputState>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let shell = Shell::global(cx);
        let (model, icons) = (shell.read(cx).vault.clone(), shell.read(cx).icons.clone());
        let focus = cx.focus_handle().tab_stop(true);
        let subscriptions = vec![
            cx.observe(&shell, |_, _, cx| cx.notify()),
            cx.observe(&model, |_, _, cx| cx.notify()),
            cx.observe(&icons, |_, _, cx| cx.notify()),
            cx.observe(&search, |_, _, cx| cx.notify()),
            cx.on_focus(&focus, window, |_, _, cx| cx.notify()),
            cx.on_blur(&focus, window, |_, _, cx| cx.notify()),
        ];
        Self {
            shell,
            model,
            icons,
            search,
            width: 0.,
            hovered: None,
            menu: MenuHost::default(),
            menu_row: None,
            focus,
            _subscriptions: subscriptions,
        }
    }

    pub fn set_width(&mut self, width: f32, cx: &mut Context<Self>) {
        if self.width != width {
            self.width = width;
            cx.notify();
        }
    }

    fn show_menu(
        &mut self,
        id: Uuid,
        at: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(cipher) = self.model.read(cx).vault.cipher(id).cloned() else {
            return;
        };
        self.menu_row = Some(id);
        let mut host = std::mem::take(&mut self.menu);
        host.show(
            at,
            |this: &mut Self| &mut this.menu,
            |menu, _, cx| menu::item_menu(&cipher, menu, cx),
            window,
            cx,
        );
        self.menu = host;
    }

    /// For the keyboard. The menu opens below the top of the list, near enough
    /// to the row that the eye finds it.
    pub fn menu_at_cursor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let model = self.model.read(cx);
        let Some(id) = model.target().and_then(|cipher| cipher.id) else {
            return;
        };
        let bounds = model.scroll.0.borrow().base_handle.bounds();
        let rem = window.rem_size();
        let row = (0..model.len())
            .find(|at| model.row(*at).is_some_and(|row| row.id == id))
            .unwrap_or(0);
        let top = model.scroll.0.borrow().base_handle.offset().y
            + u(56.).to_pixels(rem) * (row as f32 + 0.8);
        let at =
            bounds.origin + point(u(64.).to_pixels(rem), top.clamp(px(0.), bounds.size.height));
        self.show_menu(id, at, window, cx);
    }

    fn click(&mut self, id: Uuid, event: &ClickEvent, window: &mut Window, cx: &mut Context<Self>) {
        let modifiers = event.modifiers();
        if modifiers.shift || modifiers.control {
            self.model.update(cx, |model, cx| {
                if modifiers.shift {
                    model.select_to(id, cx)
                } else {
                    model.toggle_selected(id, cx)
                }
            });
        } else {
            let model = self.model.clone();
            let draft = model.read(cx).draft.clone();
            if draft.is_some_and(|draft| draft.read(cx).cipher.id == Some(id)) {
                // Its form is open. In a narrow window, that is a way back.
                return model.update(cx, |model, cx| model.open(id, cx));
            }
            if model.read(cx).draft.is_some() {
                return editor::leave(window, cx, move |_, cx| {
                    model.update(cx, |model, cx| model.open(id, cx));
                });
            }
            model.update(cx, |model, cx| model.open(id, cx));
        }
        self.focus.focus(window, cx);
        if event.click_count() == 2 && !modifiers.shift && !modifiers.control {
            let cipher = self.model.read(cx).vault.cipher(id).cloned();
            if let Some(cipher) = cipher
                && let Some(part) = Part::main(&cipher)
            {
                actions::copy_part(&cipher, part, window, cx);
            }
        }
    }

    fn rows(
        &mut self,
        range: Range<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        range.filter_map(|at| self.row(at, window, cx)).collect()
    }

    fn row(
        &mut self,
        at: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let palette = p(cx);
        let settings = &self.shell.read(cx).settings;
        let (show_icons, always_quick) = (settings.show_website_icons, settings.show_quick_copy);
        let model = self.model.read(cx);
        let row = model.row(at)?.clone();
        let id = row.id;
        let on = model.cursor == Some(id);
        let best = model.is_best_match(at);
        let picked = model.selected.contains(&id);
        let picking = !model.selected.is_empty();
        let hovered = self.hovered == Some(id) || self.menu_row == Some(id);
        let place = if self.width >= COLUMNS {
            place_of(&row, model)
        } else {
            None
        };
        // Read only for rows that show buttons.
        let quick: Vec<Part> = if hovered || on || best || always_quick {
            let cipher = model.vault.cipher(id);
            cipher
                .map(|cipher| {
                    Part::of(cipher.kind())
                        .iter()
                        .copied()
                        .filter(|part| part.is_in(cipher))
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let show_buttons = (hovered || on || best || always_quick) && !picking;
        let ring = on && self.focus.is_focused(window) && window.last_input_was_keyboard();
        let back = match () {
            _ if on || picked => Some(palette.surface_active),
            _ if hovered || best => Some(palette.surface_hover),
            _ => None,
        };
        let roomy = self.width >= COLUMNS + 160.;
        let name = if row.name.is_empty() {
            tr!("no-name")
        } else {
            row.name.clone()
        };
        let subtitle = if row.broken {
            tr!("broken-short")
        } else {
            row.subtitle.clone()
        };
        // At 300 wide three buttons would leave no room for the name.
        let fits = ((self.width - 220.) / 34.).max(0.) as usize;
        let tile = tile_of(&row, &self.icons, show_icons, cx);

        let tile = div()
            .id(("tile", at))
            .size(u(40.))
            .flex_none()
            .flex()
            .items_center()
            .justify_center()
            // The tile turns into a checkbox. A click there selects.
            .map(|slot| {
                if picking || hovered {
                    slot.child(check::mark(picked, cx))
                } else {
                    slot.child(tile)
                }
            })
            .on_click(cx.listener(move |this, event: &ClickEvent, _, cx| {
                cx.stop_propagation();
                let shift = event.modifiers().shift;
                this.model.update(cx, |model, cx| {
                    if shift {
                        model.select_to(id, cx)
                    } else {
                        model.toggle_selected(id, cx)
                    }
                });
            }));

        let small = |icon: Icon| icon.draw(14.).text_color(palette.secondary);
        let text = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(u(6.))
                    .min_w_0()
                    .child(
                        div()
                            .body()
                            .font_weight(FontWeight::MEDIUM)
                            .one_line()
                            .child(name.clone()),
                    )
                    .when(row.owner.is_some(), |line| line.child(small(Icon::Users)))
                    .when(row.attachments, |line| line.child(small(Icon::Paperclip))),
            )
            .when(!subtitle.is_empty(), |text| {
                text.child(
                    div()
                        .second_line(cx)
                        .one_line()
                        .when(row.broken, |line| line.text_color(palette.danger_text))
                        .child(subtitle),
                )
            });

        let buttons = show_buttons.then(|| {
            div()
                .flex()
                .flex_none()
                .items_center()
                .gap(u(2.))
                .children(quick.into_iter().take(fits).map(|part| {
                    let label = part.copy_label();
                    icon_button(
                        SharedString::from(format!("{part:?}-{at}")),
                        part.icon(),
                        label,
                        cx,
                    )
                    .tab_stop(false)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        cx.stop_propagation();
                        let cipher = this.model.read(cx).vault.cipher(id).cloned();
                        if let Some(cipher) = cipher {
                            actions::copy_part(&cipher, part, window, cx);
                        }
                    }))
                }))
                .child(
                    icon_button(("more", at), Icon::Dots, tr!("more-actions"), cx)
                        .tab_stop(false)
                        .on_click(cx.listener(move |this, event: &ClickEvent, window, cx| {
                            cx.stop_propagation();
                            this.show_menu(id, event.position(), window, cx);
                        })),
                )
        });

        Some(
            div()
                .id(("row", at))
                .role(Role::ListItem)
                .aria_label(name)
                .aria_selected(on || picked)
                .h(u(56.))
                .w_full()
                .px(u(8.))
                .child(
                    div()
                        .relative()
                        .size_full()
                        .flex()
                        .items_center()
                        .gap(u(12.))
                        .px(u(8.))
                        .rounded(u(8.))
                        .when_some(back, |line, back| line.bg(back))
                        .child(tile)
                        .child(text)
                        .when_some(place.filter(|_| !show_buttons || roomy), |line, place| {
                            line.child(
                                div()
                                    .w(relative(0.26))
                                    .flex_none()
                                    .second_line(cx)
                                    .one_line()
                                    .child(place),
                            )
                        })
                        .map(|line| match buttons {
                            // Kept free, so the second column stays put.
                            _ if roomy => line.child(
                                div()
                                    .w(u(136.))
                                    .flex_none()
                                    .flex()
                                    .justify_end()
                                    .children(buttons),
                            ),
                            buttons => line.children(buttons),
                        })
                        .when(ring, |line| line.child(crate::kit::focus_ring(8., cx))),
                )
                .on_hover(cx.listener(move |this, over: &bool, _, cx| {
                    if *over {
                        this.hovered = Some(id);
                    } else if this.hovered == Some(id) {
                        this.hovered = None;
                    }
                    cx.notify();
                }))
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                        this.show_menu(id, event.position, window, cx);
                    }),
                )
                .on_click(
                    cx.listener(move |this, event, window, cx| this.click(id, event, window, cx)),
                )
                .into_any_element(),
        )
    }

    fn header(&self, cx: &Context<Self>) -> impl IntoElement {
        let palette = p(cx);
        let model = self.model.read(cx);
        let empty_query = model.query.is_empty();
        let picking = !model.selected.is_empty();
        let small = self.width < 420.;
        div()
            .flex()
            .flex_col()
            .flex_none()
            .gap(u(12.))
            .px(u(if small { 12. } else { 16. }))
            .pt(u(16.))
            .pb(u(8.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(u(12.))
                    .h(u(36.))
                    .child(
                        div()
                            .flex_1()
                            .page_title()
                            .when(small, |title| title.text_size(u(22.)))
                            .one_line()
                            .child(scope_name(model.scope, model)),
                    )
                    .children(new_button(small, cx))
                    .child(account_menu::button(cx)),
            )
            .child(
                div().key_context("VaultSearch").child(
                    Input::new(&self.search)
                        .aria_label(tr!("search-vault"))
                        .min_h(u(42.))
                        .px(u(12.))
                        .text_size(u(14.))
                        .bg(palette.surface)
                        .prefix(Icon::Search.draw(18.).text_color(palette.secondary))
                        .when(!empty_query, |input| {
                            input.pr(u(5.)).suffix(
                                icon_button("clear-search", Icon::Close, tr!("clear-search"), cx)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.search.update(cx, |search, cx| {
                                            search.set_value("", window, cx);
                                            search.focus(window, cx);
                                        });
                                        this.model.update(cx, |model, cx| model.set_query("", cx));
                                    })),
                            )
                        }),
                ),
            )
            .map(|column| {
                if picking {
                    column.child(bulk::bar(model, cx))
                } else {
                    column.child(filters::chips(model, cx))
                }
            })
    }

    /// Each reason for an empty list has its own text and way out.
    fn nothing(&self, cx: &Context<Self>) -> Div {
        let model = self.model.read(cx);
        if model.is_narrowed() {
            let clear =
                button("clear-all", tr!("show-everything"), Tone::Plain, cx).on_click(cx.listener(
                    |this, _, _, cx| this.model.update(cx, |model, cx| model.clear_narrowing(cx)),
                ));
            let text = if model.query.trim().is_empty() {
                tr!("no-match-filters")
            } else {
                tr!("no-match-text", query = model.query.trim())
            };
            return states::empty(Icon::Search, tr!("no-match"), text, Some(clear), cx);
        }
        let all = |cx: &Context<Self>| {
            button("all-items", tr!("show-all-items"), Tone::Plain, cx).on_click(cx.listener(
                |this, _, _, cx| {
                    this.model
                        .update(cx, |model, cx| model.set_scope(Scope::All, cx));
                },
            ))
        };
        match model.scope {
            Scope::All => {
                let import = button("import-empty", tr!("empty-vault-import"), Tone::Plain, cx)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.shell
                            .update(cx, |shell, cx| shell.go(Some(Page::Import), cx))
                    }));
                states::empty(
                    Icon::Vault,
                    tr!("empty-vault"),
                    tr!("empty-vault-text"),
                    Some(import),
                    cx,
                )
            }
            Scope::Trash => states::empty(
                Icon::Trash,
                tr!("empty-trash"),
                tr!("empty-trash-text"),
                None,
                cx,
            ),
            Scope::Archive => states::empty(
                Icon::Archive,
                tr!("empty-archive"),
                tr!("empty-archive-text"),
                Some(all(cx)),
                cx,
            ),
            Scope::Favorites => states::empty(
                Icon::Star,
                tr!("empty-favorites"),
                tr!("empty-favorites-text"),
                Some(all(cx)),
                cx,
            ),
            Scope::Kind(kind) => states::empty(
                kind_icon(kind),
                tr!("empty-kind"),
                tr!("empty-kind-text"),
                Some(all(cx)),
                cx,
            ),
            Scope::Folder(_) => states::empty(
                Icon::Folder,
                tr!("empty-folder"),
                tr!("empty-folder-text"),
                Some(all(cx)),
                cx,
            ),
            Scope::Organization(_) | Scope::Collection(_) => states::empty(
                Icon::Buildings,
                tr!("empty-collection"),
                tr!("empty-collection-text"),
                Some(all(cx)),
                cx,
            ),
        }
    }
}

/// "New", with the kinds and a folder behind it. `None` where nothing may be
/// added; folders have a button of their own in the sidebar.
fn new_button(small: bool, cx: &App) -> Option<impl IntoElement + use<>> {
    let kinds = editor::kinds(cx);
    if kinds.is_empty() {
        return None;
    }
    let name = tr!("new-item");
    let new = if small {
        icon_button("new-item", Icon::Plus, name, cx).size(u(36.))
    } else {
        button("new-item", tr!("new"), Tone::Plain, cx)
            .icon(Icon::Plus.draw(16.))
            .accessibility_label(name.clone())
            .tooltip_with_action(name, &editor::NewItem, None)
    };
    Some(
        new.dropdown_menu_with_anchor(Anchor::TopRight, move |menu, _, _| {
            let mut menu = sized(menu);
            for kind in &kinds {
                let kind = *kind;
                menu = menu.entry(
                    entry(kind_icon(kind), editor::new_title(kind)),
                    move |window, cx| editor::create(kind, window, cx),
                );
            }
            menu.separator()
                .entry(entry(Icon::FolderPlus, tr!("new-folder")), |window, cx| {
                    folders::create(Vec::new(), window, cx)
                })
        }),
    )
}

/// `Folder` or `Organization`, for the wide list's second column.
fn place_of(row: &RowInfo, model: &VaultModel) -> Option<SharedString> {
    let owner = row
        .owner
        .filter(|id| model.scope != Scope::Organization(*id));
    let folder = row
        .folder
        .filter(|id| model.scope != Scope::Folder(Some(*id)));
    owner
        .or(folder)
        .and_then(|id| model.owner_name(id))
        .or(Some(SharedString::default()))
}

impl Focusable for ItemList {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for ItemList {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.menu.is_open() {
            self.menu_row = None;
        }
        let model = self.model.read(cx);
        let (count, ready, scroll) = (model.len(), model.is_ready(), model.scroll.clone());
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(p(cx).window)
            .child(self.header(cx))
            .child(div().id("items").relative().flex_1().min_h_0().map(|area| {
                if !ready {
                    area.child(states::skeleton_rows(9, cx))
                        .aria_label(tr!("loading-vault"))
                } else if count == 0 {
                    area.child(self.nothing(cx))
                } else {
                    area.role(Role::List)
                        .key_context("VaultList")
                        .track_focus(&self.focus)
                        .child(
                            uniform_list("rows", count, cx.processor(Self::rows))
                                .track_scroll(&scroll)
                                .size_full()
                                .pb(u(8.)),
                        )
                        .vertical_scrollbar(&scroll)
                }
            }))
            .children(self.menu.render())
    }
}

/// For the detail header.
pub fn row_info(model: &VaultModel, id: Uuid) -> Option<RowInfo> {
    model.info(id).cloned()
}

/// A star that is filled when the item is a favorite.
pub fn favorite_button(on: bool, cx: &App) -> component::button::Button {
    let name = if on {
        tr!("unfavorite")
    } else {
        tr!("favorite")
    };
    bare("favorite", name, cx)
        .child(Icon::Star.draw_state(on, 18.))
        .toggled(on)
}

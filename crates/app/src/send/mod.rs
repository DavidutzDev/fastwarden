//! Send: texts and files behind a link that deletes itself.
//!
//! `state` knows what a Send is right now, `form` makes and changes one,
//! `detail` shows one. This file is the page: the list, and what the keys do.

mod detail;
mod form;
mod state;
mod when;

use std::{ops::Range, sync::Arc, time::Duration};

use fastwarden_core::model::{OffsetDateTime, Secret, Send, SendAuth, Uuid, Vault};
use gpui_kit::{
    component::{
        input::InputState, menu::DropdownMenu as _, scroll::ScrollableElement as _,
        tooltip::Tooltip,
    },
    prelude::FluentBuilder as _,
    *,
};

pub use self::state::Kind;
use self::{
    form::{FormEvent, SendForm},
    state::Order,
};
use crate::{
    clipboard,
    kit::{
        Icon, TextScale as _, Tile, Tone, button, chip, dialog, focus_ring, icon_button, input,
        menu::{Rows as _, choice, entry, sized},
        states, toast, u,
    },
    page_frame,
    share::{self, Mood, New},
    shell::{COPIED, Shell, act},
    theme::p,
    tr,
    vault::{
        Back, CopyMain, First, FocusSearch, Last, MenuHost, Next, OpenItem, PageBack, PageForward,
        Previous, Remove, ShowMenu, VaultModel,
    },
};

/// What stays while the user looks at another screen. The vault's model holds
/// it, so a lock drops it with everything else.
#[derive(Default)]
pub struct Place {
    pub kind: Kind,
    open: Option<Uuid>,
    form: Option<Entity<SendForm>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Copied {
    Link,
    Text,
}

pub struct SendPage {
    shell: Entity<Shell>,
    model: Entity<VaultModel>,
    search: Entity<InputState>,
    order: Order,
    vault: Arc<Vault>,
    /// Positions in the vault's Sends, as filtered and sorted.
    rows: Vec<usize>,
    /// What `rows` was made from.
    made_for: Option<(Kind, String, Order)>,
    revealed: bool,
    copied: Option<Copied>,
    /// Whether the last frame had the pane over the list.
    covering: bool,
    menu: MenuHost,
    scroll: UniformListScrollHandle,
    detail_scroll: ScrollHandle,
    focus: FocusHandle,
    /// Takes the focus of a click beside everything, so that keys still reach
    /// this page.
    ground: FocusHandle,
    form_events: Option<Subscription>,
    _subscriptions: Vec<Subscription>,
    _clock: Task<()>,
}

fn name_of(send: &Send) -> SharedString {
    if send.name.is_empty() {
        tr!("no-name")
    } else {
        send.name.clone().into()
    }
}

fn delete(send: &Send, window: &mut Window, cx: &mut App) {
    let Some(id) = send.id else { return };
    dialog::confirm(
        tr!("send-delete-title", name = name_of(send)),
        tr!("send-delete-text"),
        tr!("send-delete"),
        true,
        window,
        cx,
        move |window, cx| {
            let backend = Shell::global(cx).read(cx).backend.clone();
            act(
                async move { backend.delete_send(id).await },
                Some(tr!("send-deleted")),
                window,
                cx,
            );
        },
    );
}

fn remove_password(id: Uuid, window: &mut Window, cx: &mut App) {
    dialog::confirm(
        tr!("send-remove-password-title"),
        tr!("send-remove-password-text"),
        tr!("send-remove-password"),
        true,
        window,
        cx,
        move |window, cx| {
            let backend = Shell::global(cx).read(cx).backend.clone();
            act(
                async move { backend.remove_send_password(id).await },
                Some(tr!("send-password-removed")),
                window,
                cx,
            );
        },
    );
}

impl SendPage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let shell = Shell::global(cx);
        let model = shell.read(cx).vault.clone();
        let search = input::text(tr!("send-search"), window, cx);
        let form = model.read(cx).kept.send.form.clone();
        if form.is_none() {
            search.update(cx, |search, cx| search.focus(window, cx));
        }
        let focus = cx.focus_handle().tab_stop(true);
        let clock = cx.spawn(async move |this, cx| {
            // "In 3 hours" goes on while nothing else changes.
            loop {
                cx.background_executor()
                    .timer(Duration::from_secs(60))
                    .await;
                if this.update(cx, |_, cx| cx.notify()).is_err() {
                    return;
                }
            }
        });
        let mut page = Self {
            _subscriptions: vec![
                cx.observe(&shell, |_, _, cx| cx.notify()),
                cx.observe(&model, |this, _, cx| this.reload(cx)),
                cx.observe(&search, |this, _, cx| this.reload(cx)),
                cx.on_focus(&focus, window, |_, _, cx| cx.notify()),
                cx.on_blur(&focus, window, |_, _, cx| cx.notify()),
            ],
            vault: model.read(cx).vault.clone(),
            shell,
            model,
            search,
            order: Order::default(),
            rows: Vec::new(),
            made_for: None,
            revealed: false,
            copied: None,
            covering: false,
            menu: MenuHost::default(),
            scroll: UniformListScrollHandle::new(),
            detail_scroll: ScrollHandle::new(),
            focus,
            ground: cx.focus_handle(),
            form_events: None,
            _clock: clock,
        };
        if let Some(form) = form {
            page.listen_to(&form, window, cx);
        }
        page.reload(cx);
        page
    }

    fn reload(&mut self, cx: &mut Context<Self>) {
        let model = self.model.read(cx);
        let query = self.search.read(cx).value().to_string();
        let wanted = (model.kept.send.kind, query, self.order);
        if !Arc::ptr_eq(&self.vault, &model.vault) || self.made_for.as_ref() != Some(&wanted) {
            self.vault = model.vault.clone();
            self.rows = state::find(&self.vault.sends, wanted.0, &wanted.1, wanted.2);
            self.made_for = Some(wanted);
        }
        cx.notify();
    }

    fn send(&self, id: Uuid) -> Option<&Send> {
        self.vault.sends.iter().find(|send| send.id == Some(id))
    }

    /// The Send in the pane. A new one is open before the vault has it, and a
    /// deleted one stays noted, so only one that is there counts.
    fn open_id(&self, cx: &App) -> Option<Uuid> {
        let open = self.model.read(cx).kept.send.open;
        open.filter(|id| self.send(*id).is_some())
    }

    fn form(&self, cx: &App) -> Option<Entity<SendForm>> {
        self.model.read(cx).kept.send.form.clone()
    }

    /// Whether the organization lets its members make and change Sends.
    fn allowed(&self, cx: &App) -> bool {
        !self.shell.read(cx).backend.policies().send_disabled
    }

    fn set_open(&mut self, id: Option<Uuid>, cx: &mut Context<Self>) {
        self.revealed = false;
        self.copied = None;
        self.detail_scroll.set_offset(Point::default());
        self.model.update(cx, |model, cx| {
            model.kept.send.open = id;
            cx.notify();
        });
    }

    /// Opens a Send, after asking about a form with changes.
    fn open(&mut self, id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        let Some(form) = self.form(cx) else {
            return self.set_open(Some(id), cx);
        };
        let this = cx.entity();
        SendForm::leave(&form, window, cx, move |_, cx| {
            this.update(cx, |this, cx| {
                this.drop_form(cx);
                this.set_open(Some(id), cx);
            });
        });
    }

    fn drop_form(&mut self, cx: &mut Context<Self>) {
        self.form_events = None;
        self.model.update(cx, |model, cx| {
            model.kept.send.form = None;
            cx.notify();
        });
    }

    fn edit(&mut self, send: Option<Send>, window: &mut Window, cx: &mut Context<Self>) {
        if !self.allowed(cx) {
            return;
        }
        if let Some(form) = self.form(cx) {
            // The same form again changes nothing.
            if form.read(cx).edits() == send.as_ref().and_then(|send| send.id) {
                return;
            }
            let this = cx.entity();
            return SendForm::leave(&form, window, cx, move |window, cx| {
                this.update(cx, |this, cx| {
                    this.drop_form(cx);
                    this.edit(send, window, cx);
                });
            });
        }
        let is_file = self.model.read(cx).kept.send.kind == Kind::File;
        let form = cx.new(|cx| SendForm::new(send, is_file, window, cx));
        self.listen_to(&form, window, cx);
        self.model.update(cx, |model, cx| {
            model.kept.send.form = Some(form);
            cx.notify();
        });
    }

    fn listen_to(&mut self, form: &Entity<SendForm>, window: &mut Window, cx: &mut Context<Self>) {
        self.form_events = Some(cx.subscribe_in(form, window, |this, _, event, window, cx| {
            this.drop_form(cx);
            if let FormEvent::Saved(id) = event {
                this.set_open(*id, cx);
            }
            this.focus.focus(window, cx);
        }));
    }

    fn copy(&mut self, what: Copied, text: &Secret, window: &mut Window, cx: &mut Context<Self>) {
        clipboard::copy(text, window, cx);
        let said = match what {
            Copied::Link => tr!("send-link-copied"),
            Copied::Text => tr!("send-text-copied"),
        };
        toast::done(said, window, cx);
        self.copied = Some(what);
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(COPIED).await;
            let _ = this.update(cx, |this, cx| {
                this.copied = None;
                cx.notify();
            });
        })
        .detach();
    }

    fn copy_link(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let link = self
            .target(cx)
            .and_then(|id| self.send(id))
            .and_then(|send| send.link.clone());
        if let Some(link) = link {
            self.copy(Copied::Link, &link, window, cx);
        }
    }

    /// What the keys act on: the open Send, or the first while searching.
    fn target(&self, cx: &App) -> Option<Uuid> {
        let first = || {
            (!self.search.read(cx).value().is_empty())
                .then(|| self.rows.first())
                .flatten()
                .and_then(|at| self.vault.sends[*at].id)
        };
        self.open_id(cx)
            .filter(|id| self.position(*id).is_some())
            .or_else(first)
    }

    fn position(&self, id: Uuid) -> Option<usize> {
        self.rows
            .iter()
            .position(|at| self.vault.sends[*at].id == Some(id))
    }

    fn step(&mut self, by: isize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(last) = self.rows.len().checked_sub(1) else {
            return;
        };
        let at = match self.open_id(cx).and_then(|id| self.position(id)) {
            Some(at) => at.saturating_add_signed(by).min(last),
            None if by == isize::MAX => last,
            None => 0,
        };
        self.scroll.scroll_to_item(at, ScrollStrategy::Nearest);
        if let Some(id) = self.vault.sends[self.rows[at]].id {
            self.open(id, window, cx);
        }
    }

    fn back(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(form) = self.form(cx) {
            return SendForm::close(&form, window, cx);
        }
        if self.open_id(cx).is_some() {
            self.set_open(None, cx);
            return self.focus.focus(window, cx);
        }
        self.search.update(cx, |search, cx| {
            search.set_value("", window, cx);
            search.focus(window, cx);
        });
    }

    fn show_menu(
        &mut self,
        id: Uuid,
        at: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(send) = self.send(id).cloned() else {
            return;
        };
        let (page, allowed) = (cx.entity(), self.allowed(cx));
        let mut host = std::mem::take(&mut self.menu);
        host.show(
            at,
            |this: &mut Self| &mut this.menu,
            |menu, _, _| {
                let mut menu = menu;
                if let Some(link) = send.link.clone() {
                    let page = page.clone();
                    menu = menu.entry(
                        entry(Icon::Link, tr!("send-copy-link")).key(CopyMain),
                        move |window, cx| {
                            page.update(cx, |page, cx| page.copy(Copied::Link, &link, window, cx));
                        },
                    );
                }
                if allowed {
                    let target = send.clone();
                    menu = menu.entry(entry(Icon::Pencil, tr!("send-edit")), move |window, cx| {
                        let send = target.clone();
                        page.update(cx, |page, cx| page.edit(Some(send), window, cx));
                    });
                    if send.auth == SendAuth::PasswordSet {
                        menu = menu.entry(
                            entry(Icon::Password, tr!("send-remove-password")),
                            move |window, cx| remove_password(id, window, cx),
                        );
                    }
                }
                menu.separator().entry(
                    entry(Icon::Trash, tr!("send-delete")).danger().key(Remove),
                    move |window, cx| delete(&send, window, cx),
                )
            },
            window,
            cx,
        );
        self.menu = host;
    }

    fn menu_at_cursor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((id, row)) = self
            .target(cx)
            .and_then(|id| Some((id, self.position(id)?)))
        else {
            return;
        };
        let list = self.scroll.0.borrow().base_handle.clone();
        let rem = window.rem_size();
        let top = list.offset().y + u(56.).to_pixels(rem) * (row as f32 + 0.8);
        let height = list.bounds().size.height;
        let at = list.bounds().origin + point(u(64.).to_pixels(rem), top.clamp(px(0.), height));
        self.show_menu(id, at, window, cx);
    }

    fn draw_rows(
        &mut self,
        range: Range<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let palette = p(cx);
        let now = OffsetDateTime::now_utc();
        let open = self.open_id(cx);
        let keyboard = self.focus.is_focused(window) && window.last_input_was_keyboard();
        range
            .filter_map(|at| {
                let send = self.vault.sends.get(*self.rows.get(at)?)?;
                let id = send.id?;
                let on = open == Some(id);
                let marks = state::marks(send, now);
                let dead = marks.iter().any(|mark| mark.stops());
                let row = div()
                    .relative()
                    .size_full()
                    .flex()
                    .items_center()
                    .gap(u(12.))
                    .px(u(8.))
                    .rounded(u(8.))
                    .when(on, |row| row.bg(palette.surface_active))
                    .when(!on, |row| {
                        row.hover(|style| style.bg(palette.surface_hover))
                    })
                    .child(Tile::glyph(state::icon(send), &send.name))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .body()
                                    .font_weight(FontWeight::MEDIUM)
                                    .one_line()
                                    .child(name_of(send)),
                            )
                            .child(
                                div()
                                    .second_line(cx)
                                    .one_line()
                                    .when(dead, |line| line.text_color(palette.warning_text))
                                    .child(state::summary(send, now)),
                            ),
                    )
                    .children(marks.into_iter().map(|mark| {
                        let (icon, text) = mark.look();
                        let color = if mark.stops() {
                            palette.warning_text
                        } else {
                            palette.secondary
                        };
                        div()
                            .id(SharedString::from(format!("{mark:?}")))
                            .role(Role::Image)
                            .aria_label(text.clone())
                            .flex_none()
                            .child(icon.draw(16.).text_color(color))
                            .tooltip(move |window, cx| Tooltip::new(text.clone()).build(window, cx))
                    }))
                    .when(on && keyboard, |row| row.child(focus_ring(8., cx)));
                Some(
                    div()
                        .id(("send", at))
                        .role(Role::ListItem)
                        .aria_label(name_of(send))
                        .aria_selected(on)
                        .h(u(56.))
                        .w_full()
                        .px(u(8.))
                        .child(row)
                        .on_mouse_down(
                            MouseButton::Right,
                            cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                                this.show_menu(id, event.position, window, cx);
                            }),
                        )
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.open(id, window, cx);
                            this.focus.focus(window, cx);
                        }))
                        .into_any_element(),
                )
            })
            .collect()
    }

    fn new_button(&self, tone: Tone, cx: &Context<Self>) -> component::button::Button {
        button("new-send", tr!("send-new"), tone, cx)
            .on_click(cx.listener(|this, _, window, cx| this.edit(None, window, cx)))
    }

    fn nothing(&self, cx: &Context<Self>) -> Div {
        let kind = self.model.read(cx).kept.send.kind;
        let query = self.search.read(cx).value();
        if !query.trim().is_empty() {
            let clear = button("clear-query", tr!("clear-search"), Tone::Plain, cx).on_click(
                cx.listener(|this, _, window, cx| {
                    this.search
                        .update(cx, |search, cx| search.set_value("", window, cx));
                }),
            );
            return states::empty(
                Icon::Search,
                tr!("no-match"),
                tr!("no-match-text", query = query.trim()),
                Some(clear),
                cx,
            );
        }
        let make = self.allowed(cx).then(|| self.new_button(Tone::Primary, cx));
        let (title, text) = match kind {
            Kind::All => (tr!("send-empty"), tr!("send-empty-text")),
            Kind::Text => (tr!("send-empty-texts"), tr!("send-empty-texts-text")),
            Kind::File => (tr!("send-empty-files"), tr!("send-empty-files-text")),
        };
        states::empty(kind.look().0, title, text, make, cx)
    }

    fn list(&self, window: &Window, cx: &mut Context<Self>) -> Div {
        let palette = p(cx);
        let kind = self.model.read(cx).kept.send.kind;
        let (allowed, ready) = (self.allowed(cx), self.model.read(cx).is_ready());
        let busy = self.open_id(cx).is_some() || self.form(cx).is_some();
        let empty = self.rows.is_empty();
        // One primary button on the screen.
        let tone = if busy || empty {
            Tone::Plain
        } else {
            Tone::Primary
        };
        let actions = (allowed && ready && !(empty && self.vault.sends.is_empty())).then(|| {
            if page_frame::page_width(window, cx) < 420. {
                return icon_button("new-send", Icon::Plus, tr!("send-new"), cx)
                    .size(u(36.))
                    .on_click(cx.listener(|this, _, window, cx| this.edit(None, window, cx)))
                    .into_any_element();
            }
            self.new_button(tone, cx).into_any_element()
        });
        let kinds = Kind::ALL.map(|one| {
            chip(
                SharedString::from(format!("kind-{one:?}")),
                match one {
                    Kind::All => tr!("send-chip-all"),
                    Kind::Text => tr!("send-kind-text"),
                    Kind::File => tr!("send-kind-file"),
                },
                one == kind,
                false,
                cx,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.model.update(cx, |model, cx| {
                    model.kept.send.kind = one;
                    cx.notify();
                });
            }))
        });
        let (order, page) = (self.order, cx.entity().downgrade());
        let order_name = |order| match order {
            Order::Name => tr!("send-sort-name"),
            Order::Deletion => tr!("send-sort-deletion"),
        };
        let sort = chip(
            "sort",
            tr!("chip-sort", order = order_name(order)),
            false,
            true,
            cx,
        )
        .dropdown_menu(move |menu, _, _| {
            [Order::Name, Order::Deletion]
                .into_iter()
                .fold(sized(menu), |menu, one| {
                    let page = page.clone();
                    menu.entry(choice(order_name(one), one == order), move |_, cx| {
                        let _ = page.update(cx, |page, cx| {
                            page.order = one;
                            page.reload(cx);
                        });
                    })
                })
        });
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(palette.window)
            .child(page_frame::header(kind.look().1, actions, window, cx))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(u(12.))
                    .px(share::margin(window, cx))
                    .pb(u(8.))
                    .when(!allowed, |column| {
                        column.child(share::notice(Mood::Plain, tr!("send-policy"), cx))
                    })
                    .child(share::search_field(&self.search, tr!("send-search"), cx))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(u(8.))
                            .children(kinds)
                            .child(sort),
                    ),
            )
            .child(div().id("sends").relative().flex_1().min_h_0().map(|area| {
                if !ready {
                    area.child(states::skeleton_rows(6, cx))
                        .aria_label(tr!("loading-vault"))
                } else if empty {
                    area.child(self.nothing(cx))
                } else {
                    area.role(Role::List)
                        .key_context("VaultList")
                        .track_focus(&self.focus)
                        .child(
                            uniform_list("rows", self.rows.len(), cx.processor(Self::draw_rows))
                                .track_scroll(&self.scroll)
                                .size_full()
                                .pb(u(8.)),
                        )
                        .vertical_scrollbar(&self.scroll)
                }
            }))
    }
}

impl Render for SendPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let beside = share::has_room(window, cx);
        let form = self.form(cx);
        let open = self.open_id(cx).and_then(|id| self.send(id)).cloned();
        let pane = match (form, open) {
            (Some(form), _) => Some(form.into_any_element()),
            (None, Some(send)) => Some(self.detail(&send, !beside, cx).into_any_element()),
            (None, None) => None,
        };
        let covering = pane.is_some() && !beside;
        if covering && !self.covering {
            // Keys go nowhere while the focus is on something out of sight.
            let (search, focus) = (self.search.focus_handle(cx), self.focus.clone());
            window.defer(cx, move |window, cx| {
                if search.contains_focused(window, cx) || window.focused(cx).is_none() {
                    focus.focus(window, cx);
                }
            });
        }
        self.covering = covering;
        let list = (!covering).then(|| self.list(window, cx).into_any_element());
        div()
            .id("send-page")
            .key_context("SharePage")
            .track_focus(if covering { &self.focus } else { &self.ground })
            .size_full()
            .on_action(cx.listener(|this, _: &FocusSearch, window, cx| {
                this.search.update(cx, |search, cx| {
                    search.focus(window, cx);
                    search.select_all(window, cx);
                });
            }))
            .on_action(cx.listener(|this, _: &New, window, cx| this.edit(None, window, cx)))
            .on_action(cx.listener(|this, _: &CopyMain, window, cx| this.copy_link(window, cx)))
            .on_action(cx.listener(|this, _: &OpenItem, window, cx| {
                if let Some(id) = this.target(cx) {
                    this.open(id, window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &Remove, window, cx| {
                if let Some(send) = this.target(cx).and_then(|id| this.send(id)).cloned() {
                    delete(&send, window, cx);
                }
            }))
            .on_action(
                cx.listener(|this, _: &ShowMenu, window, cx| this.menu_at_cursor(window, cx)),
            )
            .on_action(cx.listener(|this, _: &Back, window, cx| this.back(window, cx)))
            .on_action(cx.listener(|this, _: &Previous, window, cx| this.step(-1, window, cx)))
            .on_action(cx.listener(|this, _: &Next, window, cx| this.step(1, window, cx)))
            .on_action(cx.listener(|this, _: &PageBack, window, cx| this.step(-10, window, cx)))
            .on_action(cx.listener(|this, _: &PageForward, window, cx| this.step(10, window, cx)))
            .on_action(cx.listener(|this, _: &First, window, cx| this.step(isize::MIN, window, cx)))
            .on_action(cx.listener(|this, _: &Last, window, cx| this.step(isize::MAX, window, cx)))
            .child(share::panes(
                list,
                pane,
                share::Fixed::Pane(400.),
                window,
                cx,
            ))
            .children(self.menu.render())
    }
}

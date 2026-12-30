//! The detail pane of the open item.

mod fields;
mod history;
mod totp;

use std::collections::HashSet;

use fastwarden_core::model::{Attachment, Cipher, Secret, Uuid};
use fastwarden_transfer::strength;
use gpui_kit::{
    component::{Disableable as _, button::Button, scroll::ScrollableElement as _},
    prelude::FluentBuilder as _,
    *,
};

use self::fields::{Field, Group, Value};
pub use self::{fields::account_type, totp::TotpCode};
use super::{
    actions::{self, Part},
    list::{favorite_button, row_info, tile_of},
    menu::{self, MenuHost},
    model::{RowInfo, VaultModel},
    sidebar::kind_icon,
};
use crate::{
    clipboard,
    editor::{self, Editor},
    errors, format,
    icons::Icons,
    kit::{
        Icon, TextScale as _, Tone, button,
        button::{bare, copy_icon, icon_button},
        field, states, tabular, toast, u,
    },
    shell::{COPIED, Shell},
    theme::{mix, p},
    tr,
};

/// A row, by its group and its place in it.
type Key = (usize, usize);
const ATTACHMENTS: usize = 1000;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum Breach {
    #[default]
    Unknown,
    Checking,
    Found(u64),
}

pub struct DetailPane {
    shell: Entity<Shell>,
    model: Entity<VaultModel>,
    icons: Entity<Icons>,
    item: Option<Uuid>,
    row: Option<RowInfo>,
    groups: Vec<Group>,
    revealed: HashSet<Key>,
    copied: Option<Key>,
    code: Option<Entity<TotpCode>>,
    weak: bool,
    breach: Breach,
    /// The attachment being saved, and how much of it is.
    saving: Option<(String, f32)>,
    stop_saving: Option<editor::Stop>,
    /// The form of the model's draft. It takes the place of the item.
    editor: Option<(EntityId, Entity<Editor>)>,
    /// It covers the list and needs a way back.
    covering: bool,
    /// In design pixels, from the view around it.
    width: f32,
    menu: MenuHost,
    scroll: ScrollHandle,
    _strength: Task<()>,
    _subscriptions: [Subscription; 3],
}

impl DetailPane {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let shell = Shell::global(cx);
        let (model, icons) = (shell.read(cx).vault.clone(), shell.read(cx).icons.clone());
        let mut pane = Self {
            _subscriptions: [
                cx.observe_in(&model, window, |this, _, window, cx| {
                    this.read_draft(window, cx);
                    this.read_item(cx);
                }),
                cx.observe(&icons, |_, _, cx| cx.notify()),
                cx.observe(&shell, |_, _, cx| cx.notify()),
            ],
            shell,
            model,
            icons,
            item: None,
            row: None,
            groups: Vec::new(),
            revealed: HashSet::new(),
            copied: None,
            code: None,
            weak: false,
            breach: Breach::Unknown,
            saving: None,
            stop_saving: None,
            editor: None,
            covering: false,
            width: 0.,
            menu: MenuHost::default(),
            scroll: ScrollHandle::new(),
            _strength: Task::ready(()),
        };
        pane.read_draft(window, cx);
        pane.read_item(cx);
        pane
    }

    pub fn set_covering(&mut self, covering: bool, cx: &mut Context<Self>) {
        if self.covering != covering {
            self.covering = covering;
            self.tell_editor(cx);
            cx.notify();
        }
    }

    pub fn set_width(&mut self, width: f32, cx: &mut Context<Self>) {
        if self.width != width {
            self.width = width;
            cx.notify();
        }
    }

    fn tell_editor(&self, cx: &mut Context<Self>) {
        if let Some((_, editor)) = &self.editor {
            let covering = self.covering;
            editor.update(cx, |editor, cx| {
                editor.covering = covering;
                cx.notify();
            });
        }
    }

    /// Opens and closes the form along with the model's draft.
    fn read_draft(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let draft = self.model.read(cx).draft.clone();
        let shown = self.editor.as_ref().map(|(id, _)| *id);
        if draft.as_ref().map(Entity::entity_id) == shown {
            return;
        }
        self.editor = draft.map(|draft| {
            let id = draft.entity_id();
            (id, cx.new(|cx| Editor::new(draft, window, cx)))
        });
        self.tell_editor(cx);
    }

    fn cipher<'a>(&self, cx: &'a App) -> Option<&'a Cipher> {
        self.model.read(cx).open_item()
    }

    /// Takes over what changed in the model. A new item starts hidden, at the
    /// top.
    fn read_item(&mut self, cx: &mut Context<Self>) {
        let model = self.model.read(cx);
        let cipher = model.open_item();
        let item = cipher.and_then(|cipher| cipher.id);
        let allowed = cipher.is_some_and(|cipher| model.may_use(cipher));
        let groups = cipher.map(fields::groups).unwrap_or_default();
        self.row = item.and_then(|id| row_info(model, id));
        let changed = item != self.item;
        if changed {
            self.item = item;
            self.copied = None;
            self.breach = Breach::Unknown;
            self.menu = MenuHost::default();
            self.scroll.set_offset(Point::default());
        }
        if changed || groups != self.groups || !allowed {
            self.revealed.clear();
        }
        if changed || groups != self.groups || self.code.is_some() != allowed {
            self.code = None;
            let key = groups
                .iter()
                .flat_map(|group| &group.fields)
                .find_map(|field| match &field.value {
                    Value::Totp(key) => Some(key),
                    _ => None,
                });
            if let Some(key) = key.filter(|_| allowed) {
                self.code = Some(cx.new(|cx| TotpCode::new(key, cx)));
            }
        }
        if changed || groups != self.groups {
            self.groups = groups;
            self.rate_password(cx);
        }
        cx.notify();
    }

    /// Off the main thread: a long password takes milliseconds.
    fn rate_password(&mut self, cx: &mut Context<Self>) {
        self.weak = false;
        let Some(login) = self
            .cipher(cx)
            .and_then(Cipher::login)
            .filter(|login| !login.password.is_empty())
        else {
            return;
        };
        let (password, username) = (login.password.clone(), login.username.clone());
        self._strength = cx.spawn(async move |this, cx| {
            let weak = cx
                .background_spawn(async move {
                    strength::strength(&password, &strength::words_about(&username)).is_weak()
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.weak = weak;
                cx.notify();
            });
        });
    }

    fn mark_copied(&mut self, key: Key, cx: &mut Context<Self>) {
        self.copied = Some(key);
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(COPIED).await;
            let _ = this.update(cx, |this, cx| {
                if this.copied == Some(key) {
                    this.copied = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn copy(
        &mut self,
        key: Key,
        text: Secret,
        secret: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let this = cx.entity();
        let copy = move |window: &mut Window, cx: &mut App| {
            clipboard::copy(&text, window, cx);
            this.update(cx, |this, cx| this.mark_copied(key, cx));
        };
        match self.cipher(cx).cloned() {
            Some(cipher) if secret => actions::guarded(&cipher, window, cx, copy),
            _ => window.defer(cx, copy),
        }
    }

    fn reveal(&mut self, key: Key, window: &mut Window, cx: &mut Context<Self>) {
        if self.revealed.remove(&key) {
            return cx.notify();
        }
        let Some(cipher) = self.cipher(cx).cloned() else {
            return;
        };
        let this = cx.entity();
        actions::guarded(&cipher, window, cx, move |_, cx| {
            this.update(cx, |this, cx| {
                this.revealed.insert(key);
                cx.notify();
            });
        });
    }

    fn check_breach(&mut self, password: Secret, window: &mut Window, cx: &mut Context<Self>) {
        self.breach = Breach::Checking;
        cx.notify();
        let backend = self.shell.read(cx).backend.clone();
        let item = self.item;
        cx.spawn_in(window, async move |this, cx| {
            let result = backend.breach_count(password).await;
            let _ = this.update_in(cx, |this, window, cx| {
                if this.item != item {
                    return;
                }
                this.breach = match result {
                    Ok(count) => Breach::Found(count),
                    Err(error) => {
                        toast::failed(errors::text(&error), window, cx);
                        Breach::Unknown
                    }
                };
                cx.notify();
            });
        })
        .detach();
    }

    fn save_attachment(
        &mut self,
        attachment: Attachment,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (Some(cipher), None) = (self.item, &self.saving) else {
            return;
        };
        let folder = std::env::var_os("HOME")
            .map(std::path::PathBuf::from)
            .unwrap_or_default();
        // The name comes from the server. Only its last part may be used.
        let name = attachment
            .file_name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .to_owned();
        let target = cx.prompt_for_new_path(&folder, Some(&name));
        let backend = self.shell.read(cx).backend.clone();
        cx.spawn_in(window, async move |this, cx| {
            let target = match target.await {
                Ok(Ok(Some(target))) => target,
                Ok(Err(error)) => {
                    tracing::warn!("no file dialog: {error:#}");
                    let _ =
                        cx.update(|window, cx| toast::failed(tr!("no-file-dialog"), window, cx));
                    return;
                }
                _ => return,
            };
            let (stop, stopped) = tokio::sync::oneshot::channel();
            let started = this.update(cx, |this, cx| {
                this.saving = Some((attachment.id.clone(), 0.));
                this.stop_saving = Some(stop);
                cx.notify();
                editor::progress(cx, |this: &mut Self, part, cx| {
                    if let Some((_, shown)) = &mut this.saving {
                        *shown = part;
                        cx.notify();
                    }
                })
            });
            let Ok(progress) = started else { return };
            let work = backend.save_attachment(cipher, attachment.id, target, progress);
            let result = editor::unless_stopped(work, stopped).await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.saving = None;
                this.stop_saving = None;
                cx.notify();
                match result {
                    Some(Ok(())) => toast::done(tr!("file-saved"), window, cx),
                    Some(Err(error)) => toast::failed(errors::text(&error), window, cx),
                    None => {}
                }
            });
        })
        .detach();
    }

    fn copy_button(
        &self,
        key: Key,
        text: Secret,
        secret: bool,
        label: &str,
        cx: &Context<Self>,
    ) -> AnyElement {
        bare(id("copy", key), tr!("copy-value", field = label), cx)
            .child(copy_icon(self.copied == Some(key), cx))
            .on_click(cx.listener(move |this, _, window, cx| {
                this.copy(key, text.clone(), secret, window, cx)
            }))
            .into_any_element()
    }

    fn field(&self, key: Key, field: &Field, cx: &Context<Self>) -> AnyElement {
        let palette = p(cx);
        let label = field.label.clone();
        let name = id("value", key);
        let (value, actions): (AnyElement, Vec<AnyElement>) = match &field.value {
            Value::Text(text) => (
                field::value(name, text.clone()).into_any_element(),
                (!text.is_empty())
                    .then(|| self.copy_button(key, text.as_ref().into(), false, &label, cx))
                    .into_iter()
                    .collect(),
            ),
            Value::Lines(text) => {
                // Notes can hold secrets, so a guarded item keeps them back.
                let allowed = self
                    .cipher(cx)
                    .is_some_and(|cipher| self.model.read(cx).may_use(cipher));
                let copy = self.copy_button(key, text.as_ref().into(), true, &label, cx);
                if allowed {
                    (
                        field::value(name, text.clone()).into_any_element(),
                        vec![copy],
                    )
                } else {
                    let show = icon_button(id("show", key), Icon::Eye, tr!("show"), cx).on_click(
                        cx.listener(move |this, _, window, cx| this.reveal(key, window, cx)),
                    );
                    (
                        field::hidden_secret().into_any_element(),
                        vec![show.into_any_element(), copy],
                    )
                }
            }
            Value::Code(text) => (
                field::mono_value(name, text.clone()).into_any_element(),
                vec![self.copy_button(key, text.as_ref().into(), false, &label, cx)],
            ),
            Value::Secret {
                text,
                shown,
                password,
            } => {
                let revealed = self.revealed.contains(&key);
                let value = match (revealed, password) {
                    (true, true) => field::colored_secret(name, shown, cx),
                    (true, false) => field::mono_value(name, shown.expose().to_owned()),
                    (false, _) => field::hidden_secret(),
                };
                let (icon, tip) = if revealed {
                    (Icon::EyeSlash, tr!("hide"))
                } else {
                    (Icon::Eye, tr!("show"))
                };
                let mut actions = Vec::new();
                if *password {
                    let secret = text.clone();
                    actions.push(
                        icon_button("breach", Icon::ShieldCheck, tr!("check-breach"), cx)
                            .loading(self.breach == Breach::Checking)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.check_breach(secret.clone(), window, cx);
                            }))
                            .into_any_element(),
                    );
                }
                actions.push(
                    icon_button(id("reveal", key), icon, tip, cx)
                        .on_click(
                            cx.listener(move |this, _, window, cx| this.reveal(key, window, cx)),
                        )
                        .into_any_element(),
                );
                actions.push(self.copy_button(key, text.clone(), true, &label, cx));
                let value = div()
                    .child(value)
                    .when(*password && self.weak, |column| {
                        column.child(note(
                            Icon::Warning,
                            tr!("weak-password"),
                            palette.warning_text,
                        ))
                    })
                    .when(*password, |column| match self.breach {
                        Breach::Found(0) => column.child(note(
                            Icon::CheckCircle,
                            tr!("breach-none"),
                            palette.success_text,
                        )),
                        Breach::Found(count) => column.child(note(
                            Icon::WarningCircle,
                            tr!(
                                "breach-found",
                                count = i64::try_from(count).unwrap_or(i64::MAX)
                            ),
                            palette.danger_text,
                        )),
                        _ => column,
                    });
                (value.into_any_element(), actions)
            }
            Value::Withheld => (
                div()
                    .body()
                    .text_color(palette.secondary)
                    .child(tr!("withheld"))
                    .into_any_element(),
                Vec::new(),
            ),
            Value::Totp(_) => {
                match &self.code {
                    Some(code) => {
                        let readable = code.read(cx).is_readable();
                        let copy = bare(id("copy", key), Part::Code.copy_label(), cx)
                            .child(copy_icon(self.copied == Some(key), cx))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                if let Some(cipher) = this.cipher(cx).cloned() {
                                    actions::copy_part(&cipher, Part::Code, window, cx);
                                    this.mark_copied(key, cx);
                                }
                            }));
                        // The view draws its own label, to center the ring on both.
                        return field::frame()
                            .child(div().flex_1().min_w_0().child(code.clone()))
                            .children(readable.then_some(copy))
                            .into_any_element();
                    }
                    None => (
                        field::hidden_secret().into_any_element(),
                        vec![
                            icon_button(id("reveal", key), Icon::Eye, tr!("show"), cx)
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.reveal(key, window, cx)
                                }))
                                .into_any_element(),
                        ],
                    ),
                }
            }
            Value::Website {
                shown,
                full,
                open,
                insecure,
            } => {
                let mut actions = Vec::new();
                if let Some(url) = open.clone() {
                    actions.push(
                        icon_button(id("open", key), Icon::Open, tr!("open-website"), cx)
                            .on_click(move |_, _, cx| cx.open_url(&url))
                            .into_any_element(),
                    );
                }
                actions.push(self.copy_button(key, full.as_ref().into(), false, &label, cx));
                let value =
                    div()
                        .child(field::value(name, shown.clone()))
                        .when(*insecure, |column| {
                            column.child(note(
                                Icon::Warning,
                                tr!("insecure-website"),
                                palette.warning_text,
                            ))
                        });
                (value.into_any_element(), actions)
            }
            Value::Passkey(created) => (
                field::value(name, created.clone()).into_any_element(),
                Vec::new(),
            ),
            Value::Bool(on) => {
                let (icon, text) = if *on {
                    (Icon::Check, tr!("yes"))
                } else {
                    (Icon::Close, tr!("no"))
                };
                let value = div()
                    .flex()
                    .items_center()
                    .gap(u(6.))
                    .body()
                    .child(icon.draw(16.))
                    .child(text);
                (value.into_any_element(), Vec::new())
            }
        };
        field::row(field.label.clone(), value, actions, cx).into_any_element()
    }

    fn attachments(&self, cipher: &Cipher, cx: &Context<Self>) -> Option<Div> {
        let rows = cipher
            .attachments
            .iter()
            .enumerate()
            .map(|(at, attachment)| {
                let part = self
                    .saving
                    .as_ref()
                    .filter(|(id, _)| *id == attachment.id)
                    .map(|(_, part)| *part);
                let busy = part.is_some();
                let size = format::size(attachment.size);
                let line: SharedString = match part {
                    Some(part) => tr!("file-progress", percent = percent(part), size = size),
                    None => size,
                };
                let target = attachment.clone();
                let save = if busy {
                    icon_button(("stop", at), Icon::Close, tr!("save-file-stop"), cx).on_click(
                        cx.listener(|this, _, _, _| {
                            if let Some(stop) = this.stop_saving.take() {
                                let _ = stop.send(());
                            }
                        }),
                    )
                } else {
                    icon_button(("save", at), Icon::Download, tr!("save-file"), cx)
                        .disabled(self.saving.is_some())
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.save_attachment(target.clone(), window, cx)
                        }))
                };
                field::frame()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(field::value(
                                id("file", (ATTACHMENTS, at)),
                                attachment.file_name.clone(),
                            ))
                            .child(div().second_line(cx).font_features(tabular()).child(line)),
                    )
                    .child(save)
                    .into_any_element()
            });
        (!cipher.attachments.is_empty()).then(|| field::card(tr!("group-attachments"), rows, cx))
    }

    fn dates(&self, cipher: &Cipher, cx: &Context<Self>) -> Div {
        let line = |label: SharedString, value: SharedString| {
            div()
                .flex()
                .justify_between()
                .gap(u(12.))
                .second_line(cx)
                .child(div().flex_none().child(label))
                .child(
                    div()
                        .min_w_0()
                        .text_right()
                        .text_color(p(cx).text)
                        .child(value),
                )
        };
        let changed = cipher.login().and_then(|login| login.password_revised_at);
        div()
            .flex()
            .flex_col()
            .gap(u(4.))
            .px(u(4.))
            .children(
                cipher
                    .created_at
                    .map(|time| line(tr!("created"), format::date_time(time))),
            )
            .children(
                cipher
                    .revised_at
                    .map(|time| line(tr!("changed"), format::date_time(time))),
            )
            .children(changed.map(|time| line(tr!("password-changed"), format::date_time(time))))
            .children(
                cipher
                    .archived_at
                    .map(|time| line(tr!("archived-on"), format::date_time(time))),
            )
            .children(
                cipher
                    .deleted_at
                    .map(|time| line(tr!("deleted-on"), format::date_time(time))),
            )
            .when(!cipher.password_history.is_empty(), |column| {
                let item = cipher.clone();
                column.child(
                    div().pt(u(8.)).child(
                        button(
                            "history",
                            tr!(
                                "password-history-count",
                                count = cipher.password_history.len()
                            ),
                            Tone::Plain,
                            cx,
                        )
                        .on_click(move |_, window, cx| {
                            let entries = item.password_history.clone();
                            actions::guarded(&item, window, cx, move |window, cx| {
                                history::open(entries, window, cx);
                            });
                        }),
                    ),
                )
            })
    }

    fn header(
        &self,
        cipher: &Cipher,
        row: &RowInfo,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let palette = p(cx);
        let show_icons = self.shell.read(cx).settings.show_website_icons;
        let tile = tile_of(row, &self.icons, show_icons, cx).size(56.);
        // Low enough that the texts on it keep their contrast.
        let tint = mix(
            palette.panel,
            tile.color,
            if palette.dark { 0.30 } else { 0.18 },
        );
        let model = self.model.read(cx);
        let place: Vec<SharedString> = [row.owner, row.folder]
            .into_iter()
            .flatten()
            .filter_map(|id| model.owner_name(id))
            .collect();
        let name = if row.name.is_empty() {
            tr!("no-name")
        } else {
            row.name.clone()
        };
        let favorite = (!cipher.is_deleted() && !cipher.broken).then(|| {
            let item = cipher.clone();
            favorite_button(row.favorite, cx)
                .on_click(move |_, window, cx| actions::set_favorite(&item, window, cx))
        });
        let close = if self.covering {
            icon_button("back", Icon::ArrowLeft, tr!("back-to-list"), cx)
        } else {
            icon_button("close-item", Icon::Close, tr!("close-item"), cx)
        }
        .on_click(cx.listener(|this, _, _, cx| {
            let covering = this.covering;
            this.model.update(cx, |model, cx| {
                if covering {
                    model.covering = false;
                    cx.notify();
                } else {
                    model.close_item(cx);
                }
            });
        }));
        let (left, right) = if self.covering {
            (Some(close), None)
        } else {
            (None, Some(close))
        };
        div()
            .flex_none()
            .px(u(20.))
            .pt(u(12.))
            .pb(u(16.))
            .bg(linear_gradient(
                180.,
                linear_color_stop(tint, 0.),
                linear_color_stop(palette.panel, 1.),
            ))
            .child(
                div()
                    .flex()
                    .items_center()
                    .h(u(32.))
                    .mx(u(-8.))
                    .children(left)
                    .child(div().flex_1())
                    .children(favorite)
                    .children(right),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(u(14.))
                    .pt(u(8.))
                    .child(tile)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .text_size(u(20.))
                                    .line_height(u(26.))
                                    .font_weight(FontWeight::BOLD)
                                    .line_clamp(3)
                                    .text_ellipsis()
                                    .child(name),
                            )
                            .child(
                                div()
                                    .second_line(cx)
                                    .text_color(palette.text)
                                    .flex()
                                    .flex_wrap()
                                    .gap_x(u(10.))
                                    .child(kind_label(row))
                                    .children(place.into_iter().enumerate().map(|(at, name)| {
                                        let icon = if at == 0 && row.owner.is_some() {
                                            Icon::Users
                                        } else {
                                            Icon::Folder
                                        };
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(u(4.))
                                            .min_w_0()
                                            .child(icon.draw(14.))
                                            .child(div().one_line().child(name))
                                    })),
                            ),
                    ),
            )
    }

    /// Without room for every button, editing is an icon and the rest is only in
    /// the menu, so that the name of the main button stays whole.
    fn footer(
        &self,
        cipher: &Cipher,
        window: &Window,
        cx: &Context<Self>,
    ) -> impl IntoElement + use<> {
        let palette = p(cx);
        let Some(item) = cipher.id else { return div() };
        let bar = div()
            .flex()
            .flex_none()
            .items_center()
            .gap(u(4.))
            .px(u(16.))
            .h(u(60.))
            .border_t_1()
            .border_color(palette.outline);
        if cipher.is_deleted() {
            return bar
                .when(cipher.access.restore, |bar| {
                    bar.child(
                        button("restore", tr!("restore"), Tone::Primary, cx).on_click(
                            move |_, window, cx| actions::restore(vec![item], window, cx),
                        ),
                    )
                })
                .child(div().flex_1())
                .when(cipher.access.delete, |bar| {
                    bar.child(
                        button("delete", tr!("delete-forever"), Tone::Danger, cx).on_click(
                            move |_, window, cx| actions::delete_forever(vec![item], window, cx),
                        ),
                    )
                });
        }
        let main = Part::main(cipher).map(|part| {
            let cipher = cipher.clone();
            button("main", part.copy_label(), Tone::Primary, cx)
                .flex_shrink_1()
                .min_w_0()
                .on_click(move |_, window, cx| actions::copy_part(&cipher, part, window, cx))
        });
        let archived = cipher.is_archived();
        let small = {
            const GAP: f32 = 4.;
            const ICON: f32 = 32. + GAP;
            let edit = editor::can_edit(cipher)
                .then(|| button::width(tr!("edit"), true, window) + 2. * GAP);
            let main = Part::main(cipher)
                .map(|part| button::width(part.copy_label(), false, window) + GAP);
            let icons = 1 + usize::from(archived) + usize::from(cipher.access.delete);
            let sides = 2. * 16.;
            sides + edit.unwrap_or(0.) + main.unwrap_or(0.) + icons as f32 * ICON > self.width
        };
        let edit = editor::can_edit(cipher).then(|| {
            let cipher = cipher.clone();
            let edit = if small {
                icon_button("edit", Icon::Pencil, tr!("edit"), cx)
            } else {
                // Two filled buttons need more room between them than icons.
                button("edit", tr!("edit"), Tone::Plain, cx)
                    .icon(Icon::Pencil.draw(16.))
                    .mr(u(4.))
            };
            edit.on_click(move |_, window, cx| editor::edit(&cipher, window, cx))
        });
        bar.children(edit)
            .children(main)
            .child(div().flex_1())
            .when(
                // Archiving is in the menu: it would cut the main button's name.
                !small && !cipher.broken && archived,
                |bar| {
                    bar.child(
                        icon_button("archive", Icon::Undo, tr!("unarchive"), cx).on_click(
                            move |_, window, cx| actions::archive(vec![item], false, window, cx),
                        ),
                    )
                },
            )
            .when(!small && cipher.access.delete, |bar| {
                bar.child(
                    icon_button("trash", Icon::Trash, tr!("trash-action"), cx)
                        .on_click(move |_, window, cx| actions::trash(vec![item], window, cx)),
                )
            })
            .child(self.more_button(cx))
    }

    fn more_button(&self, cx: &Context<Self>) -> Button {
        icon_button("more", Icon::Dots, tr!("more-actions"), cx).on_click(cx.listener(
            |this, event: &ClickEvent, window, cx| {
                let Some(cipher) = this.cipher(cx).cloned() else {
                    return;
                };
                let mut host = std::mem::take(&mut this.menu);
                host.show(
                    event.position(),
                    |this: &mut Self| &mut this.menu,
                    |menu, _, cx| menu::item_menu(&cipher, menu, cx),
                    window,
                    cx,
                );
                this.menu = host;
            },
        ))
    }
}

/// `part` goes from 0 to 1.
pub fn percent(part: f32) -> i64 {
    (part.clamp(0., 1.) * 100.) as i64
}

fn id(what: &str, (group, field): Key) -> SharedString {
    format!("{what}-{group}-{field}").into()
}

fn kind_label(row: &RowInfo) -> Div {
    use fastwarden_core::model::CipherKind;
    let name = match row.kind {
        CipherKind::Login => tr!("kind-login"),
        CipherKind::Card => tr!("kind-card"),
        CipherKind::Identity => tr!("kind-identity"),
        CipherKind::SecureNote => tr!("kind-note"),
        CipherKind::SshKey => tr!("kind-ssh-key"),
        CipherKind::BankAccount => tr!("kind-bank-account"),
        CipherKind::DriversLicense => tr!("kind-license"),
        CipherKind::Passport => tr!("kind-passport"),
    };
    div()
        .flex()
        .items_center()
        .gap(u(4.))
        .child(kind_icon(row.kind).draw(14.))
        .child(name)
}

pub fn note(icon: Icon, text: SharedString, color: Rgba) -> Div {
    div()
        .flex()
        .items_start()
        .gap(u(5.))
        .pt(u(3.))
        .text_size(u(12.5))
        .line_height(u(18.))
        .text_color(color)
        .child(icon.draw(15.).mt(u(1.5)))
        .child(div().flex_1().min_w_0().child(text))
}

impl Render for DetailPane {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let pane = div().size_full().flex().flex_col().bg(p(cx).panel);
        if let Some((_, editor)) = &self.editor {
            return pane.child(editor.clone());
        }
        let (Some(cipher), Some(row)) = (self.cipher(cx).cloned(), self.row.clone()) else {
            return pane;
        };
        let body = if cipher.broken {
            states::empty(
                Icon::LinkBreak,
                tr!("broken-title"),
                tr!("broken-text"),
                None,
                cx,
            )
        } else {
            let groups: Vec<_> = self
                .groups
                .iter()
                .enumerate()
                .map(|(at, group)| {
                    let rows: Vec<_> = group
                        .fields
                        .iter()
                        .enumerate()
                        .map(|(row, field)| self.field((at, row), field, cx))
                        .collect();
                    field::card(group.title.clone(), rows, cx)
                })
                .collect();
            div()
                .flex()
                .flex_col()
                .gap(u(20.))
                .px(u(16.))
                .pt(u(4.))
                .pb(u(20.))
                .children(groups)
                .children(self.attachments(&cipher, cx))
                .child(self.dates(&cipher, cx))
        };
        pane.child(self.header(&cipher, &row, cx))
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .child(
                        div()
                            .id("fields")
                            .size_full()
                            .overflow_y_scroll()
                            .track_scroll(&self.scroll)
                            .child(body),
                    )
                    .vertical_scrollbar(&self.scroll),
            )
            .child(self.footer(&cipher, window, cx))
            .children(self.menu.render())
    }
}

//! How the form looks: sections of labeled controls, a title above, and the
//! buttons that save or cancel below.

use fastwarden_core::model::{CipherData, FieldValue, UriMatch, Uuid};
use fastwarden_transfer::ssh_keys::SshKeyKind;
use gpui_kit::{
    component::{
        Disableable as _,
        button::Button,
        input::Textarea,
        menu::{DropdownMenu as _, PopupMenu},
        scroll::ScrollableElement as _,
    },
    prelude::FluentBuilder as _,
    *,
};

use super::{
    NextField, PreviousField, Save,
    form::{self, Place, Problem, Slot},
    texts,
    view::{Breach, Editor, ValueLine, part_id},
    writable,
};
use crate::{
    format,
    generator::meter,
    kit::{
        Icon, TextScale as _, Tone, button,
        button::{bare, icon_button},
        check, field,
        input::{error_line, labeled, titled},
        menu::{Rows as _, choice, entry, sized},
        select::select,
        tabular, u,
    },
    theme::p,
    tr,
    vault::{note, percent},
};

type Problems = [(Place, Problem)];

/// Slots that share a line where there is room.
const PAIRS: [(Slot, Slot); 5] = [
    (Slot::ExpMonth, Slot::ExpYear),
    (Slot::PostalCode, Slot::City),
    (Slot::State, Slot::Country),
    (Slot::RoutingNumber, Slot::BranchNumber),
    (Slot::IssueDate, Slot::ExpirationDate),
];

const ACCOUNT_TYPES: [&str; 7] = [
    "checking",
    "savings",
    "certificateOfDeposit",
    "lineOfCredit",
    "investmentBrokerage",
    "moneyMarket",
    "other",
];

fn section(title: SharedString, cx: &App) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(u(12.))
        .child(div().section_title(cx).child(title))
}

fn quiet(text: SharedString, cx: &App) -> Div {
    div().body().text_color(p(cx).secondary).child(text)
}

/// Rows on one surface, with lines between them.
fn boxed(rows: Vec<AnyElement>, cx: &App) -> Div {
    let palette = p(cx);
    div()
        .rounded(u(8.))
        .bg(palette.surface)
        .children(rows.into_iter().enumerate().map(|(at, row)| {
            div()
                .when(at > 0, |line| {
                    line.child(div().h(px(1.)).mx(u(14.)).bg(palette.outline))
                })
                .child(row)
        }))
}

fn pair(first: impl IntoElement, second: impl IntoElement) -> Div {
    let half = |content: AnyElement| div().flex_1().min_w(u(150.)).child(content);
    div()
        .flex()
        .flex_wrap()
        .items_start()
        .gap(u(12.))
        .child(half(first.into_any_element()))
        .child(half(second.into_any_element()))
}

impl Editor {
    /// A field that opens a menu. `set` gets the number of the chosen option.
    #[expect(clippy::too_many_arguments, reason = "the parts of one control")]
    fn choices(
        &self,
        id: impl Into<ElementId>,
        label: SharedString,
        value: SharedString,
        options: Vec<(SharedString, bool)>,
        error: Option<SharedString>,
        help: Option<SharedString>,
        set: impl Fn(&mut Self, usize, &mut Context<Self>) + Clone + 'static,
        cx: &Context<Self>,
    ) -> Div {
        let view = cx.entity().downgrade();
        let control = select(id, label.clone(), None, value, cx)
            .disabled(self.busy)
            .dropdown_menu(move |menu, _, _| {
                let mut menu = sized(menu).scrollable(true).max_h(px(360.));
                for (at, (name, on)) in options.iter().cloned().enumerate() {
                    let (view, set) = (view.clone(), set.clone());
                    menu = menu.entry(choice(name, on), move |_, cx| {
                        let _ = view.update(cx, |this, cx| set(this, at, cx));
                    });
                }
                menu
            });
        titled(label, control, error, help, cx)
    }

    /// Where the item belongs: owner, collections, folder.
    fn place(&self, problems: &Problems, cx: &Context<Self>) -> Vec<AnyElement> {
        let draft = self.draft.read(cx);
        let cipher = &draft.cipher;
        let model = self.model.read(cx);
        let vault = &model.vault;
        let mut parts = Vec::new();
        let owner = cipher.organization_id;
        let stored = draft.stored_owner();
        let name_of = |id: Option<Uuid>| match id {
            Some(id) => model.owner_name(id).unwrap_or_default(),
            None => tr!("my-vault"),
        };
        let own = !self.limits.personal_ownership_disabled || !draft.is_new();
        let mut owners: Vec<Option<Uuid>> = own.then_some(None).into_iter().collect();
        owners.extend(
            vault
                .organizations
                .iter()
                .filter(|organization| writable(vault, organization.id).next().is_some())
                .map(|organization| Some(organization.id)),
        );
        if stored.is_some() {
            parts.push(self.follow.part(
                part_id(Place::Owner),
                titled(
                    tr!("owner"),
                    quiet(name_of(stored), cx),
                    None,
                    Some(tr!("owner-fixed")),
                    cx,
                ),
                cx,
            ));
        } else if owners.len() > 1
            || owner.is_some()
            || Self::problem_at(problems, Place::Owner).is_some()
        {
            let options = owners
                .iter()
                .map(|id| (name_of(*id), *id == owner))
                .collect();
            let help = (owner.is_some() && !draft.is_new()).then(|| tr!("assign-text"));
            let control = self.choices(
                "owner",
                tr!("owner"),
                name_of(owner),
                options,
                Self::problem_at(problems, Place::Owner),
                help,
                move |this, at, cx| {
                    let vault = this.model.read(cx).vault.clone();
                    let chosen = owners.get(at).copied().flatten();
                    this.change(cx, |draft| {
                        super::set_owner(&mut draft.cipher, chosen, &vault)
                    });
                },
                cx,
            );
            parts.push(self.follow.part(part_id(Place::Owner), control, cx));
        }
        if let Some(owner) = owner {
            parts.push(self.follow.part(
                part_id(Place::Collections),
                self.collections(owner, problems, cx),
                cx,
            ));
        }
        let folders: Vec<(Option<Uuid>, SharedString)> = std::iter::once((None, tr!("no-folder")))
            .chain(
                model
                    .tree()
                    .into_iter()
                    .flat_map(|tree| &tree.folders)
                    .map(|node| (Some(node.id), name_of(Some(node.id)))),
            )
            .collect();
        let current = cipher.folder_id;
        let options = folders
            .iter()
            .map(|(id, name)| (name.clone(), *id == current))
            .collect();
        let shown = folders
            .iter()
            .find(|(id, _)| *id == current)
            .map_or_else(|| tr!("no-folder"), |(_, name)| name.clone());
        let folder = self.choices(
            "folder",
            tr!("folder"),
            shown,
            options,
            None,
            None,
            move |this, at, cx| {
                let folder = folders.get(at).and_then(|(id, _)| *id);
                this.change(cx, |draft| draft.cipher.folder_id = folder);
            },
            cx,
        );
        parts.push(self.follow.part("folder", folder, cx));
        parts
            .into_iter()
            .map(IntoElement::into_any_element)
            .collect()
    }

    fn collections(&self, owner: Uuid, problems: &Problems, cx: &Context<Self>) -> Div {
        let draft = self.draft.read(cx);
        let model = self.model.read(cx);
        let chosen = &draft.cipher.collection_ids;
        if draft.stored_owner().is_some() && !draft.cipher.access.manage {
            let names: Vec<_> = chosen
                .iter()
                .filter_map(|id| model.owner_name(*id))
                .map(|name| name.to_string())
                .collect();
            return titled(
                tr!("collections"),
                quiet(names.join(", ").into(), cx),
                None,
                Some(tr!("collections-fixed")),
                cx,
            );
        }
        let allowed: Vec<Uuid> = writable(&model.vault, owner)
            .map(|collection| collection.id)
            .collect();
        let nodes = model
            .tree()
            .into_iter()
            .flat_map(|tree| &tree.organizations)
            .filter(|organization| organization.id == owner)
            .flat_map(|organization| &organization.collections)
            // One the item is in already can be left, whatever the access.
            .filter(|node| allowed.contains(&node.id) || chosen.contains(&node.id));
        let boxes: Vec<_> = nodes
            .map(|node| {
                let id = node.id;
                let on = chosen.contains(&id);
                let name = model.owner_name(id).unwrap_or_else(|| node.label.clone());
                check::checkbox(SharedString::from(format!("in-{id}")), name, on, cx)
                    .disabled(self.busy)
                    .py(u(6.))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.change(cx, |draft| {
                            let ids = &mut draft.cipher.collection_ids;
                            if on {
                                ids.retain(|other| *other != id);
                            } else {
                                ids.push(id);
                            }
                        });
                    }))
            })
            .collect();
        let empty = boxes.is_empty();
        titled(
            tr!("collections"),
            div()
                .flex()
                .flex_col()
                .children(boxes)
                .when(empty, |list| list.child(quiet(tr!("no-collections"), cx))),
            Self::problem_at(problems, Place::Collections),
            None,
            cx,
        )
    }

    /// One value of the item's kind.
    fn slot(&self, slot: Slot, problems: &Problems, cx: &Context<Self>) -> AnyElement {
        let draft = self.draft.read(cx);
        let cipher = &draft.cipher;
        let label = texts::label(slot);
        let error = Self::problem_at(problems, Place::Slot(slot));
        let text = form::read(slot, cipher).unwrap_or_default();
        if matches!(slot, Slot::Password | Slot::Totp) && !cipher.access.view_password {
            return titled(label, quiet(tr!("withheld"), cx), None, None, cx).into_any_element();
        }
        let listed: Option<Vec<(String, SharedString)>> = match slot {
            Slot::Brand => Some(
                form::brands()
                    .map(|brand| {
                        let name = if brand == "Other" {
                            tr!("brand-other")
                        } else {
                            brand.into()
                        };
                        (brand.to_owned(), name)
                    })
                    .collect(),
            ),
            Slot::ExpMonth => Some(
                (1..=12)
                    .map(|month| {
                        let name = format!("{month:02}  {}", format::month(month));
                        (month.to_string(), name.into())
                    })
                    .collect(),
            ),
            Slot::AccountType => Some(
                ACCOUNT_TYPES
                    .iter()
                    .map(|key| ((*key).to_owned(), crate::vault::account_type(key)))
                    .collect(),
            ),
            _ => None,
        };
        if let Some(mut values) = listed {
            values.insert(0, (String::new(), tr!("not-set")));
            // Another client may have stored something else. It stays unless
            // the user picks one of these.
            let shown = values
                .iter()
                .find(|(value, _)| value == text)
                .map_or_else(|| text.to_owned().into(), |(_, name)| name.clone());
            let options = values
                .iter()
                .map(|(value, name)| (name.clone(), value == text))
                .collect();
            return self
                .choices(
                    SharedString::from(format!("{slot:?}")),
                    label,
                    shown,
                    options,
                    error,
                    None,
                    move |this, at, cx| {
                        if let Some((value, _)) = values.get(at) {
                            this.change(cx, |draft| form::write(slot, &mut draft.cipher, value));
                        }
                    },
                    cx,
                )
                .into_any_element();
        }
        let Some(state) = self.lines.get(&slot) else {
            return Empty.into_any_element();
        };
        let is_login = matches!(cipher.data, CipherData::Login(_));
        let empty = text.is_empty();
        let mut control = labeled(label, state).error(error).disabled(self.busy);
        if slot.is_secret() {
            control = control.secret();
        }
        if slot.is_date() {
            let preview = format::stored_date(text);
            control = control.help(if empty || preview == text {
                tr!("date-help")
            } else {
                preview
            });
        }
        let dice = |name: SharedString| {
            icon_button("generate", Icon::Dice, name, cx)
                .disabled(self.busy)
                .on_click(cx.listener(move |this, _, window, cx| this.generate(slot, window, cx)))
        };
        match slot {
            Slot::Username if is_login => control
                .action(dice(tr!("generate-username")))
                .into_any_element(),
            Slot::Password => {
                let breach = icon_button("breach", Icon::ShieldCheck, tr!("check-breach"), cx)
                    .disabled(empty || self.busy)
                    .loading(self.breach == Breach::Checking)
                    .on_click(cx.listener(|this, _, window, cx| this.check_breach(window, cx)));
                let palette = p(cx);
                let found = match self.breach {
                    Breach::Found(0) => Some(note(
                        Icon::CheckCircle,
                        tr!("breach-none"),
                        palette.success_text,
                    )),
                    Breach::Found(count) => Some(note(
                        Icon::WarningCircle,
                        tr!(
                            "breach-found",
                            count = i64::try_from(count).unwrap_or(i64::MAX)
                        ),
                        palette.danger_text,
                    )),
                    _ => None,
                };
                div()
                    .flex()
                    .flex_col()
                    .gap(u(6.))
                    .child(
                        control
                            .action(dice(tr!("generate-password")))
                            .action(breach),
                    )
                    .when(!empty, |column| column.child(meter(self.strength, cx)))
                    .children(found)
                    .into_any_element()
            }
            Slot::Totp => {
                let paste = icon_button("paste", Icon::Clipboard, tr!("totp-paste"), cx)
                    .disabled(self.busy)
                    .on_click(cx.listener(|this, _, window, cx| this.paste_totp(window, cx)));
                let palette = p(cx);
                div()
                    .flex()
                    .flex_col()
                    .gap(u(8.))
                    .child(control.help(tr!("totp-help")).action(paste))
                    .children(self.code.clone().map(|code| {
                        div()
                            .rounded(u(8.))
                            .bg(palette.surface)
                            .px(u(14.))
                            .py(u(9.))
                            .child(code)
                    }))
                    .into_any_element()
            }
            _ => control.into_any_element(),
        }
    }

    /// The sections of the item's kind.
    fn values(&self, problems: &Problems, cx: &Context<Self>) -> Vec<AnyElement> {
        let kind = self.draft.read(cx).cipher.kind();
        form::sections(kind)
            .iter()
            .map(|(name, slots)| {
                if *name == form::Section::Ssh {
                    return self.key(problems, cx).into_any_element();
                }
                let mut column = section(texts::section(*name), cx);
                let mut slots = slots.iter().copied().peekable();
                while let Some(slot) = slots.next() {
                    let id = SharedString::from(format!("{slot:?}"));
                    let control = self.slot(slot, problems, cx);
                    let second = slots.next_if(|next| PAIRS.contains(&(slot, *next)));
                    let line = match second {
                        Some(second) => {
                            pair(control, self.slot(second, problems, cx)).into_any_element()
                        }
                        None => control,
                    };
                    column = column.child(self.follow.part(id, line, cx));
                }
                column.into_any_element()
            })
            .collect()
    }

    fn key(&self, problems: &Problems, cx: &Context<Self>) -> Div {
        let draft = self.draft.read(cx);
        let palette = p(cx);
        let read = |slot| {
            form::read(slot, &draft.cipher)
                .unwrap_or_default()
                .to_owned()
        };
        let has_key = !read(Slot::PrivateKey).is_empty();
        let view = cx.entity().downgrade();
        let waiting = self.busy || self.making_key;
        let make = button("make-key", tr!("key-generate"), Tone::Plain, cx)
            .loading(self.making_key)
            .disabled(self.busy)
            .dropdown_menu(move |menu, _, _| {
                let mut menu = sized(menu);
                for kind in SshKeyKind::ALL {
                    let view = view.clone();
                    menu = menu.entry(entry(Icon::Key, kind.name()), move |window, cx| {
                        let _ = view.update(cx, |this, cx| this.make_key(kind, window, cx));
                    });
                }
                menu
            });
        let paste = button("paste-key", tr!("key-paste"), Tone::Plain, cx)
            .disabled(waiting)
            .on_click(cx.listener(|this, _, window, cx| this.paste_key(window, cx)));
        let file = button("key-file", tr!("key-file"), Tone::Plain, cx)
            .disabled(waiting)
            .on_click(cx.listener(|this, _, window, cx| this.open_key_file(window, cx)));
        let error = self
            .key_error
            .clone()
            .or_else(|| Self::problem_at(problems, Place::Slot(Slot::PrivateKey)));
        // A key on a server cannot be swapped by editing the item, so a stored
        // one only shows.
        let actions = draft.is_new().then(|| {
            div()
                .flex()
                .flex_wrap()
                .gap(u(8.))
                .child(make)
                .child(paste)
                .child(file)
        });
        section(tr!("group-ssh"), cx)
            .when(!has_key, |column| column.child(quiet(tr!("key-text"), cx)))
            .when(has_key, |column| {
                let line = |slot: Slot| {
                    div()
                        .flex()
                        .flex_col()
                        .gap(u(2.))
                        .px(u(14.))
                        .py(u(9.))
                        .child(div().second_line(cx).child(texts::label(slot)))
                        .child(match slot {
                            Slot::PrivateKey => field::hidden_secret(),
                            _ => field::mono_value(
                                SharedString::from(format!("{slot:?}")),
                                read(slot),
                            ),
                        })
                };
                column.child(
                    div()
                        .rounded(u(8.))
                        .bg(palette.surface)
                        .child(line(Slot::PrivateKey))
                        .child(line(Slot::PublicKey))
                        .child(line(Slot::Fingerprint)),
                )
            })
            .children(actions.map(|actions| {
                self.follow
                    .part(part_id(Place::Slot(Slot::PrivateKey)), actions, cx)
            }))
            .children(error.map(|error| error_line(error, cx)))
    }

    /// The menu behind the dots of a website or a custom field, which is the
    /// line `at` of `count`.
    fn line_menu(
        &self,
        id: SharedString,
        (at, count): (usize, usize),
        first: impl Fn(PopupMenu) -> PopupMenu + 'static,
        shift: fn(&mut Self, usize, usize, &mut Context<Self>),
        remove: fn(&mut Self, usize, &mut Context<Self>),
        cx: &Context<Self>,
    ) -> AnyElement {
        let view = cx.entity().downgrade();
        icon_button(id, Icon::Dots, tr!("more-actions"), cx)
            .disabled(self.busy)
            .dropdown_menu_with_anchor(Anchor::TopRight, move |menu, _, _| {
                let mut menu = first(sized(menu));
                let act = |to: Option<usize>| {
                    let view = view.clone();
                    move |_: &mut Window, cx: &mut App| {
                        let _ = view.update(cx, |this, cx| match to {
                            Some(to) => shift(this, at, to, cx),
                            None => remove(this, at, cx),
                        });
                    }
                };
                if at > 0 {
                    menu = menu.entry(entry(Icon::CaretUp, tr!("move-up")), act(Some(at - 1)));
                }
                if at + 1 < count {
                    menu = menu.entry(entry(Icon::CaretDown, tr!("move-down")), act(Some(at + 1)));
                }
                menu.entry(entry(Icon::Trash, tr!("remove")).danger(), act(None))
            })
            .into_any_element()
    }

    fn websites(&self, cx: &Context<Self>) -> Option<Div> {
        let draft = self.draft.read(cx);
        let login = draft.cipher.login()?;
        let count = self.uris.len();
        let lines: Vec<_> = self
            .uris
            .iter()
            .zip(&login.uris)
            .enumerate()
            .map(|(at, (line, uri))| {
                let rule = uri.match_rule;
                let view = cx.entity().downgrade();
                let rules = move |menu: PopupMenu| {
                    let mut menu = menu.heading(tr!("match-rule"));
                    for other in std::iter::once(None).chain(UriMatch::ALL.map(Some)) {
                        let view = view.clone();
                        menu =
                            menu.entry(choice(texts::rule(other), other == rule), move |_, cx| {
                                let _ = view.update(cx, |this, cx| {
                                    this.change(cx, |draft| {
                                        if let Some(uri) =
                                            draft.uris().and_then(|uris| uris.get_mut(at))
                                        {
                                            uri.match_rule = other;
                                        }
                                    });
                                });
                            });
                    }
                    menu.separator()
                };
                let id = line.state.entity_id();
                let label = if count == 1 {
                    tr!("website")
                } else {
                    tr!("website-number", number = at + 1)
                };
                let menu = self.line_menu(
                    format!("uri-{id}").into(),
                    (at, count),
                    rules,
                    Self::move_uri,
                    Self::remove_uri,
                    cx,
                );
                let palette = p(cx);
                let content = div()
                    .flex()
                    .flex_col()
                    .gap(u(4.))
                    .child(labeled(label, &line.state).disabled(self.busy).action(menu))
                    .when(rule.is_some(), |column| {
                        column.child(
                            div()
                                .second_line(cx)
                                .child(tr!("match-shown", rule = texts::rule(rule).as_ref())),
                        )
                    })
                    .children(
                        texts::rule_risk(rule)
                            .map(|risk| note(Icon::Warning, risk, palette.warning_text)),
                    );
                self.follow.part(format!("uri-{id}"), content, cx)
            })
            .collect();
        let autofill = login.autofill_on_page_load;
        let options = [
            (None, tr!("autofill-default")),
            (Some(true), tr!("yes")),
            (Some(false), tr!("no")),
        ];
        let shown = options
            .iter()
            .find(|(value, _)| *value == autofill)
            .map(|(_, name)| name.clone())
            .unwrap_or_default();
        let values = options.clone().map(|(value, _)| value);
        let page_load = self.choices(
            "autofill",
            tr!("autofill-page-load"),
            shown,
            options
                .into_iter()
                .map(|(value, name)| (name, value == autofill))
                .collect(),
            None,
            Some(tr!("autofill-help")),
            move |this, at, cx| {
                let value = values.get(at).copied().flatten();
                this.change(cx, |draft| {
                    if let CipherData::Login(login) = &mut draft.cipher.data {
                        login.autofill_on_page_load = value;
                    }
                });
            },
            cx,
        );
        let add = button("add-uri", tr!("add-website"), Tone::Plain, cx)
            .icon(Icon::Plus.draw(16.))
            .disabled(self.busy)
            .on_click(cx.listener(|this, _, window, cx| this.add_uri(window, cx)));
        Some(
            section(tr!("group-websites"), cx)
                .children(lines)
                .child(self.follow.part("add-uri", div().flex().child(add), cx))
                .child(self.follow.part("autofill", page_load, cx)),
        )
    }

    fn passkeys(&self, cx: &Context<Self>) -> Option<Div> {
        let login = self.draft.read(cx).cipher.login()?;
        if login.passkeys.is_empty() {
            return None;
        }
        let rows: Vec<_> = login
            .passkeys
            .iter()
            .enumerate()
            .map(|(at, passkey)| {
                let label = match &passkey.user_name {
                    Some(user) if !user.is_empty() => {
                        SharedString::from(format!("{}, {user}", passkey.rp_id))
                    }
                    _ => passkey.rp_id.clone().into(),
                };
                let remove = icon_button(("passkey", at), Icon::Trash, tr!("passkey-remove"), cx)
                    .disabled(self.busy)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.change(cx, |draft| {
                            if let CipherData::Login(login) = &mut draft.cipher.data
                                && at < login.passkeys.len()
                            {
                                login.passkeys.remove(at);
                            }
                        });
                    }));
                let created = tr!(
                    "passkey-created",
                    date = format::date(passkey.created_at).as_ref()
                );
                self.follow
                    .part(
                        format!("passkey-{at}"),
                        field::row(
                            label,
                            div().body().child(created),
                            [remove.into_any_element()],
                            cx,
                        ),
                        cx,
                    )
                    .into_any_element()
            })
            .collect();
        Some(section(tr!("passkeys"), cx).child(boxed(rows, cx)))
    }

    fn notes(&self, cx: &Context<Self>) -> Div {
        let palette = p(cx);
        let field = div()
            .key_context("EditorNotes")
            .on_action(|_: &NextField, window, cx| window.focus_next(cx))
            .on_action(|_: &PreviousField, window, cx| window.focus_prev(cx))
            .child(
                Textarea::new(&self.notes)
                    .aria_label(tr!("group-notes"))
                    .disabled(self.busy)
                    .text_size(u(14.))
                    .line_height(u(20.))
                    .bg(palette.surface),
            );
        section(tr!("group-notes"), cx).child(self.follow.part("notes", field, cx))
    }

    fn fields(&self, problems: &Problems, cx: &Context<Self>) -> Div {
        let draft = self.draft.read(cx);
        let kind = draft.cipher.kind();
        let count = self.fields.len();
        let mut lines = Vec::new();
        for (at, (line, custom)) in self.fields.iter().zip(&draft.cipher.fields).enumerate() {
            let id = line.name.entity_id();
            let name = labeled(tr!("field-name"), &line.name)
                .disabled(self.busy)
                .error(Self::problem_at(problems, Place::Field(at)));
            let withheld =
                matches!(custom.value, FieldValue::Hidden(_)) && !draft.cipher.access.view_password;
            let value: AnyElement = match (&line.value, &custom.value) {
                _ if withheld => titled(
                    tr!("field-hidden"),
                    quiet(tr!("withheld"), cx),
                    None,
                    None,
                    cx,
                )
                .into_any_element(),
                (ValueLine::One(state), FieldValue::Hidden(_)) => {
                    labeled(tr!("field-hidden"), state)
                        .disabled(self.busy)
                        .secret()
                        .into_any_element()
                }
                (ValueLine::One(state), _) => labeled(tr!("field-text"), state)
                    .disabled(self.busy)
                    .into_any_element(),
                (ValueLine::Many(state), _) => titled(
                    tr!("field-text"),
                    div()
                        .key_context("EditorNotes")
                        .on_action(|_: &NextField, window, cx| window.focus_next(cx))
                        .on_action(|_: &PreviousField, window, cx| window.focus_prev(cx))
                        .child(
                            Textarea::new(state)
                                .aria_label(tr!("field-text"))
                                .disabled(self.busy)
                                .text_size(u(14.))
                                .bg(p(cx).surface),
                        ),
                    None,
                    None,
                    cx,
                )
                .into_any_element(),
                (ValueLine::None, FieldValue::Linked(number)) => {
                    let number = *number;
                    let numbers = form::links(kind);
                    self.choices(
                        SharedString::from(format!("link-{id}")),
                        tr!("field-linked"),
                        texts::link(number),
                        numbers
                            .iter()
                            .map(|other| (texts::link(*other), *other == number))
                            .collect(),
                        None,
                        None,
                        move |this, chosen, cx| {
                            this.change(cx, |draft| {
                                if let (Some(field), Some(number)) =
                                    (draft.cipher.fields.get_mut(at), numbers.get(chosen))
                                {
                                    field.value = FieldValue::Linked(*number);
                                }
                            });
                        },
                        cx,
                    )
                    .into_any_element()
                }
                (ValueLine::None, value) => {
                    let on = matches!(value, FieldValue::Boolean(true));
                    let control = check::checkbox(
                        SharedString::from(format!("switch-{id}")),
                        if on {
                            tr!("field-on")
                        } else {
                            tr!("field-off")
                        },
                        on,
                        cx,
                    )
                    .disabled(self.busy)
                    .min_h(u(42.))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.change(cx, |draft| {
                            if let Some(field) = draft.cipher.fields.get_mut(at) {
                                field.value = FieldValue::Boolean(!on);
                            }
                        });
                    }));
                    titled(tr!("field-checkbox"), control, None, None, cx).into_any_element()
                }
            };
            let menu = (!withheld).then(|| {
                self.line_menu(
                    format!("field-{id}").into(),
                    (at, count),
                    |menu| menu,
                    Self::move_field,
                    Self::remove_field,
                    cx,
                )
            });
            let content = div()
                .flex()
                .items_start()
                .gap(u(4.))
                .child(pair(name, value).flex_1().min_w_0())
                .child(div().w(u(32.)).flex_none().pt(u(29.)).children(menu));
            lines.push(self.follow.part(format!("field-{id}"), content, cx));
        }
        let view = cx.entity().downgrade();
        let add = button("add-field", tr!("add-field"), Tone::Plain, cx)
            .icon(Icon::Plus.draw(16.))
            .disabled(self.busy)
            .dropdown_menu(move |menu, _, _| {
                let mut kinds = vec![
                    (tr!("field-text"), FieldValue::Text(String::new())),
                    (tr!("field-hidden"), FieldValue::Hidden(Default::default())),
                    (tr!("field-checkbox"), FieldValue::Boolean(false)),
                ];
                if let Some(first) = form::links(kind).first() {
                    kinds.push((tr!("field-linked"), FieldValue::Linked(*first)));
                }
                let mut menu = sized(menu);
                for (name, value) in kinds {
                    let view = view.clone();
                    menu = menu.entry(choice(name, false), move |window, cx| {
                        let value = value.clone();
                        let _ = view.update(cx, |this, cx| this.add_field(value, window, cx));
                    });
                }
                menu
            });
        section(tr!("group-custom"), cx)
            .children(lines)
            .child(self.follow.part("add-field", div().flex().child(add), cx))
    }

    fn files(&self, cx: &Context<Self>) -> Div {
        let draft = self.draft.read(cx);
        let column = section(tr!("group-attachments"), cx);
        if draft.is_new() {
            return column.child(quiet(tr!("files-save-first"), cx));
        }
        let blocked = self.busy || self.sending.is_some() || self.deleting.is_some();
        let row = |name: SharedString, line: SharedString| {
            field::frame().child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(div().body().child(name))
                    .child(div().second_line(cx).font_features(tabular()).child(line)),
            )
        };
        let mut rows: Vec<AnyElement> = draft
            .cipher
            .attachments
            .iter()
            .enumerate()
            .map(|(at, file)| {
                let busy = self.deleting.as_ref() == Some(&file.id);
                let (id, name) = (file.id.clone(), file.file_name.clone());
                let delete = icon_button(("file", at), Icon::Trash, tr!("file-delete"), cx)
                    .loading(busy)
                    .disabled(blocked && !busy)
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.delete_file(id.clone(), &name, window, cx);
                    }));
                let content =
                    row(file.file_name.clone().into(), format::size(file.size)).child(delete);
                self.follow
                    .part(format!("file-{}", file.id), content, cx)
                    .into_any_element()
            })
            .collect();
        if let Some((name, part)) = &self.sending {
            rows.push(
                row(name.clone(), tr!("file-sending", percent = percent(*part)))
                    .child(
                        icon_button("stop-file", Icon::Close, tr!("file-sending-stop"), cx)
                            .on_click(cx.listener(|this, _, _, _| {
                                if let Some(stop) = this.stop_sending.take() {
                                    let _ = stop.send(());
                                }
                            })),
                    )
                    .into_any_element(),
            );
        }
        let add = button("add-file", tr!("add-file"), Tone::Plain, cx)
            .icon(Icon::Paperclip.draw(16.))
            .disabled(blocked)
            .loading(self.sending.is_some())
            .on_click(cx.listener(|this, _, window, cx| this.add_file(window, cx)));
        column
            .when(!rows.is_empty(), |column| column.child(boxed(rows, cx)))
            .child(self.follow.part("add-file", div().flex().child(add), cx))
            .child(div().second_line(cx).child(tr!("files-at-once")))
    }

    fn header(&self, cx: &Context<Self>) -> Div {
        let draft = self.draft.read(cx);
        let kind = draft.cipher.kind();
        let title = if draft.is_new() {
            texts::new_title(kind)
        } else {
            texts::edit_title(kind)
        };
        let favorite = draft.cipher.favorite;
        let star_name = if favorite {
            tr!("unfavorite")
        } else {
            tr!("favorite")
        };
        let star = bare("favorite", star_name, cx)
            .child(Icon::Star.draw_state(favorite, 18.))
            .toggled(favorite)
            .disabled(self.busy)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.change(cx, |draft| draft.cipher.favorite = !favorite);
            }));
        let close = |id: &'static str, icon| {
            icon_button(id, icon, tr!("editor-close"), cx)
                .on_click(|_, window, cx| super::leave(window, cx, |_, _| {}))
        };
        let (left, right): (Option<Button>, Option<Button>) = if self.covering {
            (Some(close("back", Icon::ArrowLeft)), None)
        } else {
            (None, Some(close("close", Icon::Close)))
        };
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(u(4.))
            .h(u(56.))
            .pl(u(if self.covering { 8. } else { 16. }))
            .pr(u(12.))
            .children(left)
            .child(div().dialog_title().flex_1().one_line().child(title))
            .child(star)
            .children(right)
    }

    fn footer(&self, cx: &Context<Self>) -> Div {
        let palette = p(cx);
        let kind = self.draft.read(cx).cipher.kind();
        let conflict = self.conflict.then(|| {
            div()
                .flex()
                .flex_wrap()
                .gap(u(8.))
                .child(
                    button("keep-mine", tr!("conflict-keep"), Tone::Plain, cx)
                        .disabled(self.busy)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.resolve(true, window, cx);
                        })),
                )
                .child(
                    button("load-newer", tr!("conflict-load"), Tone::Plain, cx)
                        .disabled(self.busy)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.resolve(false, window, cx);
                        })),
                )
        });
        let error = self.error.clone().map(|error| {
            let error = if self.conflict {
                tr!("conflict-text")
            } else {
                error
            };
            error_line(error, cx)
        });
        div()
            .flex()
            .flex_none()
            .flex_col()
            .gap(u(10.))
            .px(u(16.))
            .py(u(12.))
            .border_t_1()
            .border_color(palette.outline)
            .children(error)
            .children(conflict)
            .child(
                div()
                    .flex()
                    .gap(u(8.))
                    .child(
                        button("save", texts::save_action(kind), Tone::Primary, cx)
                            .loading(self.busy)
                            .disabled(self.sending.is_some() || self.deleting.is_some())
                            .on_click(cx.listener(|this, _, window, cx| this.save(window, cx))),
                    )
                    .child(
                        button("cancel", tr!("cancel"), Tone::Plain, cx)
                            .disabled(self.busy)
                            .on_click(|_, window, cx| super::leave(window, cx, |_, _| {})),
                    ),
            )
    }
}

impl Render for Editor {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.follow.update(window, cx);
        let palette = p(cx);
        let problems = self.problems(cx);
        let draft = self.draft.read(cx);
        let left_behind = draft.left_behind;
        let reprompt = draft.cipher.reprompt;
        let name = self.lines.get(&Slot::Name).map(|state| {
            let control = labeled(texts::label(Slot::Name), state)
                .disabled(self.busy)
                .error(Self::problem_at(&problems, Place::Slot(Slot::Name)));
            self.follow.part("name", control, cx)
        });
        let first = div()
            .flex()
            .flex_col()
            .gap(u(12.))
            .when(left_behind, |column| {
                column.child(note(Icon::Info, tr!("copy-left-behind"), palette.secondary))
            })
            .children(name)
            .children(self.place(&problems, cx));
        let ask = check::checkbox("reprompt", tr!("reprompt-option"), reprompt, cx)
            .disabled(self.busy)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.change(cx, |draft| draft.cipher.reprompt = !reprompt);
            }));
        let protection =
            section(tr!("protection"), cx).child(self.follow.part("reprompt", ask, cx));
        let body = div()
            .flex()
            .flex_col()
            .gap(u(24.))
            .px(u(16.))
            .pt(u(4.))
            .pb(u(24.))
            .max_w(u(672.))
            .child(first)
            .children(self.values(&problems, cx))
            .children(self.websites(cx))
            .children(self.passkeys(cx))
            .child(self.notes(cx))
            .child(self.fields(&problems, cx))
            .child(self.files(cx))
            .child(protection);
        let scroll = &self.follow.scroll;
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(palette.panel)
            .key_context("ItemEditor")
            .on_action(cx.listener(|this, _: &Save, window, cx| this.save(window, cx)))
            .child(self.header(cx))
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .child(
                        div()
                            .id("form")
                            .size_full()
                            .overflow_y_scroll()
                            .track_scroll(scroll)
                            .child(body),
                    )
                    .vertical_scrollbar(scroll),
            )
            .child(self.footer(cx))
    }
}

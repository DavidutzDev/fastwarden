//! Making and changing a Send.

use std::path::PathBuf;

use fastwarden_core::model::{OffsetDateTime, Secret, Send, SendAuth, SendContent, Uuid};
use fastwarden_transfer::generator::{PasswordOptions, password};
use gpui_kit::{
    component::{
        Disableable as _,
        input::{InputEvent, InputState, TextareaState},
        menu::DropdownMenu as _,
        scroll::ScrollableElement as _,
    },
    prelude::FluentBuilder as _,
    *,
};

use super::when::{When, WhenField};
use crate::{
    clipboard, editor, errors, format,
    kit::{
        Icon, TextScale as _, Tone, button,
        button::icon_button,
        check::checkbox,
        chip, dialog, input,
        menu::{Rows as _, choice, sized},
        select::select,
        toast, u,
    },
    share::{self, Mood},
    shell::Shell,
    theme::p,
    tr,
};

/// What the servers take, in bytes.
const LARGEST_FILE: u64 = 500 * 1000 * 1000;
/// What fits in the server's field for addresses.
const LONGEST_EMAILS: usize = 2500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Access {
    Anyone,
    Password,
    Emails,
}

/// Everything typed and chosen. Compared to know whether something changed.
#[derive(Clone, Debug, PartialEq)]
struct Draft {
    name: String,
    is_file: bool,
    text: Secret,
    hidden: bool,
    file: Option<Chosen>,
    deletes: (When, String, String),
    expires: (When, String, String),
    most: String,
    access: Access,
    password: Secret,
    emails: String,
    hide_email: bool,
    disabled: bool,
    notes: String,
}

#[derive(Clone, Debug, PartialEq)]
struct Chosen {
    path: PathBuf,
    name: String,
    size: u64,
}

/// One text per field that needs a correction.
#[derive(Debug, Default, PartialEq)]
struct Errors {
    name: Option<SharedString>,
    content: Option<SharedString>,
    deletes: Option<SharedString>,
    expires: Option<SharedString>,
    most: Option<SharedString>,
    access: Option<SharedString>,
}

impl Errors {
    /// Whether an error hides below "More options".
    fn below_more(&self) -> bool {
        self.expires.is_some() || self.most.is_some()
    }
}

/// The addresses in a text, split at commas, spaces and lines.
fn addresses(text: &str) -> Option<Vec<String>> {
    let list: Vec<String> = text
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';'))
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect();
    let valid = |address: &String| {
        address.split_once('@').is_some_and(|(user, host)| {
            !user.is_empty() && !host.is_empty() && !host.contains('@') && !host.starts_with('.')
        })
    };
    (!list.is_empty() && list.iter().all(valid)).then_some(list)
}

/// The Send that `draft` describes, or what is wrong with it.
fn read(draft: &Draft, original: Option<&Send>, now: OffsetDateTime) -> Result<Send, Box<Errors>> {
    let mut errors = Errors::default();
    if draft.name.trim().is_empty() {
        errors.name = Some(tr!("send-name-missing"));
    }
    let content = match (draft.is_file, &draft.file, original) {
        (false, ..) => {
            if draft.text.trim().is_empty() {
                errors.content = Some(tr!("send-text-missing"));
            }
            SendContent::Text {
                text: draft.text.clone(),
                hidden: draft.hidden,
            }
        }
        // The file of an existing Send cannot be replaced.
        (true, _, Some(original)) => original.content.clone(),
        (true, Some(file), None) => {
            if file.size > LARGEST_FILE {
                errors.content = Some(tr!("send-file-large"));
            }
            SendContent::File {
                id: None,
                file_name: file.name.clone(),
                size: file.size,
            }
        }
        (true, None, None) => {
            errors.content = Some(tr!("send-file-missing"));
            SendContent::File {
                id: None,
                file_name: String::new(),
                size: 0,
            }
        }
    };
    let mut time = |(when, date, clock): &(When, String, String),
                    slot: fn(&mut Errors) -> &mut Option<SharedString>| {
        when.resolve(date, clock, now).unwrap_or_else(|error| {
            *slot(&mut errors) = Some(error);
            None
        })
    };
    let deletes_at = time(&draft.deletes, |errors| &mut errors.deletes);
    let expires_at = time(&draft.expires, |errors| &mut errors.expires);
    let most = draft.most.trim();
    let max_access_count = match most.parse::<u32>() {
        _ if most.is_empty() => None,
        // Servers keep it as a signed number.
        Ok(count) if (1..=i32::MAX as u32).contains(&count) => Some(count),
        _ => {
            errors.most = Some(tr!("send-most-invalid"));
            None
        }
    };
    let had_password = original.is_some_and(|send| send.auth == SendAuth::PasswordSet);
    let auth = match draft.access {
        Access::Anyone => SendAuth::Anyone,
        Access::Password if !draft.password.is_empty() => {
            SendAuth::NewPassword(draft.password.clone())
        }
        Access::Password if had_password => SendAuth::PasswordSet,
        Access::Password => {
            errors.access = Some(tr!("send-password-missing"));
            SendAuth::Anyone
        }
        Access::Emails => match addresses(&draft.emails) {
            Some(list) if list.join(",").len() <= LONGEST_EMAILS => SendAuth::Emails(list),
            Some(_) => {
                errors.access = Some(tr!("send-emails-long"));
                SendAuth::Anyone
            }
            None => {
                errors.access = Some(tr!("send-emails-invalid"));
                SendAuth::Anyone
            }
        },
    };
    if errors != Errors::default() {
        return Err(Box::new(errors));
    }
    Ok(Send {
        id: original.and_then(|send| send.id),
        access_id: original.and_then(|send| send.access_id.clone()),
        name: draft.name.trim().to_owned(),
        notes: draft.notes.clone(),
        content,
        max_access_count,
        access_count: original.map_or(0, |send| send.access_count),
        auth,
        disabled: draft.disabled,
        hide_email: draft.hide_email,
        revised_at: original.and_then(|send| send.revised_at),
        expires_at,
        deletes_at: deletes_at.unwrap_or(now),
        link: original.and_then(|send| send.link.clone()),
    })
}

pub enum FormEvent {
    Saved(Option<Uuid>),
    Closed,
}

pub struct SendForm {
    shell: Entity<Shell>,
    original: Option<Send>,
    name: Entity<InputState>,
    is_file: bool,
    text: Entity<TextareaState>,
    hidden: bool,
    file: Option<Chosen>,
    deletes: WhenField,
    expires: WhenField,
    most: Entity<InputState>,
    access: Access,
    password: Entity<InputState>,
    emails: Entity<TextareaState>,
    hide_email: bool,
    disabled: bool,
    notes: Entity<TextareaState>,
    more: bool,
    errors: Errors,
    /// How much of it the server has, while it is sent.
    saving: Option<f32>,
    /// Only while a file goes up.
    stop_saving: Option<editor::Stop>,
    /// The name Fastwarden filled in from a file. Another file replaces it.
    named_after: Option<SharedString>,
    before: Option<Draft>,
    scroll: ScrollHandle,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<FormEvent> for SendForm {}

type Clear = fn(&mut Errors);

/// Takes the error of a field away as soon as its text changes.
fn clears<S: EventEmitter<InputEvent>>(
    field: &Entity<S>,
    clear: Clear,
    cx: &mut Context<SendForm>,
) -> Subscription {
    cx.subscribe(field, move |this, _, event, cx| {
        if matches!(event, InputEvent::Change) {
            clear(&mut this.errors);
            cx.notify();
        }
    })
}

impl SendForm {
    pub fn new(
        original: Option<Send>,
        is_file: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let send = original.as_ref();
        let filled = |text: &str, window: &mut Window, cx: &mut Context<Self>| {
            let state = input::text("", window, cx);
            let text = text.to_owned();
            state.update(cx, |state, cx| state.set_value(text, window, cx));
            state
        };
        let area = |text: &str, window: &mut Window, cx: &mut Context<Self>| {
            let text = text.to_owned();
            cx.new(|cx| {
                let mut state = TextareaState::new(window, cx);
                state.set_value(text, window, cx);
                state
            })
        };
        let (text, hidden) = match send.map(|send| &send.content) {
            Some(SendContent::Text { text, hidden }) => (text.expose(), *hidden),
            _ => ("", false),
        };
        let (access, emails) = match send.map(|send| &send.auth) {
            None | Some(SendAuth::Anyone) => (Access::Anyone, String::new()),
            Some(SendAuth::PasswordSet | SendAuth::NewPassword(_)) => {
                (Access::Password, String::new())
            }
            Some(SendAuth::Emails(list)) => (Access::Emails, list.join(", ")),
        };
        let deletes = send.map_or(When::Hours(168), |send| When::Keep(send.deletes_at));
        let expires = send
            .and_then(|send| send.expires_at)
            .map_or(When::Never, When::Keep);
        let most = send
            .and_then(|send| send.max_access_count)
            .map_or(String::new(), |count| count.to_string());
        let name = filled(send.map_or("", |send| &send.name), window, cx);
        let most = filled(&most, window, cx);
        let password = input::secret(window, cx);
        let mut subscriptions: Vec<_> = [&name, &most, &password]
            .map(|state| {
                cx.subscribe_in(state, window, |this, _, event, window, cx| {
                    if matches!(event, InputEvent::PressEnter { .. }) {
                        this.save(window, cx);
                    }
                })
            })
            .into();
        name.update(cx, |state, cx| state.focus(window, cx));
        let (text, emails) = (area(text, window, cx), area(&emails, window, cx));
        let deletes = WhenField::new(deletes, None, |form| &mut form.deletes, window, cx);
        let expires = WhenField::new(
            expires,
            Some(When::Never),
            |form| &mut form.expires,
            window,
            cx,
        );
        let inputs: [(_, Clear); 7] = [
            (&name, |errors| errors.name = None),
            (&most, |errors| errors.most = None),
            (&password, |errors| errors.access = None),
            (&deletes.date, |errors| errors.deletes = None),
            (&deletes.time, |errors| errors.deletes = None),
            (&expires.date, |errors| errors.expires = None),
            (&expires.time, |errors| errors.expires = None),
        ];
        subscriptions.extend(inputs.map(|(state, clear)| clears(state, clear, cx)));
        subscriptions.push(clears(&text, |errors| errors.content = None, cx));
        subscriptions.push(clears(&emails, |errors| errors.access = None, cx));
        let mut form = Self {
            shell: Shell::global(cx),
            is_file: send.map_or(is_file, |send| {
                matches!(send.content, SendContent::File { .. })
            }),
            text,
            hidden,
            file: None,
            deletes,
            expires,
            access,
            emails,
            hide_email: send.is_some_and(|send| send.hide_email),
            disabled: send.is_some_and(|send| send.disabled),
            notes: area(send.map_or("", |send| &send.notes), window, cx),
            more: send.is_some_and(|send| {
                send.expires_at.is_some()
                    || send.max_access_count.is_some()
                    || send.hide_email
                    || send.disabled
                    || !send.notes.is_empty()
            }),
            errors: Errors::default(),
            saving: None,
            stop_saving: None,
            named_after: None,
            before: None,
            scroll: ScrollHandle::new(),
            original,
            name,
            most,
            password,
            _subscriptions: subscriptions,
        };
        form.before = Some(form.draft(cx));
        form
    }

    fn draft(&self, cx: &App) -> Draft {
        let of = |field: &WhenField| {
            let (date, time) = field.typed(cx);
            (field.chosen, date, time)
        };
        Draft {
            name: self.name.read(cx).value().to_string(),
            is_file: self.is_file,
            text: self.text.read(cx).value().as_ref().into(),
            hidden: self.hidden,
            file: self.file.clone(),
            deletes: of(&self.deletes),
            expires: of(&self.expires),
            most: self.most.read(cx).value().to_string(),
            access: self.access,
            password: self.password.read(cx).value().as_ref().into(),
            emails: self.emails.read(cx).value().to_string(),
            hide_email: self.hide_email,
            disabled: self.disabled,
            notes: self.notes.read(cx).value().to_string(),
        }
    }

    /// The Send being changed.
    pub fn edits(&self) -> Option<Uuid> {
        self.original.as_ref().and_then(|send| send.id)
    }

    pub fn touched(&mut self, cx: &mut Context<Self>) {
        self.errors = Errors::default();
        cx.notify();
    }

    /// Runs `then` at once, or after the user agreed to lose the changes.
    pub fn leave(
        form: &Entity<Self>,
        window: &mut Window,
        cx: &mut App,
        then: impl FnOnce(&mut Window, &mut App) + 'static,
    ) {
        let this = form.read(cx);
        if this.saving.is_some() {
            return;
        }
        if this.before.as_ref() == Some(&this.draft(cx)) {
            return window.defer(cx, then);
        }
        dialog::confirm(
            tr!("send-discard-title"),
            tr!("send-discard-text"),
            tr!("send-discard"),
            true,
            window,
            cx,
            then,
        );
    }

    pub fn close(form: &Entity<Self>, window: &mut Window, cx: &mut App) {
        let this = form.clone();
        Self::leave(form, window, cx, move |_, cx| {
            this.update(cx, |_, cx| cx.emit(FormEvent::Closed));
        });
    }

    fn set_file(&mut self, path: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        let look = cx.background_spawn(async move {
            let about = std::fs::metadata(&path)?;
            std::io::Result::Ok((about.is_file(), about.len(), path))
        });
        cx.spawn_in(window, async move |this, cx| {
            let found = look.await;
            let _ = this.update_in(cx, |this, window, cx| match found {
                Ok((true, size, path)) => {
                    let name = share::name_of(&path);
                    let shown = this.name.read(cx).value();
                    if shown.is_empty() || this.named_after.as_ref() == Some(&shown) {
                        let title = name.clone();
                        this.named_after = Some(title.clone().into());
                        this.name
                            .update(cx, |state, cx| state.set_value(title, window, cx));
                    }
                    this.file = Some(Chosen { path, name, size });
                    this.touched(cx);
                    if size > LARGEST_FILE {
                        this.errors.content = Some(tr!("send-file-large"));
                    }
                }
                Ok(_) => toast::failed(tr!("not-a-file"), window, cx),
                Err(error) => {
                    tracing::warn!("cannot read the chosen file: {error}");
                    toast::failed(tr!("file-unreadable"), window, cx);
                }
            });
        })
        .detach();
    }

    fn has_premium(&self, cx: &App) -> bool {
        self.shell
            .read(cx)
            .active()
            .is_some_and(|account| account.premium)
    }

    /// Why this cannot be saved however it is filled in.
    fn needs_premium(&self, cx: &App) -> bool {
        let new_file = self.is_file && self.original.is_none();
        (new_file || self.access == Access::Emails) && !self.has_premium(cx)
    }

    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving.is_some() || self.needs_premium(cx) {
            return;
        }
        let draft = self.draft(cx);
        let send = match read(&draft, self.original.as_ref(), OffsetDateTime::now_utc()) {
            Ok(send) => send,
            Err(errors) => {
                self.more |= errors.below_more();
                self.errors = *errors;
                return cx.notify();
            }
        };
        self.errors = Errors::default();
        self.saving = Some(0.);
        cx.notify();
        let file = draft.file.filter(|_| draft.is_file).map(|file| file.path);
        // The server keeps a password until it is told to remove it.
        let remove_password = send.auth == SendAuth::Anyone
            && self
                .original
                .as_ref()
                .is_some_and(|send| send.auth == SendAuth::PasswordSet);
        let backend = self.shell.read(cx).backend.clone();
        let (tell, mut heard) = tokio::sync::watch::channel(0.);
        cx.spawn(async move |this, cx| {
            while heard.changed().await.is_ok() {
                let part = *heard.borrow_and_update();
                let _ = this.update(cx, |this, cx| {
                    if let Some(saving) = &mut this.saving {
                        *saving = part;
                        cx.notify();
                    }
                });
            }
        })
        .detach();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        self.stop_saving = file.is_some().then_some(stop);
        cx.spawn_in(window, async move |this, cx| {
            let work = async {
                let saved = backend
                    .save_send(send, file, move |part| {
                        let _ = tell.send(part);
                    })
                    .await?;
                if remove_password && let Some(id) = saved.id {
                    backend.remove_send_password(id).await?;
                }
                fastwarden_core::Result::Ok(saved)
            };
            let Some(saved) = editor::unless_stopped(work, stopped).await else {
                let _ = this.update(cx, |this, cx| {
                    this.saving = None;
                    cx.notify();
                });
                return;
            };
            // The user may be on another page by now. The link and the message
            // still arrive.
            let _ = cx.update(|window, cx| match &saved {
                Ok(saved) if Shell::global(cx).read(cx).is_unlocked() => {
                    if let Some(link) = &saved.link {
                        clipboard::copy(link, window, cx);
                        toast::done(tr!("send-saved-copied"), window, cx);
                    } else {
                        toast::done(tr!("send-saved"), window, cx);
                    }
                }
                Ok(_) => {}
                Err(error) => toast::failed(errors::text(error), window, cx),
            });
            let _ = this.update(cx, |this, cx| {
                this.saving = None;
                this.stop_saving = None;
                if let Ok(saved) = saved {
                    cx.emit(FormEvent::Saved(saved.id));
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn kind_chips(&self, cx: &Context<Self>) -> Div {
        let one = |id: &'static str, label: SharedString, file: bool| {
            chip(id, label, self.is_file == file, false, cx).on_click(cx.listener(
                move |this, _, _, cx| {
                    this.is_file = file;
                    this.touched(cx);
                },
            ))
        };
        share::labeled(
            tr!("send-kind"),
            div()
                .flex()
                .gap(u(8.))
                .child(one("kind-text", tr!("send-kind-text"), false))
                .child(one("kind-file", tr!("send-kind-file"), true)),
        )
    }

    fn content(&self, cx: &Context<Self>) -> AnyElement {
        let error = self.errors.content.clone();
        if !self.is_file {
            return div()
                .flex()
                .flex_col()
                .gap(u(8.))
                .child(share::area(
                    tr!("send-text"),
                    &self.text,
                    120.,
                    false,
                    error.is_some(),
                    cx,
                ))
                .children(share::below(None, error, cx))
                .child(
                    checkbox("hide-text", tr!("send-hide-text"), self.hidden, cx).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.hidden = !this.hidden;
                            cx.notify();
                        }),
                    ),
                )
                .into_any_element();
        }
        if let Some(SendContent::File {
            file_name, size, ..
        }) = self.original.as_ref().map(|send| &send.content)
        {
            let line = file_line(file_name, *size, None, cx);
            return share::labeled(tr!("send-kind-file"), line)
                .children(share::below(Some(tr!("send-file-fixed")), None, cx))
                .into_any_element();
        }
        if !self.has_premium(cx) {
            return share::notice(Mood::Plain, tr!("send-file-premium"), cx).into_any_element();
        }
        let zone = match &self.file {
            Some(file) => {
                let remove = icon_button("remove-file", Icon::Close, tr!("send-file-remove"), cx)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.file = None;
                        this.touched(cx);
                    }));
                file_line(&file.name, file.size, Some(remove), cx).into_any_element()
            }
            None => share::drop_zone(tr!("send-drop"), None, error.is_some(), Self::set_file, cx)
                .into_any_element(),
        };
        share::labeled(tr!("send-kind-file"), zone)
            .children(share::below(None, error, cx))
            .into_any_element()
    }

    fn access(&self, cx: &Context<Self>) -> Div {
        let name = |access| match access {
            Access::Anyone => tr!("send-anyone"),
            Access::Password => tr!("send-with-password"),
            Access::Emails => tr!("send-with-emails"),
        };
        let (current, form) = (self.access, cx.entity().downgrade());
        let field = select("access", tr!("send-access"), None, name(current), cx).dropdown_menu(
            move |menu, _, _| {
                [Access::Anyone, Access::Password, Access::Emails]
                    .into_iter()
                    .fold(sized(menu), |menu, access| {
                        let form = form.clone();
                        menu.entry(choice(name(access), access == current), move |_, cx| {
                            let _ = form.update(cx, |form, cx| {
                                form.access = access;
                                form.touched(cx);
                            });
                        })
                    })
            },
        );
        let error = self.errors.access.clone();
        let had_password = self
            .original
            .as_ref()
            .is_some_and(|send| send.auth == SendAuth::PasswordSet);
        div()
            .flex()
            .flex_col()
            .gap(u(12.))
            .child(share::labeled(tr!("send-access"), field))
            .map(|column| match current {
                Access::Anyone => column,
                Access::Password => {
                    let field = input::labeled(tr!("password"), &self.password)
                        .secret()
                        .help(if had_password {
                            tr!("send-password-keep")
                        } else {
                            tr!("send-password-help")
                        })
                        .error(error);
                    column.child(field).child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(u(8.))
                            .child(
                                button("generate", tr!("send-generate"), Tone::Plain, cx).on_click(
                                    cx.listener(|this, _, window, cx| {
                                        let made = password(&PasswordOptions::default());
                                        this.password.update(cx, |state, cx| {
                                            state.set_value(made.expose().to_owned(), window, cx);
                                            state.set_masked(false, window, cx);
                                        });
                                        this.touched(cx);
                                    }),
                                ),
                            )
                            .child(
                                button("copy-new", tr!("copy-password"), Tone::Plain, cx)
                                    .disabled(self.password.read(cx).value().is_empty())
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        let text: Secret =
                                            this.password.read(cx).value().as_ref().into();
                                        clipboard::copy(&text, window, cx);
                                        toast::done(tr!("copied-password"), window, cx);
                                    })),
                            ),
                    )
                }
                Access::Emails if !self.has_premium(cx) => {
                    column.child(share::notice(Mood::Plain, tr!("send-emails-premium"), cx))
                }
                Access::Emails => column.child(
                    share::area(
                        tr!("send-emails"),
                        &self.emails,
                        76.,
                        false,
                        error.is_some(),
                        cx,
                    )
                    .children(share::below(
                        Some(tr!("send-emails-help")),
                        error,
                        cx,
                    )),
                ),
            })
    }

    fn options(&self, cx: &Context<Self>) -> Div {
        let policies = self.shell.read(cx).backend.policies();
        div()
            .flex()
            .flex_col()
            .gap(u(16.))
            .child(self.expires.draw(
                "expires",
                tr!("send-expires"),
                tr!("send-expires-help"),
                self.errors.expires.clone(),
                cx,
            ))
            .child(
                input::labeled(tr!("send-most"), &self.most)
                    .help(tr!("send-most-help"))
                    .error(self.errors.most.clone()),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(u(4.))
                    .map(|column| {
                        // Turning it off has to stay possible.
                        if policies.hide_email_disabled && !self.hide_email {
                            return column.child(share::notice(
                                Mood::Plain,
                                tr!("send-hide-email-policy"),
                                cx,
                            ));
                        }
                        column.child(
                            checkbox("hide-email", tr!("send-hide-email"), self.hide_email, cx)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.hide_email = !this.hide_email;
                                    cx.notify();
                                })),
                        )
                    })
                    .child(
                        checkbox("disable", tr!("send-disable"), self.disabled, cx).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.disabled = !this.disabled;
                                cx.notify();
                            }),
                        ),
                    ),
            )
            .child(
                share::area(tr!("send-notes"), &self.notes, 90., false, false, cx)
                    .children(share::below(Some(tr!("send-notes-help")), None, cx)),
            )
    }
}

fn file_line(name: &str, size: u64, action: Option<component::button::Button>, cx: &App) -> Div {
    let palette = p(cx);
    div()
        .flex()
        .items_center()
        .gap(u(12.))
        .min_h(u(56.))
        .pl(u(14.))
        .pr(u(10.))
        .rounded(u(8.))
        .bg(palette.surface)
        .child(Icon::File.draw(20.).text_color(palette.secondary))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .child(div().body().one_line().child(name.to_owned()))
                .child(div().second_line(cx).child(format::size(size))),
        )
        .children(action)
}

impl Render for SendForm {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = p(cx);
        let new = self.original.is_none();
        let title = if new {
            tr!("send-new")
        } else {
            tr!("send-edit")
        };
        let (more_icon, more_text) = if self.more {
            (Icon::CaretUp, tr!("send-less"))
        } else {
            (Icon::CaretDown, tr!("send-more"))
        };
        let body = div()
            .flex()
            .flex_col()
            .gap(u(18.))
            .px(u(16.))
            .pt(u(4.))
            .pb(u(20.))
            .when(new, |column| column.child(self.kind_chips(cx)))
            .child(
                input::labeled(tr!("send-name"), &self.name)
                    .help(tr!("send-name-help"))
                    .error(self.errors.name.clone()),
            )
            .child(self.content(cx))
            .child(self.deletes.draw(
                "deletes",
                tr!("send-deletes"),
                tr!("send-deletes-help"),
                self.errors.deletes.clone(),
                cx,
            ))
            .child(self.access(cx))
            .child(
                div().flex().child(
                    button("more-options", more_text, Tone::Plain, cx)
                        .child(more_icon.draw(14.))
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.more = !this.more;
                            cx.notify();
                        })),
                ),
            )
            .when(self.more, |column| column.child(self.options(cx)));
        let saving = self.saving;
        let form = cx.entity();
        let cancel = form.clone();
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(palette.panel)
            .child(
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap(u(8.))
                    .h(u(60.))
                    .pl(u(16.))
                    .pr(u(12.))
                    .child(div().dialog_title().flex_1().one_line().child(title))
                    .child(
                        icon_button("close-form", Icon::Close, tr!("close"), cx)
                            .disabled(saving.is_some())
                            .on_click(move |_, window, cx| Self::close(&form, window, cx)),
                    ),
            )
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .child(
                        div()
                            .id("send-fields")
                            .size_full()
                            .overflow_y_scroll()
                            .track_scroll(&self.scroll)
                            .child(body),
                    )
                    .vertical_scrollbar(&self.scroll),
            )
            .children(
                saving
                    .filter(|_| self.file.is_some() && self.is_file)
                    .map(|part| {
                        div().px(u(16.)).py(u(12.)).child(share::progress(
                            tr!("send-uploading"),
                            part,
                            cx,
                        ))
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap(u(8.))
                    .px(u(16.))
                    .h(u(60.))
                    .border_t_1()
                    .border_color(palette.outline)
                    .child(
                        button(
                            "save-send",
                            if new {
                                tr!("send-create")
                            } else {
                                tr!("send-save")
                            },
                            Tone::Primary,
                            cx,
                        )
                        .loading(saving.is_some())
                        .disabled(self.needs_premium(cx))
                        .on_click(cx.listener(|this, _, window, cx| this.save(window, cx))),
                    )
                    .child(
                        // While a file goes up this stops it and keeps the form.
                        button(
                            "cancel-send",
                            if self.stop_saving.is_some() {
                                tr!("send-uploading-stop")
                            } else {
                                tr!("cancel")
                            },
                            Tone::Plain,
                            cx,
                        )
                        .disabled(saving.is_some() && self.stop_saving.is_none())
                        .on_click(move |_, window, cx| {
                            let stop = cancel.update(cx, |this, _| this.stop_saving.take());
                            match stop {
                                Some(stop) => drop(stop.send(())),
                                None => Self::close(&cancel, window, cx),
                            }
                        }),
                    ),
            )
    }
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use super::{
        super::state::tests::{now, send},
        *,
    };

    fn draft() -> Draft {
        let when = |when| (when, String::new(), String::new());
        Draft {
            name: " Door code ".into(),
            is_file: false,
            text: "1234".into(),
            hidden: true,
            file: None,
            deletes: when(When::Hours(24)),
            expires: when(When::Never),
            most: String::new(),
            access: Access::Anyone,
            password: Secret::default(),
            emails: String::new(),
            hide_email: false,
            disabled: false,
            notes: String::new(),
        }
    }

    #[test]
    fn a_plain_text() {
        let made = read(&draft(), None, now()).unwrap();
        assert_eq!(made.name, "Door code");
        assert_eq!((made.deletes_at - now()).whole_hours(), 24);
        assert_eq!(made.max_access_count, None);
    }

    #[test]
    fn every_field_gets_its_own_error() {
        let mut wrong = draft();
        wrong.name = " ".into();
        wrong.text = "\n".into();
        wrong.deletes.0 = When::Custom;
        wrong.expires.0 = When::Custom;
        wrong.most = "0".into();
        wrong.access = Access::Password;
        let errors = read(&wrong, None, now()).unwrap_err();
        assert!(errors.name.is_some() && errors.content.is_some());
        assert!(errors.deletes.is_some() && errors.expires.is_some());
        assert!(errors.most.is_some() && errors.access.is_some());
        assert!(errors.below_more());
    }

    #[test]
    fn an_empty_password_keeps_the_old_one() {
        let mut old = send("a");
        old.auth = SendAuth::PasswordSet;
        let mut kept = draft();
        kept.access = Access::Password;
        let made = read(&kept, Some(&old), now()).unwrap();
        assert_eq!(made.auth, SendAuth::PasswordSet);
        kept.password = "new".into();
        let made = read(&kept, Some(&old), now()).unwrap();
        assert_eq!(made.auth, SendAuth::NewPassword("new".into()));
    }

    #[test]
    fn files_have_a_limit() {
        let mut file = draft();
        file.is_file = true;
        assert!(read(&file, None, now()).unwrap_err().content.is_some());
        let mut chosen = Chosen {
            path: "/a/b.zip".into(),
            name: "b.zip".into(),
            size: LARGEST_FILE,
        };
        file.file = Some(chosen.clone());
        assert!(read(&file, None, now()).is_ok());
        chosen.size += 1;
        file.file = Some(chosen);
        assert!(read(&file, None, now()).is_err());
    }

    #[test]
    fn addresses_in_any_list() {
        assert_eq!(
            addresses("a@example.org, b@example.org\nc@example.org;"),
            Some(vec![
                "a@example.org".into(),
                "b@example.org".into(),
                "c@example.org".into()
            ])
        );
        for wrong in ["", " , ", "a", "@b", "a@", "a@b@c", "ok@example.org nope"] {
            assert_eq!(addresses(wrong), None, "{wrong}");
        }
    }
}

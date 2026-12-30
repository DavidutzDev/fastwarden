//! The dialogs behind the settings: PIN, master password, encryption settings,
//! timeout, account deletion.

use fastwarden_core::{
    Error, KdfChoice, KeyRecipient, LockState, RecipientKind, Result, Tampering, Timeout,
    model::Secret,
};
use fastwarden_transfer::strength::{Strength, strength};
use gpui_kit::{
    component::{
        Disableable as _, WindowExt as _,
        input::{InputEvent, InputState},
        menu::DropdownMenu as _,
    },
    prelude::FluentBuilder as _,
    *,
};

use super::security;
use crate::{
    errors, generator,
    kit::{
        Icon, TextScale as _, Tone, button,
        check::checkbox,
        dialog, input,
        menu::{Rows as _, choice, sized},
        select::select,
        toast, u,
    },
    shell::Shell,
    theme::{MONO, p},
    tr,
};

/// Shorter ones are found by trying, even with a slow key derivation.
const PIN_LENGTH: usize = 4;
const PASSWORD_LENGTH: usize = 12;

/// What the dialogs share: the fields, one error, and a call that runs.
struct Form {
    kind: Kind,
    fields: Vec<Entity<InputState>>,
    error: Option<SharedString>,
    busy: bool,
    _changes: Vec<Subscription>,
}

/// Whether the user key is replaced too.
#[derive(Clone, PartialEq)]
enum Rotation {
    Off,
    /// The server is asked who would get the new key.
    Asking,
    Known {
        people: Vec<KeyRecipient>,
        compared: bool,
    },
}

enum Kind {
    Pin,
    Password {
        rotate: Rotation,
        strength: Option<Strength>,
    },
    Kdf {
        argon: bool,
    },
    Timeout {
        limit: Option<Timeout>,
    },
    Delete,
}

pub fn pin(window: &mut Window, cx: &mut App) {
    let fields = vec![input::secret(window, cx), input::secret(window, cx)];
    open(Kind::Pin, fields, window, cx);
}

pub fn password(window: &mut Window, cx: &mut App) {
    let mut fields: Vec<_> = (0..3).map(|_| input::secret(window, cx)).collect();
    fields.push(input::text("", window, cx));
    let kind = Kind::Password {
        rotate: Rotation::Off,
        strength: None,
    };
    open(kind, fields, window, cx);
}

pub fn kdf(window: &mut Window, cx: &mut App) {
    let mut fields = vec![input::secret(window, cx)];
    fields.extend((0..3).map(|_| input::text("", window, cx)));
    let form = open(Kind::Kdf { argon: true }, fields, window, cx);
    form.update(cx, |form, cx| form.choose_kdf(true, window, cx));
}

pub fn custom_timeout(limit: Option<Timeout>, window: &mut Window, cx: &mut App) {
    let fields = vec![input::text("", window, cx), input::text("", window, cx)];
    open(Kind::Timeout { limit }, fields, window, cx);
}

pub fn delete_account(window: &mut Window, cx: &mut App) {
    let fields = vec![input::secret(window, cx)];
    open(Kind::Delete, fields, window, cx);
}

fn open(
    kind: Kind,
    fields: Vec<Entity<InputState>>,
    window: &mut Window,
    cx: &mut App,
) -> Entity<Form> {
    let form =
        cx.new(|cx| Form {
            _changes: fields
                .iter()
                .map(|field| {
                    cx.subscribe_in(field, window, |form: &mut Form, _, event, window, cx| {
                        match event {
                            InputEvent::PressEnter { .. } => form.submit(window, cx),
                            InputEvent::Change => form.changed(cx),
                            _ => {}
                        }
                    })
                })
                .collect(),
            kind,
            fields,
            error: None,
            busy: false,
        });
    dialog::open(form.clone(), 460., window, cx);
    form
}

/// The number in a field, if it is in the range the servers take.
fn number(text: &str, range: std::ops::RangeInclusive<u32>) -> Option<u32> {
    text.trim()
        .parse()
        .ok()
        .filter(|number| range.contains(number))
}

/// The settings a server accepts, from the three fields.
fn kdf_choice(argon: bool, values: [&str; 3]) -> std::result::Result<KdfChoice, SharedString> {
    let [first, memory, lanes] = values;
    if !argon {
        return number(first, 600_000..=2_000_000)
            .map(|iterations| KdfChoice::Pbkdf2 { iterations })
            .ok_or_else(|| tr!("kdf-pbkdf2-range"));
    }
    match (
        number(first, 2..=10),
        number(memory, 16..=1024),
        number(lanes, 1..=16),
    ) {
        (Some(iterations), Some(memory_mib), Some(parallelism)) => Ok(KdfChoice::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        }),
        _ => Err(tr!("kdf-argon-range")),
    }
}

/// Hours and minutes as one timeout.
fn custom(hours: &str, minutes: &str) -> Option<u32> {
    let read = |text: &str| {
        let text = text.trim();
        if text.is_empty() {
            Some(0)
        } else {
            text.parse::<u32>().ok()
        }
    };
    let total = read(hours)?.checked_mul(60)?.checked_add(read(minutes)?)?;
    (1..=60 * 24 * 30).contains(&total).then_some(total)
}

impl Form {
    fn value(&self, at: usize, cx: &App) -> SharedString {
        self.fields[at].read(cx).value()
    }

    fn secret(&self, at: usize, cx: &App) -> Secret {
        self.value(at, cx).as_ref().into()
    }

    fn changed(&mut self, cx: &mut Context<Self>) {
        self.error = None;
        if matches!(self.kind, Kind::Password { .. }) {
            let new = self.value(1, cx);
            let email = Shell::global(cx)
                .read(cx)
                .active()
                .map(|account| account.email.clone())
                .unwrap_or_default();
            let rated = (!new.is_empty()).then(|| strength(&new, &[&email]));
            if let Kind::Password { strength, .. } = &mut self.kind {
                *strength = rated;
            }
        }
        cx.notify();
    }

    fn fail(
        &mut self,
        error: SharedString,
        at: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.error = Some(error);
        self.fields[at].update(cx, |field, cx| {
            field.focus(window, cx);
            field.select_all(window, cx);
        });
        cx.notify();
    }

    fn choose_kdf(&mut self, argon: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.kind = Kind::Kdf { argon };
        let defaults = if argon {
            ["6", "32", "4"]
        } else {
            ["600000", "", ""]
        };
        for (field, value) in self.fields[1..].iter().zip(defaults) {
            field.update(cx, |field, cx| field.set_value(value, window, cx));
        }
        self.error = None;
        cx.notify();
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let backend = Shell::global(cx).read(cx).backend.clone();
        type Call = std::pin::Pin<Box<dyn Future<Output = Result<()>>>>;
        let (call, done): (Call, SharedString) = match &self.kind {
            Kind::Pin => {
                let pin = self.secret(0, cx);
                if pin.expose().chars().count() < PIN_LENGTH {
                    return self.fail(tr!("pin-short", count = PIN_LENGTH), 0, window, cx);
                }
                if self.value(1, cx) != self.value(0, cx) {
                    return self.fail(tr!("pins-differ"), 1, window, cx);
                }
                (
                    Box::pin(async move { backend.set_pin(Some(pin)).await }),
                    tr!("pin-on"),
                )
            }
            Kind::Password { rotate, .. } => {
                let (current, new) = (self.secret(0, cx), self.secret(1, cx));
                let hint = self.value(3, cx);
                let rotate = match rotate {
                    Rotation::Off => None,
                    Rotation::Asking => return,
                    Rotation::Known { people, compared } => {
                        if !compared && !people.is_empty() {
                            self.error = Some(tr!("rotate-compare-first"));
                            return cx.notify();
                        }
                        Some(people.clone())
                    }
                };
                if current.is_empty() {
                    return self.fail(tr!("password-missing"), 0, window, cx);
                }
                if new.expose().chars().count() < PASSWORD_LENGTH {
                    let error = tr!("password-short", count = PASSWORD_LENGTH);
                    return self.fail(error, 1, window, cx);
                }
                if self.value(2, cx) != self.value(1, cx) {
                    return self.fail(tr!("passwords-differ"), 2, window, cx);
                }
                if hint.eq_ignore_ascii_case(new.expose()) {
                    return self.fail(tr!("hint-is-password"), 3, window, cx);
                }
                let hint = Some(hint.to_string()).filter(|hint| !hint.trim().is_empty());
                (
                    Box::pin(
                        async move { backend.change_password(current, new, hint, rotate).await },
                    ),
                    tr!("master-password-changed"),
                )
            }
            Kind::Kdf { argon } => {
                let password = self.secret(0, cx);
                if password.is_empty() {
                    return self.fail(tr!("password-missing"), 0, window, cx);
                }
                let values = [1, 2, 3].map(|at| self.value(at, cx));
                let choice = match kdf_choice(*argon, [&values[0], &values[1], &values[2]]) {
                    Ok(choice) => choice,
                    Err(error) => return self.fail(error, 1, window, cx),
                };
                (
                    Box::pin(async move { backend.change_kdf(password, choice).await }),
                    tr!("kdf-changed"),
                )
            }
            Kind::Timeout { limit } => {
                let Some(minutes) = custom(&self.value(0, cx), &self.value(1, cx)) else {
                    return self.fail(tr!("timeout-range"), 0, window, cx);
                };
                let timeout = Timeout::Minutes(minutes);
                if !security::allows(*limit, timeout) {
                    let limit = limit.map(security::timeout_label).unwrap_or_default();
                    return self.fail(tr!("timeout-limited", limit = limit), 0, window, cx);
                }
                window.close_dialog(cx);
                return security::set_timeout(timeout, window, cx);
            }
            Kind::Delete => {
                let password = self.secret(0, cx);
                if password.is_empty() {
                    return self.fail(tr!("password-missing"), 0, window, cx);
                }
                (
                    Box::pin(async move { backend.delete_account(password).await }),
                    tr!("account-deleted"),
                )
            }
        };
        self.busy = true;
        self.error = None;
        cx.notify();
        cx.spawn_in(window, async move |this, cx| {
            let result = call.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match result {
                    Ok(()) => {
                        window.close_dialog(cx);
                        // Some servers forget the remembered second step with
                        // the old password. The engine then signs out.
                        let changed = matches!(this.kind, Kind::Password { .. } | Kind::Kdf { .. });
                        let accounts = Shell::global(cx).read(cx).backend.accounts();
                        let signed_out = accounts
                            .iter()
                            .any(|account| account.active && account.state == LockState::SignedOut);
                        let done = if changed && signed_out {
                            tr!("changed-sign-in-again", done = done.as_ref())
                        } else {
                            done
                        };
                        toast::done(done, window, cx);
                    }
                    Err(error @ Error::WrongPassword) => {
                        this.fail(errors::text(&error), 0, window, cx)
                    }
                    Err(error) => {
                        if matches!(error, Error::Tampered(Tampering::Unconfirmed)) {
                            this.ask_recipients(cx);
                        }
                        this.error = Some(errors::text(&error));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn set_rotation(&mut self, to: Rotation, cx: &mut Context<Self>) {
        if let Kind::Password { rotate, .. } = &mut self.kind {
            *rotate = to;
        }
        cx.notify();
    }

    fn toggle_rotation(&mut self, cx: &mut Context<Self>) {
        self.error = None;
        if !matches!(
            &self.kind,
            Kind::Password {
                rotate: Rotation::Off,
                ..
            }
        ) {
            return self.set_rotation(Rotation::Off, cx);
        }
        self.ask_recipients(cx);
    }

    fn ask_recipients(&mut self, cx: &mut Context<Self>) {
        self.set_rotation(Rotation::Asking, cx);
        let backend = Shell::global(cx).read(cx).backend.clone();
        cx.spawn(async move |this, cx| {
            let people = backend.key_recipients().await;
            let _ = this.update(cx, |this, cx| {
                // Turned off again while the server was asked.
                if !matches!(
                    &this.kind,
                    Kind::Password {
                        rotate: Rotation::Asking,
                        ..
                    }
                ) {
                    return;
                }
                let to = match people {
                    Ok(people) => Rotation::Known {
                        people,
                        compared: false,
                    },
                    Err(error) => {
                        this.error = Some(errors::text(&error));
                        Rotation::Off
                    }
                };
                this.set_rotation(to, cx);
            });
        })
        .detach();
    }

    /// Who gets the new key, with the phrases to compare.
    fn recipients(&self, rotate: &Rotation, cx: &Context<Self>) -> Option<Div> {
        let (people, compared) = match rotate {
            Rotation::Off => return None,
            Rotation::Asking => return Some(say(tr!("rotate-asking"), cx)),
            Rotation::Known { people, .. } if people.is_empty() => return None,
            Rotation::Known { people, compared } => (people, *compared),
        };
        Some(
            div()
                .flex()
                .flex_col()
                .gap(u(12.))
                .child(say(tr!("rotate-people"), cx))
                .child(
                    div()
                        .rounded(u(8.))
                        .bg(p(cx).surface)
                        .p(u(14.))
                        .flex()
                        .flex_col()
                        .gap(u(12.))
                        .children(people.iter().map(|person| {
                            let kind = match person.kind {
                                RecipientKind::EmergencyContact => tr!("rotate-contact"),
                                RecipientKind::Organization => tr!("rotate-organization"),
                            };
                            div()
                                .child(div().body().child(person.name.clone()))
                                .child(div().second_line(cx).mb(u(4.)).child(kind))
                                .child(
                                    div()
                                        .body()
                                        .font_family(MONO)
                                        .child(person.fingerprint.clone()),
                                )
                        })),
                )
                .child(
                    checkbox("compared", tr!("rotate-compared"), compared, cx)
                        .disabled(self.busy)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.error = None;
                            if let Kind::Password {
                                rotate: Rotation::Known { compared, .. },
                                ..
                            } = &mut this.kind
                            {
                                *compared = !*compared;
                            }
                            cx.notify();
                        })),
                ),
        )
    }

    fn password_fields(
        &self,
        rotate: &Rotation,
        rated: Option<Strength>,
        cx: &Context<Self>,
    ) -> Div {
        let field = |at: usize, label| {
            input::labeled(label, &self.fields[at])
                .secret()
                .disabled(self.busy)
        };
        column()
            .child(field(0, tr!("current-password")))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(u(6.))
                    .child(
                        field(1, tr!("new-master-password"))
                            .help(tr!("password-length", count = PASSWORD_LENGTH)),
                    )
                    .child(generator::meter(rated, cx)),
            )
            .child(field(2, tr!("repeat-password")))
            .child(
                input::labeled(tr!("password-hint"), &self.fields[3])
                    .help(tr!("password-hint-help"))
                    .disabled(self.busy),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .child(
                        checkbox("rotate", tr!("rotate-key"), *rotate != Rotation::Off, cx)
                            .disabled(self.busy)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.toggle_rotation(cx);
                            })),
                    )
                    .child(
                        div()
                            .second_line(cx)
                            .pl(u(31.))
                            .child(tr!("rotate-key-help")),
                    ),
            )
            .children(self.recipients(rotate, cx))
    }

    fn kdf_fields(&self, argon: bool, cx: &Context<Self>) -> Div {
        let this = cx.entity();
        let name = |argon: bool| {
            if argon {
                SharedString::new_static("Argon2id")
            } else {
                SharedString::new_static("PBKDF2 SHA-256")
            }
        };
        let field = |at: usize, label| input::labeled(label, &self.fields[at]).disabled(self.busy);
        column()
            .child(say(tr!("kdf-text"), cx))
            .child(
                select(
                    "kdf",
                    tr!("kdf-algorithm"),
                    Some(Icon::Key),
                    name(argon),
                    cx,
                )
                .dropdown_menu(move |menu, _, _| {
                    [true, false].into_iter().fold(sized(menu), |menu, kind| {
                        let this = this.clone();
                        menu.entry(choice(name(kind), kind == argon), move |window, cx| {
                            this.update(cx, |form, cx| form.choose_kdf(kind, window, cx));
                        })
                    })
                }),
            )
            .map(|column| {
                if argon {
                    column.child(
                        div().flex().flex_wrap().gap(u(12.)).children(
                            [
                                field(1, tr!("kdf-iterations")).help(tr!("kdf-iterations-range")),
                                field(2, tr!("kdf-memory")).help(tr!("kdf-memory-range")),
                                field(3, tr!("kdf-parallelism")).help(tr!("kdf-parallelism-range")),
                            ]
                            .map(|field| div().flex_1().min_w(u(110.)).child(field)),
                        ),
                    )
                } else {
                    column.child(field(1, tr!("kdf-iterations")).help(tr!("kdf-pbkdf2-range")))
                }
            })
            .child(
                input::labeled(tr!("master-password"), &self.fields[0])
                    .secret()
                    .disabled(self.busy),
            )
    }
}

fn column() -> Div {
    div().flex().flex_col().gap(u(16.))
}

fn say(text: SharedString, cx: &App) -> Div {
    div().body().text_color(p(cx).secondary).child(text)
}

impl Focusable for Form {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.fields[0].focus_handle(cx)
    }
}

impl Render for Form {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (title, content, action, tone) = match &self.kind {
            Kind::Pin => (
                tr!("pin-title"),
                column()
                    .child(say(tr!("pin-text"), cx))
                    .child(
                        input::labeled(tr!("pin"), &self.fields[0])
                            .secret()
                            .disabled(self.busy),
                    )
                    .child(
                        input::labeled(tr!("pin-repeat"), &self.fields[1])
                            .secret()
                            .disabled(self.busy),
                    ),
                tr!("pin-action"),
                Tone::Primary,
            ),
            Kind::Password { rotate, strength } => (
                tr!("change-password-title"),
                self.password_fields(rotate, *strength, cx),
                tr!("change-password-action"),
                Tone::Primary,
            ),
            Kind::Kdf { argon } => (
                tr!("kdf-setting"),
                self.kdf_fields(*argon, cx),
                tr!("kdf-action"),
                Tone::Primary,
            ),
            Kind::Timeout { .. } => (
                tr!("timeout-custom-title"),
                div().flex().gap(u(12.)).children(
                    [
                        input::labeled(tr!("timeout-hours"), &self.fields[0]),
                        input::labeled(tr!("timeout-minutes"), &self.fields[1]),
                    ]
                    .map(|field| div().flex_1().min_w_0().child(field)),
                ),
                tr!("timeout-custom-action"),
                Tone::Primary,
            ),
            Kind::Delete => (
                tr!("delete-account"),
                column()
                    .child(say(
                        tr!(
                            "delete-account-text",
                            email = Shell::global(cx)
                                .read(cx)
                                .active()
                                .map_or("", |account| account.email.as_str())
                        ),
                        cx,
                    ))
                    .child(
                        input::labeled(tr!("master-password"), &self.fields[0])
                            .secret()
                            .disabled(self.busy),
                    ),
                tr!("delete-account-action"),
                Tone::Danger,
            ),
        };
        let asking = matches!(
            &self.kind,
            Kind::Password {
                rotate: Rotation::Asking,
                ..
            }
        );
        dialog::frame_with_error(
            title,
            content,
            self.error.clone(),
            [
                button("cancel", tr!("cancel"), Tone::Plain, cx)
                    .disabled(self.busy)
                    .on_click(|_, window, cx| window.close_dialog(cx)),
                button("submit", action, tone, cx)
                    .loading(self.busy)
                    .disabled(asking)
                    .on_click(cx.listener(|this, _, window, cx| this.submit(window, cx))),
            ],
            cx,
        )
    }
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use super::*;

    #[test]
    fn only_what_servers_take() {
        assert_eq!(
            kdf_choice(true, ["6", " 32 ", "4"]),
            Ok(KdfChoice::Argon2id {
                iterations: 6,
                memory_mib: 32,
                parallelism: 4
            })
        );
        assert!(kdf_choice(true, ["1", "32", "4"]).is_err());
        assert!(kdf_choice(true, ["6", "2048", "4"]).is_err());
        assert!(kdf_choice(false, ["600000", "", ""]).is_ok());
        assert!(kdf_choice(false, ["599999", "", ""]).is_err());
        assert!(kdf_choice(false, ["many", "", ""]).is_err());
    }

    #[test]
    fn hours_and_minutes_add_up() {
        assert_eq!(custom("2", "30"), Some(150));
        assert_eq!(custom("", "5"), Some(5));
        assert_eq!(custom("0", "0"), None);
        assert_eq!(custom("-1", ""), None);
        assert_eq!(custom("4000000000", "1"), None);
    }
}

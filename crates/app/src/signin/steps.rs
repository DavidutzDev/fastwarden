//! What each step of signing in looks like.

use fastwarden_core::{DecryptionOptions, PasswordChangeReason, PasswordPolicy, TwoFactorMethod};
use fastwarden_transfer::strength::Strength;
use gpui_kit::{component::button::Button, prelude::FluentBuilder as _, *};

use super::{
    Step, page,
    server::{exposed, name_of, picker},
    view::{SignInView, in_browser},
};
use crate::{
    account_menu,
    kit::{
        Icon, TextScale as _, Tone, button,
        button::{link, row},
        check,
        input::{self, error_line},
        states, u,
    },
    lock::account_row,
    theme::{MONO, p},
    tr,
};

fn stack() -> Div {
    div().flex().flex_col().gap(u(18.))
}

impl SignInView {
    /// The main button of the step, as wide as the card.
    fn main(&self, label: SharedString, cx: &Context<Self>) -> Button {
        button("main", label, Tone::Primary, cx)
            .track_focus(&self.main_button)
            .loading(self.model.read(cx).busy)
            .w_full()
            .h(u(42.))
            .on_click(cx.listener(|this, _, window, cx| this.submit(window, cx)))
    }

    /// Another way, below the main button.
    fn other(&self, id: &'static str, label: SharedString, cx: &Context<Self>) -> Button {
        button(id, label, Tone::Plain, cx).w_full().h(u(40.))
    }

    fn back_to(&self, label: SharedString, step: Step, cx: &Context<Self>) -> Div {
        div().flex().justify_center().child(
            link("back", label, cx)
                .on_click(cx.listener(move |this, _, _, cx| this.go(step.clone(), cx))),
        )
    }

    fn give_up(&self, cx: &Context<Self>) -> Div {
        div()
            .flex()
            .justify_center()
            .child(link("cancel", tr!("cancel-signin"), cx).on_click(
                cx.listener(|this, _, _, cx| this.model.update(cx, |model, cx| model.cancel(cx))),
            ))
    }

    /// Who signs in where, with the way to change it.
    fn who(&self, cx: &Context<Self>) -> Div {
        let model = self.model.read(cx);
        div()
            .flex()
            .items_center()
            .gap(u(8.))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(
                        div()
                            .body()
                            .font_weight(FontWeight::MEDIUM)
                            .one_line()
                            .child(model.email.clone()),
                    )
                    .child(
                        div()
                            .second_line(cx)
                            .one_line()
                            .child(name_of(&model.server)),
                    ),
            )
            .child(
                link("change", tr!("change-account"), cx).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.model.update(cx, |model, cx| model.cancel(cx));
                    },
                )),
            )
    }

    fn messages(&self, cx: &Context<Self>) -> Option<Div> {
        let model = self.model.read(cx);
        let palette = p(cx);
        if let Some(error) = model.error.clone() {
            return Some(error_line(error, cx));
        }
        model.notice.clone().map(|notice| {
            div()
                .flex()
                .items_start()
                .gap(u(6.))
                .second_line(cx)
                .text_color(palette.success_text)
                .child(Icon::CheckCircle.draw_filled(16.).mt(u(1.)))
                .child(div().flex_1().min_w_0().child(notice))
        })
    }

    fn email_step(&self, cx: &Context<Self>) -> Div {
        let model = self.model.read(cx);
        stack()
            .child(page::heading(tr!("signin-title"), None, cx))
            .child(picker(&self.model, cx))
            .child(input::labeled(tr!("email"), &self.email).error(model.error.clone()))
            .child(
                div().flex().mt(u(-6.)).child(
                    check::checkbox("remember", tr!("remember-email"), model.remember_email, cx)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.model.update(cx, |model, cx| {
                                model.remember_email = !model.remember_email;
                                cx.notify();
                            });
                        })),
                ),
            )
            .child(self.main(tr!("continue"), cx))
            .child(
                div().flex().flex_col().gap(u(8.)).child(
                    self.other("sso", tr!("signin-sso"), cx)
                        .on_click(cx.listener(|this, _, _, cx| {
                            if this.need_email(cx) {
                                this.go(Step::Sso, cx);
                            }
                        })),
                ),
            )
    }

    fn password_step(&self, cx: &Context<Self>) -> Div {
        stack()
            .child(page::heading(tr!("password-title"), None, cx))
            .child(self.who(cx))
            .children(exposed(&self.model.read(cx).server, cx))
            .child(
                input::labeled(tr!("master-password"), &self.password)
                    .secret()
                    .error(self.model.read(cx).error.clone()),
            )
            .child(self.main(tr!("signin-action"), cx))
            .child(
                self.other("device", tr!("signin-device"), cx)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.login_with_device(cx);
                    })),
            )
            .child(
                div().flex().justify_center().child(
                    link("hint", tr!("forgot-password"), cx)
                        .on_click(cx.listener(|this, _, _, cx| this.go(Step::Hint, cx))),
                ),
            )
    }

    fn two_step(&self, methods: &[TwoFactorMethod], chosen: usize, cx: &Context<Self>) -> Div {
        let Some(method) = methods.get(chosen) else {
            return self.give_up(cx);
        };
        let browser = in_browser(method);
        let label = match method {
            TwoFactorMethod::RecoveryCode => tr!("recovery-code"),
            TwoFactorMethod::YubiKey => tr!("yubikey-code"),
            _ => tr!("verification-code"),
        };
        let others: Vec<AnyElement> = methods
            .iter()
            .enumerate()
            .filter(|(at, _)| *at != chosen)
            .map(|(at, other)| {
                let (icon, name) = method_name(other);
                let methods = methods.to_vec();
                row(("method", at), name.clone(), cx)
                    .h(u(44.))
                    .child(
                        div()
                            .size_full()
                            .flex()
                            .items_center()
                            .gap(u(10.))
                            .px(u(12.))
                            .body()
                            .child(icon.draw(18.).text_color(p(cx).secondary))
                            .child(div().flex_1().one_line().text_left().child(name)),
                    )
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.go(
                            Step::SecondFactor {
                                methods: methods.clone(),
                                chosen: at,
                            },
                            cx,
                        );
                        // The step is the same, so the field is not cleared
                        // by itself.
                        this.code.update(cx, |code, cx| {
                            code.set_value("", window, cx);
                            code.focus(window, cx);
                        });
                        if matches!(methods[at], TwoFactorMethod::Email { .. }) {
                            this.send_code_again(cx);
                        }
                    }))
                    .into_any_element()
            })
            .collect();
        stack()
            .child(page::heading(
                method_name(method).1,
                Some(method_text(method)),
                cx,
            ))
            .when(!browser, |column| {
                column.child(input::labeled(label, &self.code).mono())
            })
            .children(
                self.messages(cx)
                    .map(|line| line.when(!browser, |line| line.mt(u(-10.)))),
            )
            .when(!matches!(method, TwoFactorMethod::RecoveryCode), |column| {
                column.child(div().flex().mt(u(-6.)).child(
                    check::checkbox("trust", tr!("two-step-remember"), self.remember, cx).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.remember = !this.remember;
                            cx.notify();
                        }),
                    ),
                ))
            })
            .child(self.main(
                if browser {
                    tr!("open-browser")
                } else {
                    tr!("signin-action")
                },
                cx,
            ))
            .when(matches!(method, TwoFactorMethod::Email { .. }), |column| {
                column.child(
                    div().flex().justify_center().child(
                        link("resend", tr!("send-again"), cx)
                            .on_click(cx.listener(|this, _, _, cx| this.send_code_again(cx))),
                    ),
                )
            })
            .when(!others.is_empty(), |column| {
                column.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(u(6.))
                        .child(div().section_title(cx).child(tr!("other-methods")))
                        .children(others),
                )
            })
            .child(self.give_up(cx))
    }

    fn new_device(&self, cx: &Context<Self>) -> Div {
        let email = self.model.read(cx).email.clone();
        stack()
            .child(page::heading(
                tr!("new-device-title"),
                Some(tr!("new-device-text", email = email.as_str())),
                cx,
            ))
            .child(input::labeled(tr!("verification-code"), &self.code).mono())
            .children(self.messages(cx).map(|line| line.mt(u(-10.))))
            .child(self.main(tr!("signin-action"), cx))
            .child(
                self.other("resend", tr!("send-again"), cx)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.send_code_again(cx);
                    })),
            )
            .child(self.give_up(cx))
    }

    fn decryption(&self, options: &DecryptionOptions, cx: &Context<Self>) -> Div {
        let text = if options.new_user {
            tr!("decrypt-new-user")
        } else {
            tr!("decrypt-text")
        };
        stack()
            .child(page::heading(tr!("decrypt-title"), Some(text), cx))
            .children(self.messages(cx))
            .when(options.another_device, |column| {
                column.child(
                    button("other-device", tr!("decrypt-device"), Tone::Primary, cx)
                        .loading(self.model.read(cx).busy)
                        .w_full()
                        .h(u(42.))
                        .on_click(cx.listener(|this, _, _, cx| this.request_decryption(false, cx))),
                )
            })
            .when(options.admin_approval, |column| {
                column.child(
                    self.other("admin", tr!("decrypt-admin"), cx)
                        .on_click(cx.listener(|this, _, _, cx| this.request_decryption(true, cx))),
                )
            })
            .when(options.master_password, |column| {
                column.child(
                    self.other("password", tr!("decrypt-password"), cx)
                        .on_click(
                            cx.listener(|this, _, _, cx| this.go(Step::DecryptWithPassword, cx)),
                        ),
                )
            })
            .child(self.give_up(cx))
    }

    fn decrypt_with_password(&self, cx: &Context<Self>) -> Div {
        stack()
            .child(page::heading(tr!("password-title"), None, cx))
            .child(
                input::labeled(tr!("master-password"), &self.password)
                    .secret()
                    .error(self.model.read(cx).error.clone()),
            )
            .child(div().flex().mt(u(-6.)).child(
                check::checkbox("trust", tr!("trust-device"), self.remember, cx).on_click(
                    cx.listener(|this, _, _, cx| {
                        this.remember = !this.remember;
                        cx.notify();
                    }),
                ),
            ))
            .child(self.main(tr!("unlock"), cx))
            .child(self.give_up(cx))
    }

    /// The fingerprint is the point: the user compares it with the other
    /// screen.
    fn waiting(&self, fingerprint: &str, admin: bool, cx: &Context<Self>) -> Div {
        let text = if admin {
            tr!("wait-admin-text")
        } else {
            tr!("wait-device-text")
        };
        stack()
            .child(page::heading(tr!("wait-title"), Some(text), cx))
            .child(
                div()
                    .rounded(u(8.))
                    .bg(p(cx).surface)
                    .p(u(16.))
                    .child(div().second_line(cx).child(tr!("fingerprint-phrase")))
                    .child(
                        div()
                            .pt(u(4.))
                            .font_family(MONO)
                            .text_size(u(16.))
                            .line_height(u(24.))
                            .font_weight(FontWeight::MEDIUM)
                            .child(fingerprint.to_owned()),
                    ),
            )
            .children(self.messages(cx))
            .when(self.model.read(cx).error.is_none(), |column| {
                column.child(states::waiting(tr!("wait-status"), cx))
            })
            .when(!admin, |column| {
                column.child(
                    self.other("resend", tr!("send-again"), cx)
                        .on_click(cx.listener(|this, _, _, cx| this.login_with_device(cx))),
                )
            })
            .child(self.give_up(cx))
    }

    fn browser(&self, url: &str, cx: &Context<Self>) -> Div {
        let url = url.to_owned();
        stack()
            .child(page::heading(
                tr!("browser-title"),
                Some(tr!("browser-text")),
                cx,
            ))
            .children(self.messages(cx))
            .when(self.model.read(cx).error.is_none(), |column| {
                column.child(states::waiting(tr!("wait-status"), cx))
            })
            .child(
                self.other("again", tr!("open-browser-again"), cx)
                    .on_click(move |_, _, cx| cx.open_url(&url)),
            )
            .child(self.give_up(cx))
    }

    fn sso(&self, cx: &Context<Self>) -> Div {
        stack()
            .child(page::heading(tr!("sso-title"), Some(tr!("sso-text")), cx))
            .child(self.who(cx))
            .child(
                input::labeled(tr!("sso-identifier"), &self.organization)
                    .error(self.model.read(cx).error.clone()),
            )
            .child(self.main(tr!("open-browser"), cx))
    }

    fn hint_step(&self, cx: &Context<Self>) -> Div {
        stack()
            .child(page::heading(tr!("hint-title"), Some(tr!("hint-text")), cx))
            .child(
                input::labeled(tr!("email"), &self.email).error(self.model.read(cx).error.clone()),
            )
            .child(self.main(tr!("hint-action"), cx))
            .child(self.back_to(tr!("back-to-signin"), Step::Email, cx))
    }

    /// The fields for a new master password.
    fn new_password_fields(&self, policy: Option<&PasswordPolicy>, cx: &Context<Self>) -> Div {
        let length = policy.map_or(12, |policy| policy.min_length.max(12));
        stack()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(u(8.))
                    .child(input::labeled(tr!("new-master-password"), &self.new_password).secret())
                    .child(self.meter(length, cx)),
            )
            .child(
                input::labeled(tr!("repeat-password"), &self.repeated)
                    .secret()
                    .error(self.model.read(cx).error.clone()),
            )
            .child(input::labeled(tr!("password-hint"), &self.hint).help(tr!("password-hint-help")))
    }

    /// Five steps from zxcvbn, and the word for it.
    fn meter(&self, length: u32, cx: &Context<Self>) -> Div {
        let palette = p(cx);
        let score = self
            .strength
            .map_or(0, |strength| usize::from(strength.score()) + 1);
        let (color, word) = match self.strength {
            None => (
                palette.secondary,
                tr!("password-length", count = i64::from(length)),
            ),
            Some(Strength::VeryWeak) => (palette.danger_text, tr!("strength-very-weak")),
            Some(Strength::Weak) => (palette.danger_text, tr!("strength-weak")),
            Some(Strength::Fair) => (palette.warning_text, tr!("strength-fair")),
            Some(Strength::Good) => (palette.success_text, tr!("strength-good")),
            Some(Strength::Strong) => (palette.success_text, tr!("strength-strong")),
        };
        div()
            .flex()
            .flex_col()
            .gap(u(6.))
            .child(div().flex().gap(u(4.)).children((0..5).map(|at| {
                div().flex_1().h(u(4.)).rounded(u(2.)).bg(if at < score {
                    color
                } else {
                    palette.surface_active
                })
            })))
            .child(div().second_line(cx).text_color(color).child(word))
    }

    fn after_mail(&self, title: SharedString, text: SharedString, cx: &Context<Self>) -> Div {
        stack()
            .child(page::heading(title, Some(text), cx))
            .child(self.main(tr!("back-to-signin"), cx))
    }

    fn below(&self, cx: &Context<Self>) -> AnyElement {
        let shell = self.shell.read(cx);
        let leave = shell.can_leave_signin();
        let signed_out = shell
            .active()
            .filter(|account| account.state == fastwarden_core::LockState::SignedOut);
        let forget = signed_out.map(|account| (account.id, account.email.clone()));
        let current = signed_out.map(|account| account.id);
        let others: Vec<AnyElement> = shell
            .accounts
            .iter()
            .filter(|account| Some(account.id) != current)
            .map(|account| account_row(account, cx))
            .collect();
        let first = matches!(self.model.read(cx).step, Step::Email);
        div()
            .flex()
            .flex_col()
            .gap(u(8.))
            .when(first && !others.is_empty(), |list| {
                list.child(
                    div()
                        .section_title(cx)
                        .px(u(4.))
                        .child(tr!("signed-in-accounts")),
                )
                .children(others)
            })
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .justify_center()
                    .gap_x(u(20.))
                    .when(first, |line| {
                        line.child(
                            link("register", tr!("create-account"), cx).on_click(
                                cx.listener(|this, _, _, cx| this.go(Step::Register, cx)),
                            ),
                        )
                    })
                    .children(forget.filter(|_| first).map(|(id, email)| {
                        link("forget", tr!("forget-account"), cx).on_click(move |_, window, cx| {
                            account_menu::forget(id, &email, window, cx);
                        })
                    }))
                    .when(leave, |line| {
                        line.child(
                            link("leave", tr!("back-to-vault"), cx).on_click(cx.listener(
                                |this, _, _, cx| {
                                    this.shell.update(cx, |shell, cx| shell.leave_signin(cx));
                                },
                            )),
                        )
                    }),
            )
            .into_any_element()
    }
}

fn method_name(method: &TwoFactorMethod) -> (Icon, SharedString) {
    match method {
        TwoFactorMethod::Authenticator => (Icon::Clock, tr!("method-authenticator")),
        TwoFactorMethod::Email { .. } => (Icon::Envelope, tr!("method-email")),
        TwoFactorMethod::YubiKey => (Icon::Usb, tr!("method-yubikey")),
        TwoFactorMethod::Duo {
            organization: false,
        } => (Icon::ShieldCheck, tr!("method-duo")),
        TwoFactorMethod::Duo { organization: true } => {
            (Icon::ShieldCheck, tr!("method-duo-organization"))
        }
        TwoFactorMethod::WebAuthn => (Icon::Fingerprint, tr!("method-webauthn")),
        TwoFactorMethod::RecoveryCode => (Icon::Key, tr!("method-recovery")),
    }
}

fn method_text(method: &TwoFactorMethod) -> SharedString {
    match method {
        TwoFactorMethod::Authenticator => tr!("text-authenticator"),
        TwoFactorMethod::Email {
            address: Some(address),
        } => tr!("text-email-to", address = address.as_str()),
        TwoFactorMethod::Email { address: None } => tr!("text-email"),
        TwoFactorMethod::YubiKey => tr!("text-yubikey"),
        TwoFactorMethod::Duo { .. } => tr!("text-duo"),
        TwoFactorMethod::WebAuthn => tr!("text-webauthn"),
        TwoFactorMethod::RecoveryCode => tr!("text-recovery"),
    }
}

impl Render for SignInView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let step = self.model.read(cx).step.clone();
        let content = match &step {
            Step::Email => self.email_step(cx),
            Step::Password => self.password_step(cx),
            Step::SecondFactor { methods, chosen } => self.two_step(methods, *chosen, cx),
            Step::NewDevice => self.new_device(cx),
            Step::Decryption(options) => self.decryption(options, cx),
            Step::DecryptWithPassword => self.decrypt_with_password(cx),
            Step::Waiting(request) => self.waiting(&request.fingerprint, request.admin, cx),
            Step::Browser { url } => self.browser(url, cx),
            Step::Sso => self.sso(cx),
            Step::SetPassword {
                organization,
                policy,
            } => stack()
                .child(page::heading(
                    tr!("set-password-title"),
                    Some(tr!(
                        "set-password-text",
                        organization = organization.as_str()
                    )),
                    cx,
                ))
                .child(self.new_password_fields(policy.as_ref(), cx))
                .child(self.main(tr!("set-password-action"), cx))
                .child(self.give_up(cx)),
            Step::ChangePassword { reason, policy } => stack()
                .child(page::heading(
                    tr!("change-password-title"),
                    Some(match reason {
                        PasswordChangeReason::AdminReset => tr!("change-password-reset"),
                        PasswordChangeReason::WeakerThanPolicy => tr!("change-password-policy"),
                    }),
                    cx,
                ))
                .child(input::labeled(tr!("current-password"), &self.password).secret())
                .child(self.new_password_fields(policy.as_ref(), cx))
                .child(self.main(tr!("change-password-action"), cx))
                .child(self.give_up(cx)),
            Step::KeyConnector { url } => stack()
                .child(page::heading(
                    tr!("connector-title"),
                    Some(tr!("connector-text")),
                    cx,
                ))
                .child(
                    div()
                        .rounded(u(8.))
                        .bg(p(cx).surface)
                        .p(u(14.))
                        .font_family(MONO)
                        .child(url.clone()),
                )
                .children(self.messages(cx))
                .child(self.main(tr!("connector-action"), cx))
                .child(self.give_up(cx)),
            Step::Hint => self.hint_step(cx),
            Step::HintSent => self.after_mail(tr!("hint-sent-title"), tr!("hint-sent-text"), cx),
            Step::Register => stack()
                .child(page::heading(tr!("register-title"), None, cx))
                .child(picker(&self.model, cx))
                .child(
                    input::labeled(tr!("email"), &self.email)
                        .error(self.model.read(cx).error.clone()),
                )
                .child(input::labeled(tr!("your-name"), &self.name).help(tr!("optional")))
                .child(self.main(tr!("continue"), cx))
                .child(self.back_to(tr!("back-to-signin"), Step::Email, cx)),
            Step::RegisterMailed => self.after_mail(
                tr!("register-mailed-title"),
                tr!(
                    "register-mailed-text",
                    email = self.model.read(cx).email.as_str()
                ),
                cx,
            ),
            Step::RegisterPassword { .. } => stack()
                .child(page::heading(
                    tr!("register-password-title"),
                    Some(tr!("register-password-text")),
                    cx,
                ))
                .child(self.new_password_fields(None, cx))
                .child(self.main(tr!("create-account"), cx))
                .child(self.back_to(tr!("back-to-signin"), Step::Email, cx)),
            Step::Registered => stack()
                .child(page::heading(
                    tr!("registered-title"),
                    Some(tr!("registered-text")),
                    cx,
                ))
                .child(self.main(tr!("signin-action"), cx)),
        };
        page::page(content, Some(self.below(cx)), cx)
    }
}

//! The text fields of the sign-in screens, and what submitting each step
//! does. `steps` draws them.

use fastwarden_core::{
    PasswordLogin, PasswordPolicy, Server, TwoFactorAnswer, TwoFactorMethod, model::Secret,
};
use fastwarden_transfer::strength::{self, Strength};
use gpui_kit::{
    component::input::{InputEvent, InputState},
    *,
};

use super::{SignIn, Step, looks_like_email};
use crate::{kit::input, shell::Shell, tr};

pub struct SignInView {
    pub(super) shell: Entity<Shell>,
    pub(super) model: Entity<SignIn>,
    pub(super) email: Entity<InputState>,
    pub(super) name: Entity<InputState>,
    pub(super) organization: Entity<InputState>,
    pub(super) code: Entity<InputState>,
    /// The current master password, where one is asked for.
    pub(super) password: Entity<InputState>,
    pub(super) new_password: Entity<InputState>,
    pub(super) repeated: Entity<InputState>,
    pub(super) hint: Entity<InputState>,
    /// Trust this device: skip two-step login, or decrypt without asking.
    pub(super) remember: bool,
    pub(super) strength: Option<Strength>,
    pub(super) main_button: FocusHandle,
    /// The step the fields belong to.
    drawn: std::mem::Discriminant<Step>,
    server: Server,
    _subscriptions: Vec<Subscription>,
}

impl SignInView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let shell = Shell::global(cx);
        let model = shell.read(cx).signin.clone();
        let mut view = Self {
            drawn: std::mem::discriminant(&model.read(cx).step),
            server: model.read(cx).server.clone(),
            email: input::text("", window, cx),
            name: input::text("", window, cx),
            organization: input::text("", window, cx),
            code: input::text("", window, cx),
            password: input::secret(window, cx),
            new_password: input::secret(window, cx),
            repeated: input::secret(window, cx),
            hint: input::text("", window, cx),
            remember: false,
            strength: None,
            main_button: cx.focus_handle(),
            _subscriptions: vec![
                cx.observe_in(&model, window, |this, model, window, cx| {
                    let step = std::mem::discriminant(&model.read(cx).step);
                    if step != this.drawn {
                        this.drawn = step;
                        this.enter_step(window, cx);
                    } else if this.email.read(cx).value() != model.read(cx).email.as_str() {
                        let email = model.read(cx).email.clone();
                        this.email
                            .update(cx, |state, cx| state.set_value(email, window, cx));
                    }
                    // The dialog that chose it would leave the focus on the menu button.
                    let server = &model.read(cx).server;
                    if *server != this.server {
                        this.server = server.clone();
                        this.focus_first(window, cx);
                    }
                    cx.notify();
                }),
                cx.observe(&shell, |_, _, cx| cx.notify()),
            ],
            shell,
            model,
        };
        for state in view.all() {
            let subscription =
                cx.subscribe_in(
                    &state,
                    window,
                    |this, state, event, window, cx| match event {
                        InputEvent::PressEnter { .. } => this.press_enter(state, window, cx),
                        InputEvent::Change => this.changed(state, cx),
                        _ => {}
                    },
                );
            view._subscriptions.push(subscription);
        }
        view.enter_step(window, cx);
        view
    }

    fn all(&self) -> [Entity<InputState>; 8] {
        [
            &self.email,
            &self.name,
            &self.organization,
            &self.code,
            &self.password,
            &self.new_password,
            &self.repeated,
            &self.hint,
        ]
        .map(Clone::clone)
    }

    /// Clears what was typed for the last step and focuses the first field.
    fn enter_step(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        for state in [
            &self.code,
            &self.password,
            &self.new_password,
            &self.repeated,
            &self.hint,
        ] {
            state.update(cx, |state, cx| state.set_value("", window, cx));
        }
        for state in [&self.password, &self.new_password, &self.repeated] {
            state.update(cx, |state, cx| state.set_masked(true, window, cx));
        }
        self.strength = None;
        self.remember = false;
        let email = self.model.read(cx).email.clone();
        self.email
            .update(cx, |state, cx| state.set_value(email, window, cx));
        self.focus_first(window, cx);
    }

    /// Without a field, the main button, so Enter goes on.
    fn focus_first(&self, window: &mut Window, cx: &mut Context<Self>) {
        match self.fields(cx).first() {
            Some(first) => first.update(cx, |state, cx| state.focus(window, cx)),
            None => self.main_button.focus(window, cx),
        }
    }

    /// The fields of the step, in order.
    fn fields(&self, cx: &App) -> Vec<Entity<InputState>> {
        let fields: &[&Entity<InputState>] = match &self.model.read(cx).step {
            Step::Email | Step::Hint => &[&self.email],
            Step::Password | Step::DecryptWithPassword => &[&self.password],
            Step::SecondFactor { .. } | Step::NewDevice => &[&self.code],
            Step::Sso => &[&self.organization],
            Step::SetPassword { .. } | Step::RegisterPassword { .. } => {
                &[&self.new_password, &self.repeated, &self.hint]
            }
            Step::ChangePassword { .. } => &[
                &self.password,
                &self.new_password,
                &self.repeated,
                &self.hint,
            ],
            Step::Register => &[&self.email, &self.name],
            _ => &[],
        };
        fields.iter().map(|state| (*state).clone()).collect()
    }

    /// Enter goes to the next empty field, and submits from the last.
    fn press_enter(
        &mut self,
        state: &Entity<InputState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let fields = self.fields(cx);
        let next = fields
            .iter()
            .skip_while(|field| *field != state)
            .skip(1)
            .find(|field| {
                field.read(cx).value().is_empty() && **field != self.hint && **field != self.name
            });
        match next {
            Some(next) => next.update(cx, |next, cx| next.focus(window, cx)),
            None => self.submit(window, cx),
        }
    }

    fn changed(&mut self, state: &Entity<InputState>, cx: &mut Context<Self>) {
        let value = state.read(cx).value();
        let is_email = *state == self.email;
        self.model.update(cx, |model, cx| {
            if is_email {
                model.email = value.trim().to_owned();
            }
            if model.error.is_some() && !value.is_empty() {
                model.error = None;
                cx.notify();
            }
        });
        if *state == self.new_password {
            let email = self.model.read(cx).email.clone();
            self.strength = (!value.is_empty())
                .then(|| strength::strength(&value, &strength::words_about(&email)));
        }
        cx.notify();
    }

    fn secret(&self, state: &Entity<InputState>, cx: &App) -> Secret {
        state.read(cx).value().as_ref().into()
    }

    fn hint(&self, cx: &App) -> Option<String> {
        let hint = self.hint.read(cx).value().trim().to_owned();
        (!hint.is_empty()).then_some(hint)
    }

    fn fail(&self, text: SharedString, cx: &mut Context<Self>) {
        self.model.update(cx, |model, cx| model.fail(text, cx));
    }

    /// The new password, if both fields agree and the policy allows it.
    fn chosen_password(
        &self,
        policy: Option<&PasswordPolicy>,
        cx: &mut Context<Self>,
    ) -> Option<Secret> {
        let password = self.secret(&self.new_password, cx);
        let problem = if password.chars().count() < 12 {
            Some(tr!("password-short", count = 12))
        } else if let Some(problem) =
            policy.and_then(|policy| broken_rule(policy, &password, self.strength))
        {
            Some(problem)
        } else if password.expose() != self.repeated.read(cx).value().as_ref() {
            Some(tr!("passwords-differ"))
        } else if self.hint(cx).is_some_and(|hint| hint == password.expose()) {
            Some(tr!("hint-is-password"))
        } else {
            None
        };
        match problem {
            Some(problem) => {
                self.fail(problem, cx);
                None
            }
            None => Some(password),
        }
    }

    pub(super) fn go(&self, step: Step, cx: &mut Context<Self>) {
        self.model.update(cx, |model, cx| model.go(step, cx));
    }

    pub(super) fn need_email(&self, cx: &mut Context<Self>) -> bool {
        let ok = looks_like_email(&self.model.read(cx).email);
        if !ok {
            self.fail(tr!("email-invalid"), cx);
        }
        ok
    }

    pub(super) fn submit(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        let step = self.model.read(cx).step.clone();
        let (server, email, remember_email) = {
            let model = self.model.read(cx);
            (
                model.server.clone(),
                model.email.clone(),
                model.remember_email,
            )
        };
        match step {
            Step::Email => {
                if self.need_email(cx) {
                    self.shell.read(cx).update_settings(|settings| {
                        settings.last_server = server;
                        settings.remembered_email = remember_email.then_some(email);
                    });
                    self.go(Step::Password, cx);
                }
            }
            Step::Password => {
                let password = self.secret(&self.password, cx);
                if password.is_empty() {
                    return self.fail(tr!("password-missing"), cx);
                }
                self.model.update(cx, |model, cx| {
                    let login = PasswordLogin {
                        server,
                        email,
                        password,
                        remember_email,
                    };
                    model.call(
                        cx,
                        |backend| async move { backend.login(login).await },
                        SignIn::follow,
                    );
                });
            }
            Step::DecryptWithPassword => {
                let (password, trust) = (self.secret(&self.password, cx), self.remember);
                if password.is_empty() {
                    return self.fail(tr!("password-missing"), cx);
                }
                self.model.update(cx, |model, cx| {
                    model.call(
                        cx,
                        |backend| async move { backend.decrypt_with_password(password, trust).await },
                        SignIn::follow,
                    );
                });
            }
            Step::SecondFactor { methods, chosen } => {
                let Some(method) = methods.get(chosen).cloned() else {
                    return;
                };
                if in_browser(&method) {
                    return self.open_browser(method, cx);
                }
                let code = self.typed_code(cx);
                if code.is_empty() {
                    return self.fail(tr!("code-missing"), cx);
                }
                let answer = TwoFactorAnswer {
                    method,
                    code,
                    remember: self.remember,
                };
                self.model.update(cx, |model, cx| {
                    model.call(
                        cx,
                        |backend| async move { backend.answer_two_factor(answer).await },
                        SignIn::follow,
                    );
                });
            }
            Step::NewDevice => {
                let code = self.typed_code(cx);
                if code.is_empty() {
                    return self.fail(tr!("code-missing"), cx);
                }
                self.model.update(cx, |model, cx| {
                    model.call(
                        cx,
                        |backend| async move { backend.verify_new_device(code).await },
                        SignIn::follow,
                    );
                });
            }
            Step::Sso => {
                let organization = self.organization.read(cx).value().trim().to_owned();
                if organization.is_empty() {
                    return self.fail(tr!("sso-missing"), cx);
                }
                self.model.update(cx, |model, cx| {
                    model.call(
                        cx,
                        |backend| async move { backend.sso_url(server, email, organization).await },
                        open_and_wait,
                    );
                });
            }
            Step::Hint => {
                if self.need_email(cx) {
                    self.model.update(cx, |model, cx| {
                        model.call(
                            cx,
                            |backend| async move { backend.send_password_hint(server, email).await },
                            |model, (), cx| model.go(Step::HintSent, cx),
                        );
                    });
                }
            }
            Step::SetPassword { policy, .. } => {
                let Some(password) = self.chosen_password(policy.as_ref(), cx) else {
                    return;
                };
                let hint = self.hint(cx);
                self.model.update(cx, |model, cx| {
                    model.call(
                        cx,
                        |backend| async move { backend.set_password(password, hint).await },
                        SignIn::follow,
                    );
                });
            }
            Step::ChangePassword { policy, .. } => {
                let current = self.secret(&self.password, cx);
                if current.is_empty() {
                    return self.fail(tr!("password-missing"), cx);
                }
                let Some(password) = self.chosen_password(policy.as_ref(), cx) else {
                    return;
                };
                let hint = self.hint(cx);
                self.model.update(cx, |model, cx| {
                    model.call(
                        cx,
                        |backend| async move { backend.replace_password(current, password, hint).await },
                        SignIn::follow,
                    );
                });
            }
            Step::KeyConnector { .. } => self.model.update(cx, |model, cx| {
                model.call(
                    cx,
                    |backend| async move { backend.confirm_key_connector(true).await },
                    SignIn::follow,
                );
            }),
            Step::Register => {
                if !self.need_email(cx) {
                    return;
                }
                let name = self.name.read(cx).value().trim().to_owned();
                self.model.update(cx, |model, cx| {
                    model.call(
                        cx,
                        |backend| async move {
                            backend.start_registration(server, email, name, false).await
                        },
                        |model, token, cx| {
                            model.go(
                                token.map_or(Step::RegisterMailed, |token| {
                                    Step::RegisterPassword { token }
                                }),
                                cx,
                            );
                        },
                    );
                });
            }
            Step::RegisterPassword { token } => {
                let Some(password) = self.chosen_password(None, cx) else {
                    return;
                };
                let hint = self.hint(cx);
                self.model.update(cx, |model, cx| {
                    model.call(
                        cx,
                        |backend| async move {
                            backend
                                .finish_registration(server, email, token, password, hint)
                                .await
                        },
                        |model, (), cx| model.go(Step::Registered, cx),
                    );
                });
            }
            Step::Registered => self.go(Step::Password, cx),
            Step::HintSent | Step::RegisterMailed => self.go(Step::Email, cx),
            Step::Decryption(_) | Step::Waiting(_) | Step::Browser { .. } => {}
        }
    }

    /// Codes are often pasted with spaces in them.
    fn typed_code(&self, cx: &App) -> Secret {
        self.code
            .read(cx)
            .value()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .into()
    }

    fn open_browser(&self, method: TwoFactorMethod, cx: &mut Context<Self>) {
        let remember = self.remember;
        self.model.update(cx, |model, cx| {
            model.call(
                cx,
                move |backend| async move {
                    backend.two_factor_browser_url(method, remember).await
                },
                // Stays on the step, so another method can still be chosen.
                |model, url, cx| {
                    cx.open_url(&url);
                    model.second_factor_open = true;
                    model.notice = Some(tr!("browser-opened"));
                    cx.notify();
                },
            );
        });
    }

    pub(super) fn send_code_again(&self, cx: &mut Context<Self>) {
        self.model.update(cx, |model, cx| {
            let new_device = matches!(model.step, Step::NewDevice);
            model.call(
                cx,
                move |backend| async move {
                    if new_device {
                        backend.resend_new_device_code().await
                    } else {
                        backend.send_two_factor_email().await
                    }
                },
                |model, (), cx| {
                    model.notice = Some(tr!("code-sent"));
                    cx.notify();
                },
            );
        });
    }

    pub(super) fn login_with_device(&self, cx: &mut Context<Self>) {
        self.model.update(cx, |model, cx| {
            let (server, email) = (model.server.clone(), model.email.clone());
            model.call(
                cx,
                |backend| async move { backend.login_with_device(server, email).await },
                |model, request, cx| model.go(Step::Waiting(request), cx),
            );
        });
    }

    pub(super) fn request_decryption(&self, admin: bool, cx: &mut Context<Self>) {
        self.model.update(cx, |model, cx| {
            model.call(
                cx,
                move |backend| async move { backend.request_decryption(admin).await },
                |model, request, cx| model.go(Step::Waiting(request), cx),
            );
        });
    }
}

fn open_and_wait(model: &mut SignIn, url: String, cx: &mut Context<SignIn>) {
    cx.open_url(&url);
    model.go(Step::Browser { url }, cx);
}

pub(super) fn in_browser(method: &TwoFactorMethod) -> bool {
    matches!(
        method,
        TwoFactorMethod::WebAuthn | TwoFactorMethod::Duo { .. }
    )
}

/// The first rule of the organization that the password breaks.
fn broken_rule(
    policy: &PasswordPolicy,
    password: &str,
    strength: Option<Strength>,
) -> Option<SharedString> {
    let has = |test: fn(char) -> bool| password.chars().any(test);
    if password.chars().count() < policy.min_length as usize {
        return Some(tr!("password-short", count = i64::from(policy.min_length)));
    }
    if policy.require_upper && !has(char::is_uppercase) {
        return Some(tr!("password-needs-upper"));
    }
    if policy.require_lower && !has(char::is_lowercase) {
        return Some(tr!("password-needs-lower"));
    }
    if policy.require_numbers && !has(|c| c.is_ascii_digit()) {
        return Some(tr!("password-needs-number"));
    }
    if policy.require_special && !has(|c| "!@#$%^&*".contains(c)) {
        return Some(tr!("password-needs-special"));
    }
    if strength.map_or(0, Strength::score) < policy.min_complexity {
        return Some(tr!("password-weak-for-policy"));
    }
    None
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use super::*;

    #[test]
    fn policies() {
        let policy = PasswordPolicy {
            min_length: 14,
            min_complexity: 3,
            require_upper: true,
            require_numbers: true,
            ..Default::default()
        };
        let rate = |password: &str| {
            broken_rule(&policy, password, Some(strength::strength(password, &[])))
        };
        assert!(rate("short").is_some());
        assert!(rate("all lower case words 7").is_some());
        assert!(rate("AAAAAAAAAAAAAAA1").is_some(), "guessable");
        assert_eq!(rate("Correct horse battery 7 staples"), None);
    }
}

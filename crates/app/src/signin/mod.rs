//! Signing in and creating an account.
//!
//! `SignIn` is the state, outside the window: which step, for whom, what the
//! server said. `view` draws it and holds the text fields; typed passwords
//! live only there and go with the window.

pub mod page;
mod server;
mod steps;
mod view;

use std::future::Future;

use fastwarden_core::{
    AccountSummary, AppSettings, DecryptionOptions, DeviceLogin, Error, LoginStep,
    PasswordChangeReason, PasswordPolicy, Result, Server, TwoFactorMethod, model::Secret,
};
use gpui_kit::*;

pub use view::SignInView;

use crate::{backend::Backend, errors, shell::Shell};

#[derive(Clone, Debug)]
pub enum Step {
    Email,
    Password,
    SecondFactor {
        methods: Vec<TwoFactorMethod>,
        chosen: usize,
    },
    NewDevice,
    Decryption(DecryptionOptions),
    /// The master password, to decrypt after another way of signing in.
    DecryptWithPassword,
    /// Another device or an admin has to approve.
    Waiting(DeviceLogin),
    /// The browser is open.
    Browser {
        url: String,
    },
    Sso,
    SetPassword {
        organization: String,
        policy: Option<PasswordPolicy>,
    },
    ChangePassword {
        reason: PasswordChangeReason,
        policy: Option<PasswordPolicy>,
    },
    KeyConnector {
        url: String,
    },
    Hint,
    HintSent,
    Register,
    /// The server mailed a link instead of going on here.
    RegisterMailed,
    RegisterPassword {
        token: Secret,
    },
    Registered,
}

/// An account in the list that has to sign in again, at its own server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Known {
    pub email: String,
    pub server: Server,
}

impl From<&AccountSummary> for Known {
    fn from(account: &AccountSummary) -> Self {
        Self {
            email: account.email.clone(),
            server: account.server.clone(),
        }
    }
}

pub struct SignIn {
    pub step: Step,
    pub server: Server,
    pub email: String,
    pub remember_email: bool,
    pub busy: bool,
    pub error: Option<SharedString>,
    /// "The code was sent again".
    pub notice: Option<SharedString>,
    /// The page of the chosen second factor is open in the browser.
    pub(super) second_factor_open: bool,
    /// Grows when an attempt is given up, so its answer is ignored.
    attempt: usize,
}

impl SignIn {
    pub fn new(settings: &AppSettings) -> Self {
        Self {
            step: Step::Email,
            server: settings.last_server.clone(),
            email: settings.remembered_email.clone().unwrap_or_default(),
            remember_email: settings.remembered_email.is_some(),
            busy: false,
            error: None,
            notice: None,
            second_factor_open: false,
            attempt: 0,
        }
    }

    pub fn restart(
        &mut self,
        settings: &AppSettings,
        known: Option<Known>,
        cx: &mut Context<Self>,
    ) {
        let attempt = self.attempt + 1;
        *self = Self {
            attempt,
            ..Self::new(settings)
        };
        if let Some(known) = known {
            self.email = known.email;
            self.server = known.server;
        }
        cx.notify();
    }

    pub fn go(&mut self, step: Step, cx: &mut Context<Self>) {
        self.step = step;
        self.error = None;
        self.notice = None;
        self.busy = false;
        self.second_factor_open = false;
        self.attempt += 1;
        cx.notify();
    }

    /// Whether this step waits for such a link from the browser. Any web page and
    /// any program can open one.
    pub fn expects(&self, link: &Link) -> bool {
        match (&self.step, link.kind) {
            (Step::Browser { .. }, LinkKind::Sso) => true,
            (Step::SecondFactor { methods, chosen }, kind) if self.second_factor_open => {
                matches!(
                    (methods.get(*chosen), kind),
                    (Some(TwoFactorMethod::Duo { .. }), LinkKind::Duo)
                        | (Some(TwoFactorMethod::WebAuthn), LinkKind::WebAuthn)
                )
            }
            _ => false,
        }
    }

    pub fn fail(&mut self, text: SharedString, cx: &mut Context<Self>) {
        self.error = Some(text);
        self.notice = None;
        cx.notify();
    }

    /// Makes a call to the engine, and goes on with `then` when it works. A
    /// failure stays on the step, with what the user typed.
    pub fn call<T: 'static, F: Future<Output = Result<T>> + 'static>(
        &mut self,
        cx: &mut Context<Self>,
        call: impl FnOnce(Backend) -> F,
        then: impl FnOnce(&mut Self, T, &mut Context<Self>) + 'static,
    ) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.error = None;
        self.notice = None;
        cx.notify();
        let attempt = self.attempt;
        let call = call(Shell::global(cx).read(cx).backend.clone());
        cx.spawn(async move |this, cx| {
            let result = call.await;
            let _ = this.update(cx, |this, cx| {
                if this.attempt != attempt {
                    return;
                }
                this.busy = false;
                match result {
                    Ok(value) => then(this, value, cx),
                    Err(Error::Cancelled) => {}
                    Err(error) => this.error = Some(errors::text(&error)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Goes where the server's answer leads.
    pub fn follow(&mut self, step: LoginStep, cx: &mut Context<Self>) {
        let next = match step {
            // The shell sees the new account and changes the route.
            LoginStep::Done(_) => Step::Email,
            LoginStep::TwoFactor(challenge) => Step::SecondFactor {
                methods: challenge.methods,
                chosen: 0,
            },
            LoginStep::NewDevice => Step::NewDevice,
            LoginStep::Decryption(options) => Step::Decryption(options),
            LoginStep::ChangePassword { reason, policy } => Step::ChangePassword { reason, policy },
            LoginStep::SetPassword {
                organization,
                policy,
            } => Step::SetPassword {
                organization,
                policy,
            },
            LoginStep::ConfirmKeyConnector { url } => Step::KeyConnector { url },
        };
        self.go(next, cx);
    }

    /// An answer that arrived by itself, from another device or the browser.
    pub fn receive(&mut self, result: Result<LoginStep>, cx: &mut Context<Self>) {
        match result {
            Ok(step) => self.follow(step, cx),
            Err(Error::Cancelled) => self.go(Step::Email, cx),
            Err(error) => {
                self.busy = false;
                self.fail(errors::text(&error), cx);
            }
        }
    }

    /// Gives up the attempt, here and in the engine.
    pub fn cancel(&mut self, cx: &mut Context<Self>) {
        let backend = Shell::global(cx).read(cx).backend.clone();
        cx.background_spawn(async move { backend.cancel_login().await })
            .detach();
        self.go(Step::Email, cx);
    }
}

/// What a `bitwarden://` link is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkKind {
    Sso,
    Duo,
    WebAuthn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    pub kind: LinkKind,
    /// It reports a failure instead of bringing a code.
    pub failed: bool,
}

impl Link {
    /// Without the text of a failure: whoever made the link wrote it.
    pub fn read(address: &str) -> Option<Self> {
        let rest = address.strip_prefix("bitwarden://")?;
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        let kind = match path.trim_end_matches('/') {
            "sso-callback" => LinkKind::Sso,
            "duo-callback" => LinkKind::Duo,
            "webauthn-callback" => LinkKind::WebAuthn,
            _ => return None,
        };
        let failed = query
            .split('&')
            .any(|part| part.split('=').next() == Some("error"));
        Some(Self { kind, failed })
    }
}

/// Whether the text can be an address. The server knows better; this only
/// catches a slip before a trip there.
pub fn looks_like_email(text: &str) -> bool {
    text.split_once('@').is_some_and(|(name, host)| {
        !name.is_empty()
            && host.len() > 1
            && !host.contains('@')
            && !text.contains(char::is_whitespace)
    })
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use super::*;

    fn at(step: Step) -> SignIn {
        SignIn {
            step,
            ..SignIn::new(&AppSettings::default())
        }
    }

    #[test]
    fn links_are_read_without_their_text() {
        let read = |address| Link::read(address).map(|link| (link.kind, link.failed));
        assert_eq!(
            read("bitwarden://sso-callback?code=a&state=b"),
            Some((LinkKind::Sso, false))
        );
        assert_eq!(
            read("bitwarden://sso-callback/?error=Call+0800"),
            Some((LinkKind::Sso, true))
        );
        assert_eq!(
            read("bitwarden://duo-callback?code=error&state=b"),
            Some((LinkKind::Duo, false))
        );
        assert_eq!(read("bitwarden://sso-callback.evil?code=a"), None);
        assert_eq!(read("bitwarden://"), None);
        assert_eq!(read("https://sso-callback?code=a"), None);
    }

    #[test]
    fn only_the_step_that_waits_takes_a_link() {
        let link = |kind| Link {
            kind,
            failed: false,
        };
        let all = [LinkKind::Sso, LinkKind::Duo, LinkKind::WebAuthn].map(link);
        let taken = |signin: &SignIn| all.map(|link| signin.expects(&link));

        assert_eq!(taken(&at(Step::Email)), [false; 3]);
        assert_eq!(taken(&at(Step::Sso)), [false; 3]);
        let browser = Step::Browser { url: String::new() };
        assert_eq!(taken(&at(browser)), [true, false, false]);

        let methods = vec![
            TwoFactorMethod::Authenticator,
            TwoFactorMethod::Duo {
                organization: false,
            },
            TwoFactorMethod::WebAuthn,
        ];
        for (chosen, expected) in [[false; 3], [false, true, false], [false, false, true]]
            .into_iter()
            .enumerate()
        {
            let mut signin = at(Step::SecondFactor {
                methods: methods.clone(),
                chosen,
            });
            assert_eq!(taken(&signin), [false; 3], "nothing was opened yet");
            signin.second_factor_open = true;
            assert_eq!(taken(&signin), expected);
        }
    }

    #[test]
    fn emails() {
        for good in ["a@b.c", "alice@localhost", "ä@exämple.org"] {
            assert!(looks_like_email(good), "{good}");
        }
        for bad in ["", "alice", "@b.c", "a@", "a b@c.d", "a@b@c"] {
            assert!(!looks_like_email(bad), "{bad}");
        }
    }
}

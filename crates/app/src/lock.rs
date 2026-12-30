//! The lock screen: one account, and the ways to open it.

use fastwarden_core::{AccountId, AccountSummary, Error, LockState};
use gpui_kit::{
    component::input::{InputEvent, InputState},
    prelude::FluentBuilder as _,
    *,
};

use crate::{
    account_menu,
    backend::NoUnlock,
    errors,
    kit::{
        Icon, TextScale as _, Tile, Tone, button,
        button::link,
        input::{self, error_line},
        u,
    },
    shell::{Shell, act},
    signin::{Known, page},
    theme::p,
    tr,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Method {
    Pin,
    Password,
}

/// The system asks by itself once per start. After a lock the user is still
/// there, and a dialog in their face would be in the way.
struct AskedAtStart;
impl Global for AskedAtStart {}

/// A vault is open, so the start is over: a lock from here on asks nothing.
pub fn start_is_over(cx: &mut App) {
    cx.set_global(AskedAtStart);
}

pub struct LockView {
    shell: Entity<Shell>,
    account: AccountId,
    method: Method,
    secret: Entity<InputState>,
    error: Option<SharedString>,
    busy: bool,
    /// Waiting for the system's own dialog.
    asking_system: bool,
    _subscriptions: Vec<Subscription>,
}

impl LockView {
    pub fn new(account: AccountId, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let shell = Shell::global(cx);
        let secret = input::secret(window, cx);
        secret.update(cx, |secret, cx| secret.focus(window, cx));
        let subscriptions = vec![
            cx.subscribe_in(&secret, window, |this, _, event, window, cx| match event {
                InputEvent::PressEnter { .. } => this.unlock(window, cx),
                InputEvent::Change
                    if this.error.is_some() && !this.secret.read(cx).value().is_empty() =>
                {
                    this.error = None;
                    cx.notify();
                }
                _ => {}
            }),
            cx.observe_in(&shell, window, |this, _, window, cx| {
                // Five wrong PINs turn the PIN off.
                if this.method == Method::Pin
                    && this.summary(cx).is_some_and(|account| !account.methods.pin)
                {
                    this.choose(Method::Password, window, cx);
                }
                this.ask_at_start(window, cx);
                cx.notify();
            }),
        ];
        let mut view = Self {
            shell,
            account,
            method: Method::Password,
            secret,
            error: None,
            busy: false,
            asking_system: false,
            _subscriptions: subscriptions,
        };
        if view.summary(cx).is_some_and(|account| account.methods.pin) {
            view.method = Method::Pin;
        }
        view.ask_at_start(window, cx);
        view
    }

    fn summary<'a>(&self, cx: &'a App) -> Option<&'a AccountSummary> {
        self.shell
            .read(cx)
            .accounts
            .iter()
            .find(|account| account.id == self.account)
    }

    fn choose(&mut self, method: Method, window: &mut Window, cx: &mut Context<Self>) {
        self.method = method;
        self.secret.update(cx, |secret, cx| {
            secret.set_value("", window, cx);
            secret.set_masked(true, window, cx);
            secret.focus(window, cx);
        });
        cx.notify();
    }

    fn unlock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let secret = self.secret.read(cx).value();
        if self.busy {
            return;
        }
        if secret.is_empty() {
            self.error = Some(match self.method {
                Method::Pin => tr!("pin-missing"),
                Method::Password => tr!("password-missing"),
            });
            return cx.notify();
        }
        self.busy = true;
        self.error = None;
        cx.notify();
        let (backend, account, method) = (
            self.shell.read(cx).backend.clone(),
            self.account,
            self.method,
        );
        cx.spawn_in(window, async move |this, cx| {
            let secret = secret.as_ref().into();
            let result = match method {
                Method::Pin => backend.unlock_with_pin(account, secret).await,
                Method::Password => backend.unlock_with_password(account, secret).await,
            };
            // On success the route changes and this view is gone.
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                if let Err(error) = result {
                    this.fail(&error, window, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn fail(&mut self, error: &Error, window: &mut Window, cx: &mut Context<Self>) {
        self.error = Some(errors::text(error));
        self.secret.update(cx, |secret, cx| {
            secret.focus(window, cx);
            secret.select_all(window, cx);
        });
    }

    /// Whether the system can ask is only known a moment after the start, so
    /// this is called again until it did.
    fn ask_at_start(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let shell = self.shell.read(cx);
        let wanted = shell.system_unlock
            && shell
                .backend
                .account_settings_of(self.account)
                .system_unlock_prompt
            && self
                .summary(cx)
                .is_some_and(|account| account.methods.system);
        if wanted && !cx.has_global::<AskedAtStart>() {
            cx.set_global(AskedAtStart);
            self.unlock_with_system(window, cx);
        }
    }

    fn unlock_with_system(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.asking_system {
            return;
        }
        self.asking_system = true;
        self.error = None;
        cx.notify();
        let (backend, account) = (self.shell.read(cx).backend.clone(), self.account);
        cx.spawn_in(window, async move |this, cx| {
            let result = backend.unlock_with_system(account).await;
            let _ = this.update_in(cx, |this, _, cx| {
                this.asking_system = false;
                match result {
                    // The user closed the dialog. They know.
                    Ok(()) | Err(NoUnlock::Dismissed | NoUnlock::Engine(Error::Cancelled)) => {}
                    Err(NoUnlock::Denied) => this.error = Some(tr!("system-denied")),
                    Err(NoUnlock::Unavailable) => this.error = Some(tr!("system-unavailable")),
                    Err(NoUnlock::Engine(error)) => this.error = Some(errors::text(&error)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn other_accounts(&self, cx: &Context<Self>) -> Vec<AnyElement> {
        self.shell
            .read(cx)
            .accounts
            .iter()
            .filter(|account| account.id != self.account)
            .map(|account| account_row(account, cx))
            .collect()
    }
}

/// Another account to switch to, on the lock and sign-in screens.
pub fn account_row(account: &AccountSummary, cx: &App) -> AnyElement {
    let palette = p(cx);
    let (id, known, signed_out) = (
        account.id,
        Known::from(account),
        account.state == LockState::SignedOut,
    );
    let title = account_menu::title_of(account);
    crate::kit::button::row(
        SharedString::from(id.to_string()),
        account.email.clone(),
        cx,
    )
    .child(
        div()
            .flex()
            .items_center()
            .size_full()
            .gap(u(12.))
            .px(u(12.))
            .child(Tile::person(&title))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_left()
                    .child(div().body().one_line().child(account.email.clone()))
                    .child(
                        div()
                            .second_line(cx)
                            .one_line()
                            .child(account_menu::state_of(account)),
                    ),
            )
            .child(Icon::CaretRight.draw(16.).text_color(palette.secondary)),
    )
    .on_click(move |_, window, cx| {
        let shell = Shell::global(cx);
        if signed_out {
            shell.update(cx, |shell, cx| shell.add_account(Some(known.clone()), cx));
        } else {
            let backend = shell.read(cx).backend.clone();
            shell.update(cx, |shell, cx| shell.leave_signin(cx));
            act(
                async move { backend.switch_account(id).await },
                None,
                window,
                cx,
            );
        }
    })
    .into_any_element()
}

impl Render for LockView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = p(cx);
        let Some(account) = self.summary(cx).cloned() else {
            return div();
        };
        let title = account_menu::title_of(&account);
        let label = match self.method {
            Method::Pin => tr!("pin"),
            Method::Password => tr!("master-password"),
        };
        let system = account.methods.system && self.shell.read(cx).system_unlock;
        let waiting = crate::system::System::get(cx)
            .agent
            .read(cx)
            .waiting_program();
        let mut others = Vec::new();
        if system {
            let text = if self.asking_system {
                tr!("system-waiting")
            } else {
                tr!("unlock-system")
            };
            others.push(
                button("system", text, Tone::Plain, cx)
                    .w_full()
                    .h(u(40.))
                    .loading(self.asking_system)
                    .on_click(
                        cx.listener(|this, _, window, cx| this.unlock_with_system(window, cx)),
                    ),
            );
        }
        let other_method = match self.method {
            Method::Pin if account.methods.master_password => {
                Some((Method::Password, tr!("use-password")))
            }
            Method::Password if account.methods.pin => Some((Method::Pin, tr!("use-pin"))),
            _ => None,
        };
        if let Some((method, label)) = other_method {
            others.push(
                button("method", label, Tone::Plain, cx)
                    .w_full()
                    .h(u(40.))
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.error = None;
                        this.choose(method, window, cx);
                    })),
            );
        }
        let accounts = self.other_accounts(cx);
        let email = account.email.clone();
        let id = account.id;
        page::page(
            div()
                .flex()
                .flex_col()
                .gap(u(20.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(u(14.))
                        .child(Tile::person(&title).size(52.))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .text_size(u(20.))
                                        .line_height(u(26.))
                                        .font_weight(FontWeight::BOLD)
                                        .child(tr!("locked-title")),
                                )
                                .child(
                                    div()
                                        .second_line(cx)
                                        .one_line()
                                        .child(account.email.clone()),
                                )
                                .child(
                                    div()
                                        .second_line(cx)
                                        .one_line()
                                        .child(account.server_name.clone()),
                                ),
                        ),
                )
                .children(waiting.map(|program| {
                    div()
                        .flex()
                        .gap(u(10.))
                        .rounded(u(8.))
                        .bg(palette.surface)
                        .p(u(12.))
                        .body()
                        .child(Icon::Key.draw(18.).text_color(palette.secondary))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(tr!("waiting-program", program = program)),
                        )
                }))
                .child(
                    input::labeled(label, &self.secret)
                        .secret()
                        .disabled(self.busy),
                )
                .children(
                    self.error
                        .clone()
                        .map(|error| error_line(error, cx).mt(u(-12.))),
                )
                .child(
                    button("unlock", tr!("unlock"), Tone::Primary, cx)
                        .loading(self.busy)
                        .w_full()
                        .h(u(42.))
                        .on_click(cx.listener(|this, _, window, cx| this.unlock(window, cx))),
                )
                .when(!others.is_empty(), |column| {
                    column.child(div().flex().flex_col().gap(u(8.)).children(others))
                }),
            Some(
                div()
                    .flex()
                    .flex_col()
                    .gap(u(8.))
                    .when(!accounts.is_empty(), |list| {
                        list.child(
                            div()
                                .section_title(cx)
                                .px(u(4.))
                                .child(tr!("other-accounts")),
                        )
                        .children(accounts)
                    })
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .justify_center()
                            .gap_x(u(20.))
                            .pt(u(8.))
                            .child(link("add", tr!("add-account"), cx).on_click(|_, _, cx| {
                                Shell::global(cx)
                                    .update(cx, |shell, cx| shell.add_account(None, cx));
                            }))
                            .child(
                                link("sign-out", tr!("sign-out"), cx)
                                    .text_color(palette.danger_text)
                                    .on_click(move |_, window, cx| {
                                        account_menu::sign_out(id, &email, window, cx)
                                    }),
                            ),
                    )
                    .into_any_element(),
            ),
            cx,
        )
    }
}

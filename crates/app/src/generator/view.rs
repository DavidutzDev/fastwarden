//! The options and the result, on the page and in the dialog.

use std::{cell::Cell, rc::Rc, time::Duration};

use fastwarden_core::model::Secret;
use fastwarden_transfer::{
    generator::{
        Forwarder, ForwarderError, ForwarderOptions, ForwarderService, PassphraseOptions,
        PasswordOptions, Step, UsernameError, UsernameKind, UsernameTag, passphrase, password,
        username,
    },
    strength::{self, Strength},
    uri,
};
use gpui_kit::{
    component::{
        Disableable as _, WindowExt as _,
        input::{Input, InputEvent, InputState},
        menu::DropdownMenu as _,
        slider::{Slider, SliderEvent, SliderState},
    },
    prelude::FluentBuilder as _,
    *,
};

use super::{
    meter,
    store::{self, Entry, Kind, Limits, Options},
};
use crate::{
    backend::Backend,
    clipboard, format,
    kit::{
        Icon, TextScale as _, Tone, button,
        button::{bare, copy_icon},
        check, chip, dialog, field,
        follow::Follow,
        icon_button, input,
        input::{error_line, labeled},
        menu::{Rows as _, choice, sized},
        select::select,
        tabular, toast, u,
    },
    shell::{COPIED, Shell},
    theme::p,
    tr,
};

/// The field a dialog fills.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Password,
    Username,
}

type Then = Box<dyn Fn(Secret, &mut Window, &mut App)>;

enum Host {
    Page,
    Dialog(Purpose, Then),
}

/// A number with a slider and a field.
struct Amount {
    slider: Entity<SliderState>,
    number: Entity<InputState>,
}

/// Which copy button shows a check.
#[derive(Clone, Copy, PartialEq)]
enum Copied {
    Result,
    Entry(usize),
}

pub struct GeneratorView {
    backend: Backend,
    host: Host,
    options: Options,
    limits: Limits,
    website: Option<String>,
    value: Secret,
    error: Option<SharedString>,
    strength: Option<Strength>,
    length: Amount,
    words: Amount,
    separator: Entity<InputState>,
    email: Entity<InputState>,
    /// Of a catch-all address.
    domain: Entity<InputState>,
    alias_domain: Entity<InputState>,
    alias_server: Entity<InputState>,
    token: Entity<InputState>,
    has_token: bool,
    asking: bool,
    history: Vec<Entry>,
    copied: Option<Copied>,
    focus: FocusHandle,
    pub follow: Follow,
    /// Grows with every change, so that only the last one is stored.
    change: Rc<Cell<u64>>,
    _rate: Task<()>,
    _subscriptions: Vec<Subscription>,
}

impl Amount {
    fn new(
        value: u32,
        from: u32,
        to: u32,
        set: fn(&mut Options, u32),
        window: &mut Window,
        cx: &mut Context<GeneratorView>,
    ) -> (Self, Vec<Subscription>) {
        let slider = cx.new(|_| {
            SliderState::new()
                .min(from as f32)
                .max(to as f32)
                .step(1.)
                .default_value(value as f32)
        });
        let number = cx.new(|cx| InputState::new(window, cx).default_value(value.to_string()));
        let subscriptions = vec![
            cx.subscribe_in(&slider, window, move |this, _, event, window, cx| {
                if let SliderEvent::Change(value) = event {
                    let value = value.start().round() as u32;
                    this.change(|options| set(options, value), window, cx);
                }
            }),
            cx.subscribe_in(
                &number,
                window,
                move |this: &mut GeneratorView, number, event, window, cx| match event {
                    InputEvent::Change => {
                        let typed = number.read(cx).value().trim().parse::<u32>().ok();
                        // "1" on the way to "14" is not a wish.
                        if let Some(value) = typed.filter(|value| (from..=to).contains(value)) {
                            this.change(|options| set(options, value), window, cx);
                        }
                    }
                    InputEvent::Blur | InputEvent::PressEnter { .. } => {
                        this.show_amounts(true, window, cx)
                    }
                    InputEvent::Focus => {}
                },
            ),
        ];
        (Self { slider, number }, subscriptions)
    }

    fn show(&self, value: u32, force: bool, window: &mut Window, cx: &mut Context<GeneratorView>) {
        self.slider.update(cx, |slider, cx| {
            if slider.value().start().round() as u32 != value {
                slider.set_value(value as f32, window, cx);
            }
        });
        self.number.update(cx, |number, cx| {
            let typing = number.focus_handle(cx).is_focused(window) && !force;
            if !typing && number.value() != value.to_string().as_str() {
                number.set_value(value.to_string(), window, cx);
            }
        });
    }
}

impl GeneratorView {
    pub fn for_page(window: &mut Window, cx: &mut Context<Self>) -> Self {
        Self::new(Host::Page, None, window, cx)
    }

    pub fn for_field(
        purpose: Purpose,
        website: Option<String>,
        then: impl Fn(Secret, &mut Window, &mut App) + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        Self::new(Host::Dialog(purpose, Box::new(then)), website, window, cx)
    }

    fn new(
        host: Host,
        website: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let shell = Shell::global(cx).read(cx);
        let backend = shell.backend.clone();
        let account_email = shell
            .active()
            .map(|account| account.email.clone())
            .unwrap_or_default();
        let mut options = Options::load(&backend);
        match &host {
            Host::Dialog(Purpose::Username, _) => options.kind = Kind::Username,
            Host::Dialog(Purpose::Password, _) if options.prefer_passphrase => {
                options.kind = Kind::Passphrase
            }
            Host::Dialog(Purpose::Password, _) => options.kind = Kind::Password,
            Host::Page => {}
        }
        if options.username.email.is_empty() {
            options.username.email = account_email;
        }
        let limits = Limits::new(backend.policies().generator.as_ref());
        limits.apply(&mut options);

        let (length, mut subscriptions) = Amount::new(
            options.password.length,
            limits.password.min_length.max(PasswordOptions::MIN_LENGTH),
            PasswordOptions::MAX_LENGTH,
            |options, value| options.password.length = value,
            window,
            cx,
        );
        let (words, more) = Amount::new(
            options.passphrase.words,
            limits
                .passphrase
                .min_words
                .max(PassphraseOptions::MIN_WORDS),
            PassphraseOptions::MAX_WORDS,
            |options, value| options.passphrase.words = value,
            window,
            cx,
        );
        subscriptions.extend(more);
        let mut field = |value: &str, placeholder: &'static str, set: fn(&mut Options, String)| {
            let state = cx.new(|cx| {
                InputState::new(window, cx)
                    .placeholder(placeholder)
                    .default_value(value.to_owned())
            });
            subscriptions.push(cx.subscribe_in(
                &state,
                window,
                move |this: &mut Self, state, event, window, cx| {
                    if matches!(event, InputEvent::Change) {
                        let value = state.read(cx).value().to_string();
                        this.change(|options| set(options, value), window, cx);
                    }
                },
            ));
            state
        };
        let place = options.place();
        let separator = field(&options.passphrase.separator, "", |options, text| {
            options.passphrase.separator = text
        });
        let email = field(
            &options.username.email,
            "name@example.com",
            |options, text| options.username.email = text,
        );
        let domain = field(&options.username.domain, "example.com", |options, text| {
            options.username.domain = text
        });
        let alias_domain = field(&place.domain, "example.com", |options, text| {
            options.places.entry(options.service).or_default().domain = text
        });
        let alias_server = field(&place.server, "", |options, text| {
            options.places.entry(options.service).or_default().server = text
        });
        let mut view = Self {
            history: match host {
                Host::Page => store::history(&backend),
                Host::Dialog(..) => Vec::new(),
            },
            has_token: store::token(&backend, options.service).is_some(),
            token: input::secret(window, cx),
            backend,
            host,
            options,
            limits,
            website,
            value: Secret::default(),
            error: None,
            strength: None,
            length,
            words,
            separator,
            email,
            domain,
            alias_domain,
            alias_server,
            asking: false,
            copied: None,
            focus: cx.focus_handle(),
            follow: Follow::default(),
            change: Rc::default(),
            _rate: Task::ready(()),
            _subscriptions: subscriptions,
        };
        view.generate(cx);
        view
    }

    /// Changes an option, stores all of them, and makes a new value.
    fn change(
        &mut self,
        change: impl FnOnce(&mut Options),
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let before = self.options.clone();
        change(&mut self.options);
        self.limits.apply(&mut self.options);
        if self.options == before {
            return;
        }
        if self.options.kind != Kind::Username {
            self.options.prefer_passphrase = self.options.kind == Kind::Passphrase;
        }
        self.show_amounts(false, window, cx);
        self.generate(cx);
        let options = self.options.clone();
        self.later(Duration::from_millis(400), cx, move |backend| {
            options.store(backend)
        });
    }

    fn show_amounts(&mut self, force: bool, window: &mut Window, cx: &mut Context<Self>) {
        self.length
            .show(self.options.password.length, force, window, cx);
        self.words
            .show(self.options.passphrase.words, force, window, cx);
    }

    /// Runs `then` unless something else changes first. It goes on after the
    /// dialog closed, but not into another account.
    fn later(&self, wait: Duration, cx: &mut Context<Self>, then: impl FnOnce(&Backend) + 'static) {
        self.change.set(self.change.get() + 1);
        let (change, number) = (self.change.clone(), self.change.get());
        let backend = self.backend.clone();
        let account = Shell::global(cx).read(cx).active().map(|active| active.id);
        cx.spawn(async move |_, cx| {
            cx.background_executor().timer(wait).await;
            cx.update(|cx| {
                let shell = Shell::global(cx).read(cx);
                let same = shell.is_unlocked() && shell.active().map(|active| active.id) == account;
                if same && change.get() == number {
                    then(&backend);
                }
            });
        })
        .detach();
    }

    fn generate(&mut self, cx: &mut Context<Self>) {
        self.error = None;
        self.strength = None;
        self.copied = None;
        self.value = match self.options.kind {
            Kind::Password => password(&self.options.password),
            Kind::Passphrase => passphrase(&self.options.passphrase),
            // A service makes a new address for each request. That waits for
            // the button.
            Kind::Username if self.options.forwarded => Secret::default(),
            Kind::Username => match username(&self.options.username, self.website.as_deref()) {
                Ok(name) => name.into(),
                Err(error) => {
                    self.error = Some(match error {
                        UsernameError::InvalidEmail => tr!("generator-needs-email"),
                        UsernameError::InvalidDomain => tr!("generator-needs-domain"),
                    });
                    Secret::default()
                }
            },
        };
        if self.options.kind != Kind::Username {
            let value = self.value.clone();
            self._rate = cx.spawn(async move |this, cx| {
                let strength = cx
                    .background_spawn(async move { strength::strength(&value, &[]) })
                    .await;
                let _ = this.update(cx, |this, cx| {
                    this.strength = Some(strength);
                    cx.notify();
                });
            });
        }
        cx.notify();
    }

    fn remember(&mut self, cx: &mut Context<Self>) {
        let entries = store::remember(&self.backend, self.value.clone(), self.options.kind);
        if matches!(self.host, Host::Page) {
            self.history = entries;
        }
        cx.notify();
    }

    /// The value on screen goes into the history before it is replaced: it may
    /// have been copied by hand.
    fn again(&mut self, cx: &mut Context<Self>) {
        self.remember(cx);
        self.generate(cx);
    }

    fn copy(&mut self, what: Copied, window: &mut Window, cx: &mut Context<Self>) {
        let value = match what {
            Copied::Result => {
                self.remember(cx);
                self.value.clone()
            }
            Copied::Entry(at) => match self.history.get(at) {
                Some(entry) => entry.value.clone(),
                None => return,
            },
        };
        clipboard::copy(&value, window, cx);
        self.copied = Some(what);
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(COPIED).await;
            let _ = this.update(cx, |this, cx| {
                if this.copied == Some(what) {
                    this.copied = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn take(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.remember(cx);
        let value = self.value.clone();
        window.close_dialog(cx);
        let this = cx.entity();
        // After this update: the field may belong to a view that reads us.
        window.defer(cx, move |window, cx| {
            let host = this.update(cx, |this, _| std::mem::replace(&mut this.host, Host::Page));
            if let Host::Dialog(_, then) = host {
                then(value, window, cx);
            }
        });
    }

    fn choose_service(
        &mut self,
        service: ForwarderService,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.change(|options| options.service = service, window, cx);
        self.has_token = store::token(&self.backend, service).is_some();
        let place = self.options.place();
        for (state, text) in [
            (&self.alias_domain, place.domain),
            (&self.alias_server, place.server),
            (&self.token, String::new()),
        ] {
            state.update(cx, |state, cx| state.set_value(text, window, cx));
        }
    }

    fn ask_alias(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.asking {
            return;
        }
        let service = self.options.service;
        let typed = Secret::from(self.token.read(cx).value().trim());
        let is_new = !typed.is_empty();
        let token = if is_new {
            typed
        } else {
            store::token(&self.backend, service).unwrap_or_default()
        };
        let place = self.options.place();
        let host = self.website.as_deref().and_then(uri::host);
        let conversation = Forwarder::new(
            &ForwarderOptions {
                service,
                token: token.clone(),
                domain: place.domain,
                server: place.server,
            },
            host.as_deref(),
        );
        let mut conversation = match conversation {
            Ok(conversation) => conversation,
            Err(error) => {
                self.error = Some(refusal(&error));
                return cx.notify();
            }
        };
        self.asking = true;
        self.error = None;
        cx.notify();
        let backend = self.backend.clone();
        cx.spawn_in(window, async move |this, cx| {
            let mut request = conversation.request();
            let result = loop {
                let Some((status, body)) = backend.ask_forwarder(request).await else {
                    break Err(tr!("forwarder-unreachable", service = service.name()));
                };
                match conversation.response(status, &body) {
                    Ok(Step::Send(next)) => request = next,
                    Ok(Step::Done(address)) => break Ok(address),
                    Err(error) => break Err(refusal(&error)),
                }
            };
            let _ = this.update_in(cx, |this, window, cx| {
                this.asking = false;
                cx.notify();
                match result {
                    Ok(address) => {
                        // A token is worth keeping once the service took it.
                        if is_new {
                            store::set_token(&this.backend, service, Some(token));
                            this.token
                                .update(cx, |state, cx| state.set_value("", window, cx));
                        }
                        if this.options.service == service {
                            this.has_token = true;
                            this.value = address.into();
                            this.remember(cx);
                        }
                    }
                    Err(error) => this.error = Some(error),
                }
            });
        })
        .detach();
    }

    // Drawing.

    /// Nothing when there is no choice.
    fn kinds(&self, cx: &Context<Self>) -> Option<Div> {
        let all = [
            (Kind::Password, tr!("password")),
            (Kind::Passphrase, tr!("passphrase")),
            (Kind::Username, tr!("username")),
        ];
        let shown = all.into_iter().filter(|(kind, _)| match &self.host {
            Host::Dialog(Purpose::Username, _) => false,
            _ if *kind == Kind::Username => matches!(self.host, Host::Page),
            _ => self.limits.forced.is_none_or(|forced| forced == *kind),
        });
        let chips: Vec<_> = shown
            .map(|(kind, name)| {
                chip(
                    SharedString::from(format!("{kind:?}")),
                    name,
                    self.options.kind == kind,
                    false,
                    cx,
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.change(|options| options.kind = kind, window, cx)
                }))
            })
            .collect();
        (chips.len() > 1).then(|| div().flex().flex_wrap().gap(u(8.)).children(chips))
    }

    fn result(&self, cx: &Context<Self>) -> Div {
        let palette = p(cx);
        let forwarded = self.options.kind == Kind::Username && self.options.forwarded;
        let empty = self.value.is_empty();
        let value = if empty {
            div()
                .body()
                .text_color(palette.secondary)
                .child(if forwarded {
                    tr!("alias-not-yet")
                } else {
                    tr!("generator-nothing")
                })
        } else {
            field::colored_secret("value", &self.value, cx)
                .text_size(u(17.))
                .line_height(u(26.))
        };
        div()
            .rounded(u(8.))
            .bg(palette.surface)
            .p(u(14.))
            .pr(u(8.))
            .flex()
            .flex_col()
            .gap(u(8.))
            .child(
                div()
                    .flex()
                    .items_start()
                    .gap(u(8.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .min_h(u(32.))
                            .pt(u(3.))
                            .child(value),
                    )
                    .when(!forwarded, |line| {
                        line.child(
                            icon_button("again", Icon::Sync, tr!("generate-again"), cx)
                                .on_click(cx.listener(|this, _, _, cx| this.again(cx))),
                        )
                    })
                    .child(
                        bare("copy", tr!("copy-value", field = self.name()), cx)
                            .child(copy_icon(self.copied == Some(Copied::Result), cx))
                            .disabled(empty)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.copy(Copied::Result, window, cx)
                            })),
                    ),
            )
            .when(self.options.kind != Kind::Username, |card| {
                card.child(meter(self.strength, cx))
            })
    }

    fn name(&self) -> SharedString {
        match self.options.kind {
            Kind::Password => tr!("password"),
            Kind::Passphrase => tr!("passphrase"),
            Kind::Username => tr!("username"),
        }
    }

    fn amount(&self, label: SharedString, amount: &Amount, cx: &App) -> Div {
        let palette = p(cx);
        let id = label.clone();
        let line = div()
            .flex()
            .items_center()
            .gap(u(14.))
            .h(u(44.))
            .child(div().body().w(u(72.)).flex_none().child(label.clone()))
            .child(
                div().flex_1().min_w_0().px(u(6.)).child(
                    Slider::new(&amount.slider)
                        .accessibility_label(label.clone())
                        // The library fills it with the accent.
                        .bg(palette.text)
                        .text_color(palette.window),
                ),
            )
            .child(
                div().w(u(60.)).flex_none().child(
                    Input::new(&amount.number)
                        .aria_label(label)
                        .h(u(36.))
                        .px(u(10.))
                        .text_size(u(14.))
                        .font_features(tabular())
                        .bg(palette.surface),
                ),
            );
        self.follow.part(id, line, cx)
    }

    fn switch(
        &self,
        label: SharedString,
        on: bool,
        forced: bool,
        set: fn(&mut Options, bool),
        cx: &Context<Self>,
    ) -> Div {
        let switch = check::switch(label.clone(), label.clone(), on, cx)
            .disabled(forced)
            .on_click(cx.listener(move |this, _, window, cx| {
                this.change(|options| set(options, !on), window, cx)
            }));
        self.follow.part(label, switch, cx)
    }

    /// A small number, with a button on each side.
    fn stepper(
        &self,
        label: SharedString,
        value: u32,
        least: u32,
        enabled: bool,
        set: fn(&mut Options, u32),
        cx: &Context<Self>,
    ) -> Div {
        let palette = p(cx);
        let step = |id: &str, icon, name, to: Option<u32>, cx: &Context<Self>| {
            icon_button(SharedString::from(format!("{label}-{id}")), icon, name, cx)
                .disabled(!enabled || to.is_none())
                .on_click(cx.listener(move |this, _, window, cx| {
                    if let Some(to) = to {
                        this.change(|options| set(options, to), window, cx);
                    }
                }))
        };
        let less = value.checked_sub(1).filter(|value| *value >= least);
        let more = Some(value + 1).filter(|value| *value <= PasswordOptions::MAX_MINIMUM);
        let line = div()
            .flex()
            .items_center()
            .min_h(u(44.))
            .rounded(u(8.))
            .bg(palette.surface)
            .pl(u(14.))
            .pr(u(8.))
            .body()
            .when(!enabled, |row| row.text_color(palette.secondary))
            .child(div().flex_1().min_w_0().child(label.clone()))
            .child(step("less", Icon::Minus, tr!("fewer"), less, cx))
            .child(
                div()
                    .w(u(28.))
                    .text_center()
                    .font_features(tabular())
                    .child(value.to_string()),
            )
            .child(step("more", Icon::Plus, tr!("more"), more, cx));
        self.follow.part(label, line, cx)
    }

    fn password_options(&self, cx: &Context<Self>) -> Div {
        let (options, limits) = (&self.options.password, &self.limits.password);
        stack(4.)
            .child(self.amount(tr!("length"), &self.length, cx))
            .child(self.switch(
                tr!("generator-uppercase"),
                options.uppercase,
                limits.uppercase,
                |options, on| options.password.uppercase = on,
                cx,
            ))
            .child(self.switch(
                tr!("generator-lowercase"),
                options.lowercase,
                limits.lowercase,
                |options, on| options.password.lowercase = on,
                cx,
            ))
            .child(self.switch(
                tr!("generator-numbers"),
                options.numbers,
                limits.numbers || limits.min_numbers > 0,
                |options, on| options.password.numbers = on,
                cx,
            ))
            .child(self.switch(
                tr!("generator-special"),
                options.special,
                limits.special || limits.min_special > 0,
                |options, on| options.password.special = on,
                cx,
            ))
            .child(self.stepper(
                tr!("generator-min-numbers"),
                options.min_numbers,
                limits.min_numbers,
                options.numbers,
                |options, value| options.password.min_numbers = value,
                cx,
            ))
            .child(self.stepper(
                tr!("generator-min-special"),
                options.min_special,
                limits.min_special,
                options.special,
                |options, value| options.password.min_special = value,
                cx,
            ))
            .child(self.switch(
                tr!("generator-avoid-ambiguous"),
                options.avoid_ambiguous,
                false,
                |options, on| options.password.avoid_ambiguous = on,
                cx,
            ))
    }

    fn passphrase_options(&self, cx: &Context<Self>) -> Div {
        let (options, limits) = (&self.options.passphrase, &self.limits.passphrase);
        stack(4.)
            .child(self.amount(tr!("generator-words"), &self.words, cx))
            .child(self.switch(
                tr!("generator-capitalize"),
                options.capitalize,
                limits.capitalize,
                |options, on| options.passphrase.capitalize = on,
                cx,
            ))
            .child(self.switch(
                tr!("generator-word-number"),
                options.number,
                limits.number,
                |options, on| options.passphrase.number = on,
                cx,
            ))
            .child(
                div()
                    .pt(u(8.))
                    .child(labeled(tr!("generator-separator"), &self.separator).mono()),
            )
    }

    fn username_options(&self, cx: &Context<Self>) -> Div {
        let options = &self.options.username;
        let current = if self.options.forwarded {
            tr!("username-forwarded")
        } else {
            kind_name(options.kind)
        };
        let view = cx.entity().downgrade();
        let (forwarded, kind) = (self.options.forwarded, options.kind);
        let picker = select("username-kind", tr!("generator-type"), None, current, cx)
            .dropdown_menu(move |menu, _, _| {
                let mut menu = sized(menu).min_w(px(300.));
                let kinds = [
                    Some(UsernameKind::Word),
                    Some(UsernameKind::PlusAddress),
                    Some(UsernameKind::CatchAll),
                    Some(UsernameKind::Subdomain),
                    None,
                ];
                for entry in kinds {
                    let name = entry.map_or_else(|| tr!("username-forwarded"), kind_name);
                    let on = match entry {
                        Some(entry) => !forwarded && entry == kind,
                        None => forwarded,
                    };
                    let view = view.clone();
                    menu = menu.entry(choice(name, on), move |window, cx| {
                        let _ = view.update(cx, |this, cx| {
                            this.change(
                                |options| {
                                    options.forwarded = entry.is_none();
                                    if let Some(entry) = entry {
                                        options.username.kind = entry;
                                    }
                                },
                                window,
                                cx,
                            );
                        });
                    });
                }
                menu
            });
        let picker = named(tr!("generator-type"), picker, cx);
        let column = stack(12.).child(self.follow.part("type", picker, cx));
        if self.options.forwarded {
            return column.child(self.alias_options(cx));
        }
        let tags = self.website.is_some().then(|| {
            let tag = options.tag;
            div().flex().flex_wrap().gap(u(8.)).children(
                [
                    (UsernameTag::Random, tr!("tag-random")),
                    (UsernameTag::Website, tr!("tag-website")),
                ]
                .map(|(value, name)| {
                    chip(name.clone(), name, tag == value, false, cx).on_click(cx.listener(
                        move |this, _, window, cx| {
                            this.change(|options| options.username.tag = value, window, cx)
                        },
                    ))
                }),
            )
        });
        match options.kind {
            UsernameKind::Word => column.child(
                stack(4.)
                    .child(self.switch(
                        tr!("generator-capitalize-word"),
                        options.capitalize,
                        false,
                        |options, on| options.username.capitalize = on,
                        cx,
                    ))
                    .child(self.switch(
                        tr!("generator-digits"),
                        options.number,
                        false,
                        |options, on| options.username.number = on,
                        cx,
                    )),
            ),
            UsernameKind::PlusAddress => column
                .child(labeled(tr!("email"), &self.email).help(tr!("plus-address-help")))
                .children(tags),
            UsernameKind::Subdomain => column
                .child(labeled(tr!("email"), &self.email).help(tr!("subdomain-help")))
                .children(tags),
            UsernameKind::CatchAll => column
                .child(labeled(tr!("domain"), &self.domain).help(tr!("catch-all-help")))
                .children(tags),
        }
    }

    fn alias_options(&self, cx: &Context<Self>) -> Div {
        let service = self.options.service;
        let view = cx.entity().downgrade();
        let picker = select(
            "service",
            tr!("forwarder-service"),
            None,
            service.name(),
            cx,
        )
        .dropdown_menu(move |menu, _, _| {
            let mut menu = sized(menu);
            for other in ForwarderService::ALL {
                let view = view.clone();
                menu = menu.entry(choice(other.name(), other == service), move |window, cx| {
                    let _ = view.update(cx, |this, cx| this.choose_service(other, window, cx));
                });
            }
            menu
        });
        let token = if self.has_token {
            div()
                .flex()
                .items_center()
                .gap(u(8.))
                .body()
                .child(Icon::CheckCircle.draw(18.).text_color(p(cx).success_text))
                .child(div().flex_1().min_w_0().child(tr!("token-stored")))
                .child(
                    button("forget-token", tr!("token-forget"), Tone::Plain, cx).on_click(
                        cx.listener(|this, _, _, cx| {
                            store::set_token(&this.backend, this.options.service, None);
                            this.has_token = false;
                            cx.notify();
                        }),
                    ),
                )
        } else {
            div().child(
                labeled(tr!("token"), &self.token)
                    .secret()
                    .help(tr!("token-help", service = service.name())),
            )
        };
        stack(12.)
            .child(
                self.follow
                    .part("service", named(tr!("forwarder-service"), picker, cx), cx),
            )
            .child(self.follow.part("token", token, cx))
            .when(service.needs_domain(), |column| {
                column.child(
                    labeled(tr!("domain"), &self.alias_domain).help(tr!("alias-domain-help")),
                )
            })
            .when_some(service.default_server(), |column, server| {
                column.child(
                    labeled(tr!("forwarder-server"), &self.alias_server)
                        .help(tr!("forwarder-server-help", server = server)),
                )
            })
            .child(
                self.follow.part(
                    "alias",
                    div().flex().child(
                        button("alias", tr!("alias-create"), Tone::Plain, cx)
                            .loading(self.asking)
                            .on_click(
                                cx.listener(|this, _, window, cx| this.ask_alias(window, cx)),
                            ),
                    ),
                    cx,
                ),
            )
    }

    fn past(&self, cx: &Context<Self>) -> Div {
        let palette = p(cx);
        let head = div()
            .flex()
            .items_center()
            .h(u(36.))
            .child(
                div()
                    .section_title(cx)
                    .flex_1()
                    .child(tr!("generator-history")),
            )
            .when(!self.history.is_empty(), |line| {
                line.child(
                    button("clear", tr!("generator-clear"), Tone::Danger, cx).on_click(
                        cx.listener(|_, _, window, cx| {
                            let this = cx.entity();
                            dialog::confirm(
                                tr!("generator-clear-title"),
                                tr!("generator-clear-text"),
                                tr!("generator-clear"),
                                true,
                                window,
                                cx,
                                move |_, cx| {
                                    this.update(cx, |this, cx| {
                                        store::forget(&this.backend);
                                        this.history.clear();
                                        cx.notify();
                                    });
                                },
                            );
                        }),
                    ),
                )
            });
        let body = if self.history.is_empty() {
            div()
                .body()
                .text_color(palette.secondary)
                .child(tr!("generator-history-empty"))
        } else {
            div()
                .rounded(u(8.))
                .bg(palette.surface)
                .children(self.history.iter().enumerate().map(|(at, entry)| {
                    let line = div()
                        .flex()
                        .items_center()
                        .gap(u(8.))
                        .py(u(9.))
                        .pl(u(14.))
                        .pr(u(8.))
                        .when(at > 0, |row| row.border_t_1().border_color(palette.outline))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(field::colored_secret(("past", at), &entry.value, cx))
                                .child(
                                    div()
                                        .second_line(cx)
                                        .child(format::date_time(entry.made_at)),
                                ),
                        )
                        .child(
                            bare(("copy-past", at), tr!("generator-copy-past"), cx)
                                .child(copy_icon(self.copied == Some(Copied::Entry(at)), cx))
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.copy(Copied::Entry(at), window, cx)
                                })),
                        );
                    self.follow.part(format!("past-{at}"), line, cx)
                }))
        };
        stack(4.)
            .child(self.follow.part("past", head, cx))
            .child(body)
    }
}

fn stack(gap: f32) -> Div {
    div().flex().flex_col().gap(u(gap))
}

/// The label of [`labeled`], above a control that is no text field.
fn named(label: SharedString, control: impl IntoElement, _: &App) -> Div {
    stack(6.)
        .child(
            div()
                .text_size(u(13.))
                .line_height(u(18.))
                .font_weight(FontWeight::MEDIUM)
                .child(label),
        )
        .child(control)
}

fn kind_name(kind: UsernameKind) -> SharedString {
    match kind {
        UsernameKind::Word => tr!("username-word"),
        UsernameKind::PlusAddress => tr!("username-plus"),
        UsernameKind::CatchAll => tr!("username-catch-all"),
        UsernameKind::Subdomain => tr!("username-subdomain"),
    }
}

fn refusal(error: &ForwarderError) -> SharedString {
    match error {
        ForwarderError::MissingToken => tr!("forwarder-needs-token"),
        ForwarderError::MissingDomain => tr!("generator-needs-domain"),
        ForwarderError::InvalidServer => tr!("server-not-an-address"),
        ForwarderError::Rejected => tr!("forwarder-rejected"),
        ForwarderError::Service(reason) => tr!("forwarder-refused", reason = reason.as_str()),
        ForwarderError::Unreadable => tr!("forwarder-unreadable"),
    }
}

impl Focusable for GeneratorView {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for GeneratorView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.follow.update(window, cx);
        // What the dialog's title, buttons and distance to the edges leave.
        let around = u(170.).to_pixels(window.rem_size());
        let room = (window.viewport_size().height * 0.86 - around).max(px(120.));
        let palette = p(cx);
        let options = match self.options.kind {
            Kind::Password => self.password_options(cx),
            Kind::Passphrase => self.passphrase_options(cx),
            Kind::Username => self.username_options(cx),
        };
        let limited = self.limits.exist() && self.options.kind != Kind::Username;
        let content = stack(16.)
            .children(
                self.kinds(cx)
                    .map(|kinds| self.follow.part("kinds", kinds, cx)),
            )
            .child(self.follow.part("result", self.result(cx), cx))
            .children(self.error.clone().map(|error| error_line(error, cx)))
            .child(options)
            .when(limited, |column| {
                column.child(
                    div()
                        .flex()
                        .gap(u(6.))
                        .second_line(cx)
                        .child(Icon::Buildings.draw(16.).mt(u(1.)))
                        .child(div().flex_1().min_w_0().child(tr!("generator-limited"))),
                )
            });
        let empty = self.value.is_empty();
        match &self.host {
            Host::Page => {
                let copy = button(
                    "copy-main",
                    match self.options.kind {
                        Kind::Password => tr!("copy-password"),
                        Kind::Passphrase => tr!("copy-passphrase"),
                        Kind::Username => tr!("copy-username"),
                    },
                    Tone::Primary,
                    cx,
                )
                .disabled(empty)
                .on_click(cx.listener(|this, _, window, cx| {
                    this.copy(Copied::Result, window, cx);
                    toast::done(tr!("copied"), window, cx);
                }));
                content
                    .track_focus(&self.focus)
                    .child(self.follow.part("copy", div().flex().child(copy), cx))
                    .child(div().h(px(1.)).bg(palette.outline))
                    .child(self.past(cx))
                    .into_any_element()
            }
            Host::Dialog(purpose, _) => {
                let (title, action) = match (purpose, self.options.kind) {
                    (Purpose::Username, _) => (tr!("generate-username"), tr!("use-username")),
                    (_, Kind::Passphrase) => (tr!("generate-password"), tr!("use-passphrase")),
                    _ => (tr!("generate-password"), tr!("use-password-value")),
                };
                dialog::frame(
                    title,
                    div()
                        .id("generator-options")
                        .track_focus(&self.focus)
                        .max_h(room)
                        .overflow_y_scroll()
                        .track_scroll(&self.follow.scroll)
                        .child(content),
                    [
                        button("cancel", tr!("cancel"), Tone::Plain, cx)
                            .on_click(|_, window, cx| window.close_dialog(cx)),
                        button("use", action, Tone::Primary, cx)
                            .disabled(empty)
                            .on_click(cx.listener(|this, _, window, cx| this.take(window, cx))),
                    ],
                    cx,
                )
                .into_any_element()
            }
        }
    }
}

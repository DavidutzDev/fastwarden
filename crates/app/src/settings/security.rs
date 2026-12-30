//! Security: unlocking, locking, the master password, devices, the account.

use fastwarden_core::{AccountSettings, Timeout, TimeoutAction};
use gpui_kit::{component::menu::DropdownMenu as _, *};

use super::{
    Devices, SettingsPage, dialogs,
    rows::{Change, Group, Row, Text, note, select_width, text, toggle, with},
};
use crate::{
    errors, format,
    kit::{
        Icon, TextScale as _, Tone, button, dialog, field,
        menu::{Rows as _, choice, entry, sized},
        select::select,
        states, toast, u,
    },
    shell::Shell,
    system::System,
    theme::MONO,
    tr,
};

const CHOICES: [Timeout; 12] = [
    Timeout::Immediately,
    Timeout::Minutes(1),
    Timeout::Minutes(5),
    Timeout::Minutes(15),
    Timeout::Minutes(30),
    Timeout::Minutes(60),
    Timeout::Minutes(240),
    Timeout::OnSystemIdle,
    Timeout::OnSleep,
    Timeout::OnScreenLock,
    Timeout::OnRestart,
    Timeout::Never,
];

pub fn timeout_label(timeout: Timeout) -> SharedString {
    match timeout {
        Timeout::Immediately => tr!("timeout-now"),
        Timeout::Minutes(minutes) => minutes_label(minutes),
        Timeout::OnSystemIdle => tr!("timeout-idle"),
        Timeout::OnSleep => tr!("timeout-sleep"),
        Timeout::OnScreenLock => tr!("timeout-screen"),
        Timeout::OnRestart => tr!("timeout-restart"),
        Timeout::Never => tr!("timeout-never"),
    }
}

fn minutes_label(minutes: u32) -> SharedString {
    if minutes >= 60 && minutes.is_multiple_of(60) {
        tr!("hours", count = i64::from(minutes / 60))
    } else {
        tr!("minutes", count = i64::from(minutes))
    }
}

/// Whether an organization that allows at most `limit` allows `timeout`.
pub fn allows(limit: Option<Timeout>, timeout: Timeout) -> bool {
    match (limit, timeout) {
        (None | Some(Timeout::Never), _) | (_, Timeout::Immediately) => true,
        (Some(limit), timeout) if limit == timeout => true,
        (Some(Timeout::Minutes(most)), Timeout::Minutes(minutes)) => minutes <= most,
        // The rest end at the latest when the computer does.
        (Some(Timeout::OnRestart), timeout) => timeout != Timeout::Never,
        // A time always ends. These events may never come.
        (Some(Timeout::OnSystemIdle | Timeout::OnSleep | Timeout::OnScreenLock), other) => {
            matches!(other, Timeout::Minutes(_))
        }
        _ => false,
    }
}

fn change(cx: &mut App, change: impl FnOnce(&mut AccountSettings)) {
    let shell = Shell::global(cx);
    shell.read(cx).backend.update_account_settings(change);
    // Account settings come back with no event of their own on every engine.
    shell.update(cx, |_, cx| cx.notify());
}

pub fn set_timeout(timeout: Timeout, window: &mut Window, cx: &mut App) {
    if timeout == Timeout::Never {
        return dialog::confirm(
            tr!("timeout-never-title"),
            tr!("timeout-never-text"),
            tr!("timeout-never-action"),
            true,
            window,
            cx,
            |_, cx| change(cx, |settings| settings.timeout = Timeout::Never),
        );
    }
    change(cx, |settings| settings.timeout = timeout);
}

pub fn groups(page: &SettingsPage, width: f32, cx: &Context<SettingsPage>) -> Vec<Group> {
    vec![
        unlock(page, cx),
        lock(page, width, cx),
        password(page, width, cx),
        devices(page, width, cx),
        account(page, width, cx),
    ]
}

fn unlock(page: &SettingsPage, cx: &Context<SettingsPage>) -> Group {
    let shell = page.shell.read(cx);
    let methods = shell
        .active()
        .map(|account| account.methods)
        .unwrap_or_default();
    let settings = shell.backend.account_settings();
    let limits = shell.backend.policies();

    let mut rows = Vec::new();
    let pin_text = text(tr!("pin-setting")).help(if limits.pin_disabled {
        tr!("pin-forbidden")
    } else {
        tr!("pin-help")
    });
    // A PIN from before the policy can still go.
    let pin_may_change = !limits.pin_disabled || methods.pin;
    rows.push(toggle(
        "pin",
        pin_text,
        methods.pin,
        pin_may_change.then(|| {
            Box::new(|on: bool, window: &mut Window, cx: &mut App| {
                if on {
                    dialogs::pin(window, cx);
                } else {
                    let backend = Shell::global(cx).read(cx).backend.clone();
                    crate::shell::act(
                        async move { backend.set_pin(None).await },
                        Some(tr!("pin-off")),
                        window,
                        cx,
                    );
                }
            }) as Change
        }),
        cx,
    ));

    let this = cx.entity();
    let system_help = if !shell.system_unlock {
        tr!("system-missing")
    } else if page.confirming {
        tr!("system-waiting")
    } else {
        tr!("system-help")
    };
    rows.push(toggle(
        "system",
        text(tr!("system-setting")).help(system_help),
        methods.system,
        (shell.system_unlock || methods.system).then(|| {
            Box::new(move |on: bool, window: &mut Window, cx: &mut App| {
                this.update(cx, |page, cx| page.set_system(on, window, cx));
            }) as Change
        }),
        cx,
    ));
    if (methods.pin || methods.system) && methods.master_password {
        rows.push(toggle(
            "password-on-restart",
            text(tr!("password-on-restart")).help(tr!("password-on-restart-help")),
            settings.password_on_restart,
            Some(Box::new(|on, _, cx| {
                change(cx, |settings| settings.password_on_restart = on)
            })),
            cx,
        ));
    }
    // With the row above switched on, the first screen wants the password anyway.
    if methods.system && !(settings.password_on_restart && methods.master_password) {
        rows.push(toggle(
            "system-prompt",
            text(tr!("system-prompt")).help(tr!("system-prompt-help")),
            settings.system_unlock_prompt,
            Some(Box::new(|on, _, cx| {
                change(cx, |settings| settings.system_unlock_prompt = on)
            })),
            cx,
        ));
    }
    if shell.backend.has_no_keyring() {
        rows.push(note(Icon::Warning, tr!("no-keyring"), true, cx));
    }
    Group::new(tr!("group-unlock"), rows)
}

impl SettingsPage {
    fn set_system(&mut self, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        if std::mem::replace(&mut self.confirming, true) {
            return;
        }
        cx.notify();
        let backend = self.shell.read(cx).backend.clone();
        cx.spawn_in(window, async move |this, cx| {
            // Whoever turns it on has to be able to answer the question later.
            let sure = !on || backend.confirm_presence().await;
            let result = if sure {
                Some(backend.set_system_unlock(on).await)
            } else {
                None
            };
            let _ = this.update_in(cx, |this, window, cx| {
                this.confirming = false;
                match result {
                    Some(Ok(())) if on => toast::done(tr!("system-on"), window, cx),
                    Some(Ok(())) => toast::done(tr!("system-off"), window, cx),
                    Some(Err(error)) => toast::failed(errors::text(&error), window, cx),
                    None => toast::failed(tr!("system-not-confirmed"), window, cx),
                }
                cx.notify();
            });
        })
        .detach();
    }
}

fn lock(page: &SettingsPage, width: f32, cx: &Context<SettingsPage>) -> Group {
    let shell = page.shell.read(cx);
    let settings = shell.backend.account_settings();
    let limits = shell.backend.policies();
    let now = settings.timeout;
    let limit = limits.max_timeout;
    let help = match limit {
        Some(limit) => tr!("timeout-limited", limit = timeout_label(limit)),
        None => tr!("timeout-help"),
    };
    let menu = select("timeout", tr!("timeout"), None, timeout_label(now), cx)
        .w(select_width(width))
        .dropdown_menu_with_anchor(Anchor::TopRight, move |menu, _, _| {
            let menu = CHOICES
                .into_iter()
                .filter(|timeout| allows(limit, *timeout))
                .fold(sized(menu), |menu, timeout| {
                    menu.entry(
                        choice(timeout_label(timeout), timeout == now),
                        move |window, cx| set_timeout(timeout, window, cx),
                    )
                });
            if limit == Some(Timeout::Immediately) {
                return menu;
            }
            menu.separator().entry(
                entry(Icon::Clock, tr!("timeout-custom")),
                move |window, cx| dialogs::custom_timeout(limit, window, cx),
            )
        });
    let action = settings.timeout_action;
    let label = |action| match action {
        TimeoutAction::Lock => tr!("action-lock"),
        TimeoutAction::SignOut => tr!("action-sign-out"),
    };
    let action_text = text(tr!("timeout-action"));
    let action_row = match limits.forced_action {
        Some(forced) => with(
            action_text.help(tr!("action-forced")),
            width,
            div().body().child(label(forced)),
            cx,
        ),
        None => with(
            action_text.help(match action {
                TimeoutAction::Lock => tr!("action-lock-help"),
                TimeoutAction::SignOut => tr!("action-sign-out-help"),
            }),
            width,
            select(
                "timeout-action",
                tr!("timeout-action"),
                None,
                label(action),
                cx,
            )
            .w(select_width(width))
            .dropdown_menu_with_anchor(Anchor::TopRight, move |menu, _, _| {
                [TimeoutAction::Lock, TimeoutAction::SignOut]
                    .into_iter()
                    .fold(sized(menu), |menu, this| {
                        menu.entry(choice(label(this), this == action), move |_, cx| {
                            change(cx, |settings| settings.timeout_action = this)
                        })
                    })
            }),
            cx,
        ),
    };
    Group::new(
        tr!("group-lock"),
        [
            with(text(tr!("timeout")).help(help), width, menu, cx),
            action_row,
        ],
    )
}

fn password(page: &SettingsPage, width: f32, cx: &Context<SettingsPage>) -> Group {
    let has_password = page
        .shell
        .read(cx)
        .active()
        .is_some_and(|account| account.methods.master_password);
    let mut rows = Vec::new();
    if has_password {
        rows.push(with(
            text(tr!("change-password-action")).help(tr!("change-password-help")),
            width,
            button("change-password", tr!("change"), Tone::Plain, cx)
                .on_click(|_, window, cx| dialogs::password(window, cx)),
            cx,
        ));
        rows.push(with(
            text(tr!("kdf-setting")).help(tr!("kdf-help")),
            width,
            button("change-kdf", tr!("change"), Tone::Plain, cx)
                .on_click(|_, window, cx| dialogs::kdf(window, cx)),
            cx,
        ));
    } else {
        rows.push(note(Icon::Info, tr!("no-master-password"), false, cx));
    }
    rows.push(with(
        text(tr!("two-step")).help(tr!("two-step-help")),
        width,
        button("two-step", tr!("open-web-vault"), Tone::Plain, cx).on_click(|_, _, cx| {
            let url = Shell::global(cx).read(cx).backend.web_vault_url();
            cx.open_url(&format!("{url}/#/settings/security/two-factor"));
        }),
        cx,
    ));
    Group::new(tr!("group-password"), rows)
}

fn devices(page: &SettingsPage, width: f32, cx: &Context<SettingsPage>) -> Group {
    let phrase = page.shell.read(cx).backend.fingerprint();
    let mut rows = Vec::new();
    if let Some(phrase) = phrase {
        rows.push(Row {
            words: format!("{} {}", tr!("fingerprint-phrase"), tr!("phrase-help")),
            element: field::row(
                tr!("fingerprint-phrase"),
                div()
                    .flex()
                    .flex_col()
                    .gap(u(2.))
                    .child(field::mono_value("phrase", phrase).font_family(MONO))
                    .child(div().second_line(cx).child(tr!("phrase-help"))),
                [],
                cx,
            )
            .into_any_element(),
        });
    }
    match &page.devices {
        Devices::Loading => rows.push(Row {
            words: tr!("devices").to_string(),
            element: field::frame()
                .child(states::waiting(tr!("devices-loading"), cx))
                .into_any_element(),
        }),
        Devices::Failed(error) => rows.push(with(
            text(tr!("devices")).error(Some(errors::text(error))),
            width,
            button("retry-devices", tr!("try-again"), Tone::Plain, cx).on_click(cx.listener(
                |page, _, _, cx| {
                    page.devices = Devices::Loading;
                    page.load_devices(cx);
                    cx.notify();
                },
            )),
            cx,
        )),
        Devices::Known(devices, requests) => {
            for (at, device) in devices.iter().enumerate() {
                let seen = device
                    .last_active
                    .map(|time| tr!("device-seen", when = format::ago(time)));
                let trusted = device.trusted.then(|| tr!("device-trusted"));
                let second = [Some(device.kind.clone().into()), seen, trusted]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<SharedString>>()
                    .join(", ");
                let request = device
                    .pending_request
                    .and_then(|id| requests.iter().find(|request| request.id == id))
                    .cloned();
                let end = if let Some(request) = request {
                    button(("review", at), tr!("device-review"), Tone::Plain, cx)
                        .on_click(move |_, _, cx| {
                            let requests = System::get(cx).requests.clone();
                            let request = request.clone();
                            requests.update(cx, |requests, cx| requests.show(request, cx));
                        })
                        .into_any_element()
                } else if device.current {
                    div()
                        .second_line(cx)
                        .child(tr!("device-this"))
                        .into_any_element()
                } else {
                    Empty.into_any_element()
                };
                rows.push(with(
                    Text {
                        help: Some(if device.pending_request.is_some() {
                            tr!("device-waits")
                        } else {
                            second.into()
                        }),
                        ..text(device.name.clone().into())
                    },
                    width,
                    end,
                    cx,
                ));
            }
        }
    }
    Group::new(tr!("devices"), rows)
}

fn account(page: &SettingsPage, width: f32, cx: &Context<SettingsPage>) -> Group {
    let email = page
        .shell
        .read(cx)
        .active()
        .map(|account| account.email.clone())
        .unwrap_or_default();
    Group::new(
        tr!("group-account"),
        [with(
            text(tr!("delete-account")).help(tr!("delete-account-help", email = email.as_str())),
            width,
            button(
                "delete-account",
                tr!("delete-account-open"),
                Tone::Danger,
                cx,
            )
            .on_click(|_, window, cx| dialogs::delete_account(window, cx)),
            cx,
        )],
    )
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use super::*;

    #[test]
    fn a_limit_removes_what_is_longer() {
        let hour = Some(Timeout::Minutes(60));
        assert!(allows(hour, Timeout::Minutes(60)));
        assert!(allows(hour, Timeout::Immediately));
        assert!(!allows(hour, Timeout::Minutes(240)));
        assert!(!allows(hour, Timeout::OnRestart));
        assert!(!allows(hour, Timeout::Never));
        assert!(allows(Some(Timeout::OnRestart), Timeout::OnSleep));
        assert!(!allows(Some(Timeout::OnRestart), Timeout::Never));
        assert!(!allows(Some(Timeout::Immediately), Timeout::Minutes(1)));
        assert!(CHOICES.iter().all(|timeout| allows(None, *timeout)));
    }
}

//! Account: what belongs to the active account only. How it unlocks, its master
//! password, its devices, and the way out.

use gpui_kit::*;

use super::{
    Devices, SettingsPage, dialogs,
    rows::{Change, Group, Row, Text, note, text, toggle, with},
};
use crate::{
    account_menu, errors, format,
    kit::{Icon, TextScale as _, Tone, button, field, states, toast, u},
    shell::Shell,
    system::System,
    theme::MONO,
    tr,
};

pub fn groups(page: &SettingsPage, width: f32, cx: &Context<SettingsPage>) -> Vec<Group> {
    let mut groups = Vec::from_iter(account(page, width, cx));
    groups.extend([
        unlock(page, cx),
        password(page, width, cx),
        devices(page, width, cx),
        delete(page, width, cx),
    ]);
    groups
}

fn unlock(page: &SettingsPage, cx: &Context<SettingsPage>) -> Group {
    let shell = page.shell.read(cx);
    let methods = shell
        .active()
        .map(|account| account.methods)
        .unwrap_or_default();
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

fn account(page: &SettingsPage, width: f32, cx: &Context<SettingsPage>) -> Option<Group> {
    let account = page.shell.read(cx).active()?;
    let (id, email) = (account.id, account.email.clone());
    Some(Group::new(
        tr!("group-account"),
        [with(
            text(email.clone().into()).help(account_menu::state_of(account)),
            width,
            button("sign-out", tr!("sign-out"), Tone::Plain, cx).on_click(move |_, window, cx| {
                account_menu::sign_out(id, &email, window, cx);
            }),
            cx,
        )],
    ))
}

fn delete(page: &SettingsPage, width: f32, cx: &Context<SettingsPage>) -> Group {
    let email = page
        .shell
        .read(cx)
        .active()
        .map(|account| account.email.clone())
        .unwrap_or_default();
    Group::new(
        tr!("group-delete"),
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

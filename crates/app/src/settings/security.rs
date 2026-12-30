//! Security: when and how to lock, for every account.

use fastwarden_core::{LockSettings, Timeout, TimeoutAction, UnlockMethods};
use gpui_kit::{component::menu::DropdownMenu as _, *};

use super::{
    SettingsPage, dialogs,
    rows::{Group, select_width, text, toggle, with},
};
use crate::{
    kit::{
        Icon, TextScale as _, dialog,
        menu::{Rows as _, choice, entry, sized},
        select::select,
    },
    shell::Shell,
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

fn change(cx: &mut App, change: impl FnOnce(&mut LockSettings)) {
    let shell = Shell::global(cx);
    shell.read(cx).backend.update_lock_settings(change);
    // They come back with no event of their own on every engine.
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
    let mut groups = vec![lock(page, width, cx)];
    groups.extend(after_start(page, cx));
    groups
}

/// Only with a PIN or system unlock on some account: the rows are about those.
fn after_start(page: &SettingsPage, cx: &Context<SettingsPage>) -> Option<Group> {
    let shell = page.shell.read(cx);
    let settings = shell.backend.lock_settings();
    let any = |has: fn(&UnlockMethods) -> bool| {
        let mut accounts = shell.accounts.iter();
        accounts.any(|account| has(&account.methods))
    };
    let mut rows = Vec::new();
    if any(|methods| (methods.pin || methods.system) && methods.master_password) {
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
    let asks = match settings.password_on_restart {
        true => any(|methods| methods.system && !methods.master_password),
        false => any(|methods| methods.system),
    };
    if asks {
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
    (!rows.is_empty()).then(|| Group::new(tr!("group-after-start"), rows))
}

fn lock(page: &SettingsPage, width: f32, cx: &Context<SettingsPage>) -> Group {
    let shell = page.shell.read(cx);
    let settings = shell.backend.lock_settings();
    let limits = shell.backend.policies();
    let limit = limits.max_timeout;
    // The choice is for every account, and this one may not be allowed it.
    let now = match limit {
        Some(limit) if !allows(Some(limit), settings.timeout) => limit,
        _ => settings.timeout,
    };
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

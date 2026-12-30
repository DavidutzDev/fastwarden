//! The account button at the top of the list, and its menu.

use fastwarden_core::{AccountSummary, LockState};
use gpui_kit::{
    component::{button::Button, menu::DropdownMenu as _},
    *,
};

use crate::{
    app::{LockVault, SyncNow},
    editor,
    kit::{
        Icon, Tile,
        button::bare,
        dialog,
        menu::{Rows as _, choice, entry, sized},
        u,
    },
    shell::{Shell, act},
    signin::Known,
    tr,
};

pub fn title_of(account: &AccountSummary) -> SharedString {
    account
        .name
        .clone()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| account.email.clone())
        .into()
}

pub fn state_of(account: &AccountSummary) -> SharedString {
    let server = account.server_name.as_str();
    match account.state {
        LockState::Unlocked => tr!("account-unlocked", server = server),
        LockState::Locked => tr!("account-locked", server = server),
        LockState::SignedOut => tr!("account-signed-out", server = server),
    }
}

/// The account's own tile, as a button that opens the menu.
pub fn button(cx: &App) -> impl IntoElement + use<> {
    let shell = Shell::global(cx);
    let shell = shell.read(cx);
    let name = shell.active().map(title_of).unwrap_or_default();
    let account_button: Button = bare("account", tr!("account-menu", name = name.as_ref()), cx)
        .size(u(36.))
        .child(Tile::person(&name).size(32.));
    account_button.dropdown_menu_with_anchor(Anchor::TopRight, |menu, _, cx| {
        let shell = Shell::global(cx).read(cx);
        let (accounts, backend) = (shell.accounts.clone(), shell.backend.clone());
        let Some(active) = accounts.iter().find(|account| account.active).cloned() else {
            return menu;
        };
        let mut menu = sized(menu).min_w(px(280.)).heading(tr!("accounts"));
        for account in accounts {
            let (id, signed_out, known) = (
                account.id,
                account.state == LockState::SignedOut,
                Known::from(&account),
            );
            let row = choice(account.email.clone(), account.active)
                .detail(state_of(&account))
                .or_icon(Icon::User);
            let backend = backend.clone();
            menu = menu.entry(row, move |window, cx| {
                if signed_out {
                    Shell::global(cx)
                        .update(cx, |shell, cx| shell.add_account(Some(known.clone()), cx));
                } else {
                    let backend = backend.clone();
                    editor::leave(window, cx, move |window, cx| {
                        act(
                            async move { backend.switch_account(id).await },
                            None,
                            window,
                            cx,
                        );
                    });
                }
            });
        }
        let (lock, lock_all, id) = (backend.clone(), backend, active.id);
        let email = active.email.clone();
        menu = menu
            .entry(entry(Icon::UserPlus, tr!("add-account")), |_, cx| {
                Shell::global(cx).update(cx, |shell, cx| shell.add_account(None, cx));
            })
            .separator()
            .entry(
                entry(Icon::Sync, tr!("sync-now")).key(SyncNow),
                |window, cx| {
                    Shell::global(cx).update(cx, |shell, cx| shell.sync(window, cx));
                },
            )
            .entry(
                entry(Icon::Lock, tr!("lock-now")).key(LockVault),
                move |window, cx| {
                    let backend = lock.clone();
                    act(async move { backend.lock(id).await }, None, window, cx);
                },
            )
            .entry(entry(Icon::Devices, tr!("lock-all")), move |window, cx| {
                let backend = lock_all.clone();
                act(async move { backend.lock_all().await }, None, window, cx);
            })
            .separator()
            .entry(
                entry(Icon::SignOut, tr!("sign-out")).danger(),
                move |window, cx| {
                    sign_out(id, &email, window, cx);
                },
            );
        menu
    })
}

/// Asks first: signing in again takes the master password and maybe a second
/// step.
pub fn sign_out(id: fastwarden_core::AccountId, email: &str, window: &mut Window, cx: &mut App) {
    dialog::confirm(
        tr!("sign-out-title"),
        tr!("sign-out-text", email = email),
        tr!("sign-out"),
        true,
        window,
        cx,
        move |window, cx| {
            let backend = Shell::global(cx).read(cx).backend.clone();
            act(async move { backend.sign_out(id).await }, None, window, cx);
        },
    );
}

/// Takes a signed-out account off the list, with its settings on this device.
pub fn forget(id: fastwarden_core::AccountId, email: &str, window: &mut Window, cx: &mut App) {
    dialog::confirm(
        tr!("forget-title"),
        tr!("forget-text", email = email),
        tr!("forget-account"),
        true,
        window,
        cx,
        move |window, cx| {
            let backend = Shell::global(cx).read(cx).backend.clone();
            act(
                async move { backend.remove_account(id).await },
                None,
                window,
                cx,
            );
        },
    );
}

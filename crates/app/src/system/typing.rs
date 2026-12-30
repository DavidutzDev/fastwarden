//! Typing a login into the window that had the focus before quick access.

use std::time::Duration;

use fastwarden_platform::autotype::{
    ActiveWindow, Autotype, AutotypeError, WaylandDisplay, login_text,
};
use gpui_kit::*;

use super::{System, on_runtime};
use crate::{kit::toast, quick_access, tr};

/// Time for the compositor to give the focus back to the other window.
const FOCUS_RETURNS: Duration = Duration::from_millis(180);

struct Offered(bool);
impl Global for Offered {}

/// Asks the compositor once whether it can type for us.
pub fn probe(cx: &mut App) {
    // The portal can, but only tells after asking the user.
    let portal = std::env::var("XDG_CURRENT_DESKTOP")
        .is_ok_and(|desktop| desktop.contains("GNOME") || desktop.contains("KDE"));
    cx.set_global(Offered(portal));
    cx.spawn(async move |cx| {
        let keyboard =
            on_runtime(async { Autotype::virtual_keyboard(&WaylandDisplay::from_env()?).await });
        if keyboard.await.is_ok() {
            cx.update(|cx| cx.set_global(Offered(true)));
        }
    })
    .detach();
}

pub fn is_offered(cx: &App) -> bool {
    cx.try_global::<Offered>().is_some_and(|offered| offered.0)
}

/// The window that will get the text. Ask before opening one of our own.
pub async fn target() -> Option<ActiveWindow> {
    let found = on_runtime(async { ActiveWindow::find(&WaylandDisplay::from_env()?).await }).await;
    found.unwrap_or_else(|error| {
        tracing::debug!("no suggestions: {error}");
        None
    })
}

/// Types the username, Tab and the password, or the only one there is. Call it once our window is closed
/// and the shortcut's keys are up. It never presses Enter: the user looks first.
pub fn login(username: &str, password: &str, cx: &mut App) {
    let text = login_text(username, password, false);
    let local = System::get(cx).local.clone();
    let permission = local.read(cx).get().typing_permission.clone();
    cx.spawn(async move |cx| {
        cx.background_executor().timer(FOCUS_RETURNS).await;
        let typed: Result<Option<String>, AutotypeError> = on_runtime(async move {
            let display = WaylandDisplay::from_env()?;
            let keyboard = Autotype::start(&display, permission.as_deref()).await?;
            let next = keyboard.restore_token().map(ToOwned::to_owned);
            let typed = keyboard.type_text(text).await;
            keyboard.close().await;
            typed.map(|()| next)
        })
        .await;
        cx.update(|cx| match typed {
            Ok(None) => {}
            Ok(next) => local.update(cx, |local, _| {
                local.change(|choices| choices.typing_permission = next);
            }),
            Err(error) => {
                tracing::warn!("typing: {error}");
                quick_access::open_with(cx, |window, cx| {
                    toast::failed(tr!("typing-failed"), window, cx);
                });
            }
        });
    })
    .detach();
}

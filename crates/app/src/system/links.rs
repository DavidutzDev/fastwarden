//! `bitwarden://` links, which the browser hands back after a sign-in there.

use gpui_kit::*;

use crate::{app, kit::toast, shell::Shell, signin::Link, tr};

pub const SCHEME: &str = "bitwarden:";

/// Gives the link to the sign-in that waits for it, and to nobody else: every web
/// page and every program can open one. The link holds a code, so it is never
/// logged, and nothing it says is shown.
pub fn open(url: String, activation_token: Option<String>, cx: &mut App) {
    app::show_window(activation_token, cx);
    let shell = Shell::global(cx).read(cx);
    let (backend, signin) = (shell.backend.clone(), shell.signin.clone());
    let link = Link::read(&url).filter(|link| signin.read(cx).expects(link));
    let Some(link) = link else {
        return refused(cx);
    };
    if link.failed {
        return signin.update(cx, |signin, cx| signin.fail(tr!("link-failed"), cx));
    }
    cx.spawn(async move |cx| {
        if let Err(error) = backend.handle_callback_url(url).await {
            tracing::info!("a link from the browser: {error}");
            cx.update(refused);
        }
    })
    .detach();
}

fn refused(cx: &mut App) {
    app::with_window(cx, |window, cx| {
        toast::failed(tr!("link-refused"), window, cx);
    });
}

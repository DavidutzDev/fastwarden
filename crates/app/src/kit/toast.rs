//! Short messages that leave by themselves.

use std::time::Duration;

use gpui_kit::{
    component::{WindowExt as _, notification::Notification},
    *,
};

use super::Icon;
use crate::theme::p;

/// One at a time: a new message replaces the last.
struct Toast;

/// The message that waits for a user who may be away.
struct Waiting;

/// Tells why an account is signed out. Nobody may be looking, so it stays
/// until it is closed or a vault opens.
pub fn signed_out(text: impl Into<SharedString>, window: &mut Window, cx: &mut App) {
    let color = p(cx).text;
    window.push_notification(
        Notification::new()
            .id::<Waiting>()
            .message(text)
            .icon(Icon::Info.draw(18.).text_color(color))
            .timeout(None),
        cx,
    );
}

pub fn vault_opened(window: &mut Window, cx: &mut App) {
    window.remove_notification::<Waiting>(cx);
}

pub fn done(text: impl Into<SharedString>, window: &mut Window, cx: &mut App) {
    let color = p(cx).success_text;
    show(
        text,
        Icon::CheckCircle,
        color,
        Duration::from_millis(2400),
        window,
        cx,
    );
}

/// Stays long enough to read what to do.
pub fn failed(text: impl Into<SharedString>, window: &mut Window, cx: &mut App) {
    let color = p(cx).danger_text;
    show(
        text,
        Icon::WarningCircle,
        color,
        Duration::from_secs(7),
        window,
        cx,
    );
}

fn show(
    text: impl Into<SharedString>,
    icon: Icon,
    color: Rgba,
    stays: Duration,
    window: &mut Window,
    cx: &mut App,
) {
    window.push_notification(
        Notification::new()
            .id::<Toast>()
            .message(text)
            .icon(icon.draw_filled(18.).text_color(color))
            .timeout(Some(stays)),
        cx,
    );
}

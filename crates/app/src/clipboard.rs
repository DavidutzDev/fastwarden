//! Copying, and clearing what was copied.
//!
//! `fastwarden_platform::clipboard` does it where the compositor allows: it marks the
//! text as a password, so that clipboard managers do not keep it, and it can clear
//! without a window. GNOME does not allow it, and there the text goes through our
//! window, without the mark.

use fastwarden_core::model::Secret;
use fastwarden_platform::clipboard::{Clipboard, CopyOptions, WaylandDisplay};
use gpui_kit::*;
use zeroize::Zeroizing;

use crate::{shell::Shell, system::on_runtime};

#[derive(Default)]
struct Copied {
    platform: Option<Clipboard>,
    /// Counts copies through the window, so an old timer does not clear a newer
    /// text.
    number: u64,
    text: Secret,
}

impl Global for Copied {}

/// Connects to the compositor's clipboard.
pub fn start(cx: &mut App) {
    cx.set_global(Copied::default());
    cx.spawn(async move |cx| {
        let started =
            on_runtime(async { Clipboard::start(&WaylandDisplay::from_env()?).await }).await;
        cx.update(|cx| match started {
            Ok(clipboard) => cx.global_mut::<Copied>().platform = Some(clipboard),
            Err(error) => tracing::info!("copies go through the window: {error}"),
        });
    })
    .detach();
}

/// Copies for the vault window, which may leave the way free afterwards.
pub fn copy(text: &str, window: &mut Window, cx: &mut App) {
    put(text, cx);
    if Shell::global(cx).read(cx).settings.minimize_on_copy {
        window.minimize_window();
    }
}

/// Copies what is no secret. Clipboard managers may keep it, and it stays.
pub fn put_plain(text: &str, cx: &mut App) {
    cx.write_to_clipboard(ClipboardItem::new_string(text.to_owned()));
}

/// Copies `text`, and clears it after the time chosen in the settings.
pub fn put(text: &str, cx: &mut App) {
    let clear_after = Shell::global(cx).read(cx).settings.clear_clipboard_after;
    let options = CopyOptions {
        clear_after,
        paste_once: false,
    };
    let sent = cx
        .default_global::<Copied>()
        .platform
        .as_ref()
        .is_some_and(|clipboard| {
            clipboard
                .copy(Zeroizing::new(text.to_owned()), options)
                .is_ok()
        });
    if !sent {
        copy_through_window(text, clear_after, cx);
    }
}

fn copy_through_window(text: &str, clear_after: Option<std::time::Duration>, cx: &mut App) {
    cx.write_to_clipboard(ClipboardItem::new_string(text.to_owned()));
    let copied = cx.default_global::<Copied>();
    copied.number += 1;
    copied.text = text.into();
    let number = copied.number;
    if let Some(after) = clear_after {
        cx.spawn(async move |cx| {
            cx.background_executor().timer(after).await;
            cx.update(|cx| {
                if cx.global::<Copied>().number == number {
                    clear(cx);
                }
            });
        })
        .detach();
    }
}

/// Removes our text, unless the user copied something else since. Called on lock.
pub fn clear(cx: &mut App) {
    let copied = cx.default_global::<Copied>();
    if let Some(clipboard) = &copied.platform {
        // It only holds on to the request, so nothing waits here.
        let cleared = clipboard.request_clear();
        if let Err(error) = cleared {
            tracing::warn!("the clipboard was not cleared: {error}");
        }
    }
    let ours = std::mem::take(&mut copied.text);
    if ours.is_empty() {
        return;
    }
    // An unfocused Wayland window cannot read the clipboard. `None` then, and
    // clearing is the safe answer.
    let now = cx.read_from_clipboard().and_then(|item| item.text());
    if now.is_none_or(|now| now == ours.expose()) {
        cx.write_to_clipboard(ClipboardItem::new_string(String::new()));
    }
}

/// On exit. Dropping the connection clears too, and waits until that arrived.
pub fn stop(cx: &mut App) {
    clear(cx);
    cx.default_global::<Copied>().platform = None;
}

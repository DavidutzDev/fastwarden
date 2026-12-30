//! Earlier passwords of an item.

use fastwarden_core::model::PasswordHistoryEntry;
use gpui_kit::{prelude::FluentBuilder as _, *};

use crate::{
    clipboard, format,
    kit::{TextScale as _, Tone, button, button::bare, button::copy_icon, dialog, field, u},
    shell::COPIED,
    theme::p,
    tr,
};

struct History {
    entries: Vec<PasswordHistoryEntry>,
    copied: Option<usize>,
    focus: FocusHandle,
}

pub fn open(entries: Vec<PasswordHistoryEntry>, window: &mut Window, cx: &mut App) {
    let view = cx.new(|cx| History {
        entries,
        copied: None,
        focus: cx.focus_handle(),
    });
    dialog::open(view, 460., window, cx);
}

impl Focusable for History {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for History {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = p(cx);
        let rows = self.entries.iter().enumerate().map(|(at, entry)| {
            div()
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
                        .child(field::colored_secret(("old", at), &entry.password, cx))
                        .child(
                            div()
                                .second_line(cx)
                                .child(format::date_time(entry.last_used_at)),
                        ),
                )
                .child(
                    bare(("copy-old", at), tr!("copy-password"), cx)
                        .child(copy_icon(self.copied == Some(at), cx))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            clipboard::copy(&this.entries[at].password, window, cx);
                            this.copied = Some(at);
                            cx.notify();
                            cx.spawn(async move |this, cx| {
                                cx.background_executor().timer(COPIED).await;
                                let _ = this.update(cx, |this, cx| {
                                    this.copied = None;
                                    cx.notify();
                                });
                            })
                            .detach();
                        })),
                )
        });
        dialog::frame(
            tr!("password-history"),
            div()
                .id("history")
                .track_focus(&self.focus)
                .max_h(u(420.))
                .overflow_y_scroll()
                .rounded(u(8.))
                .bg(palette.surface)
                .children(rows),
            [button("close", tr!("close"), Tone::Plain, cx)
                .on_click(|_, window, cx| component::WindowExt::close_dialog(window, cx))],
            cx,
        )
    }
}

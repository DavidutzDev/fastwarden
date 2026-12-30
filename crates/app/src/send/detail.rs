//! The pane of the open Send.

use fastwarden_core::model::{OffsetDateTime, Secret, Send, SendAuth, SendContent};
use gpui_kit::{component::scroll::ScrollableElement as _, prelude::FluentBuilder as _, *};

use super::{Copied, SendPage, state};
use crate::{
    format,
    kit::{
        Icon, TextScale as _, Tile, Tone, button,
        button::{bare, copy_icon, icon_button},
        field, u,
    },
    share::{self, Mood},
    theme::{mix, p},
    tr,
};

impl SendPage {
    fn copy_button(
        &self,
        what: Copied,
        text: Secret,
        label: &str,
        cx: &Context<Self>,
    ) -> AnyElement {
        bare(
            SharedString::from(format!("copy-{what:?}")),
            tr!("copy-value", field = label),
            cx,
        )
        .child(copy_icon(self.copied == Some(what), cx))
        .on_click(cx.listener(move |this, _, window, cx| {
            this.copy(what, &text, window, cx);
        }))
        .into_any_element()
    }

    fn send_header(&self, send: &Send, covering: bool, cx: &Context<Self>) -> Div {
        let palette = p(cx);
        let tile = Tile::glyph(state::icon(send), &send.name).size(56.);
        let tint = mix(
            palette.panel,
            tile.color,
            if palette.dark { 0.30 } else { 0.18 },
        );
        let close = if covering {
            icon_button("back", Icon::ArrowLeft, tr!("back-to-list"), cx)
        } else {
            icon_button("close-send", Icon::Close, tr!("close"), cx)
        }
        .on_click(cx.listener(|this, _, window, cx| this.back(window, cx)));
        let kind = match send.content {
            SendContent::Text { .. } => tr!("send-kind-text"),
            SendContent::File { .. } => tr!("send-kind-file"),
        };
        div()
            .flex_none()
            .px(u(20.))
            .pt(u(12.))
            .pb(u(16.))
            .bg(linear_gradient(
                180.,
                linear_color_stop(tint, 0.),
                linear_color_stop(palette.panel, 1.),
            ))
            .child(
                div()
                    .flex()
                    .h(u(32.))
                    .mx(u(-8.))
                    .when(!covering, |line| line.justify_end())
                    .child(close),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(u(14.))
                    .pt(u(8.))
                    .child(tile)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .text_size(u(20.))
                                    .line_height(u(26.))
                                    .font_weight(FontWeight::BOLD)
                                    .line_clamp(3)
                                    .text_ellipsis()
                                    .child(super::name_of(send)),
                            )
                            .child(div().second_line(cx).text_color(palette.text).child(kind)),
                    ),
            )
    }

    fn content_row(&self, send: &Send, cx: &Context<Self>) -> AnyElement {
        match &send.content {
            SendContent::Text { text, hidden } => {
                let label = tr!("send-kind-text");
                let shown = self.revealed || !hidden;
                let value = if shown {
                    field::value("send-text", text.expose().to_owned())
                } else {
                    field::hidden_secret()
                };
                let mut actions = Vec::new();
                if *hidden {
                    let (icon, name) = if shown {
                        (Icon::EyeSlash, tr!("hide"))
                    } else {
                        (Icon::Eye, tr!("show"))
                    };
                    actions.push(
                        icon_button("reveal", icon, name, cx)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.revealed = !this.revealed;
                                cx.notify();
                            }))
                            .into_any_element(),
                    );
                }
                actions.push(self.copy_button(Copied::Text, text.clone(), &label, cx));
                field::row(label, value, actions, cx).into_any_element()
            }
            SendContent::File {
                file_name, size, ..
            } => field::row(
                tr!("send-kind-file"),
                field::value("send-file", format!("{file_name}, {}", format::size(*size))),
                [],
                cx,
            )
            .into_any_element(),
        }
    }

    pub(super) fn detail(&self, send: &Send, covering: bool, cx: &Context<Self>) -> Div {
        let palette = p(cx);
        let now = OffsetDateTime::now_utc();
        let dead = state::marks(send, now)
            .into_iter()
            .find(|mark| mark.stops());
        let plain = |id: &'static str, label: SharedString, value: SharedString| {
            field::row(label, field::value(id, value), [], cx).into_any_element()
        };
        let who = match &send.auth {
            SendAuth::Anyone => tr!("send-anyone"),
            SendAuth::PasswordSet | SendAuth::NewPassword(_) => tr!("send-with-password"),
            SendAuth::Emails(list) => list.join(", ").into(),
        };
        let opened = match send.max_access_count {
            Some(most) => tr!(
                "send-opened-of",
                count = i64::from(send.access_count),
                most = i64::from(most)
            ),
            None => tr!("send-opened", count = i64::from(send.access_count)),
        };
        let mut access = vec![
            plain("who", tr!("send-access"), who),
            plain("opened", tr!("send-opened-label"), opened),
        ];
        if send.hide_email {
            access.push(plain("email", tr!("email"), tr!("send-email-hidden")));
        }
        let mut dates = vec![plain(
            "deletes",
            tr!("send-deletes"),
            format::date_time(send.deletes_at),
        )];
        if let Some(time) = send.expires_at {
            dates.push(plain(
                "expires",
                tr!("send-expires"),
                format::date_time(time),
            ));
        }
        let mut body = div()
            .flex()
            .flex_col()
            .gap(u(20.))
            .px(u(16.))
            .pt(u(4.))
            .pb(u(20.));
        if let Some(mark) = dead {
            let text = tr!("send-dead", reason = mark.look().1);
            body = body.child(share::notice(Mood::Warning, text, cx));
        }
        if let Some(link) = &send.link {
            let label = tr!("send-link");
            let copy = self.copy_button(Copied::Link, link.clone(), &label, cx);
            let value = field::value("send-link", link.expose().to_owned());
            body = body.child(field::card(
                tr!("send-group-link"),
                [field::row(label, value, [copy], cx).into_any_element()],
                cx,
            ));
        }
        body = body
            .child(field::card(
                tr!("send-group-content"),
                [self.content_row(send, cx)],
                cx,
            ))
            .child(field::card(tr!("send-group-access"), access, cx))
            .child(field::card(tr!("send-group-time"), dates, cx));
        if !send.notes.is_empty() {
            body = body.child(field::card(
                tr!("send-notes"),
                [plain(
                    "notes",
                    tr!("notes-label"),
                    send.notes.clone().into(),
                )],
                cx,
            ));
        }
        let mut footer = div()
            .flex()
            .flex_none()
            .items_center()
            .gap(u(4.))
            .px(u(16.))
            .h(u(60.))
            .border_t_1()
            .border_color(palette.outline);
        if let Some(link) = send.link.clone() {
            footer = footer.child(
                button("copy-link", tr!("send-copy-link"), Tone::Primary, cx).on_click(
                    cx.listener(move |this, _, window, cx| {
                        this.copy(Copied::Link, &link, window, cx)
                    }),
                ),
            );
        }
        footer = footer.child(div().flex_1());
        if self.allowed(cx) {
            let target = send.clone();
            footer = footer.child(
                icon_button("edit-send", Icon::Pencil, tr!("send-edit"), cx).on_click(cx.listener(
                    move |this, _, window, cx| this.edit(Some(target.clone()), window, cx),
                )),
            );
        }
        let (to_delete, menu_of) = (send.clone(), send.id);
        footer = footer
            .child(
                icon_button("delete-send", Icon::Trash, tr!("send-delete"), cx)
                    .on_click(move |_, window, cx| super::delete(&to_delete, window, cx)),
            )
            .children(menu_of.map(|id| {
                icon_button("send-more", Icon::Dots, tr!("more-actions"), cx).on_click(cx.listener(
                    move |this, event: &ClickEvent, window, cx| {
                        this.show_menu(id, event.position(), window, cx);
                    },
                ))
            }));
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(palette.panel)
            .child(self.send_header(send, covering, cx))
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .child(
                        div()
                            .id("send-detail")
                            .size_full()
                            .overflow_y_scroll()
                            .track_scroll(&self.detail_scroll)
                            .child(body),
                    )
                    .vertical_scrollbar(&self.detail_scroll),
            )
            .child(footer)
    }
}

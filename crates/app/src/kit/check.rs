//! Checkboxes and switches. Ours, because the library fills them with the
//! accent, which `DESIGN.md` keeps for the primary button.

use gpui_kit::{component::button::*, prelude::FluentBuilder as _, *};

use super::{Icon, TextScale as _, u};
use crate::theme::p;

/// The square alone.
pub fn mark(on: bool, cx: &App) -> Div {
    let palette = p(cx);
    div()
        .size(u(18.))
        .flex_none()
        .rounded(u(5.))
        .border_1()
        .border_color(if on { palette.text } else { palette.control })
        .flex()
        .items_center()
        .justify_center()
        .when(on, |square| {
            square
                .bg(palette.text)
                .child(Icon::Check.draw(13.).text_color(palette.window))
        })
}

/// A box with its label. The whole row toggles it.
pub fn checkbox(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    on: bool,
    cx: &App,
) -> Button {
    let label = label.into();
    super::button::plain(id)
        .custom(
            ButtonCustomVariant::new(cx)
                .color(transparent_black())
                .foreground(p(cx).text.into())
                .hover(transparent_black())
                .active(transparent_black()),
        )
        .role(Role::CheckBox)
        .toggled(on)
        .accessibility_label(label.clone())
        .h_auto()
        .min_h(u(28.))
        .px(u(2.))
        .justify_start()
        .child(
            div()
                .flex_1()
                .flex()
                .items_center()
                .gap(u(10.))
                .min_w_0()
                .body()
                .child(mark(on, cx))
                .child(div().min_w_0().whitespace_normal().child(label)),
        )
}

/// Takes effect at once, where a checkbox waits for a button. The label is on
/// the left, the switch at the end of the row.
#[allow(dead_code, reason = "the settings are its first user")]
pub fn switch(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    on: bool,
    cx: &App,
) -> Button {
    let palette = p(cx);
    let label = label.into();
    let knob = div().size(u(14.)).rounded_full().bg(if on {
        palette.window
    } else {
        palette.secondary
    });
    let track = div()
        .w(u(36.))
        .h(u(20.))
        .flex_none()
        .rounded_full()
        .border_1()
        .border_color(if on { palette.text } else { palette.control })
        .px(u(2.))
        .flex()
        .items_center()
        .when(on, |track| track.bg(palette.text).justify_end())
        .child(knob);
    super::button::row(id, label.clone(), cx)
        .role(Role::Switch)
        .toggled(on)
        .min_h(u(44.))
        .child(
            div()
                .size_full()
                .flex()
                .items_center()
                .gap(u(12.))
                .px(u(14.))
                .body()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_left()
                        .whitespace_normal()
                        .child(label),
                )
                .child(track),
        )
}

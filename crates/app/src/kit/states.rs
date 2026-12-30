//! What a view shows when it has nothing to show: empty, waiting, failed.

use gpui_kit::{
    component::{Sizable as _, button::Button, spinner::Spinner},
    prelude::FluentBuilder as _,
    *,
};

use super::{Icon, TextScale as _, u};
use crate::theme::p;

/// Why there is nothing, and the action that changes it.
pub fn empty(
    icon: Icon,
    title: impl Into<SharedString>,
    text: impl Into<SharedString>,
    action: Option<Button>,
    cx: &App,
) -> Div {
    let palette = p(cx);
    div()
        .size_full()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .p(u(24.))
        .child(
            div()
                .flex()
                .flex_col()
                .items_center()
                .max_w(u(360.))
                .text_center()
                .gap(u(6.))
                .child(
                    div()
                        .size(u(56.))
                        .mb(u(10.))
                        .rounded(u(12.))
                        .bg(palette.surface)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon.draw(28.).text_color(palette.secondary)),
                )
                .child(
                    div()
                        .text_size(u(16.))
                        .line_height(u(22.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(title.into()),
                )
                .child(
                    div()
                        .body()
                        .text_color(palette.secondary)
                        .child(text.into()),
                )
                .when_some(action, |column, action| {
                    column.child(div().mt(u(14.)).child(action))
                }),
        )
}

/// A still outline of list rows. It does not pulse: `DESIGN.md` allows no
/// loop but a spinner.
pub fn skeleton_rows(count: usize, cx: &App) -> Div {
    let palette = p(cx);
    let bar = |width: f32, height: f32| {
        div()
            .w(u(width))
            .h(u(height))
            .rounded(u(4.))
            .bg(palette.surface)
    };
    div()
        .flex()
        .flex_col()
        .px(u(12.))
        .children((0..count).map(|row| {
            div()
                .h(u(56.))
                .flex()
                .items_center()
                .gap(u(12.))
                .child(
                    div()
                        .size(u(40.))
                        .flex_none()
                        .rounded(u(8.))
                        .bg(palette.surface),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(u(8.))
                        .child(bar(110. + (row * 47 % 90) as f32, 11.))
                        .child(bar(150. + (row * 31 % 70) as f32, 9.)),
                )
        }))
}

/// A spinner with the reason to wait beside it.
pub fn waiting(text: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .flex()
        .items_center()
        .gap(u(10.))
        .body()
        .text_color(p(cx).secondary)
        .child(
            Spinner::new()
                .icon(component::Icon::from(Icon::Spinner))
                .small(),
        )
        .child(text.into())
}

//! The frame of the screens without a vault: one card in the middle.

use gpui_kit::*;

use crate::{
    app,
    kit::{TextScale as _, u},
    theme::p,
    tr,
};

/// `below` is quieter and sits under the card.
pub fn page(content: impl IntoElement, below: Option<AnyElement>, cx: &App) -> Div {
    let palette = p(cx);
    div().size_full().child(
        div().id("page").size_full().overflow_y_scroll().child(
            div()
                .min_h_full()
                .w_full()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap(u(20.))
                .px(u(16.))
                .py(u(32.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(u(10.))
                        .child(app::mark(32., cx))
                        .child(
                            div()
                                .text_size(u(20.))
                                .line_height(u(26.))
                                .font_weight(FontWeight::BOLD)
                                .child(tr!("app-name")),
                        ),
                )
                .child(
                    div()
                        .w_full()
                        .max_w(u(420.))
                        .rounded(u(12.))
                        .bg(palette.panel)
                        .border_1()
                        .border_color(palette.outline)
                        .p(u(24.))
                        .child(content),
                )
                .children(below.map(|below| div().w_full().max_w(u(420.)).child(below))),
        ),
    )
}

/// The title of a step and a sentence about it.
pub fn heading(title: impl Into<SharedString>, text: Option<SharedString>, cx: &App) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(u(4.))
        .child(
            div()
                .text_size(u(20.))
                .line_height(u(26.))
                .font_weight(FontWeight::BOLD)
                .child(title.into()),
        )
        .children(text.map(|text| div().body().text_color(p(cx).secondary).child(text)))
}

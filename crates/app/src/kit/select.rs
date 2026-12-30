//! A field that opens a menu of choices.

use gpui_kit::{component::button::Button, *};

use super::{Icon, TextScale as _, button::row, u};
use crate::theme::p;

/// The closed field, as tall as a text input. `name` is what it chooses, for
/// screen readers. Add `.dropdown_menu(..)` with rows from `menu::choice`.
pub fn select(
    id: impl Into<ElementId>,
    name: impl Into<SharedString>,
    icon: Option<Icon>,
    value: impl Into<SharedString>,
    cx: &App,
) -> Button {
    let palette = p(cx);
    row(id, name, cx)
        .h(u(42.))
        .border_1()
        .border_color(palette.control)
        .child(
            div()
                .size_full()
                .flex()
                .items_center()
                .gap(u(10.))
                .px(u(12.))
                .body()
                .children(icon.map(|icon| icon.draw(18.).text_color(palette.secondary)))
                .child(div().flex_1().one_line().text_left().child(value.into()))
                .child(Icon::CaretUpDown.draw(16.).text_color(palette.secondary)),
        )
}

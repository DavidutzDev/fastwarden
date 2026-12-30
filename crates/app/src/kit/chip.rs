//! Filter chips. The only pills in the interface: the shape says "toggle".

use gpui_kit::{
    component::button::{Button, ButtonRounded},
    prelude::FluentBuilder as _,
    *,
};

use super::{
    Icon,
    button::{Look, painted},
    u,
};
use crate::theme::p;

/// `on` fills the chip with the text color, so its state does not depend on
/// a hue. `opens` adds the caret of a chip that opens a menu.
pub fn chip(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    on: bool,
    opens: bool,
    cx: &App,
) -> Button {
    let palette = p(cx);
    let (back, front, hover) = if on {
        (palette.text, palette.window, palette.secondary)
    } else {
        (palette.surface, palette.text, palette.surface_hover)
    };
    painted(
        id,
        Look {
            back: back.into(),
            front,
            hover,
            hover_front: front,
        },
        cx,
    )
    .rounded(ButtonRounded::Size(px(999.)))
    .h(u(30.))
    .px(u(12.))
    .max_w(u(240.))
    .text_size(u(13.))
    .font_weight(FontWeight::MEDIUM)
    .label(label)
    .when(opens, |chip| chip.child(Icon::CaretDown.draw(12.)))
}

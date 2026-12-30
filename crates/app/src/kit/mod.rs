//! The pieces every screen is built from. Nothing here knows the vault.
//!
//! Sizes are written in the pixels of `DESIGN.md` and pass through [`u`], so
//! the zoom setting scales the whole interface.

pub mod button;
pub mod check;
pub mod chip;
pub mod dialog;
pub mod field;
pub mod follow;
pub mod icon;
pub mod input;
pub mod menu;
pub mod select;
pub mod split;
pub mod states;
pub mod tile;
pub mod toast;
pub mod totp;

use gpui_kit::*;

pub use button::{Tone, button, icon_button, link};
pub use chip::chip;
pub use icon::Icon;
pub use tile::{Tile, TileKind};

use crate::theme::p;

/// A design pixel. 16 of them are one rem.
pub fn u(pixels: f32) -> Rems {
    rems(pixels / 16.)
}

/// The window's width in design pixels, whatever the zoom.
pub fn width_of(window: &Window) -> f32 {
    window.viewport_size().width / window.rem_size() * 16.
}

/// Text sizes of `DESIGN.md`.
pub trait TextScale: Styled + Sized {
    fn page_title(self) -> Self {
        self.text_size(u(26.))
            .line_height(u(32.))
            .font_weight(FontWeight::BOLD)
    }

    fn dialog_title(self) -> Self {
        self.text_size(u(18.))
            .line_height(u(24.))
            .font_weight(FontWeight::BOLD)
    }

    fn section_title(self, cx: &App) -> Self {
        self.text_size(u(13.))
            .line_height(u(18.))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(p(cx).secondary)
    }

    fn body(self) -> Self {
        self.text_size(u(14.)).line_height(u(20.))
    }

    fn second_line(self, cx: &App) -> Self {
        self.text_size(u(12.5))
            .line_height(u(18.))
            .text_color(p(cx).secondary)
    }

    /// One line, cut with an ellipsis.
    fn one_line(self) -> Self {
        self.min_w_0()
            .overflow_hidden()
            .whitespace_nowrap()
            .text_ellipsis()
    }
}

impl<T: Styled> TextScale for T {}

/// Digits of one width, for counts and codes that change in place.
pub fn tabular() -> FontFeatures {
    FontFeatures(std::sync::Arc::new(vec![("tnum".into(), 1)]))
}

/// Inter's forms that keep `I`, `l`, `1`, `O` and `0` apart. For account names
/// and anything else a person may have to retype.
pub fn unambiguous() -> FontFeatures {
    FontFeatures(std::sync::Arc::new(vec![
        ("ss02".into(), 1),
        ("zero".into(), 1),
    ]))
}

/// A focus ring drawn inside the element, where a scroll area cannot cut it.
pub fn focus_ring(radius: f32, cx: &App) -> Div {
    div()
        .absolute()
        .inset_0()
        .rounded(u(radius))
        .border_2()
        .border_color(p(cx).focus)
}

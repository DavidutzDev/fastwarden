//! Buttons with a label, icon buttons, and links.

use gpui_kit::{
    component::button::{Button, ButtonCustomVariant, ButtonVariants as _},
    prelude::FluentBuilder as _,
    *,
};

use super::{Icon, u};
use crate::theme::{SANS, p};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    /// The one action the screen is for. At most one per screen.
    Primary,
    Plain,
    /// Removes something. Red label, and a dialog or the trash behind it.
    Danger,
}

/// The colors of a button that is not primary.
pub struct Look {
    pub back: Hsla,
    pub front: Rgba,
    pub hover: Rgba,
    pub hover_front: Rgba,
}

/// Every button starts here. The library's focus halo is half transparent,
/// about 2:1 on a light surface. It also colors a border in full when there is
/// one, so there always is one, and focus moves nothing.
pub fn plain(id: impl Into<ElementId>) -> Button {
    Button::new(id).border_1().border_color(transparent_black())
}

/// A button without content, in these colors.
pub fn painted(id: impl Into<ElementId>, look: Look, cx: &App) -> Button {
    plain(id)
        .custom(
            ButtonCustomVariant::new(cx)
                .color(look.back)
                .foreground(look.front.into())
                .hover(look.hover.into())
                .hover_foreground(look.hover_front.into())
                .active(p(cx).surface_active.into()),
        )
        // The library mixes a custom color with 80 % of nothing.
        .bg(look.back)
}

/// A button 36 high. Add `.on_click`, `.disabled` or `.loading`.
pub fn button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    tone: Tone,
    cx: &App,
) -> Button {
    let palette = p(cx);
    let quiet = |front: Rgba| Look {
        back: palette.surface_hover.into(),
        front,
        hover: palette.surface_active,
        hover_front: front,
    };
    let base = match tone {
        // An accent line on the accent would not show.
        Tone::Primary => plain(id)
            .primary()
            .border_color(transparent_black())
            .focus_visible(|style| style.border_color(palette.text)),
        Tone::Plain => painted(id, quiet(palette.text), cx),
        Tone::Danger => painted(id, quiet(palette.danger_on_hover), cx),
    };
    base.label(label)
        .h(u(36.))
        .px(u(16.))
        .text_size(u(14.))
        .font_weight(FontWeight::SEMIBOLD)
}

/// How wide [`button`] is with this label, in design pixels.
pub fn width(label: SharedString, with_icon: bool, window: &Window) -> f32 {
    let run = TextRun {
        len: label.len(),
        font: Font {
            weight: FontWeight::SEMIBOLD,
            ..font(SANS)
        },
        color: transparent_black(),
        background_color: None,
        underline: None,
        strikethrough: None,
    };
    let text = window
        .text_system()
        .shape_line(label, px(14.), &[run], None);
    // Padding and border, then the icon with its distance to the label.
    2. * (16. + 1.) + if with_icon { 16. + 8. } else { 0. } + f32::from(text.width)
}

/// An icon alone, 32 square. The name is its tooltip and what a screen reader
/// says, so there is no icon button without one.
pub fn icon_button(
    id: impl Into<ElementId>,
    icon: Icon,
    name: impl Into<SharedString>,
    cx: &App,
) -> Button {
    bare(id, name, cx).child(icon.draw(18.))
}

/// The same with a key binding in the tooltip, looked up from `action`.
pub fn icon_button_for(
    id: impl Into<ElementId>,
    icon: Icon,
    name: impl Into<SharedString>,
    action: &dyn Action,
    cx: &App,
) -> Button {
    let name = name.into();
    icon_button(id, icon, name.clone(), cx).tooltip_with_action(name, action, None)
}

/// An icon button around any glyph, such as a filled or colored one.
pub fn bare(id: impl Into<ElementId>, name: impl Into<SharedString>, cx: &App) -> Button {
    let palette = p(cx);
    let name = name.into();
    let look = Look {
        back: transparent_black(),
        front: palette.secondary,
        hover: palette.surface_active,
        hover_front: palette.text,
    };
    painted(id, look, cx)
        .size(u(32.))
        .p_0()
        .accessibility_label(name.clone())
        .tooltip(name)
}

/// Text that acts. Underlined on hover.
pub fn link(id: impl Into<ElementId>, label: impl Into<SharedString>, cx: &App) -> Button {
    plain(id)
        .link()
        .label(label)
        .text_size(u(13.))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(p(cx).text)
}

/// Shows a check for a moment after a copy.
pub fn copy_icon(copied: bool, cx: &App) -> component::Icon {
    let icon = if copied { Icon::Check } else { Icon::Copy };
    icon.draw(18.)
        .when(copied, |icon| icon.text_color(p(cx).success_text))
}

/// A wide button with content of its own, such as an account.
pub fn row(id: impl Into<ElementId>, name: impl Into<SharedString>, cx: &App) -> Button {
    let palette = p(cx);
    let look = Look {
        back: palette.surface.into(),
        front: palette.text,
        hover: palette.surface_hover,
        hover_front: palette.text,
    };
    painted(id, look, cx)
        .accessibility_label(name)
        .w_full()
        .h(u(56.))
        .p_0()
}

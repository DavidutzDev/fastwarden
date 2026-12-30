//! Text fields: a label above, help or an error below, and actions at the end.

use gpui_kit::{
    component::{
        Sizable as _,
        input::{Input, InputState},
    },
    prelude::FluentBuilder as _,
    *,
};

use super::{Icon, TextScale as _, icon_button, u};
use crate::{theme::p, tr};

pub fn text(
    placeholder: impl Into<SharedString>,
    window: &mut Window,
    cx: &mut App,
) -> Entity<InputState> {
    let placeholder = placeholder.into();
    cx.new(|cx| InputState::new(window, cx).placeholder(placeholder))
}

/// Hidden until its eye button is pressed.
pub fn secret(window: &mut Window, cx: &mut App) -> Entity<InputState> {
    cx.new(|cx| InputState::new(window, cx).masked(true))
}

#[derive(IntoElement)]
pub struct Labeled {
    label: SharedString,
    state: Entity<InputState>,
    help: Option<SharedString>,
    error: Option<SharedString>,
    actions: Vec<AnyElement>,
    secret: bool,
    mono: bool,
    disabled: bool,
}

/// A field with `label` above it.
pub fn labeled(label: impl Into<SharedString>, state: &Entity<InputState>) -> Labeled {
    Labeled {
        label: label.into(),
        state: state.clone(),
        help: None,
        error: None,
        actions: Vec::new(),
        secret: false,
        mono: false,
        disabled: false,
    }
}

impl Labeled {
    pub fn help(mut self, text: impl Into<SharedString>) -> Self {
        self.help = Some(text.into());
        self
    }

    /// Replaces the help while there is one.
    pub fn error(mut self, text: Option<SharedString>) -> Self {
        self.error = text;
        self
    }

    /// Adds an icon button at the end of the field, before the eye.
    pub fn action(mut self, button: impl IntoElement) -> Self {
        self.actions.push(button.into_any_element());
        self
    }

    /// Adds the button that shows and hides the text.
    pub fn secret(mut self) -> Self {
        self.secret = true;
        self
    }

    pub fn mono(mut self) -> Self {
        self.mono = true;
        self
    }

    pub fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }
}

/// The text above a control.
pub fn label(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(u(13.))
        .line_height(u(18.))
        .font_weight(FontWeight::MEDIUM)
        .child(text.into())
}

/// A control that is no text field, with its label above and an error or help
/// below.
pub fn titled(
    text: impl Into<SharedString>,
    control: impl IntoElement,
    error: Option<SharedString>,
    help: Option<SharedString>,
    cx: &App,
) -> Div {
    let column = div()
        .flex()
        .flex_col()
        .gap(u(6.))
        .child(label(text))
        .child(control);
    match (error, help) {
        (Some(error), _) => column.child(error_line(error, cx)),
        (None, Some(help)) => column.child(div().second_line(cx).child(help)),
        (None, None) => column,
    }
}

impl RenderOnce for Labeled {
    fn render(self, _: &mut Window, cx: &mut App) -> impl IntoElement {
        let palette = p(cx);
        let masked = self.secret && self.state.read(cx).presentation().is_masked();
        let state = self.state.clone();
        let failed = self.error.is_some();
        let mut actions = self.actions;
        if self.secret {
            let (icon, name) = if masked {
                (Icon::Eye, tr!("show"))
            } else {
                (Icon::EyeSlash, tr!("hide"))
            };
            let reveal = icon_button("reveal", icon, name, cx).on_click(move |_, window, cx| {
                state.update(cx, |state, cx| state.set_masked(!masked, window, cx));
            });
            actions.push(reveal.into_any_element());
        }
        let field = Input::new(&self.state)
            .large()
            .aria_label(self.label.clone())
            .disabled(self.disabled)
            .min_h(u(42.))
            .px(u(12.))
            .text_size(u(14.))
            .bg(palette.surface)
            .when(failed, |input| input.border_color(palette.danger_text))
            .when(self.mono || (self.secret && !masked), |input| {
                input.font_family(crate::theme::MONO)
            })
            .when(!actions.is_empty(), |input| {
                input
                    .pr(u(5.))
                    .suffix(div().flex().items_center().gap(u(2.)).children(actions))
            });
        titled(self.label, field, self.error, self.help, cx)
    }
}

/// An error in words, with a glyph, so it does not depend on red.
pub fn error_line(text: impl Into<SharedString>, cx: &App) -> Div {
    line(Icon::WarningCircle.draw_filled(16.), text).text_color(p(cx).danger_text)
}

/// A risk the user may take, in the same form.
pub fn warning_line(text: impl Into<SharedString>, cx: &App) -> Div {
    line(Icon::Warning.draw(16.), text).text_color(p(cx).warning_text)
}

fn line(icon: component::Icon, text: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .items_start()
        .gap(u(6.))
        .text_size(u(12.5))
        .line_height(u(18.))
        .child(icon.mt(u(1.)))
        .child(div().flex_1().min_w_0().child(text.into()))
}

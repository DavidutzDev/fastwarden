//! Dialogs. The component library keeps the focus inside, closes on Escape and
//! gives the focus back; the content is ours.

use std::cell::Cell;

use gpui_kit::{
    component::{WindowExt as _, button::Button, dialog::DialogId},
    *,
};

use super::{Icon, TextScale as _, Tone, button, icon_button, u};
use crate::tr;

/// What a dialog leaves free above and below, with room for a second one on top.
const MARGINS: Pixels = px(72.);

/// Opens `view` in a dialog `width` wide. The view draws itself with
/// [`frame`] and focuses its first field.
pub fn open<V: Render + Focusable>(
    view: Entity<V>,
    width: f32,
    window: &mut Window,
    cx: &mut App,
) -> DialogId {
    let width = u(width).to_pixels(window.rem_size());
    let first = Cell::new(true);
    window.open_dialog(cx, move |dialog, window, cx| {
        if first.replace(false) {
            view.focus_handle(cx).focus(window, cx);
        }
        // As a flex column, so that `frame` shrinks and its content scrolls while
        // the title and the buttons stay in view.
        let content = div()
            .flex()
            .flex_col()
            .max_h(window.viewport_size().height - MARGINS)
            .child(view.clone());
        // Enter in a field would close the dialog. The view decides, when what it
        // does has worked.
        dialog
            .close_button(false)
            .on_ok(|_, _, _| false)
            .w(width)
            .p_0()
            .child(content)
    })
}

/// Title, content and a row of buttons, the main one last.
pub fn frame(
    title: impl Into<SharedString>,
    content: impl IntoElement,
    buttons: impl IntoIterator<Item = Button>,
    cx: &App,
) -> Div {
    frame_with_error(title, content, None, buttons, cx)
}

/// The error is above the buttons, where it is seen however long the content is.
pub fn frame_with_error(
    title: impl Into<SharedString>,
    content: impl IntoElement,
    error: Option<SharedString>,
    buttons: impl IntoIterator<Item = Button>,
    cx: &App,
) -> Div {
    div()
        .flex()
        .flex_col()
        .min_h_0()
        .py(u(24.))
        .child(
            div()
                .flex()
                .flex_none()
                .px(u(24.))
                .pb(u(12.))
                .items_start()
                .justify_between()
                .gap(u(12.))
                .child(div().dialog_title().flex_1().min_w_0().child(title.into()))
                .child(
                    icon_button("close-dialog", Icon::Close, tr!("close"), cx)
                        .mt(u(-4.))
                        .mr(u(-8.))
                        .on_click(|_, window, cx| window.close_dialog(cx)),
                ),
        )
        .child(
            div()
                .id("dialog-content")
                .min_h_0()
                .overflow_y_scroll()
                .px(u(24.))
                // Room for the focus ring, which is drawn outside a field.
                .py(u(4.))
                .child(content),
        )
        .children(error.map(|error| {
            super::input::error_line(error, cx)
                .flex_none()
                .px(u(24.))
                .pt(u(12.))
        }))
        .child(
            div()
                .flex()
                .flex_none()
                .flex_wrap()
                .justify_end()
                .gap(u(8.))
                .px(u(24.))
                .pt(u(16.))
                .children(buttons),
        )
}

type Then = Box<dyn FnOnce(&mut Window, &mut App)>;

/// A question with one consequence. Enter confirms.
struct Confirm {
    title: SharedString,
    text: SharedString,
    action: SharedString,
    danger: bool,
    then: Option<Then>,
    focus: FocusHandle,
}

impl Focusable for Confirm {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for Confirm {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let tone = if self.danger {
            Tone::Danger
        } else {
            Tone::Primary
        };
        frame(
            self.title.clone(),
            div()
                .body()
                .text_color(crate::theme::p(cx).secondary)
                .child(self.text.clone()),
            [
                button("cancel", tr!("cancel"), Tone::Plain, cx)
                    .on_click(|_, window, cx| window.close_dialog(cx)),
                button("confirm", self.action.clone(), tone, cx)
                    .track_focus(&self.focus)
                    .on_click(cx.listener(|this, _, window, cx| {
                        window.close_dialog(cx);
                        if let Some(then) = this.then.take() {
                            window.defer(cx, then);
                        }
                    })),
            ],
            cx,
        )
    }
}

pub fn confirm(
    title: impl Into<SharedString>,
    text: impl Into<SharedString>,
    action: impl Into<SharedString>,
    danger: bool,
    window: &mut Window,
    cx: &mut App,
    then: impl FnOnce(&mut Window, &mut App) + 'static,
) {
    let (title, text, action) = (title.into(), text.into(), action.into());
    let view = cx.new(|cx| Confirm {
        title,
        text,
        action,
        danger,
        then: Some(Box::new(then)),
        focus: cx.focus_handle(),
    });
    open(view, 420., window, cx);
}

//! Rows of the settings: what a setting is called, what it does, and its control.

use fastwarden_transfer::search::fold;
use gpui_kit::{prelude::FluentBuilder as _, *};

use crate::{
    kit::{Icon, TextScale as _, button, icon_button, input::error_line, u},
    theme::{MONO, p},
    tr,
};

/// Below this a wide control goes under its label.
const NARROW: f32 = 480.;

/// One setting, with the words the search looks in.
pub struct Row {
    pub words: String,
    pub element: AnyElement,
}

/// Rows that belong together.
pub struct Group {
    pub title: SharedString,
    pub rows: Vec<Row>,
}

impl Group {
    pub fn new(title: SharedString, rows: impl IntoIterator<Item = Row>) -> Self {
        Self {
            title,
            rows: rows.into_iter().collect(),
        }
    }
}

/// What a row says before its control.
pub struct Text {
    pub label: SharedString,
    pub help: Option<SharedString>,
    pub error: Option<SharedString>,
}

pub fn text(label: SharedString) -> Text {
    Text {
        label,
        help: None,
        error: None,
    }
}

impl Text {
    pub fn help(mut self, help: SharedString) -> Self {
        self.help = Some(help);
        self
    }

    pub fn error(mut self, error: Option<SharedString>) -> Self {
        self.error = error;
        self
    }

    fn words(&self) -> String {
        format!("{} {}", self.label, self.help.as_deref().unwrap_or(""))
    }

    fn draw(self, cx: &App) -> Div {
        div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(u(1.))
            .child(
                div()
                    .body()
                    .text_left()
                    .whitespace_normal()
                    .child(self.label),
            )
            .children(self.help.map(|help| {
                div()
                    .second_line(cx)
                    .text_left()
                    .whitespace_normal()
                    .child(help)
            }))
            .children(self.error.map(|error| error_line(error, cx)))
    }
}

fn frame() -> Div {
    div()
        .flex()
        .items_center()
        .gap(u(16.))
        .min_h(u(52.))
        .px(u(14.))
        .py(u(10.))
}

/// The track and knob of a switch.
fn track(on: bool, dimmed: bool, cx: &App) -> Div {
    let palette = p(cx);
    let knob = if on {
        palette.window
    } else {
        palette.secondary
    };
    div()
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
        .when(dimmed, |track| track.opacity(0.55))
        .child(div().size(u(14.)).rounded_full().bg(knob))
}

pub(super) type Change = Box<dyn Fn(bool, &mut Window, &mut App)>;

/// A setting that is on or off. The whole row changes it. Without `change` it
/// stays as it is, and its help should say why.
pub fn toggle(id: &'static str, text: Text, on: bool, change: Option<Change>, cx: &App) -> Row {
    let (words, label) = (text.words(), text.label.clone());
    let fixed = change.is_none();
    let content = frame()
        .size_full()
        .child(text.draw(cx))
        .child(track(on, fixed, cx));
    let palette = p(cx);
    // The card behind it has the color and the round corners.
    let look = button::Look {
        back: transparent_black(),
        front: palette.text,
        hover: palette.surface_hover,
        hover_front: palette.text,
    };
    let row = button::painted(id, look, cx)
        .accessibility_label(label)
        .w_full()
        .p_0()
        .role(Role::Switch)
        .toggled(on)
        .h_auto()
        .rounded(px(8.))
        .child(content);
    let row = match change {
        Some(change) => row
            .on_click(move |_, window, cx| change(!on, window, cx))
            .into_any_element(),
        // Focusable, so that a screen reader reaches the reason.
        None => row.into_any_element(),
    };
    Row {
        words,
        element: row,
    }
}

/// A setting with a control at the end, or below in a narrow page.
pub fn with(text: Text, width: f32, control: impl IntoElement, cx: &App) -> Row {
    let words = text.words();
    let below = width < NARROW;
    let element = frame()
        .when(below, |row| row.flex_col().items_stretch().gap(u(8.)))
        .child(text.draw(cx).when(below, |text| text.flex_none()))
        .child(
            div()
                .flex_none()
                .when(!below, |area| area.max_w(u(280.)))
                .child(control),
        )
        .into_any_element();
    Row { words, element }
}

/// The width of a select beside its label.
pub fn select_width(width: f32) -> DefiniteLength {
    if width < NARROW {
        relative(1.)
    } else {
        u(220.).into()
    }
}

/// Lines to paste elsewhere, with a copy button.
pub fn snippet(
    id: &'static str,
    text: Text,
    lines: SharedString,
    copied: bool,
    copy: impl Fn(&SharedString, &mut Window, &mut App) + 'static,
    cx: &App,
) -> Row {
    let words = format!("{} {lines}", text.words());
    let palette = p(cx);
    let to_copy = lines.clone();
    let element = frame()
        .flex_col()
        .items_stretch()
        .gap(u(8.))
        .child(text.draw(cx).flex_none())
        .child(
            div()
                .flex()
                .items_start()
                .gap(u(8.))
                .rounded(u(8.))
                .bg(palette.panel)
                .pl(u(12.))
                .pr(u(4.))
                .py(u(4.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .py(u(6.))
                        .body()
                        .text_size(u(13.))
                        .font_family(MONO)
                        .child(base::SelectableText::new(id, lines)),
                )
                .child(
                    icon_button(
                        (id, 1_usize),
                        if copied { Icon::Check } else { Icon::Copy },
                        tr!("copy-lines"),
                        cx,
                    )
                    .on_click(move |_, window, cx| copy(&to_copy, window, cx)),
                ),
        )
        .into_any_element();
    Row { words, element }
}

/// Something to know, between the rows.
pub fn note(icon: Icon, text: SharedString, warning: bool, cx: &App) -> Row {
    let palette = p(cx);
    let color = if warning {
        palette.warning_text
    } else {
        palette.secondary
    };
    Row {
        words: text.to_string(),
        element: frame()
            .min_h(u(0.))
            .items_start()
            .gap(u(8.))
            .second_line(cx)
            .text_color(color)
            .child(icon.draw(16.).mt(u(1.)))
            .child(div().flex_1().min_w_0().child(text))
            .into_any_element(),
    }
}

/// Every word of `query` is somewhere in `words`.
pub fn found(words: &str, query: &str) -> bool {
    let words = fold(words);
    fold(query)
        .split_whitespace()
        .all(|word| words.contains(word))
}

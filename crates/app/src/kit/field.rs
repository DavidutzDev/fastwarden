//! Cards of fields, as in the detail pane.

use std::ops::Range;

use gpui_kit::{base::SelectableText, prelude::FluentBuilder as _, *};

use super::{TextScale as _, u, unambiguous};
use crate::theme::{MONO, Palette, p};

/// A titled group of rows on one surface.
pub fn card(
    title: impl Into<SharedString>,
    rows: impl IntoIterator<Item = AnyElement>,
    cx: &App,
) -> Div {
    let palette = p(cx);
    div()
        .flex()
        .flex_col()
        .gap(u(8.))
        .child(div().section_title(cx).px(u(4.)).child(title.into()))
        .child(
            div()
                .flex()
                .flex_col()
                .rounded(u(8.))
                .bg(palette.surface)
                .overflow_hidden()
                .children(rows.into_iter().enumerate().map(|(at, row)| {
                    div()
                        .when(at > 0, |line| {
                            line.child(div().h(px(1.)).mx(u(14.)).bg(palette.outline))
                        })
                        .child(row)
                })),
        )
}

/// The padding and height of a row.
pub fn frame() -> Div {
    div()
        .flex()
        .items_center()
        .gap(u(8.))
        .min_h(u(56.))
        .pl(u(14.))
        .pr(u(8.))
        .py(u(9.))
}

/// A label, a value, and buttons at the end.
pub fn row(
    label: impl Into<SharedString>,
    value: impl IntoElement,
    actions: impl IntoIterator<Item = AnyElement>,
    cx: &App,
) -> Div {
    frame()
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .gap(u(1.))
                .child(div().second_line(cx).child(label.into()))
                .child(value),
        )
        .child(
            div()
                .flex()
                .flex_none()
                .items_center()
                .gap(u(2.))
                .children(actions),
        )
}

/// Text the pointer can select. Wraps, and shows `I`, `l` and `1` apart.
pub fn value(id: impl Into<ElementId>, text: impl Into<SharedString>) -> Div {
    div()
        .body()
        .font_features(unambiguous())
        .child(SelectableText::new(id, text))
}

/// Keys, codes and numbers, in the mono font.
pub fn mono_value(id: impl Into<ElementId>, text: impl Into<SharedString>) -> Div {
    div()
        .body()
        .text_size(u(13.))
        .font_family(MONO)
        .child(SelectableText::new(id, text))
}

/// A password in full: digits in the accent, symbols in the warning color.
pub fn colored_secret(id: impl Into<ElementId>, text: &str, cx: &App) -> Div {
    let palette = p(cx);
    let highlights = runs(text).into_iter().filter_map(move |(range, class)| {
        let color = class.color(&palette)?;
        Some((
            range,
            HighlightStyle {
                color: Some(color.into()),
                ..Default::default()
            },
        ))
    });
    div()
        .body()
        .font_family(MONO)
        .child(SelectableText::new(id, text.to_owned()).highlights(highlights))
}

/// Dots of a fixed number, so the length stays private.
pub fn hidden_secret() -> Div {
    div()
        .text_size(u(17.))
        .line_height(u(20.))
        .font_family(MONO)
        .child("••••••••")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Letter,
    Digit,
    Symbol,
}

impl Class {
    fn of(c: char) -> Self {
        match c {
            c if c.is_numeric() => Self::Digit,
            c if c.is_alphabetic() || c.is_whitespace() => Self::Letter,
            _ => Self::Symbol,
        }
    }

    fn color(self, palette: &Palette) -> Option<Rgba> {
        match self {
            Self::Letter => None,
            Self::Digit => Some(palette.accent_text),
            Self::Symbol => Some(palette.warning_text),
        }
    }
}

fn runs(text: &str) -> Vec<(Range<usize>, Class)> {
    let mut runs: Vec<(Range<usize>, Class)> = Vec::new();
    for (at, c) in text.char_indices() {
        let end = at + c.len_utf8();
        match runs.last_mut() {
            Some((range, class)) if *class == Class::of(c) => range.end = end,
            _ => runs.push((at..end, Class::of(c))),
        }
    }
    runs
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use super::*;

    #[test]
    fn runs_cover_the_text_on_character_bounds() {
        let text = "aé12!€b";
        let runs = runs(text);
        let classes: Vec<_> = runs.iter().map(|(_, class)| *class).collect();
        assert_eq!(
            classes,
            [Class::Letter, Class::Digit, Class::Symbol, Class::Letter]
        );
        let joined: String = runs.iter().map(|(range, _)| &text[range.clone()]).collect();
        assert_eq!(joined, text);
    }
}

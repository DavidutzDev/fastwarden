//! The ring around the seconds a one-time code has left.

use std::f32::consts::TAU;

use gpui_kit::*;

use super::{TextScale as _, tabular, u};
use crate::theme::p;

/// The last seconds turn the ring to the warning color; the number inside says
/// the same.
const LAST_SECONDS: u32 = 5;

pub fn ring(seconds_left: u32, period: u32, cx: &App) -> impl IntoElement {
    let palette = p(cx);
    let part = seconds_left as f32 / period.max(1) as f32;
    let color = if seconds_left <= LAST_SECONDS {
        palette.warning_text
    } else {
        palette.accent
    };
    let track = palette.surface_active;
    div()
        .relative()
        .size(u(32.))
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .child(
            canvas(
                |_, _, _| {},
                move |bounds, _, window, _| {
                    arc(bounds, 1., track, window);
                    arc(bounds, part, color, window);
                },
            )
            .absolute()
            .inset_0()
            .size_full(),
        )
        .child(
            div()
                .second_line(cx)
                .text_size(u(11.5))
                .font_features(tabular())
                .child(seconds_left.to_string()),
        )
}

/// Clockwise from the top.
fn arc(bounds: Bounds<Pixels>, part: f32, color: Rgba, window: &mut Window) {
    let stroke = bounds.size.width * 0.08;
    let radius = (bounds.size.width - stroke) / 2.;
    let at = |turn: f32| {
        let angle = turn * TAU;
        bounds.center() + point(radius * angle.sin(), -radius * angle.cos())
    };
    let mut path = PathBuilder::stroke(stroke);
    path.move_to(at(0.));
    // Halves, because an arc from a point to itself has no direction.
    let part = part.clamp(0., 1.);
    if part > 0.5 {
        path.arc_to(point(radius, radius), px(0.), false, true, at(0.5));
    }
    path.arc_to(point(radius, radius), px(0.), false, true, at(part));
    if let Ok(path) = path.build() {
        window.paint_path(path, color);
    }
}

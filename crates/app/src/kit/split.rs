//! The edge between two panes, to drag.

use gpui_kit::*;

use super::u;
use crate::theme::p;

/// Which edge is being dragged. Received by `on_drag_move` in the parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edge {
    Sidebar,
    Detail,
}

struct Nothing;

impl Render for Nothing {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        Empty
    }
}

/// A line one pixel wide, with a wider area to grab when it is `movable`. Put
/// it between the panes.
pub fn handle(edge: Edge, movable: bool, cx: &App) -> impl IntoElement {
    let palette = p(cx);
    div()
        .relative()
        .w(px(1.))
        .h_full()
        .flex_none()
        .bg(palette.outline)
        .children(movable.then(|| {
            div()
                .id(("split", edge as usize))
                .group("split")
                .absolute()
                .top_0()
                .bottom_0()
                .left(u(-4.))
                .w(u(9.))
                .occlude()
                .cursor_col_resize()
                .child(
                    div()
                        .absolute()
                        .top_0()
                        .bottom_0()
                        .left(u(3.))
                        .w(u(3.))
                        .invisible()
                        .group_hover("split", |line| line.visible())
                        .bg(palette.control),
                )
                .on_drag(edge, |_, _, _, cx| cx.new(|_| Nothing))
        }))
}

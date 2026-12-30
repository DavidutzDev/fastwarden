//! Keeps the control that has the focus on screen in a long form. The library
//! scrolls to a text cursor, but Tab also stops on buttons and menus.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    rc::Rc,
};

use gpui_kit::*;

use super::u;

pub struct Follow {
    pub scroll: ScrollHandle,
    /// One handle per part of the form, to ask whether the focus is in it.
    parts: RefCell<HashMap<SharedString, FocusHandle>>,
    focused: Option<WeakFocusHandle>,
    /// The focus moved, and nothing scrolled to it yet.
    moved: Rc<Cell<bool>>,
}

impl Default for Follow {
    fn default() -> Self {
        Self {
            scroll: ScrollHandle::new(),
            parts: RefCell::default(),
            focused: None,
            moved: Rc::default(),
        }
    }
}

impl Follow {
    /// Call first in `render`. A focus change draws the whole window again.
    pub fn update(&mut self, window: &Window, cx: &App) {
        let focused = window.focused(cx).map(|handle| handle.downgrade());
        if focused != self.focused {
            // What the pointer pressed is on screen already.
            self.moved
                .set(focused.is_some() && window.last_input_was_keyboard());
            self.focused = focused;
        }
    }

    fn handle(&self, id: SharedString, cx: &App) -> FocusHandle {
        self.parts
            .borrow_mut()
            .entry(id)
            .or_insert_with(|| cx.focus_handle())
            .clone()
    }

    /// Moves the focus to a part that has no field of its own to take it, and
    /// scrolls there.
    pub fn show(&self, id: impl Into<SharedString>, window: &mut Window, cx: &mut App) {
        self.handle(id.into(), cx).focus(window, cx);
    }

    /// Scrolls to the focus on the next frame, however it got there.
    pub fn show_focus(&mut self) {
        self.focused = None;
        self.moved.set(true);
    }

    /// Wraps one part of the form.
    pub fn part(&self, id: impl Into<SharedString>, content: impl IntoElement, cx: &App) -> Div {
        let handle = self.handle(id.into(), cx);
        let (scroll, moved, part) = (self.scroll.clone(), self.moved.clone(), handle.clone());
        div()
            .relative()
            .min_w_0()
            .track_focus(&handle)
            .child(content)
            .child(
                canvas(
                    move |bounds, window, cx| {
                        if !moved.get() || !part.contains_focused(window, cx) {
                            return;
                        }
                        moved.set(false);
                        let view = scroll.bounds();
                        let margin = u(12.).to_pixels(window.rem_size());
                        let above = view.top() + margin - bounds.top();
                        let below = bounds.bottom() + margin - view.bottom();
                        let mut offset = scroll.offset();
                        if above > px(0.) {
                            offset.y += above;
                        } else if below > px(0.) {
                            // The top stays visible when the part is too tall.
                            offset.y -= below.min(-above);
                        } else {
                            return;
                        }
                        offset.y = offset.y.clamp(-scroll.max_offset().y, px(0.));
                        scroll.set_offset(offset);
                        window.on_next_frame(|window, _| window.refresh());
                    },
                    |_, _, _, _| {},
                )
                .absolute()
                .inset_0(),
            )
    }
}

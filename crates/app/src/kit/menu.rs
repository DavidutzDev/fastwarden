//! Menus and context menus. Keyboard, submenus and placement come from the
//! component library; the rows are ours, so every menu has the same height,
//! icons and red.

use std::rc::Rc;

use gpui_kit::{
    component::menu::{PopupMenu, PopupMenuItem},
    prelude::FluentBuilder as _,
    *,
};

use super::{Icon, TextScale as _, u};
use crate::theme::p;

pub struct Entry {
    icon: Option<Icon>,
    label: SharedString,
    detail: Option<SharedString>,
    danger: bool,
    checked: Option<bool>,
    action: Option<Box<dyn Action>>,
}

/// A row with an icon. Pass it to [`Rows::entry`].
pub fn entry(icon: Icon, label: impl Into<SharedString>) -> Entry {
    Entry {
        icon: Some(icon),
        ..choice(label, false)
    }
    .unchecked()
}

/// A row that is on or off. The check sits where other rows have an icon.
pub fn choice(label: impl Into<SharedString>, checked: bool) -> Entry {
    Entry {
        icon: None,
        label: label.into(),
        detail: None,
        danger: false,
        checked: Some(checked),
        action: None,
    }
}

impl Entry {
    fn unchecked(mut self) -> Self {
        self.checked = None;
        self
    }

    /// Shows `icon` while the row is not checked.
    pub fn or_icon(mut self, icon: Icon) -> Self {
        if self.checked == Some(false) {
            self.icon = Some(icon);
        }
        self
    }

    pub fn danger(mut self) -> Self {
        self.danger = true;
        self
    }

    /// A quieter second text, such as an account's server.
    pub fn detail(mut self, text: impl Into<SharedString>) -> Self {
        self.detail = Some(text.into());
        self
    }

    /// Shows the key bound to `action` at the end of the row.
    pub fn key(mut self, action: impl Action) -> Self {
        self.action = Some(Box::new(action));
        self
    }

    fn row(self) -> PopupMenuItem {
        let Self {
            icon,
            label,
            detail,
            danger,
            checked,
            action,
        } = self;
        let name = label.clone();
        PopupMenuItem::element(move |_, cx| {
            let palette = p(cx);
            let icon = icon.or(checked.filter(|on| *on).map(|_| Icon::Check));
            div()
                .flex()
                .flex_1()
                .items_center()
                .min_w_0()
                .gap(u(10.))
                .py(u(6.))
                .pl(u(2.))
                .pr(u(8.))
                .body()
                .when(danger, |row| row.text_color(palette.danger_text))
                .child(
                    div()
                        .size(u(18.))
                        .flex_none()
                        .when_some(icon, |slot, icon| {
                            let glyph = icon.draw(18.);
                            slot.child(if danger {
                                glyph
                            } else {
                                glyph.text_color(palette.secondary)
                            })
                        }),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w_0()
                        .child(div().one_line().child(label.clone()))
                        .when_some(detail.clone(), |text, detail| {
                            text.child(div().second_line(cx).one_line().child(detail))
                        }),
                )
        })
        .accessibility_label(name)
        .when_some(action, |item, action| item.action(action))
    }
}

pub trait Rows: Sized {
    fn entry(self, entry: Entry, on_click: impl Fn(&mut Window, &mut App) + 'static) -> Self;
    fn heading(self, text: impl Into<SharedString>) -> Self;
}

impl Rows for PopupMenu {
    fn entry(self, entry: Entry, on_click: impl Fn(&mut Window, &mut App) + 'static) -> Self {
        // The binding is only shown: `on_click` does the work, so a menu acts
        // on its own item and not on whatever has the focus.
        //
        // It works once the menu has given the focus back. A dialog opened
        // before that would return the focus to the menu, which is gone.
        let on_click = Rc::new(on_click);
        self.item(entry.row().on_click(move |_, window, cx| {
            let on_click = on_click.clone();
            window.defer(cx, move |window, cx| on_click(window, cx));
        }))
    }

    fn heading(self, text: impl Into<SharedString>) -> Self {
        let text = text.into();
        self.item(
            PopupMenuItem::element(move |_, cx| {
                div()
                    .section_title(cx)
                    .py(u(5.))
                    .px(u(2.))
                    .child(text.clone())
            })
            .disabled(true),
        )
    }
}

/// Widths that fit both languages without jumping between menus.
pub fn sized(menu: PopupMenu) -> PopupMenu {
    menu.min_w(px(228.)).max_w(px(340.))
}

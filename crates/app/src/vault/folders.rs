//! Creating, renaming and deleting folders.

use fastwarden_core::model::Uuid;
use gpui_kit::{
    component::input::{InputEvent, InputState},
    *,
};

use crate::{
    errors,
    kit::{Icon, TextScale as _, Tone, button, button::row, dialog, input, toast, u},
    shell::{Shell, act},
    theme::p,
    tr,
};

/// Where to put `items`.
struct Chooser {
    items: Vec<Uuid>,
    current: Option<Uuid>,
    focus: FocusHandle,
}

pub fn choose(items: Vec<Uuid>, current: Option<Uuid>, window: &mut Window, cx: &mut App) {
    let view = cx.new(|cx| Chooser {
        items,
        current,
        focus: cx.focus_handle(),
    });
    dialog::open(view, 420., window, cx);
}

impl Focusable for Chooser {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for Chooser {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = p(cx);
        let shell = Shell::global(cx);
        let mut rows = vec![(None, tr!("no-folder"), 0)];
        if let Some(tree) = shell.read(cx).vault.read(cx).tree() {
            rows.extend(
                tree.folders
                    .iter()
                    .map(|node| (Some(node.id), node.label.clone(), node.depth)),
            );
        }
        let rows = rows.into_iter().map(|(folder, name, depth)| {
            let on = folder == self.current;
            let icon = if on { Icon::Check } else { Icon::Folder };
            row(SharedString::from(format!("{folder:?}")), name.clone(), cx)
                .h(u(38.))
                .bg(transparent_black())
                .child(
                    div()
                        .size_full()
                        .flex()
                        .items_center()
                        .gap(u(10.))
                        .pl(u(12. + depth as f32 * 18.))
                        .pr(u(12.))
                        .body()
                        .child(icon.draw(18.).text_color(if on {
                            palette.text
                        } else {
                            palette.secondary
                        }))
                        .child(div().flex_1().one_line().text_left().child(name)),
                )
                .on_click(cx.listener(move |this, _, window, cx| {
                    component::WindowExt::close_dialog(window, cx);
                    super::actions::move_to_folder(this.items.clone(), folder, window, cx);
                }))
        });
        dialog::frame(
            tr!("move-to-folder"),
            div()
                .id("folders")
                .track_focus(&self.focus)
                .max_h(u(340.))
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap(u(1.))
                .children(rows),
            [
                button("new", tr!("new-folder"), Tone::Plain, cx).on_click(cx.listener(
                    |this, _, window, cx| {
                        component::WindowExt::close_dialog(window, cx);
                        let items = this.items.clone();
                        window.defer(cx, move |window, cx| create(items, window, cx));
                    },
                )),
                button("cancel", tr!("cancel"), Tone::Plain, cx)
                    .on_click(|_, window, cx| component::WindowExt::close_dialog(window, cx)),
            ],
            cx,
        )
    }
}

struct FolderDialog {
    /// `None` for a new folder.
    id: Option<Uuid>,
    /// The new folder, once it exists. Moving the items can still fail, and
    /// trying again must not make a second one.
    made: Option<Uuid>,
    /// Items to put into the new folder.
    items: Vec<Uuid>,
    name: Entity<InputState>,
    error: Option<SharedString>,
    busy: bool,
    _enter: Subscription,
}

/// `items` move into the new folder once it exists.
pub fn create(items: Vec<Uuid>, window: &mut Window, cx: &mut App) {
    open(None, String::new(), items, window, cx);
}

pub fn rename(id: Uuid, name: SharedString, window: &mut Window, cx: &mut App) {
    open(Some(id), name.to_string(), Vec::new(), window, cx);
}

pub fn delete(id: Uuid, name: SharedString, window: &mut Window, cx: &mut App) {
    dialog::confirm(
        tr!("delete-folder-title", folder = name.as_ref()),
        tr!("delete-folder-text"),
        tr!("delete-folder"),
        true,
        window,
        cx,
        move |window, cx| {
            let backend = Shell::global(cx).read(cx).backend.clone();
            act(
                async move { backend.delete_folder(id).await },
                Some(tr!("folder-deleted")),
                window,
                cx,
            );
        },
    );
}

fn open(id: Option<Uuid>, name: String, items: Vec<Uuid>, window: &mut Window, cx: &mut App) {
    let view = cx.new(|cx| {
        let state = input::text("", window, cx);
        state.update(cx, |state, cx| state.set_value(name, window, cx));
        let enter = cx.subscribe_in(
            &state,
            window,
            |this: &mut FolderDialog, _, event, window, cx| match event {
                InputEvent::PressEnter { .. } => this.save(window, cx),
                InputEvent::Change => {
                    this.error = None;
                    cx.notify();
                }
                _ => {}
            },
        );
        FolderDialog {
            id,
            made: None,
            items,
            name: state,
            error: None,
            busy: false,
            _enter: enter,
        }
    });
    dialog::open(view, 420., window, cx);
}

impl FolderDialog {
    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = self.name.read(cx).value().trim().to_owned();
        if self.busy {
            return;
        }
        if name.is_empty() {
            self.error = Some(tr!("folder-needs-name"));
            return cx.notify();
        }
        self.busy = true;
        cx.notify();
        let backend = Shell::global(cx).read(cx).backend.clone();
        let (id, items) = (self.id.or(self.made), self.items.clone());
        cx.spawn_in(window, async move |this, cx| {
            let result = async {
                let folder = backend.save_folder(id, name).await?;
                let _ = this.update(cx, |this, _| this.made = Some(folder));
                if items.is_empty() {
                    Ok(())
                } else {
                    backend.move_to_folder(items, Some(folder)).await
                }
            }
            .await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match result {
                    Ok(()) => {
                        component::WindowExt::close_dialog(window, cx);
                        toast::done(tr!("folder-saved"), window, cx);
                    }
                    Err(error) => this.error = Some(errors::text(&error)),
                }
                cx.notify();
            });
        })
        .detach();
    }
}

impl Focusable for FolderDialog {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.name.focus_handle(cx)
    }
}

impl Render for FolderDialog {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (title, action) = match self.id {
            None => (tr!("new-folder"), tr!("create-folder")),
            Some(_) => (tr!("rename-folder"), tr!("rename")),
        };
        dialog::frame(
            title,
            input::labeled(tr!("folder-name"), &self.name)
                .help(tr!("folder-help"))
                .error(self.error.clone()),
            [
                button("cancel", tr!("cancel"), Tone::Plain, cx)
                    .on_click(|_, window, cx| component::WindowExt::close_dialog(window, cx)),
                button("save", action, Tone::Primary, cx)
                    .loading(self.busy)
                    .on_click(cx.listener(|this, _, window, cx| this.save(window, cx))),
            ],
            cx,
        )
    }
}

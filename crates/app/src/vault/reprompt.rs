//! "Ask for the master password" before the secrets of an item are used.

use fastwarden_core::model::Uuid;
use gpui_kit::{
    component::input::{InputEvent, InputState},
    *,
};

use crate::{
    errors,
    kit::{TextScale as _, Tone, button, dialog, input},
    shell::Shell,
    theme::p,
    tr,
};

type Then = Box<dyn FnOnce(&mut Window, &mut App)>;

struct Reprompt {
    item: Uuid,
    password: Entity<InputState>,
    error: Option<SharedString>,
    busy: bool,
    then: Option<Then>,
    _enter: Subscription,
}

pub fn ask(
    item: Uuid,
    window: &mut Window,
    cx: &mut App,
    then: impl FnOnce(&mut Window, &mut App) + 'static,
) {
    let view = cx.new(|cx| {
        let password = input::secret(window, cx);
        let enter = cx.subscribe_in(
            &password,
            window,
            |this: &mut Reprompt, _, event, window, cx| match event {
                InputEvent::PressEnter { .. } => this.submit(window, cx),
                InputEvent::Change => {
                    this.error = None;
                    cx.notify();
                }
                _ => {}
            },
        );
        Reprompt {
            item,
            password,
            error: None,
            busy: false,
            then: Some(Box::new(then)),
            _enter: enter,
        }
    });
    dialog::open(view, 420., window, cx);
}

impl Reprompt {
    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let password = self.password.read(cx).value();
        if self.busy || password.is_empty() {
            return;
        }
        self.busy = true;
        cx.notify();
        let backend = Shell::global(cx).read(cx).backend.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = backend.verify_password(password.as_ref().into()).await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                cx.notify();
                match result {
                    Ok(()) => {
                        let item = this.item;
                        let vault = Shell::global(cx).read(cx).vault.clone();
                        vault.update(cx, |vault, cx| vault.approve(item, cx));
                        component::WindowExt::close_dialog(window, cx);
                        if let Some(then) = this.then.take() {
                            window.defer(cx, then);
                        }
                    }
                    Err(error) => {
                        this.error = Some(errors::text(&error));
                        this.password.update(cx, |password, cx| {
                            password.select_all(window, cx);
                            password.focus(window, cx);
                        });
                    }
                }
            });
        })
        .detach();
    }
}

impl Focusable for Reprompt {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.password.focus_handle(cx)
    }
}

impl Render for Reprompt {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        dialog::frame(
            tr!("reprompt-title"),
            div()
                .flex()
                .flex_col()
                .gap(crate::kit::u(16.))
                .child(
                    div()
                        .body()
                        .text_color(p(cx).secondary)
                        .child(tr!("reprompt-text")),
                )
                .child(
                    input::labeled(tr!("master-password"), &self.password)
                        .secret()
                        .error(self.error.clone()),
                ),
            [
                button("cancel", tr!("cancel"), Tone::Plain, cx)
                    .on_click(|_, window, cx| component::WindowExt::close_dialog(window, cx)),
                button("confirm", tr!("continue"), Tone::Primary, cx)
                    .loading(self.busy)
                    .on_click(cx.listener(|this, _, window, cx| this.submit(window, cx))),
            ],
            cx,
        )
    }
}

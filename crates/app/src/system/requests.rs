//! Another device asks to be let in: a desktop notification, and a dialog with
//! the fingerprint phrase in our window.

use fastwarden_core::{Error, LoginRequest, model::Uuid};
use gpui_kit::{
    component::{Disableable as _, WindowExt as _},
    *,
};

use crate::{
    app, errors, format,
    kit::{Icon, TextScale as _, Tone, button, dialog, input, toast, u},
    shell::Shell,
    theme::{MONO, p},
    tr,
};

pub struct Requests {
    /// Waiting for an answer, the newest last. Those the user closed stay in the
    /// settings' list of devices.
    waiting: Vec<LoginRequest>,
    /// The one in the dialog.
    shown: Option<Uuid>,
}

const TAG: &str = "login-request-";

impl Requests {
    pub fn new(cx: &mut Context<Self>) -> Self {
        let this = cx.weak_entity();
        cx.on_system_notification_response(move |response, cx| {
            if response.tag.starts_with(TAG) {
                app::show_window(None, cx);
                let _ = this.update(cx, |this, cx| this.show_next(cx));
            }
        });
        let shell = Shell::global(cx);
        // A locked vault opens later, and a closed window too.
        cx.observe(&shell, |this, shell, cx| {
            if shell.read(cx).is_unlocked() {
                this.show_next(cx);
            } else {
                // Locking closed the dialogs.
                this.shown = None;
            }
        })
        .detach();
        Self {
            waiting: Vec::new(),
            shown: None,
        }
    }

    pub fn arrived(&mut self, request: LoginRequest, cx: &mut Context<Self>) {
        if self.waiting.iter().any(|other| other.id == request.id) {
            return;
        }
        // Without the phrase: a notification stays on lock screens and in logs.
        cx.show_system_notification(SystemNotification {
            tag: format!("{TAG}{}", request.id).into(),
            title: tr!("request-title"),
            body: tr!(
                "request-notification",
                device = request.device.as_str(),
                email = request.email.as_str()
            ),
            actions: Vec::new(),
        });
        self.waiting.push(request);
        self.show_next(cx);
    }

    pub fn show(&mut self, request: LoginRequest, cx: &mut Context<Self>) {
        self.waiting.retain(|other| other.id != request.id);
        self.waiting.push(request);
        self.show_next(cx);
    }

    fn show_next(&mut self, cx: &mut Context<Self>) {
        if self.shown.is_some() || !app::has_window(cx) || !self.may_show(cx) {
            return;
        }
        let Some(request) = self.waiting.last().cloned() else {
            return;
        };
        self.shown = Some(request.id);
        let this = cx.entity();
        app::with_window(cx, move |window, cx| {
            let view = cx.new(|cx| {
                // However the dialog went away, Escape included.
                cx.on_release(|view: &mut RequestView, cx| view.released(cx))
                    .detach();
                RequestView {
                    requests: this,
                    request,
                    busy: false,
                    error: None,
                    focus: cx.focus_handle(),
                }
            });
            dialog::open(view, 460., window, cx);
        });
    }

    fn may_show(&self, cx: &App) -> bool {
        Shell::global(cx).read(cx).is_unlocked()
    }

    fn closed(&mut self, id: Uuid, cx: &mut Context<Self>) {
        self.waiting.retain(|request| request.id != id);
        if self.shown == Some(id) {
            self.shown = None;
            cx.dismiss_system_notification(&format!("{TAG}{id}"))
                .detach();
            self.show_next(cx);
        }
        cx.notify();
    }
}

struct RequestView {
    requests: Entity<Requests>,
    request: LoginRequest,
    busy: bool,
    error: Option<SharedString>,
    focus: FocusHandle,
}

impl RequestView {
    fn answer(&mut self, approve: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.error = None;
        cx.notify();
        let backend = Shell::global(cx).read(cx).backend.clone();
        let request = self.request.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = backend.answer_login_request(request, approve).await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match result {
                    Ok(()) => {
                        window.close_dialog(cx);
                        toast::done(
                            if approve {
                                tr!("request-approved")
                            } else {
                                tr!("request-refused")
                            },
                            window,
                            cx,
                        );
                        this.done(cx);
                    }
                    Err(Error::NotFound) => {
                        window.close_dialog(cx);
                        toast::failed(tr!("request-gone"), window, cx);
                        this.done(cx);
                    }
                    Err(error) => this.error = Some(errors::text(&error)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn released(&self, cx: &mut App) {
        // Locking and closing the window are no answer. It comes back after them.
        if Shell::global(cx).read(cx).is_unlocked() && app::has_window(cx) {
            self.done(cx);
        } else {
            self.requests
                .update(cx, |requests, _| requests.shown = None);
        }
    }

    fn done(&self, cx: &mut App) {
        let id = self.request.id;
        self.requests
            .update(cx, |requests, cx| requests.closed(id, cx));
    }
}

impl Focusable for RequestView {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for RequestView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = p(cx);
        let request = &self.request;
        let place = match &request.location {
            Some(location) => format!("{}, {location}", request.ip),
            None => request.ip.clone(),
        };
        let rows = [
            (tr!("request-device"), request.device.clone()),
            (tr!("request-place"), place),
            (
                tr!("request-time"),
                format::date_time(request.created_at).to_string(),
            ),
        ];
        dialog::frame(
            tr!("request-title"),
            div()
                .flex()
                .flex_col()
                .gap(u(16.))
                .child(
                    div()
                        .body()
                        .text_color(palette.secondary)
                        .child(tr!("request-text", email = request.email.as_str())),
                )
                .child(
                    div()
                        .rounded(u(8.))
                        .bg(palette.surface)
                        .p(u(14.))
                        .flex()
                        .gap(u(12.))
                        .child(Icon::Fingerprint.draw(20.).text_color(palette.secondary))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(div().second_line(cx).child(tr!("fingerprint-phrase")))
                                .child(
                                    div()
                                        .body()
                                        .font_family(MONO)
                                        .child(request.fingerprint.clone()),
                                ),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(u(6.))
                        .children(rows.map(|(label, value)| {
                            div()
                                .flex()
                                .gap(u(12.))
                                .child(div().second_line(cx).w(u(84.)).flex_none().child(label))
                                .child(div().flex_1().min_w_0().body().child(value))
                        })),
                )
                .children(self.error.clone().map(|error| input::error_line(error, cx))),
            [
                button("refuse", tr!("refuse"), Tone::Plain, cx)
                    .track_focus(&self.focus)
                    .disabled(self.busy)
                    .on_click(cx.listener(|this, _, window, cx| this.answer(false, window, cx))),
                button("approve", tr!("request-approve"), Tone::Primary, cx)
                    .loading(self.busy)
                    .on_click(cx.listener(|this, _, window, cx| this.answer(true, window, cx))),
            ],
            cx,
        )
    }
}

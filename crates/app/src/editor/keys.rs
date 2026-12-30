//! Reading SSH keys: from the clipboard, from a file, and the question for the
//! passphrase of a protected one.

use std::{path::Path, rc::Rc};

use fastwarden_core::model::{Secret, SshKey};
use fastwarden_transfer::ssh_keys::{self, SshKeyError};
use gpui_kit::{
    component::{
        WindowExt as _,
        input::{InputEvent, InputState},
    },
    *,
};

use crate::{
    kit::{TextScale as _, Tone, button, dialog, input, input::labeled, u},
    theme::p,
    tr,
};

/// No private key comes near this.
const MAX_FILE: u64 = 1024 * 1024;

type Then = Rc<dyn Fn(Result<SshKey, SharedString>, &mut Window, &mut App)>;

fn problem(error: SshKeyError) -> SharedString {
    match error {
        SshKeyError::PassphraseNeeded => tr!("key-passphrase-needed"),
        SshKeyError::WrongPassphrase => tr!("key-passphrase-wrong"),
        SshKeyError::Unsupported => tr!("key-unsupported"),
        SshKeyError::Invalid => tr!("key-invalid"),
    }
}

pub fn read_file(path: &Path) -> Result<Secret, SharedString> {
    let read = || {
        if std::fs::metadata(path)?.len() > MAX_FILE {
            return Ok(None);
        }
        std::fs::read_to_string(path).map(Some)
    };
    match read() {
        Ok(Some(text)) => Ok(text.into()),
        Ok(None) => Err(tr!("key-invalid")),
        // A binary file is not text, and not a key either.
        Err(error) if error.kind() == std::io::ErrorKind::InvalidData => Err(tr!("key-invalid")),
        Err(error) => {
            tracing::warn!("key file: {error}");
            Err(tr!("key-unreadable"))
        }
    }
}

/// Reads the key in `text`, after its passphrase when it has one. `then` runs
/// once, unless the user closes the question.
pub fn import(
    text: Secret,
    window: &mut Window,
    cx: &mut App,
    then: impl Fn(Result<SshKey, SharedString>, &mut Window, &mut App) + 'static,
) {
    let then: Then = Rc::new(then);
    // Off the main thread: a passphrase is slow to check on purpose.
    let result = {
        let text = text.clone();
        cx.background_spawn(async move { ssh_keys::import(&text, None) })
    };
    window
        .spawn(cx, async move |cx| {
            let result = result.await;
            let _ = cx.update(|window, cx| match result {
                Err(SshKeyError::PassphraseNeeded) => ask(text, then, window, cx),
                result => then(result.map_err(problem), window, cx),
            });
        })
        .detach();
}

struct Passphrase {
    text: Secret,
    typed: Entity<InputState>,
    error: Option<SharedString>,
    busy: bool,
    then: Then,
    _enter: Subscription,
}

fn ask(text: Secret, then: Then, window: &mut Window, cx: &mut App) {
    let view = cx.new(|cx| {
        let typed = input::secret(window, cx);
        let enter = cx.subscribe_in(
            &typed,
            window,
            |this: &mut Passphrase, _, event, window, cx| match event {
                InputEvent::PressEnter { .. } => this.open(window, cx),
                InputEvent::Change => {
                    this.error = None;
                    cx.notify();
                }
                _ => {}
            },
        );
        Passphrase {
            text,
            typed,
            error: None,
            busy: false,
            then,
            _enter: enter,
        }
    });
    dialog::open(view, 420., window, cx);
}

impl Passphrase {
    fn open(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let typed = Secret::from(self.typed.read(cx).value().as_ref());
        if self.busy {
            return;
        }
        if typed.is_empty() {
            self.error = Some(tr!("key-passphrase-needed"));
            return cx.notify();
        }
        self.busy = true;
        cx.notify();
        let text = self.text.clone();
        let result = cx.background_spawn(async move { ssh_keys::import(&text, Some(&typed)) });
        cx.spawn_in(window, async move |this, cx| {
            let result = result.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                cx.notify();
                match result {
                    Err(SshKeyError::WrongPassphrase) => {
                        this.error = Some(problem(SshKeyError::WrongPassphrase));
                    }
                    result => {
                        window.close_dialog(cx);
                        let then = this.then.clone();
                        window.defer(cx, move |window, cx| {
                            then(result.map_err(problem), window, cx);
                        });
                    }
                }
            });
        })
        .detach();
    }
}

impl Focusable for Passphrase {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.typed.focus_handle(cx)
    }
}

impl Render for Passphrase {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content = div()
            .flex()
            .flex_col()
            .gap(u(16.))
            .child(
                div()
                    .body()
                    .text_color(p(cx).secondary)
                    .child(tr!("key-passphrase-text")),
            )
            .child(
                labeled(tr!("key-passphrase"), &self.typed)
                    .secret()
                    .error(self.error.clone())
                    .disabled(self.busy),
            );
        dialog::frame(
            tr!("key-passphrase-title"),
            content,
            [
                button("cancel", tr!("cancel"), Tone::Plain, cx)
                    .on_click(|_, window, cx| window.close_dialog(cx)),
                button("import", tr!("key-import"), Tone::Primary, cx)
                    .loading(self.busy)
                    .on_click(cx.listener(|this, _, window, cx| this.open(window, cx))),
            ],
            cx,
        )
    }
}

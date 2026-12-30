//! The global shortcut of quick access, through the desktop portal. The desktop
//! decides on the keys; the settings only show them.

use fastwarden_platform::portal::{BoundShortcuts, Portal, PortalError, Shortcut, ShortcutEvent};
use gpui_kit::*;

use super::{local::Local, on_runtime};
use crate::{quick_access, tr};

const QUICK_ACCESS: &str = "quick-access";
const SUGGESTED: &str = "CTRL+ALT+space";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Off,
    /// The desktop may be asking the user.
    Asking,
    /// The keys in the desktop's words. Empty when it does not tell.
    On(SharedString),
    Refused,
    /// This desktop has no such portal.
    Unavailable,
}

pub struct Shortcuts {
    local: Entity<Local>,
    pub status: Status,
    start: usize,
    bound: Option<BoundShortcuts>,
    _follows: Subscription,
}

impl Shortcuts {
    pub fn new(local: Entity<Local>, cx: &mut Context<Self>) -> Self {
        let mut shortcuts = Self {
            _follows: cx.observe(&local, |this, _, cx| this.follow(cx)),
            local,
            status: Status::Off,
            start: 0,
            bound: None,
        };
        shortcuts.follow(cx);
        shortcuts
    }

    fn follow(&mut self, cx: &mut Context<Self>) {
        let wanted = self.local.read(cx).get().global_shortcut;
        if wanted == (self.status != Status::Off) {
            return;
        }
        self.start += 1;
        self.bound = None;
        self.status = Status::Off;
        if wanted {
            self.status = Status::Asking;
            self.bind(cx);
        }
        cx.notify();
    }

    fn bind(&mut self, cx: &mut Context<Self>) {
        let start = self.start;
        let shortcut = Shortcut {
            id: QUICK_ACCESS.into(),
            description: tr!("quick-access-open").to_string(),
            trigger: Some(SUGGESTED.into()),
        };
        cx.spawn(async move |this, cx| {
            let bound =
                on_runtime(
                    async move { Portal::connect().await?.bind_shortcuts(&[shortcut]).await },
                )
                .await;
            let events = this.update(cx, |this, cx| {
                if this.start != start {
                    return None;
                }
                cx.notify();
                match bound {
                    Ok((bound, events)) => {
                        let keys = bound.triggers().first().map(|t| t.keys.clone());
                        this.status = Status::On(keys.unwrap_or_default().into());
                        this.bound = Some(bound);
                        Some(events)
                    }
                    Err(PortalError::Refused) => {
                        this.status = Status::Refused;
                        None
                    }
                    Err(error) => {
                        tracing::info!("no global shortcut: {error}");
                        this.status = Status::Unavailable;
                        None
                    }
                }
            });
            let Ok(Some(mut events)) = events else { return };
            while let Some(event) = events.recv().await {
                let done = this.update(cx, |this, cx| {
                    match event {
                        ShortcutEvent::Pressed { .. } => cx.defer(quick_access::toggle),
                        ShortcutEvent::Changed(triggers) => {
                            let keys = triggers.first().map(|t| t.keys.clone());
                            this.status = Status::On(keys.unwrap_or_default().into());
                        }
                        ShortcutEvent::Closed => {
                            this.bound = None;
                            this.status = Status::Refused;
                        }
                    }
                    cx.notify();
                });
                if done.is_err() {
                    return;
                }
            }
        })
        .detach();
    }
}

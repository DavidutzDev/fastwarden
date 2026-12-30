//! Global shortcuts and running in the background, through xdg-desktop-portal.
//!
//! Which portals work depends on the desktop, so every call can fail with
//! [`PortalError::Unavailable`] and the app should then hide the setting.

use std::time::Duration;

use ashpd::{
    AppID,
    desktop::{
        ResponseError,
        background::{BackgroundProxy, BackgroundRequestOptions},
        global_shortcuts::{BindShortcutsOptions, GlobalShortcuts, NewShortcut},
    },
};
use futures_util::StreamExt;
use tokio::sync::{mpsc, oneshot};
use zbus::Connection;

#[derive(Debug, thiserror::Error)]
pub enum PortalError {
    #[error("the user refused")]
    Refused,
    #[error("this desktop does not offer it: {0}")]
    Unavailable(ashpd::Error),
}

impl From<ashpd::Error> for PortalError {
    fn from(error: ashpd::Error) -> Self {
        match error {
            ashpd::Error::Response(ResponseError::Cancelled) => Self::Refused,
            other => Self::Unavailable(other),
        }
    }
}

/// A connection to the portals under our application id.
#[derive(Clone, Debug)]
pub struct Portal {
    connection: Connection,
}

impl Portal {
    pub async fn connect() -> Result<Self, PortalError> {
        let connection = Connection::session().await.map_err(ashpd::Error::from)?;
        Ok(Self::with_connection(connection).await)
    }

    /// The connection must not have made a portal call before.
    pub async fn with_connection(connection: Connection) -> Self {
        // Outside a sandbox the portals guess who asks, from the systemd unit. This
        // tells them. It needs an installed desktop file and a recent portal, and
        // without it the calls still work, under a guessed or empty name.
        let registered = async {
            ashpd::register_host_app_with_connection(
                connection.clone(),
                AppID::try_from(crate::APP_ID)?,
            )
            .await
        };
        if let Err(error) = registered.await {
            tracing::debug!(%error, "the portal did not take the application id");
        }
        Self { connection }
    }

    pub(crate) fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Asks to run without a window, and to start with the session if `autostart`.
    /// `command` starts the app. The portal writes the autostart entry itself.
    pub async fn request_background(
        &self,
        reason: &str,
        autostart: bool,
        command: &[&str],
    ) -> Result<BackgroundGrant, PortalError> {
        let options = BackgroundRequestOptions::default()
            .set_reason(reason)
            .set_auto_start(autostart)
            .set_command(command);
        let proxy = BackgroundProxy::with_connection(self.connection.clone()).await?;
        let granted = proxy.request_background(None, options).await?.response()?;
        Ok(BackgroundGrant {
            background: granted.run_in_background(),
            autostart: granted.auto_start(),
        })
    }

    /// Registers the shortcuts. The desktop may ask the user, and decides which
    /// keys they get. They work until the returned handle is dropped.
    pub async fn bind_shortcuts(
        &self,
        shortcuts: &[Shortcut],
    ) -> Result<(BoundShortcuts, mpsc::UnboundedReceiver<ShortcutEvent>), PortalError> {
        let portal = GlobalShortcuts::with_connection(self.connection.clone()).await?;
        let mut activated = portal.receive_activated().await?;
        let mut changed = portal.receive_shortcuts_changed().await?;
        let session = portal.create_session(Default::default()).await?;
        let wanted: Vec<_> = shortcuts
            .iter()
            .map(|s| {
                NewShortcut::new(&s.id, &s.description).preferred_trigger(s.trigger.as_deref())
            })
            .collect();
        let bound = portal
            .bind_shortcuts(&session, &wanted, None, BindShortcutsOptions::default())
            .await?;
        let bound = bound
            .response()?
            .shortcuts()
            .iter()
            .map(Trigger::new)
            .collect();

        let (events, receiver) = mpsc::unbounded_channel();
        let (stop, mut stopped) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let mut closed = match session.receive_closed().await {
                Ok(closed) => closed.boxed(),
                Err(_) => futures_util::stream::pending().boxed(),
            };
            loop {
                let event = tokio::select! {
                    Some(signal) = activated.next() => {
                        let token = signal.options().get("activation_token");
                        ShortcutEvent::Pressed {
                            id: signal.shortcut_id().to_owned(),
                            activation_token: token.and_then(|token| token.downcast_ref::<&str>().ok()).map(Into::into),
                        }
                    }
                    Some(signal) = changed.next() => {
                        ShortcutEvent::Changed(signal.shortcuts().iter().map(Trigger::new).collect())
                    }
                    _ = closed.next() => ShortcutEvent::Closed,
                    () = events.closed() => break,
                    _ = &mut stopped => break,
                };
                let last = event == ShortcutEvent::Closed;
                if events.send(event).is_err() || last {
                    break;
                }
            }
            let _ = tokio::time::timeout(Duration::from_secs(1), session.close()).await;
        });
        Ok((
            BoundShortcuts {
                triggers: bound,
                _stop: stop,
            },
            receiver,
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackgroundGrant {
    pub background: bool,
    pub autostart: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shortcut {
    pub id: String,
    /// The desktop shows this to the user.
    pub description: String,
    /// The keys to suggest, such as `CTRL+ALT+space`, in the notation of the XDG
    /// shortcuts specification.
    pub trigger: Option<String>,
}

/// The keys that a shortcut really got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trigger {
    pub id: String,
    /// Written by the desktop for people. Can be empty.
    pub keys: String,
}

impl Trigger {
    fn new(shortcut: &ashpd::desktop::global_shortcuts::Shortcut) -> Self {
        Self {
            id: shortcut.id().to_owned(),
            keys: shortcut.trigger_description().to_owned(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShortcutEvent {
    Pressed {
        id: String,
        /// Lets the window take the focus on Wayland.
        activation_token: Option<String>,
    },
    /// The user changed the keys in the desktop's settings.
    Changed(Vec<Trigger>),
    /// The desktop ended the shortcuts. Bind them again to go on.
    Closed,
}

/// The shortcuts work while this and the event receiver exist.
#[derive(Debug)]
pub struct BoundShortcuts {
    triggers: Vec<Trigger>,
    _stop: oneshot::Sender<()>,
}

impl BoundShortcuts {
    /// The keys right after binding.
    pub fn triggers(&self) -> &[Trigger] {
        &self.triggers
    }
}

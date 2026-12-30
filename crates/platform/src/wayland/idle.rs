use std::time::Duration;

use tokio::sync::mpsc;
use wayland_client::{
    Connection, Dispatch, Proxy, QueueHandle, delegate_noop, protocol::wl_seat::WlSeat,
};
use wayland_protocols::ext::idle_notify::v1::client::{
    ext_idle_notification_v1::{self, ExtIdleNotificationV1},
    ext_idle_notifier_v1::{ExtIdleNotifierV1, REQ_GET_INPUT_IDLE_NOTIFICATION_SINCE},
};

use super::{Client, WaylandDisplay, WaylandError, Worker, ignore_registry};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleEvent {
    /// Nobody touched the computer for the whole timeout.
    Idle,
    /// The user is back.
    Active,
}

/// Tells when the user is away from the computer.
///
/// Where the compositor can, this ignores programs that keep the screen on: a
/// playing video does not prove that somebody is there.
#[derive(Debug)]
pub struct IdleMonitor {
    worker: Worker<Duration>,
}

impl IdleMonitor {
    pub async fn start(
        display: &WaylandDisplay,
        timeout: Duration,
    ) -> Result<(Self, mpsc::UnboundedReceiver<IdleEvent>), WaylandError> {
        let (events, receiver) = mpsc::unbounded_channel();
        let worker = Worker::start(
            "fastwarden-idle",
            display,
            move |_, globals, queue: &QueueHandle<State>| {
                let unsupported = |_| WaylandError::Unsupported("ext_idle_notifier_v1");
                let notifier = globals.bind(queue, 1..=2, ()).map_err(unsupported)?;
                let seat = globals
                    .bind(queue, 1..=1, ())
                    .map_err(|_| WaylandError::Unsupported("wl_seat"))?;
                let mut state = State {
                    notifier,
                    seat,
                    notification: None,
                    idle: false,
                    events,
                };
                state.command(timeout, queue);
                Ok(state)
            },
        )
        .await?;
        Ok((Self { worker }, receiver))
    }

    /// Starts counting anew with another timeout.
    pub fn set_timeout(&self, timeout: Duration) -> Result<(), WaylandError> {
        self.worker.send(timeout)
    }
}

struct State {
    notifier: ExtIdleNotifierV1,
    seat: WlSeat,
    notification: Option<ExtIdleNotificationV1>,
    idle: bool,
    events: mpsc::UnboundedSender<IdleEvent>,
}

impl State {
    fn set_idle(&mut self, idle: bool) {
        if std::mem::replace(&mut self.idle, idle) != idle {
            let _ = self.events.send(if idle {
                IdleEvent::Idle
            } else {
                IdleEvent::Active
            });
        }
    }
}

impl Client for State {
    type Command = Duration;

    fn command(&mut self, timeout: Duration, queue: &QueueHandle<Self>) {
        if let Some(old) = self.notification.take() {
            old.destroy();
            // The old notification can no longer say that the user came back.
            self.set_idle(false);
        }
        let timeout = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
        let notification = if self.notifier.version() >= REQ_GET_INPUT_IDLE_NOTIFICATION_SINCE {
            self.notifier
                .get_input_idle_notification(timeout, &self.seat, queue, ())
        } else {
            self.notifier
                .get_idle_notification(timeout, &self.seat, queue, ())
        };
        self.notification = Some(notification);
    }
}

ignore_registry!(State);
delegate_noop!(State: ExtIdleNotifierV1);

impl Dispatch<ExtIdleNotificationV1, ()> for State {
    fn event(
        state: &mut Self,
        notification: &ExtIdleNotificationV1,
        event: ext_idle_notification_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if state.notification.as_ref() != Some(notification) {
            return;
        }
        match event {
            ext_idle_notification_v1::Event::Idled => state.set_idle(true),
            ext_idle_notification_v1::Event::Resumed => state.set_idle(false),
            _ => {}
        }
    }
}

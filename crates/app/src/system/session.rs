//! Sleep, screen lock and idling, handed to the engine, which knows each
//! account's timeout.

use std::{
    collections::{HashMap, hash_map::Entry},
    time::Duration,
};

use fastwarden_core::{LockState, SystemEvent, Timeout};
use fastwarden_platform::session::{
    IdleEvent, IdleMonitor, SessionEvent, SessionWatcher, WaylandDisplay,
};
use gpui_kit::*;

use super::on_runtime;
use crate::shell::Shell;

/// When "on system idle" counts as idle.
pub const SYSTEM_IDLE: Duration = Duration::from_secs(5 * 60);

pub struct Session {
    shell: Entity<Shell>,
    _watcher: Option<SessionWatcher>,
    /// One per distinct time. `None` while it starts, and where the compositor
    /// cannot tell.
    monitors: HashMap<Duration, Option<IdleMonitor>>,
    _follows: Subscription,
}

impl Session {
    pub fn new(cx: &mut Context<Self>) -> Self {
        let shell = Shell::global(cx);
        cx.spawn(async move |this, cx| {
            let (watcher, mut events) = on_runtime(SessionWatcher::start()).await;
            let backend = this.update(cx, |this, cx| {
                this._watcher = Some(watcher);
                this.shell.read(cx).backend.clone()
            });
            let Ok(backend) = backend else { return };
            while let Some(event) = events.recv().await {
                match event {
                    SessionEvent::Sleep(delay) => {
                        backend.system_event(SystemEvent::Sleep).await;
                        // The computer may sleep now that the keys are gone.
                        drop(delay);
                    }
                    SessionEvent::ScreenLocked => {
                        backend.system_event(SystemEvent::ScreenLocked).await;
                    }
                    SessionEvent::Logout => {
                        if let Err(error) = backend.lock_all().await {
                            tracing::warn!("locking at logout: {error}");
                        }
                    }
                    SessionEvent::Wake | SessionEvent::ScreenUnlocked => {}
                }
            }
        })
        .detach();
        let mut session = Self {
            _follows: cx.observe(&shell, |this, _, cx| this.follow(cx)),
            shell,
            _watcher: None,
            monitors: HashMap::new(),
        };
        session.follow(cx);
        session
    }

    /// Watches for the times that the unlocked accounts lock after.
    fn follow(&mut self, cx: &mut Context<Self>) {
        let shell = self.shell.read(cx);
        let wanted: Vec<Duration> = shell
            .accounts
            .iter()
            .filter(|account| account.state == LockState::Unlocked)
            .filter_map(
                |account| match shell.backend.account_settings_of(account.id).timeout {
                    Timeout::OnSystemIdle => Some(SYSTEM_IDLE),
                    Timeout::Minutes(minutes) => {
                        Some(Duration::from_secs(u64::from(minutes.max(1)) * 60))
                    }
                    _ => None,
                },
            )
            .collect();
        self.monitors.retain(|after, _| wanted.contains(after));
        for after in wanted {
            if let Entry::Vacant(slot) = self.monitors.entry(after) {
                slot.insert(None);
                self.watch(after, cx);
            }
        }
    }

    fn watch(&self, after: Duration, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            let started =
                on_runtime(
                    async move { IdleMonitor::start(&WaylandDisplay::from_env()?, after).await },
                )
                .await;
            let (monitor, mut events) = match started {
                Ok(started) => started,
                Err(error) => return tracing::info!("idle time is not known: {error}"),
            };
            let backend = this.update(cx, |this, cx| {
                // Settled on another time meanwhile: the monitor goes.
                let slot = this.monitors.get_mut(&after)?;
                *slot = Some(monitor);
                Some(this.shell.read(cx).backend.clone())
            });
            let Ok(Some(backend)) = backend else { return };
            while let Some(event) = events.recv().await {
                if event == IdleEvent::Idle {
                    backend.system_event(SystemEvent::Idle(after)).await;
                }
            }
        })
        .detach();
    }
}

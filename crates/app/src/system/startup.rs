//! Opening Fastwarden at login: the systemd unit where one is installed, an entry in
//! the autostart folder elsewhere.

use fastwarden_platform::autostart::{AutostartEntry, AutostartUnit, UnitState};

use super::home;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Startup {
    pub on: bool,
    pub by: By,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum By {
    Unit,
    /// home-manager or an administrator turned the unit on, and only they can
    /// turn it off.
    Managed,
    Entry,
}

fn entry(demo: bool) -> std::io::Result<AutostartEntry> {
    match home(demo) {
        Some(home) if demo => Ok(AutostartEntry::in_dir(home.join(".config/autostart"))),
        _ => AutostartEntry::new(),
    }
}

/// The demo leaves the session's systemd alone.
async fn unit(demo: bool) -> Option<(AutostartUnit, UnitState)> {
    if demo {
        return None;
    }
    let unit = AutostartUnit::connect().await.ok()?;
    let state = unit.state().await.ok()?;
    (state != UnitState::NotInstalled).then_some((unit, state))
}

pub async fn state(demo: bool) -> Startup {
    match unit(demo).await {
        Some((_, state)) => Startup {
            on: state != UnitState::Disabled,
            by: if state == UnitState::Managed {
                By::Managed
            } else {
                By::Unit
            },
        },
        None => Startup {
            on: entry(demo).is_ok_and(|entry| entry.is_enabled()),
            by: By::Entry,
        },
    }
}

pub async fn set(demo: bool, on: bool) -> Result<(), String> {
    match unit(demo).await {
        Some((_, UnitState::Managed)) => Ok(()),
        Some((unit, _)) => unit
            .set_enabled(on)
            .await
            .map_err(|error| error.to_string()),
        None => {
            let entry = entry(demo).map_err(|error| error.to_string())?;
            let changed = if on {
                entry.enable(&[&command(), "--background"])
            } else {
                entry.disable()
            };
            changed.map_err(|error| error.to_string())
        }
    }
}

/// The name on `PATH` when that is this program. A path in the Nix store would
/// be gone after an update.
fn command() -> String {
    let ours = std::env::current_exe().ok();
    let on_path = std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|dir| {
            dir.join("fastwarden")
                .canonicalize()
                .ok()
                .is_some_and(|found| Some(found) == ours)
        })
    });
    match ours {
        Some(ours) if !on_path => ours.display().to_string(),
        _ => "fastwarden".into(),
    }
}

//! What connects the vault to the desktop: the SSH agent, the tray, browsers,
//! shortcuts, sleep and screen locks. `fastwarden-platform` does the work and knows
//! no vault; each file here holds one of its handles, follows the shell, and
//! answers its questions.

pub mod agent;
mod backend;
pub mod browser;
pub mod float;
pub mod links;
pub mod local;
pub mod question;
pub mod requests;
mod session;
pub mod shortcuts;
pub mod startup;
pub mod typing;

use std::{io, path::PathBuf, sync::OnceLock};

use fastwarden_platform::ClientProcess;
use gpui_kit::*;
use tokio::runtime::{Handle, Runtime};

use self::{
    agent::Agent, browser::BrowserLink, local::Local, requests::Requests, session::Session,
    shortcuts::Shortcuts,
};
use crate::{clipboard, tray::TrayLink};

static RUNTIME: OnceLock<Handle> = OnceLock::new();

/// The runtime of the platform crate's tasks. `main` keeps it until the end.
pub fn start_runtime() -> io::Result<Runtime> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("fastwarden-system")
        .enable_all()
        .build()?;
    let _ = RUNTIME.set(runtime.handle().clone());
    Ok(runtime)
}

/// Runs what needs tokio, from any executor.
///
/// # Panics
///
/// Before [`start_runtime`], and when `work` panics.
pub async fn on_runtime<T: Send + 'static>(work: impl Future<Output = T> + Send + 'static) -> T {
    RUNTIME
        .get()
        .expect("main starts the runtime first")
        .spawn(work)
        .await
        .expect("a system task panicked")
}

pub struct System {
    pub demo: bool,
    pub local: Entity<Local>,
    pub agent: Entity<Agent>,
    pub browser: Entity<BrowserLink>,
    pub shortcuts: Entity<Shortcuts>,
    pub requests: Entity<Requests>,
    _tray: Entity<TrayLink>,
    _session: Entity<Session>,
}

impl Global for System {}

/// Starts everything the settings ask for, once the shell exists.
pub fn start(demo: bool, cx: &mut App) {
    clipboard::start(cx);
    let file = (!demo)
        .then(|| {
            fastwarden_core::Engine::default_paths()
                .data
                .join("desktop.json")
        })
        .filter(|file| file.is_absolute());
    let local = cx.new(|_| Local::open(file));
    let system = System {
        demo,
        agent: cx.new(|cx| Agent::new(local.clone(), demo, cx)),
        browser: cx.new(|cx| BrowserLink::new(demo, cx)),
        shortcuts: cx.new(|cx| Shortcuts::new(local.clone(), cx)),
        requests: cx.new(Requests::new),
        _tray: cx.new(TrayLink::new),
        _session: cx.new(Session::new),
        local,
    };
    cx.set_global(system);
    typing::probe(cx);
}

impl System {
    pub fn get(cx: &App) -> &Self {
        cx.global()
    }
}

/// The engine's settings file, to find out whether it can be written.
pub fn settings_file(demo: bool) -> Option<PathBuf> {
    if demo {
        return Some(home(true)?.join(".config/fastwarden/settings.json"));
    }
    Some(
        fastwarden_core::Engine::default_paths()
            .config
            .join("settings.json"),
    )
    .filter(|file| file.is_absolute())
}

/// The home directory whose files the desktop integration changes. The demo has
/// an empty one of its own, so that trying its buttons changes nothing real.
fn home(demo: bool) -> Option<PathBuf> {
    if demo {
        Some(fastwarden_platform::runtime_dir().ok()?.join("demo/home"))
    } else {
        std::env::home_dir()
    }
}

/// The name people know a program by. A Nix wrapper runs `.ssh-wrapped`.
pub fn program_name(client: &ClientProcess) -> String {
    name_of(&client.process)
}

pub fn name_of(process: &fastwarden_platform::ProcessInfo) -> String {
    let file = process
        .exe
        .as_ref()
        .and_then(|exe| exe.file_name())
        .map(|name| name.to_string_lossy().into_owned());
    // The name of a deleted file ends like this after an update.
    let name = file.unwrap_or_else(|| process.name.clone());
    let name = name.trim_end_matches(" (deleted)");
    name.strip_prefix('.')
        .and_then(|name| name.strip_suffix("-wrapped"))
        .unwrap_or(name)
        .to_owned()
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use fastwarden_platform::ProcessInfo;

    use super::*;

    #[test]
    fn programs_have_their_known_names() {
        let named = |exe: Option<&str>| {
            name_of(&ProcessInfo {
                pid: 1,
                name: "short".into(),
                exe: exe.map(Into::into),
            })
        };
        assert_eq!(named(Some("/usr/bin/ssh")), "ssh");
        assert_eq!(named(Some("/nix/store/x/bin/.git-wrapped")), "git");
        assert_eq!(named(Some("/opt/firefox (deleted)")), "firefox");
        assert_eq!(named(None), "short");
    }
}

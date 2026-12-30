//! The browser extension's "unlock with the desktop app": the server, what it may
//! know, and the question before a key leaves.

use std::{path::PathBuf, sync::Arc};

use fastwarden_core::{AccountId, AccountSummary, LockState};
use fastwarden_platform::browser::{
    BiometricsStatus, Browser, BrowserClient, BrowserConfig, BrowserEvent, BrowserServer,
    ManifestError, ManifestState, Manifests,
};
use gpui_kit::*;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use super::{
    home, name_of, on_runtime,
    question::{self, Ask, Card},
};
use crate::{
    app,
    kit::{Icon, TextScale as _, Tile, toast},
    shell::Shell,
    tr,
};

pub struct BrowserLink {
    shell: Entity<Shell>,
    demo: bool,
    on: bool,
    start: usize,
    server: Option<BrowserServer>,
    /// Why there is no server although the setting is on.
    pub failed: Option<SharedString>,
    _follows: Subscription,
}

/// Where the proxy is: beside us in a package, or built next to us.
fn proxy() -> Option<PathBuf> {
    const NAME: &str = "fastwarden-browser-proxy";
    let program = std::env::current_exe().ok()?;
    let bin = program.parent()?;
    // Arch Linux has no libexec.
    ["../libexec/fastwarden", "../lib/fastwarden", "."]
        .into_iter()
        .find_map(|folder| bin.join(folder).join(NAME).canonicalize().ok())
}

impl BrowserLink {
    pub fn new(demo: bool, cx: &mut Context<Self>) -> Self {
        let shell = Shell::global(cx);
        let mut link = Self {
            _follows: cx.observe(&shell, |this, _, cx| this.follow(cx)),
            shell,
            demo,
            on: false,
            start: 0,
            server: None,
            failed: None,
        };
        link.follow(cx);
        link
    }

    /// Installs and removes what lets a browser start the proxy. `None` without
    /// a home directory or a proxy.
    pub fn manifests(&self) -> Option<Manifests> {
        Some(Manifests::new(home(self.demo)?, proxy()?))
    }

    pub fn states(&self) -> Vec<(Browser, ManifestState)> {
        self.manifests().map_or_else(Vec::new, |manifests| {
            manifests
                .detected()
                .into_iter()
                .map(|browser| (browser, manifests.state(browser)))
                .collect()
        })
    }

    pub fn install(
        &mut self,
        browser: Browser,
        replace: bool,
        cx: &mut Context<Self>,
    ) -> Result<(), ManifestError> {
        let Some(manifests) = self.manifests() else {
            return Err(std::io::Error::from(std::io::ErrorKind::NotFound).into());
        };
        manifests.install(browser, replace)?;
        // A sandboxed browser has a socket of its own, which only opens at start.
        self.stop();
        self.follow(cx);
        cx.notify();
        Ok(())
    }

    pub fn remove(&mut self, browser: Browser, cx: &mut Context<Self>) -> std::io::Result<()> {
        if let Some(manifests) = self.manifests() {
            manifests.remove(browser)?;
        }
        cx.notify();
        Ok(())
    }

    fn stop(&mut self) {
        self.on = false;
        self.start += 1;
        self.server = None;
        self.failed = None;
    }

    fn follow(&mut self, cx: &mut Context<Self>) {
        let wanted = self.shell.read(cx).settings.browser_integration;
        if wanted == self.on {
            return;
        }
        self.stop();
        self.on = wanted;
        if wanted {
            self.serve(cx);
        }
        cx.notify();
    }

    fn config(&self) -> std::io::Result<BrowserConfig> {
        let mut config = BrowserConfig::new(env!("CARGO_PKG_VERSION"))?;
        if self.demo {
            config.socket = fastwarden_platform::runtime_dir()?.join("demo/browser.sock");
        }
        if let Some(home) = home(self.demo) {
            config.sandbox_sockets = self
                .states()
                .into_iter()
                .filter(|(_, state)| *state == ManifestState::Installed)
                .filter_map(|(browser, _)| browser.sandbox_socket(&home))
                .collect();
        }
        Ok(config)
    }

    fn serve(&mut self, cx: &mut Context<Self>) {
        let (start, config) = (self.start, self.config());
        cx.spawn(async move |this, cx| {
            let started = on_runtime(async move { BrowserServer::start(config?).await }).await;
            let events = this.update(cx, |this, cx| {
                if this.start != start {
                    return None;
                }
                cx.notify();
                match started {
                    Ok((server, events)) => {
                        this.server = Some(server);
                        Some(events)
                    }
                    Err(error) => {
                        tracing::warn!("browsers cannot reach this app: {error}");
                        this.failed = Some(error.to_string().into());
                        None
                    }
                }
            });
            let Ok(Some(mut events)) = events else { return };
            while let Some(event) = events.recv().await {
                if this.update(cx, |this, cx| this.answer(event, cx)).is_err() {
                    return;
                }
            }
        })
        .detach();
    }

    fn account<'a>(&self, id: AccountId, cx: &'a App) -> Option<&'a AccountSummary> {
        self.shell
            .read(cx)
            .accounts
            .iter()
            .find(|account| account.id == id && account.state != LockState::SignedOut)
    }

    fn status(&self, id: AccountId, cx: &App) -> BiometricsStatus {
        match self.account(id, cx) {
            None => BiometricsStatus::NotEnabled,
            // Every key goes out after polkit said yes, so nothing works without.
            Some(_) if !self.shell.read(cx).system_unlock => BiometricsStatus::HardwareUnavailable,
            Some(account) if account.state == LockState::Unlocked || account.methods.system => {
                BiometricsStatus::Available
            }
            Some(_) => BiometricsStatus::UnlockNeeded,
        }
    }

    fn answer(&mut self, event: BrowserEvent, cx: &mut Context<Self>) {
        match event {
            BrowserEvent::Status { user_id, reply, .. } => {
                let _ = reply.send(self.status(user_id, cx));
            }
            BrowserEvent::Unlock {
                client,
                user_id,
                reply,
            } => {
                // Dropping the reply says no.
                if self.status(user_id, cx) == BiometricsStatus::Available
                    && let Some(account) = self.account(user_id, cx)
                {
                    question::ask(
                        Request {
                            client,
                            email: account.email.clone(),
                            reply: Reply::Key(user_id, reply),
                        },
                        cx,
                    );
                }
            }
            BrowserEvent::Authenticate { client, reply } => {
                let email = self.shell.read(cx).active().map(|a| a.email.clone());
                question::ask(
                    Request {
                        client,
                        email: email.unwrap_or_default(),
                        reply: Reply::Presence(reply),
                    },
                    cx,
                );
            }
        }
    }
}

enum Reply {
    Key(AccountId, oneshot::Sender<Zeroizing<Vec<u8>>>),
    Presence(oneshot::Sender<bool>),
}

struct Request {
    client: Arc<BrowserClient>,
    email: String,
    reply: Reply,
}

impl Request {
    fn browser(&self) -> String {
        self.client.browser().map_or_else(
            || tr!("browser-unknown").to_string(),
            |browser| known_name(&name_of(browser)),
        )
    }
}

/// `firefox-bin` is Firefox to the person who reads it. The path is shown too.
fn known_name(program: &str) -> String {
    let lower = program.to_lowercase();
    [
        ("firefox", "Firefox"),
        ("zen", "Zen"),
        ("librewolf", "LibreWolf"),
        ("chromium", "Chromium"),
        ("chrome", "Google Chrome"),
        ("brave", "Brave"),
        ("vivaldi", "Vivaldi"),
        ("msedge", "Microsoft Edge"),
    ]
    .into_iter()
    .find(|(start, _)| lower.starts_with(start))
    .map_or_else(|| program.to_owned(), |(_, name)| name.to_owned())
}

impl Ask for Request {
    fn is_gone(&self) -> bool {
        match &self.reply {
            Reply::Key(_, reply) => reply.is_closed(),
            Reply::Presence(reply) => reply.is_closed(),
        }
    }

    fn card(&self, cx: &App) -> Card {
        let browser = self.browser();
        let path = self
            .client
            .browser()
            .and_then(|browser| browser.exe.as_ref())
            .map_or_else(String::new, |exe| exe.display().to_string());
        let (title, text) = match self.reply {
            Reply::Key(..) => (
                tr!("browser-unlock-title", browser = browser.as_str()),
                tr!("browser-unlock-text"),
            ),
            Reply::Presence(_) => (
                tr!("browser-confirm-title", browser = browser.as_str()),
                tr!("browser-confirm-text"),
            ),
        };
        let mut rows = vec![(
            tr!("ssh-program"),
            div()
                .child(div().body().child(browser.clone()))
                .child(
                    div()
                        .second_line(cx)
                        .font_family(crate::theme::MONO)
                        .child(path),
                )
                .into_any_element(),
        )];
        if !self.email.is_empty() {
            rows.push((
                tr!("account"),
                div().body().child(self.email.clone()).into_any_element(),
            ));
        }
        Card {
            tile: Tile::glyph(Icon::Globe, &browser),
            title,
            text: Some(text),
            rows,
            warning: None,
        }
    }

    fn agreements(&self) -> Vec<SharedString> {
        vec![match self.reply {
            Reply::Key(..) => tr!("browser-unlock-action"),
            Reply::Presence(_) => tr!("browser-confirm-action"),
        }]
    }

    fn answer(self: Box<Self>, agreement: Option<usize>, cx: &mut App) {
        if agreement.is_none() {
            return;
        }
        let shell = Shell::global(cx).read(cx);
        let backend = shell.backend.clone();
        match self.reply {
            Reply::Key(account, reply) => {
                let locked = shell
                    .accounts
                    .iter()
                    .any(|a| a.id == account && a.state != LockState::Unlocked);
                cx.spawn(async move |cx| {
                    // Any program of the user can ask, and send an Enter to our
                    // window. Only the system can tell that the user is there.
                    let sure = if locked {
                        backend
                            .unlock_with_system(account)
                            .await
                            .inspect_err(|error| {
                                tracing::info!("no unlock for the browser: {error:?}");
                            })
                            .is_ok()
                    } else {
                        backend.confirm_presence().await
                    };
                    if !sure {
                        return cx.update(|cx| {
                            app::with_window(cx, |window, cx| {
                                toast::failed(tr!("system-not-confirmed"), window, cx);
                            });
                        });
                    }
                    match backend.user_key(account) {
                        Ok(key) => {
                            let _ = reply.send(key);
                        }
                        Err(error) => tracing::warn!("no unlock for the browser: {error}"),
                    }
                })
                .detach();
            }
            Reply::Presence(reply) => {
                cx.spawn(async move |_| {
                    let _ = reply.send(backend.confirm_presence().await);
                })
                .detach();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::prelude::v1::test;

    use super::*;

    #[test]
    fn browsers_have_their_names() {
        assert_eq!(known_name("firefox-bin"), "Firefox");
        assert_eq!(known_name(".zen-wrapped"), ".zen-wrapped");
        assert_eq!(known_name("chromium"), "Chromium");
        assert_eq!(known_name("curl"), "curl");
    }
}

//! The state of the app, outside any window: the engine, the accounts, the
//! settings, and which screen they lead to. Closing the window loses nothing
//! of it.

use std::{future::Future, time::Duration};

use fastwarden_core::{AccountId, AccountSummary, AppSettings, Error, Event, LockState, Result};
use gpui_kit::*;
use tokio::sync::broadcast::error::RecvError;

use crate::{
    app,
    backend::Backend,
    clipboard, errors, i18n,
    icons::Icons,
    kit::toast,
    signin::{Known, SignIn},
    theme,
    vault::VaultModel,
};

pub struct Shell {
    pub backend: Backend,
    pub accounts: Vec<AccountSummary>,
    pub settings: AppSettings,
    pub vault: Entity<VaultModel>,
    pub icons: Entity<Icons>,
    pub signin: Entity<SignIn>,
    /// The user asked to add an account while others exist.
    adding: bool,
    /// Why the last sync failed, until one works.
    page: Option<Page>,
    pub sync_error: Option<Error>,
    /// Whether this system can ask the user instead of Fastwarden. Known shortly
    /// after the start.
    pub system_unlock: bool,
    /// Set by `--theme` and `--language`; they win over the settings.
    overrides: Overrides,
}

#[derive(Clone, Debug, Default)]
pub struct Overrides {
    pub theme: Option<String>,
    pub language: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// Local storage does not open. Nothing else works.
    Failed(SharedString),
    SignIn,
    Lock(AccountId),
    Vault,
    Page(Page),
}

/// The screens beside the vault. They need an unlocked account too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code, reason = "nothing leads to them until they are written")]
pub enum Page {
    Generator,
    Send,
    Import,
    Export,
    Reports,
    Settings,
}

struct TheShell(Entity<Shell>);
impl Global for TheShell {}

impl Shell {
    pub fn start(backend: Backend, overrides: Overrides, cx: &mut App) -> Entity<Self> {
        let shell = cx.new(|cx| {
            let settings = backend.settings();
            let mut shell = Self {
                accounts: Vec::new(),
                vault: cx.new(|_| VaultModel::new()),
                icons: cx.new(|_| Icons::new(backend.clone())),
                signin: cx.new(|_| SignIn::new(&settings)),
                settings,
                adding: false,
                page: None,
                sync_error: None,
                system_unlock: false,
                overrides,
                backend,
            };
            shell.apply_settings(cx);
            shell.read_accounts(cx);
            shell.listen(cx);
            shell.ask_about_system(cx);
            shell
        });
        cx.set_global(TheShell(shell.clone()));
        shell
    }

    pub fn global(cx: &App) -> Entity<Self> {
        cx.global::<TheShell>().0.clone()
    }

    fn ask_about_system(&self, cx: &mut Context<Self>) {
        let backend = self.backend.clone();
        cx.spawn(async move |this, cx| {
            let can = backend.can_ask_system().await;
            let _ = this.update(cx, |this, cx| {
                this.system_unlock = can;
                cx.notify();
            });
        })
        .detach();
    }

    fn listen(&mut self, cx: &mut Context<Self>) {
        let Some(mut events) = self.backend.events() else {
            return;
        };
        cx.spawn(async move |this, cx| {
            loop {
                let event = match events.recv().await {
                    Ok(event) => Some(event),
                    // Too slow to see every event: read everything again.
                    Err(RecvError::Lagged(_)) => None,
                    Err(RecvError::Closed) => return,
                };
                if this.update(cx, |this, cx| this.receive(event, cx)).is_err() {
                    return;
                }
            }
        })
        .detach();
    }

    fn receive(&mut self, event: Option<Event>, cx: &mut Context<Self>) {
        match event {
            None => {
                self.apply_settings(cx);
                self.read_accounts(cx);
                self.read_vault(cx);
            }
            Some(Event::Accounts) => {
                let before = self.signed_in();
                self.read_accounts(cx);
                let after = self.signed_in();
                if after.iter().any(|account| !before.contains(account))
                    && self.backend.has_no_keyring()
                {
                    app::with_window(cx, |window, cx| {
                        toast::failed(crate::tr!("no-keyring"), window, cx);
                    });
                }
            }
            Some(Event::Vault(account)) => {
                if self.active().is_some_and(|active| active.id == account) {
                    self.read_vault(cx);
                }
            }
            Some(Event::Settings) => self.apply_settings(cx),
            Some(Event::Sync { account, result }) => {
                self.read_accounts(cx);
                if self.active().is_some_and(|active| active.id == account)
                    && let Some(result) = result
                {
                    self.sync_error = result.err().map(Error::Network);
                }
            }
            Some(Event::SignedOut {
                email, by_server, ..
            }) => {
                self.read_accounts(cx);
                app::with_window(cx, move |window, cx| {
                    let text = if by_server {
                        crate::tr!("signed-out-by-server", email = email.as_str())
                    } else {
                        crate::tr!("signed-out-here", email = email.as_str())
                    };
                    toast::signed_out(text, window, cx);
                });
            }
            Some(Event::LoginStep(result)) => {
                self.signin
                    .update(cx, |signin, cx| signin.receive(*result, cx));
            }
            Some(Event::LoginRequest(request)) => cx.defer(move |cx| {
                let requests = crate::system::System::get(cx).requests.clone();
                requests.update(cx, |requests, cx| requests.arrived(*request, cx));
            }),
        }
        cx.notify();
    }

    fn apply_settings(&mut self, cx: &mut Context<Self>) {
        let before = std::mem::replace(&mut self.settings, self.backend.settings());
        // Whoever chooses another one in the settings wants to see it.
        if before.theme != self.settings.theme {
            self.overrides.theme = None;
        }
        if before.language != self.settings.language {
            self.overrides.language = None;
        }
        let language = self
            .overrides
            .language
            .as_deref()
            .or(self.settings.language.as_deref());
        let code = i18n::set_language(language);
        component::set_locale(code);
        let choice = self
            .overrides
            .theme
            .clone()
            .unwrap_or_else(|| self.settings.theme.clone());
        theme::choose(&choice, self.settings.zoom, cx);
        base::set_reduce_motion_preference(
            if self.settings.reduce_motion {
                base::ReduceMotionPreference::Reduce
            } else {
                base::ReduceMotionPreference::System
            },
            cx,
        );
    }

    fn read_accounts(&mut self, cx: &mut Context<Self>) {
        let was_signed_out = self.signed_out();
        let was_open = self.unlocked_account();
        self.accounts = self.backend.accounts();
        let signed_out = self.signed_out();
        if signed_out.is_some() && signed_out != was_signed_out {
            let settings = self.settings.clone();
            self.signin
                .update(cx, |signin, cx| signin.restart(&settings, signed_out, cx));
        }
        let open = self.unlocked_account();
        if open != was_open {
            // Another account's selection, search and approvals mean nothing
            // here, and a locked vault must leave memory.
            self.sync_error = None;
            self.vault.update(cx, |vault, cx| vault.reset(cx));
            if was_open.is_some() {
                clipboard::clear(cx);
                app::with_window(cx, |window, cx| {
                    use component::WindowExt as _;
                    window.close_all_dialogs(cx);
                });
            }
            if open.is_some() {
                self.adding = false;
                self.read_vault(cx);
            }
        }
        cx.notify();
    }

    fn read_vault(&mut self, cx: &mut Context<Self>) {
        if let Some(vault) = self.backend.vault() {
            self.vault.update(cx, |model, cx| model.load(vault, cx));
        }
    }

    fn signed_in(&self) -> Vec<AccountId> {
        self.accounts
            .iter()
            .filter(|account| account.state != LockState::SignedOut)
            .map(|account| account.id)
            .collect()
    }

    pub fn active(&self) -> Option<&AccountSummary> {
        self.accounts.iter().find(|account| account.active)
    }

    fn signed_out(&self) -> Option<Known> {
        self.active()
            .filter(|account| account.state == LockState::SignedOut)
            .map(Known::from)
    }

    fn unlocked_account(&self) -> Option<AccountId> {
        self.active()
            .filter(|account| account.state == LockState::Unlocked)
            .map(|account| account.id)
    }

    pub fn route(&self) -> Route {
        if let Backend::Failed(error) = &self.backend {
            return Route::Failed(errors::text(error));
        }
        match self.active() {
            _ if self.adding => Route::SignIn,
            None => Route::SignIn,
            Some(account) => match account.state {
                LockState::SignedOut => Route::SignIn,
                LockState::Locked => Route::Lock(account.id),
                LockState::Unlocked => self.page.map_or(Route::Vault, Route::Page),
            },
        }
    }

    /// The page beside the vault that is open.
    pub fn page(&self) -> Option<Page> {
        self.page
    }

    pub fn is_unlocked(&self) -> bool {
        matches!(self.route(), Route::Vault | Route::Page(_))
    }

    // What the menus and shortcuts do.

    /// Opens a page, or with `None` goes back to the vault.
    pub fn go(&mut self, page: Option<Page>, cx: &mut Context<Self>) {
        self.page = page;
        cx.notify();
    }

    /// Shows the sign-in screen, filled in when a known account asks for its
    /// password again.
    pub fn add_account(&mut self, known: Option<Known>, cx: &mut Context<Self>) {
        self.adding = true;
        let settings = self.settings.clone();
        self.signin
            .update(cx, |signin, cx| signin.restart(&settings, known, cx));
        cx.notify();
    }

    /// Whether there is a screen to go back to from sign-in.
    pub fn can_leave_signin(&self) -> bool {
        self.adding
            && self
                .active()
                .is_some_and(|account| account.state != LockState::SignedOut)
    }

    pub fn leave_signin(&mut self, cx: &mut Context<Self>) {
        self.adding = false;
        let backend = self.backend.clone();
        cx.background_spawn(async move { backend.cancel_login().await })
            .detach();
        cx.notify();
    }

    pub fn update_settings(&self, change: impl FnOnce(&mut AppSettings)) {
        // The settings page says so when the file cannot be written.
        if let Err(error) = self.backend.update_settings(change) {
            tracing::warn!("settings: {error}");
        }
    }

    pub fn sync(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let backend = self.backend.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = backend.sync().await;
            let _ = this.update_in(cx, |this, window, cx| {
                match &result {
                    Ok(()) => toast::done(crate::tr!("synced"), window, cx),
                    Err(error) => toast::failed(errors::text(error), window, cx),
                }
                this.sync_error = result.err();
                cx.notify();
            });
        })
        .detach();
    }
}

/// Runs an engine call and says how it went. `done` is `None` when the change
/// is visible by itself.
pub fn act(
    call: impl Future<Output = Result<()>> + 'static,
    done: Option<SharedString>,
    window: &mut Window,
    cx: &mut App,
) {
    window
        .spawn(cx, async move |cx| {
            let result = call.await;
            let _ = cx.update(|window, cx| match (result, done) {
                (Ok(()), Some(done)) => toast::done(done, window, cx),
                (Ok(()), None) => {}
                (Err(error), _) => toast::failed(errors::text(&error), window, cx),
            });
        })
        .detach();
}

/// How long a copied check stays.
pub const COPIED: Duration = Duration::from_millis(1200);

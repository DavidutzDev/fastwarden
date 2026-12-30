//! `fastwarden --demo`: invented accounts and items, kept in memory, so every
//! screen can be checked without a server. Compiled only with the `demo`
//! feature.
//!
//! Any master password works except `wrong`; the PIN is `1234`. At sign-in the
//! start of the email picks what the server answers: see [`Demo::login`].

mod data;
mod editor;
mod icons;
mod share;
mod system;

use std::{
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use fastwarden_core::{
    AccountId, AccountSummary, AppSettings, DecryptionOptions, DeviceLogin, Error, Event,
    LockState, LoginStep, PasswordChangeReason, PasswordLogin, PasswordPolicy, Result, SelfHosted,
    Server, TwoFactorAnswer, TwoFactorChallenge, TwoFactorMethod, UnlockMethods, WebsiteIcon,
    model::{Cipher, Folder, OffsetDateTime, Secret, Uuid, Vault},
};
use tokio::sync::broadcast;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Scene {
    #[default]
    Vault,
    /// The vault without the items that test the layout, and with the SSH agent on.
    /// For the pictures in the README.
    Tour,
    SignIn,
    Locked,
    Empty,
    Offline,
    /// The storage could not be opened.
    Failed,
    /// Another device asks to sign in, two seconds after the start.
    Request,
    /// An organization limits new items and generated passwords.
    Policy,
    /// No premium, and rules against export and hidden email addresses.
    Limited,
    /// Send is turned off.
    NoSend,
}

impl Scene {
    pub fn named(name: &str) -> Option<Self> {
        Some(match name {
            "vault" => Self::Vault,
            "tour" => Self::Tour,
            "sign-in" => Self::SignIn,
            "locked" => Self::Locked,
            "empty" => Self::Empty,
            "offline" => Self::Offline,
            "failed" => Self::Failed,
            "request" => Self::Request,
            "policy" => Self::Policy,
            "limited" => Self::Limited,
            "no-send" => Self::NoSend,
            _ => return None,
        })
    }
}

#[derive(Clone)]
pub struct Demo {
    state: Arc<Mutex<State>>,
    events: broadcast::Sender<Event>,
    icons: Arc<PathBuf>,
}

struct State {
    accounts: Vec<AccountSummary>,
    vault: Arc<Vault>,
    settings: AppSettings,
    offline: bool,
    pins: u32,
    signing_in: String,
    system: system::State,
    editor: editor::State,
}

impl Demo {
    pub fn new(scene: Scene, extra_items: usize) -> Self {
        let mut accounts = data::accounts();
        match scene {
            Scene::SignIn | Scene::Failed => accounts.clear(),
            Scene::Locked => {
                for account in &mut accounts {
                    account.state = LockState::Locked;
                }
            }
            Scene::Offline => {
                for account in &mut accounts {
                    account.last_sync =
                        Some(OffsetDateTime::now_utc() - Duration::from_secs(3 * 3600));
                }
            }
            Scene::Limited => {
                for account in &mut accounts {
                    account.premium = false;
                }
            }
            Scene::Vault
            | Scene::Tour
            | Scene::Empty
            | Scene::Request
            | Scene::Policy
            | Scene::NoSend => {}
        }
        let vault = match scene {
            Scene::Empty => Vault::default(),
            Scene::Tour => data::tour(),
            _ => data::vault(extra_items),
        };
        let state = State {
            accounts,
            vault: Arc::new(vault),
            settings: AppSettings {
                ssh_agent: scene == Scene::Tour,
                ..AppSettings::default()
            },
            offline: scene == Scene::Offline,
            pins: 5,
            signing_in: String::new(),
            system: system::State::default(),
            editor: editor::State::default(),
        };
        let demo = Self {
            state: Arc::new(Mutex::new(state)),
            events: broadcast::channel(64).0,
            icons: Arc::new(icons::write()),
        };
        if scene == Scene::Request {
            demo.ask_soon();
        }
        if scene == Scene::Policy {
            demo.state().editor.policies = editor::strict();
        }
        if scene == Scene::Limited {
            demo.state().editor.policies = share::limited();
        }
        if scene == Scene::NoSend {
            demo.state().editor.policies = share::without_send();
        }
        demo
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn tell(&self, event: Event) {
        let _ = self.events.send(event);
    }

    pub fn events(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    pub fn accounts(&self) -> Vec<AccountSummary> {
        self.state().accounts.clone()
    }

    pub fn vault(&self) -> Option<Arc<Vault>> {
        let state = self.state();
        let active = state.accounts.iter().find(|account| account.active)?;
        (active.state == LockState::Unlocked).then(|| state.vault.clone())
    }

    pub fn settings(&self) -> AppSettings {
        self.state().settings.clone()
    }

    pub fn update_settings(&self, change: impl FnOnce(&mut AppSettings)) {
        change(&mut self.state().settings);
        self.tell(Event::Settings);
    }

    fn set_state(&self, account: AccountId, to: LockState) {
        for summary in &mut self.state().accounts {
            if summary.id == account {
                summary.state = to;
            }
        }
        self.tell(Event::Accounts);
    }

    fn edit_vault(&self, change: impl FnOnce(&mut Vault)) -> Result<()> {
        let mut state = self.state();
        if state.offline {
            return Err(Error::Network("connection refused".into()));
        }
        change(Arc::make_mut(&mut state.vault));
        let account = state
            .accounts
            .iter()
            .find(|account| account.active)
            .map(|account| account.id);
        drop(state);
        if let Some(account) = account {
            self.tell(Event::Vault(account));
        }
        Ok(())
    }

    fn edit_items(&self, ids: &[Uuid], change: impl Fn(&mut Cipher)) -> Result<()> {
        self.edit_vault(|vault| {
            for cipher in &mut vault.ciphers {
                if cipher.id.is_some_and(|id| ids.contains(&id)) {
                    change(cipher);
                    cipher.revised_at = Some(OffsetDateTime::now_utc());
                }
            }
        })
    }

    pub async fn switch_account(&self, account: AccountId) -> Result<()> {
        for summary in &mut self.state().accounts {
            summary.active = summary.id == account;
        }
        self.tell(Event::Accounts);
        self.tell(Event::Vault(account));
        Ok(())
    }

    // Signing in.

    pub async fn login(&self, login: PasswordLogin) -> Result<LoginStep> {
        pause(700).await;
        if login.password.expose() == "wrong" {
            return Err(Error::WrongPassword);
        }
        let policy = PasswordPolicy {
            min_length: 14,
            min_complexity: 3,
            require_numbers: true,
            ..Default::default()
        };
        let who = login.email.split('@').next().unwrap_or_default().to_owned();
        self.state().signing_in = login.email;
        Ok(match who.as_str() {
            "two-step" => LoginStep::TwoFactor(TwoFactorChallenge {
                methods: vec![
                    TwoFactorMethod::WebAuthn,
                    TwoFactorMethod::Authenticator,
                    TwoFactorMethod::YubiKey,
                    TwoFactorMethod::Duo {
                        organization: false,
                    },
                    TwoFactorMethod::Email {
                        address: Some("tw***@example.org".into()),
                    },
                    TwoFactorMethod::RecoveryCode,
                ],
            }),
            "new-device" => LoginStep::NewDevice,
            "trusted" => LoginStep::Decryption(DecryptionOptions {
                another_device: true,
                admin_approval: true,
                master_password: true,
                new_user: false,
            }),
            "weak" => LoginStep::ChangePassword {
                reason: PasswordChangeReason::WeakerThanPolicy,
                policy: Some(policy),
            },
            "first" => LoginStep::SetPassword {
                organization: "Atelier Nord".into(),
                policy: Some(policy),
            },
            "connector" => LoginStep::ConfirmKeyConnector {
                url: "https://keys.atelier-nord.example".into(),
            },
            "offline" => return Err(Error::Network("connection refused".into())),
            _ => self.finish(),
        })
    }

    fn finish(&self) -> LoginStep {
        let mut state = self.state();
        let id = Uuid::new_v4();
        let mut account = data::accounts().remove(0);
        account.id = id;
        account.email = std::mem::take(&mut state.signing_in);
        for other in &mut state.accounts {
            other.active = false;
        }
        state.accounts.push(account);
        drop(state);
        self.tell(Event::Accounts);
        LoginStep::Done(id)
    }

    pub async fn answer_two_factor(&self, answer: TwoFactorAnswer) -> Result<LoginStep> {
        pause(500).await;
        if answer.code.expose() == "000000" {
            return Err(Error::Server {
                status: 400,
                message: "Two-step token is invalid. Try again.".into(),
            });
        }
        Ok(self.finish())
    }

    pub async fn send_two_factor_email(&self) -> Result<()> {
        pause(300).await;
        Ok(())
    }

    pub async fn two_factor_browser_url(&self, _: TwoFactorMethod, _: bool) -> Result<String> {
        Ok("https://vault.example.org/webauthn-connector.html".into())
    }

    pub async fn verify_new_device(&self, code: Secret) -> Result<LoginStep> {
        pause(500).await;
        if code.expose() == "000000" {
            return Err(Error::Server {
                status: 400,
                message: "Invalid new device OTP. Try again.".into(),
            });
        }
        Ok(self.finish())
    }

    pub async fn resend_new_device_code(&self) -> Result<()> {
        pause(300).await;
        Ok(())
    }

    pub async fn login_with_device(&self, _: Server, email: String) -> Result<DeviceLogin> {
        pause(300).await;
        self.state().signing_in = email;
        Ok(DeviceLogin {
            fingerprint: "amber-lantern-quiet-harbor-seventeen".into(),
            admin: false,
        })
    }

    pub async fn request_decryption(&self, admin: bool) -> Result<DeviceLogin> {
        pause(300).await;
        Ok(DeviceLogin {
            fingerprint: "amber-lantern-quiet-harbor-seventeen".into(),
            admin,
        })
    }

    pub async fn decrypt_with_password(&self, password: Secret, _: bool) -> Result<LoginStep> {
        pause(500).await;
        if password.expose() == "wrong" {
            Err(Error::WrongPassword)
        } else {
            Ok(self.finish())
        }
    }

    pub async fn sso_url(&self, _: Server, email: String, organization: String) -> Result<String> {
        pause(300).await;
        if organization == "unknown" {
            return Err(Error::Server {
                status: 400,
                message: "Organization not found from identifier.".into(),
            });
        }
        self.state().signing_in = email;
        Ok("https://sso.example.org/authorize".into())
    }

    pub async fn confirm_key_connector(&self, accept: bool) -> Result<LoginStep> {
        if accept {
            Ok(self.finish())
        } else {
            Err(Error::Cancelled)
        }
    }

    pub async fn set_password(&self, _: Secret, _: Option<String>) -> Result<LoginStep> {
        pause(500).await;
        Ok(self.finish())
    }

    pub async fn replace_password(
        &self,
        current: Secret,
        _: Secret,
        _: Option<String>,
    ) -> Result<LoginStep> {
        pause(500).await;
        if current.expose() == "wrong" {
            Err(Error::WrongPassword)
        } else {
            Ok(self.finish())
        }
    }

    pub async fn start_registration(
        &self,
        _: Server,
        email: String,
        _: String,
        _: bool,
    ) -> Result<Option<Secret>> {
        pause(500).await;
        Ok((!email.starts_with("mail")).then(|| Secret::from("token")))
    }

    pub async fn finish_registration(
        &self,
        _: Server,
        _: String,
        _: Secret,
        _: Secret,
        _: Option<String>,
    ) -> Result<()> {
        pause(700).await;
        Ok(())
    }

    pub async fn send_password_hint(&self, _: Server, _: String) -> Result<()> {
        pause(300).await;
        Ok(())
    }

    pub async fn sign_out(&self, account: AccountId) -> Result<()> {
        self.set_state(account, LockState::SignedOut);
        Ok(())
    }

    pub async fn remove_account(&self, account: AccountId) -> Result<()> {
        let mut state = self.state();
        state.accounts.retain(|summary| summary.id != account);
        if !state.accounts.iter().any(|summary| summary.active)
            && let Some(first) = state.accounts.first_mut()
        {
            first.active = true;
        }
        drop(state);
        self.tell(Event::Accounts);
        Ok(())
    }

    // Locking.

    pub async fn unlock_with_password(&self, account: AccountId, password: Secret) -> Result<()> {
        pause(500).await;
        if password.expose() == "wrong" {
            return Err(Error::WrongPassword);
        }
        self.set_state(account, LockState::Unlocked);
        Ok(())
    }

    pub async fn unlock_with_pin(&self, account: AccountId, pin: Secret) -> Result<()> {
        pause(300).await;
        if pin.expose() != "1234" {
            let mut state = self.state();
            state.pins = state.pins.saturating_sub(1);
            let attempts_left = state.pins;
            if attempts_left == 0 {
                for summary in &mut state.accounts {
                    summary.methods.pin = false;
                }
            }
            drop(state);
            self.tell(Event::Accounts);
            return Err(Error::WrongPin { attempts_left });
        }
        self.state().pins = 5;
        self.set_state(account, LockState::Unlocked);
        Ok(())
    }

    pub async fn unlock_with_system(&self, account: AccountId) -> Result<()> {
        pause(900).await;
        self.set_state(account, LockState::Unlocked);
        Ok(())
    }

    pub async fn lock(&self, account: AccountId) -> Result<()> {
        self.set_state(account, LockState::Locked);
        Ok(())
    }

    pub async fn lock_all(&self) -> Result<()> {
        for summary in &mut self.state().accounts {
            if summary.state == LockState::Unlocked {
                summary.state = LockState::Locked;
            }
        }
        self.tell(Event::Accounts);
        Ok(())
    }

    pub async fn verify_password(&self, password: Secret) -> Result<()> {
        pause(300).await;
        if password.expose() == "wrong" {
            Err(Error::WrongPassword)
        } else {
            Ok(())
        }
    }

    // The vault.

    pub async fn sync(&self) -> Result<()> {
        let set = |syncing: bool, done: bool| {
            for summary in &mut self.state().accounts {
                if summary.active {
                    summary.syncing = syncing;
                    if done {
                        summary.last_sync = Some(OffsetDateTime::now_utc());
                    }
                }
            }
            self.tell(Event::Accounts);
        };
        set(true, false);
        pause(900).await;
        let offline = self.state().offline;
        set(false, !offline);
        if offline {
            Err(Error::Network("connection refused".into()))
        } else {
            self.announce_vault();
            Ok(())
        }
    }

    pub async fn set_favorite(&self, id: Uuid, favorite: bool) -> Result<()> {
        self.edit_items(&[id], |cipher| cipher.favorite = favorite)
    }

    pub async fn move_to_folder(&self, ids: Vec<Uuid>, folder: Option<Uuid>) -> Result<()> {
        self.edit_items(&ids, |cipher| cipher.folder_id = folder)
    }

    pub async fn share(
        &self,
        ids: Vec<Uuid>,
        organization: Uuid,
        collections: Vec<Uuid>,
    ) -> Result<()> {
        pause(400).await;
        self.edit_items(&ids, |cipher| {
            cipher.organization_id = Some(organization);
            cipher.collection_ids = collections.clone();
        })
    }

    pub async fn set_collections(&self, id: Uuid, collections: Vec<Uuid>) -> Result<()> {
        self.edit_items(&[id], |cipher| cipher.collection_ids = collections.clone())
    }

    pub async fn trash(&self, ids: Vec<Uuid>) -> Result<()> {
        self.edit_items(&ids, |cipher| {
            cipher.deleted_at = Some(OffsetDateTime::now_utc())
        })
    }

    pub async fn restore(&self, ids: Vec<Uuid>) -> Result<()> {
        self.edit_items(&ids, |cipher| cipher.deleted_at = None)
    }

    pub async fn delete_forever(&self, ids: Vec<Uuid>) -> Result<()> {
        self.edit_vault(|vault| {
            vault
                .ciphers
                .retain(|cipher| cipher.id.is_none_or(|id| !ids.contains(&id)))
        })
    }

    pub async fn archive(&self, ids: Vec<Uuid>, archived: bool) -> Result<()> {
        self.edit_items(&ids, |cipher| {
            cipher.archived_at = archived.then(OffsetDateTime::now_utc)
        })
    }

    pub async fn save_folder(&self, id: Option<Uuid>, name: String) -> Result<Uuid> {
        let folder = Folder {
            id: id.unwrap_or_else(Uuid::new_v4),
            name,
        };
        let id = folder.id;
        self.edit_vault(|vault| {
            vault.folders.retain(|other| other.id != id);
            vault.folders.push(folder);
        })?;
        Ok(id)
    }

    pub async fn delete_folder(&self, id: Uuid) -> Result<()> {
        self.edit_vault(|vault| {
            vault.folders.retain(|folder| folder.id != id);
            for cipher in &mut vault.ciphers {
                cipher.folder_id = cipher.folder_id.filter(|folder| *folder != id);
            }
        })
    }

    pub async fn breach_count(&self, password: Secret) -> Result<u64> {
        pause(500).await;
        if self.state().offline {
            return Err(Error::Network("connection refused".into()));
        }
        Ok(if password.len() < 9 { 17_043 } else { 0 })
    }

    pub fn icon(&self, uri: &str) -> WebsiteIcon {
        match icons::file(&self.icons, uri) {
            Some(path) => WebsiteIcon::Image(path),
            None => WebsiteIcon::None,
        }
    }

    pub async fn save_attachment(&self, target: PathBuf, progress: impl Fn(f32)) -> Result<()> {
        self.count(progress).await?;
        std::fs::write(target, "An invented attachment.\n")
            .map_err(|error| Error::Storage(error.to_string()))
    }
}

/// Long enough to see the waiting state. Works on any executor.
async fn pause(milliseconds: u64) {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(milliseconds));
        let _ = sender.send(());
    });
    let _ = receiver.await;
}

fn methods() -> UnlockMethods {
    UnlockMethods {
        master_password: true,
        pin: true,
        system: true,
    }
}

fn self_hosted(base: &str) -> Server {
    Server::SelfHosted(SelfHosted {
        base: base.into(),
        ..Default::default()
    })
}

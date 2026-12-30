//! The part of [`Backend`] that settings and the desktop use.

use std::sync::Arc;

use fastwarden_core::{
    AccountId, AccountSettings, Device, KdfChoice, KeyRecipient, LoginRequest, Result, SystemEvent,
    model::{Secret, Vault},
};
use fastwarden_platform::polkit::{Outcome, Polkit};
use zeroize::Zeroizing;

use crate::backend::{Backend, forward};

forward! {
    pub async fn login_requests(&self) -> Result<Vec<LoginRequest>>;
    pub async fn answer_login_request(&self, request: LoginRequest, approve: bool) -> Result<()>;
    pub async fn devices(&self) -> Result<Vec<Device>>;
    pub async fn handle_callback_url(&self, url: String) -> Result<()>;
    pub async fn set_pin(&self, pin: Option<Secret>) -> Result<()>;
    pub async fn set_system_unlock(&self, on: bool) -> Result<()>;
    pub async fn change_password(
        &self,
        current: Secret,
        new: Secret,
        hint: Option<String>,
        rotate: Option<Vec<KeyRecipient>>,
    ) -> Result<()>;
    pub async fn key_recipients(&self) -> Result<Vec<KeyRecipient>>;
    pub async fn change_kdf(&self, password: Secret, kdf: KdfChoice) -> Result<()>;
    pub async fn delete_account(&self, password: Secret) -> Result<()>;
}

impl Backend {
    /// The vault of any unlocked account, for its SSH keys.
    pub fn vault_of(&self, account: AccountId) -> Option<Arc<Vault>> {
        match self {
            Self::Engine(engine) => engine.vault_of(account),
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.vault_of(account),
            Self::Failed(_) => None,
        }
    }

    pub async fn system_event(&self, event: SystemEvent) {
        match self {
            Self::Engine(engine) => engine.system_event(event).await,
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.system_event(event).await,
            Self::Failed(_) => {}
        }
    }

    /// Whether a session token had to go to a file.
    pub fn has_no_keyring(&self) -> bool {
        match self {
            Self::Engine(engine) => engine.has_no_keyring(),
            #[cfg(feature = "demo")]
            Self::Demo(_) => false,
            Self::Failed(_) => false,
        }
    }

    /// Of the active account.
    pub fn account_settings(&self) -> AccountSettings {
        match self {
            Self::Engine(engine) => engine.account_settings(),
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.account_settings(),
            Self::Failed(_) => AccountSettings::default(),
        }
    }

    /// Of any account, for its timeout.
    pub fn account_settings_of(&self, account: AccountId) -> AccountSettings {
        match self {
            Self::Engine(engine) => engine.account_settings_of(account),
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.account_settings(),
            Self::Failed(_) => AccountSettings::default(),
        }
    }

    pub fn update_account_settings(&self, change: impl FnOnce(&mut AccountSettings)) {
        match self {
            Self::Engine(engine) => engine.update_account_settings(change),
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.update_account_settings(change),
            Self::Failed(_) => {}
        }
    }

    pub fn fingerprint(&self) -> Option<String> {
        match self {
            Self::Engine(engine) => engine.fingerprint(),
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.fingerprint(),
            Self::Failed(_) => None,
        }
    }

    pub fn web_vault_url(&self) -> String {
        match self {
            Self::Engine(engine) => engine.web_vault_url(),
            #[cfg(feature = "demo")]
            Self::Demo(_) => "https://vault.example.org".into(),
            Self::Failed(_) => String::new(),
        }
    }

    /// The encoded user key of an unlocked account, for the browser extension.
    /// Only `system::browser` may call it, after the user said yes to a dialog
    /// that names the browser, and then to polkit.
    pub fn user_key(&self, account: AccountId) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            Self::Engine(engine) => engine.user_key(account),
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.user_key(account),
            Self::Failed(error) => Err(error.clone()),
        }
    }
}

impl Backend {
    /// Whether the person at the computer proves to be its user, through polkit.
    pub async fn confirm_presence(&self) -> bool {
        match self {
            #[cfg(feature = "demo")]
            Self::Demo(_) => true,
            Self::Engine(_) => {
                let asked = async { Polkit::new().await?.authorize().await }.await;
                matches!(asked, Ok(Outcome::Authorized))
            }
            Self::Failed(_) => false,
        }
    }
}

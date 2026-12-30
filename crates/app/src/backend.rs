//! What the interface talks to: the engine, invented data (`--demo`), or
//! nothing when the engine could not start. The only place that knows there is
//! more than one.
//!
//! Methods have the names and signatures of [`fastwarden_core::Engine`]. Add one
//! here when a screen needs it.

use std::{path::PathBuf, sync::Arc};

use fastwarden_core::{
    AccountId, AccountSummary, AppSettings, DeviceLogin, Engine, Error, Event, LoginStep,
    PasswordLogin, Result, Server, TwoFactorAnswer, TwoFactorMethod, WebsiteIcon,
    model::{Secret, Uuid, Vault},
};
use fastwarden_platform::polkit::{Availability, Outcome, Polkit, PolkitError};
use tokio::sync::broadcast;

#[cfg(feature = "demo")]
use crate::demo::Demo;

#[derive(Clone)]
pub enum Backend {
    Engine(Engine),
    #[cfg(feature = "demo")]
    Demo(Demo),
    /// The local storage could not be opened.
    Failed(Error),
}

macro_rules! forward {
    ($(pub async fn $name:ident(&self $(, $arg:ident: $type:ty)* $(,)?) -> $result:ty;)*) => {
        impl Backend {
            $(
                pub async fn $name(&self $(, $arg: $type)*) -> $result {
                    match self {
                        Self::Engine(engine) => engine.$name($($arg),*).await,
                        #[cfg(feature = "demo")]
                        Self::Demo(demo) => demo.$name($($arg),*).await,
                        Self::Failed(error) => Err(error.clone()),
                    }
                }
            )*
        }
    };
}
pub(crate) use forward;

forward! {
    pub async fn switch_account(&self, account: AccountId) -> Result<()>;
    pub async fn login(&self, login: PasswordLogin) -> Result<LoginStep>;
    pub async fn answer_two_factor(&self, answer: TwoFactorAnswer) -> Result<LoginStep>;
    pub async fn send_two_factor_email(&self) -> Result<()>;
    pub async fn two_factor_browser_url(&self, method: TwoFactorMethod, remember: bool) -> Result<String>;
    pub async fn verify_new_device(&self, code: Secret) -> Result<LoginStep>;
    pub async fn resend_new_device_code(&self) -> Result<()>;
    pub async fn login_with_device(&self, server: Server, email: String) -> Result<DeviceLogin>;
    pub async fn request_decryption(&self, admin: bool) -> Result<DeviceLogin>;
    pub async fn decrypt_with_password(&self, password: Secret, trust: bool) -> Result<LoginStep>;
    pub async fn sso_url(&self, server: Server, email: String, organization: String) -> Result<String>;
    pub async fn confirm_key_connector(&self, accept: bool) -> Result<LoginStep>;
    pub async fn set_password(&self, password: Secret, hint: Option<String>) -> Result<LoginStep>;
    pub async fn replace_password(&self, current: Secret, new: Secret, hint: Option<String>) -> Result<LoginStep>;
    pub async fn start_registration(
        &self,
        server: Server,
        email: String,
        name: String,
        marketing: bool,
    ) -> Result<Option<Secret>>;
    pub async fn finish_registration(
        &self,
        server: Server,
        email: String,
        token: Secret,
        password: Secret,
        hint: Option<String>,
    ) -> Result<()>;
    pub async fn send_password_hint(&self, server: Server, email: String) -> Result<()>;
    pub async fn sign_out(&self, account: AccountId) -> Result<()>;
    pub async fn remove_account(&self, account: AccountId) -> Result<()>;
    pub async fn unlock_with_password(&self, account: AccountId, password: Secret) -> Result<()>;
    pub async fn unlock_with_pin(&self, account: AccountId, pin: Secret) -> Result<()>;
    pub async fn lock(&self, account: AccountId) -> Result<()>;
    pub async fn lock_all(&self) -> Result<()>;
    pub async fn verify_password(&self, password: Secret) -> Result<()>;
    pub async fn sync(&self) -> Result<()>;
    pub async fn set_favorite(&self, id: Uuid, favorite: bool) -> Result<()>;
    pub async fn move_to_folder(&self, ids: Vec<Uuid>, folder: Option<Uuid>) -> Result<()>;
    pub async fn share(&self, ids: Vec<Uuid>, organization: Uuid, collections: Vec<Uuid>) -> Result<()>;
    pub async fn set_collections(&self, id: Uuid, collections: Vec<Uuid>) -> Result<()>;
    pub async fn trash(&self, ids: Vec<Uuid>) -> Result<()>;
    pub async fn restore(&self, ids: Vec<Uuid>) -> Result<()>;
    pub async fn delete_forever(&self, ids: Vec<Uuid>) -> Result<()>;
    pub async fn archive(&self, ids: Vec<Uuid>, archived: bool) -> Result<()>;
    pub async fn save_folder(&self, id: Option<Uuid>, name: String) -> Result<Uuid>;
    pub async fn delete_folder(&self, id: Uuid) -> Result<()>;
    pub async fn breach_count(&self, password: Secret) -> Result<u64>;
}

/// The ones that are not plain `async fn(..) -> Result`.
impl Backend {
    pub fn events(&self) -> Option<broadcast::Receiver<Event>> {
        match self {
            Self::Engine(engine) => Some(engine.events()),
            #[cfg(feature = "demo")]
            Self::Demo(demo) => Some(demo.events()),
            Self::Failed(_) => None,
        }
    }

    pub fn accounts(&self) -> Vec<AccountSummary> {
        match self {
            Self::Engine(engine) => engine.accounts(),
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.accounts(),
            Self::Failed(_) => Vec::new(),
        }
    }

    pub fn vault(&self) -> Option<Arc<Vault>> {
        match self {
            Self::Engine(engine) => engine.vault(),
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.vault(),
            Self::Failed(_) => None,
        }
    }

    pub fn touch(&self) {
        if let Self::Engine(engine) = self {
            engine.touch();
        }
    }

    pub fn settings(&self) -> AppSettings {
        match self {
            Self::Engine(engine) => engine.settings(),
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.settings(),
            Self::Failed(_) => AppSettings::default(),
        }
    }

    /// An error means that the change holds only until Fastwarden ends.
    pub fn update_settings(&self, change: impl FnOnce(&mut AppSettings)) -> Result<()> {
        match self {
            Self::Engine(engine) => engine.update_settings(change),
            #[cfg(feature = "demo")]
            Self::Demo(demo) => {
                demo.update_settings(change);
                Ok(())
            }
            Self::Failed(_) => Ok(()),
        }
    }

    pub async fn cancel_login(&self) {
        if let Self::Engine(engine) = self {
            engine.cancel_login().await;
        }
    }

    pub async fn icon(&self, uri: String) -> WebsiteIcon {
        match self {
            Self::Engine(engine) => engine.icon(uri).await,
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.icon(&uri),
            Self::Failed(_) => WebsiteIcon::None,
        }
    }

    pub async fn save_attachment(
        &self,
        cipher: Uuid,
        attachment: String,
        target: PathBuf,
        progress: impl Fn(f32) + Send + 'static,
    ) -> Result<()> {
        match self {
            Self::Engine(engine) => {
                engine
                    .save_attachment(cipher, attachment, target, progress)
                    .await
            }
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.save_attachment(target, progress).await,
            Self::Failed(error) => Err(error.clone()),
        }
    }

    /// Whether [`Self::unlock_with_system`] can work here: polkit runs and
    /// knows our action. Shows nothing.
    pub async fn can_ask_system(&self) -> bool {
        match self {
            #[cfg(feature = "demo")]
            Self::Demo(_) => true,
            Self::Engine(_) => match Polkit::new().await {
                Ok(polkit) => polkit.availability().await == Availability::Available,
                Err(_) => false,
            },
            Self::Failed(_) => false,
        }
    }

    /// The engine unlocks without asking anyone, so polkit has to say yes
    /// first. This is the only way to that call.
    pub async fn unlock_with_system(&self, account: AccountId) -> Result<(), NoUnlock> {
        match self {
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo
                .unlock_with_system(account)
                .await
                .map_err(NoUnlock::Engine),
            Self::Engine(engine) => {
                let unavailable = |error: PolkitError| {
                    tracing::warn!("{error}");
                    NoUnlock::Unavailable
                };
                match Polkit::new()
                    .await
                    .map_err(unavailable)?
                    .authorize()
                    .await
                    .map_err(unavailable)?
                {
                    Outcome::Authorized => engine
                        .unlock_with_system(account)
                        .await
                        .map_err(NoUnlock::Engine),
                    Outcome::Dismissed => Err(NoUnlock::Dismissed),
                    Outcome::Denied => Err(NoUnlock::Denied),
                    Outcome::NoAgent => Err(NoUnlock::Unavailable),
                }
            }
            Self::Failed(error) => Err(NoUnlock::Engine(error.clone())),
        }
    }
}

/// Why the system did not unlock.
#[derive(Debug)]
pub enum NoUnlock {
    /// The user closed the system's dialog.
    Dismissed,
    Denied,
    /// No polkit, no policy, or nothing that can show the dialog.
    Unavailable,
    Engine(Error),
}

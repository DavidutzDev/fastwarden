//! The types the interface and the engine exchange.

use std::{path::PathBuf, time::Duration};

use fastwarden_model::{OffsetDateTime, Secret, Uuid};
use serde::{Deserialize, Serialize};

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// An account's id is the server's user id.
pub type AccountId = Uuid;

#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    #[error("the server could not be reached: {0}")]
    Network(String),
    /// The server refused, in its own words. Without any, `message` is empty.
    #[error("{}", refused(*status, message))]
    Server { status: u16, message: String },
    #[error("the master password is wrong")]
    WrongPassword,
    /// PIN unlock is turned off after five wrong PINs.
    #[error("the PIN is wrong")]
    WrongPin { attempts_left: u32 },
    #[error("the vault is locked")]
    Locked,
    #[error("the account is signed out")]
    SignedOut,
    #[error("no such item")]
    NotFound,
    #[error("this needs a premium membership")]
    PremiumRequired,
    /// An organization's policy forbids it. The text names the policy.
    #[error("{0}")]
    Policy(String),
    /// Another client changed the item since it was read.
    #[error("the item was changed elsewhere")]
    Conflict,
    #[error("the data could not be decrypted: {0}")]
    Crypto(String),
    /// The server did what an honest one has no reason to do, and got nothing.
    #[error("{0}")]
    Tampered(Tampering),
    /// The server wants the request at another address, which this names.
    #[error("the server sends requests on to {0}")]
    Redirected(String),
    #[error("{0}")]
    Invalid(String),
    #[error("local storage: {0}")]
    Storage(String),
    #[error("cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Tampering {
    #[error("the key of the other device was replaced after its fingerprint was shown")]
    DeviceKey,
    #[error("the server asks for a weaker protection of the master password than before")]
    WeakerPassword,
    #[error("the server went back to older account keys")]
    OlderKeys,
    /// It also happens when a contact was added in the meantime.
    #[error("someone whose fingerprint was not confirmed would get the new key")]
    Unconfirmed,
}

fn refused(status: u16, message: &str) -> String {
    match message {
        "" => format!("the server answered with status {status}"),
        message => message.to_owned(),
    }
}

// ---------------------------------------------------------------- servers

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Server {
    #[default]
    UnitedStates,
    Europe,
    SelfHosted(SelfHosted),
}

/// `base` is enough for a normal installation. The others override one service.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SelfHosted {
    pub base: String,
    pub web_vault: Option<String>,
    pub api: Option<String>,
    pub identity: Option<String>,
    pub icons: Option<String>,
    pub notifications: Option<String>,
}

// --------------------------------------------------------------- accounts

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockState {
    /// The session is gone. The account stays listed so it can sign in again.
    SignedOut,
    Locked,
    Unlocked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountSummary {
    pub id: AccountId,
    pub email: String,
    pub name: Option<String>,
    pub server: Server,
    /// The host shown beside the email, such as `vault.example.org`.
    pub server_name: String,
    /// `#rrggbb`
    pub avatar_color: Option<String>,
    pub state: LockState,
    pub active: bool,
    pub premium: bool,
    pub last_sync: Option<OffsetDateTime>,
    pub syncing: bool,
    pub methods: UnlockMethods,
}

/// The ways the account can be unlocked at this moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnlockMethods {
    pub master_password: bool,
    pub pin: bool,
    /// The system password or a fingerprint, through polkit.
    pub system: bool,
}

// ---------------------------------------------------------------- sign-in

#[derive(Clone, Debug)]
pub struct PasswordLogin {
    pub server: Server,
    pub email: String,
    pub password: Secret,
    pub remember_email: bool,
}

#[derive(Clone, Debug)]
pub enum LoginStep {
    /// Signed in, unlocked, first sync finished, and now the active account.
    Done(AccountId),
    TwoFactor(TwoFactorChallenge),
    /// A code was mailed because this device is new. Answer with
    /// `Engine::verify_new_device`.
    NewDevice,
    /// Signed in, but the user key must come from another device, an admin,
    /// or the master password.
    Decryption(DecryptionOptions),
    /// The master password must be replaced before going on.
    ChangePassword {
        reason: PasswordChangeReason,
        policy: Option<PasswordPolicy>,
    },
    /// Signed in with SSO for the first time: choose a master password.
    SetPassword {
        organization: String,
        policy: Option<PasswordPolicy>,
    },
    /// The organization decrypts with this Key Connector. Confirm its address.
    ConfirmKeyConnector {
        url: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwoFactorChallenge {
    /// In the order to offer them, best first.
    pub methods: Vec<TwoFactorMethod>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TwoFactorMethod {
    Authenticator,
    /// The masked address, such as `da***@example.org`.
    Email {
        address: Option<String>,
    },
    YubiKey,
    /// Opens Duo in the browser. The browser hands the code back.
    Duo {
        organization: bool,
    },
    /// A security key, touched here (USB HID) or in the browser.
    WebAuthn,
    /// Always possible. Turns two-step login off for the account.
    RecoveryCode,
}

#[derive(Clone, Debug)]
pub struct TwoFactorAnswer {
    pub method: TwoFactorMethod,
    pub code: Secret,
    /// Skip two-step login on this device for 30 days.
    pub remember: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecryptionOptions {
    pub another_device: bool,
    pub admin_approval: bool,
    pub master_password: bool,
    /// Joining for the first time: there is nothing to approve yet.
    pub new_user: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordChangeReason {
    AdminReset,
    WeakerThanPolicy,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordPolicy {
    /// zxcvbn, 0 to 4.
    pub min_complexity: u8,
    pub min_length: u32,
    pub require_upper: bool,
    pub require_lower: bool,
    pub require_numbers: bool,
    pub require_special: bool,
}

/// A "log in with device" request this client made, waiting for approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceLogin {
    /// Five words to compare with the approving device.
    pub fingerprint: String,
    pub admin: bool,
}

/// Someone who can open the account and gets the new user key when it is
/// replaced. The server names them, so the user has to compare the fingerprint
/// with the one the other side shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRecipient {
    pub kind: RecipientKind,
    /// Of the organization, or of the contact's account.
    pub id: Uuid,
    pub name: String,
    pub fingerprint: String,
    pub public_key: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipientKind {
    /// May reset the master password.
    Organization,
    EmergencyContact,
}

/// Another device asks this one to let it in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginRequest {
    pub id: Uuid,
    pub account: AccountId,
    pub email: String,
    pub fingerprint: String,
    /// The key behind `fingerprint`. Only this one gets the user key.
    pub public_key: String,
    pub device: String,
    pub ip: String,
    pub location: Option<String>,
    pub created_at: OffsetDateTime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub id: Uuid,
    pub name: String,
    pub kind: String,
    pub current: bool,
    pub trusted: bool,
    pub first_login: Option<OffsetDateTime>,
    pub last_active: Option<OffsetDateTime>,
    pub pending_request: Option<Uuid>,
}

// ----------------------------------------------------------------- events

/// Views read the state again when one arrives. Events carry no secrets.
#[derive(Clone, Debug)]
pub enum Event {
    /// An account was added, removed, locked, unlocked or made active.
    Accounts,
    /// The decrypted vault of this account was replaced.
    Vault(AccountId),
    Settings,
    Sync {
        account: AccountId,
        result: Option<std::result::Result<(), String>>,
    },
    /// A session ended without the user asking for it.
    SignedOut {
        account: AccountId,
        email: String,
        /// The server did it, for example after a password change. Otherwise
        /// it was the account's own timeout.
        by_server: bool,
    },
    LoginRequest(Box<LoginRequest>),
    /// A device or SSO login this client waits on went forward.
    LoginStep(Box<std::result::Result<LoginStep, Error>>),
}

// --------------------------------------------------------------- settings

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Timeout {
    Immediately,
    Minutes(u32),
    /// When the computer sleeps, the screen locks, or nobody touches it for
    /// the given time.
    OnSystemIdle,
    OnSleep,
    OnScreenLock,
    #[default]
    OnRestart,
    Never,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimeoutAction {
    #[default]
    Lock,
    SignOut,
}

/// When and how to lock. The same for every account, and each keeps a copy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LockSettings {
    pub timeout: Timeout,
    pub timeout_action: TimeoutAction,
    /// Unlock with polkit when the lock screen appears.
    pub system_unlock_prompt: bool,
    /// Ask for the master password once after each start, even with a PIN or
    /// system unlock.
    pub password_on_restart: bool,
}

impl Default for LockSettings {
    fn default() -> Self {
        Self {
            timeout: Timeout::OnRestart,
            timeout_action: TimeoutAction::Lock,
            system_unlock_prompt: true,
            password_on_restart: true,
        }
    }
}

/// What the organizations' policies force on the account.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyLimits {
    pub max_timeout: Option<Timeout>,
    pub forced_action: Option<TimeoutAction>,
    pub pin_disabled: bool,
    pub send_disabled: bool,
    pub hide_email_disabled: bool,
    pub export_disabled: bool,
    /// New items must go into an organization.
    pub personal_ownership_disabled: bool,
    pub card_type_disabled: bool,
    pub generator: Option<GeneratorPolicy>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GeneratorPolicy {
    /// `password` or `passphrase`, forced.
    pub kind: Option<String>,
    pub min_length: u32,
    pub upper: bool,
    pub lower: bool,
    pub numbers: bool,
    pub special: bool,
    pub min_numbers: u32,
    pub min_special: u32,
    pub min_words: u32,
    pub capitalize: bool,
    pub include_number: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SshPrompt {
    #[default]
    Always,
    Never,
    /// Once per key and program, until the vault locks.
    UntilLocked,
}

/// Kept per device, for every account.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    /// A theme's name: `System`, a built-in one, or a file in `themes/`.
    pub theme: String,
    /// `None` follows the system.
    pub language: Option<String>,
    pub zoom: f32,
    pub show_website_icons: bool,
    pub show_quick_copy: bool,
    pub clear_clipboard_after: Option<Duration>,
    pub minimize_on_copy: bool,
    pub run_in_background: bool,
    pub open_at_login: bool,
    pub tray_icon: bool,
    pub ssh_agent: bool,
    pub ssh_prompt: SshPrompt,
    pub browser_integration: bool,
    /// Off keeps the window out of screenshots where the compositor can.
    pub allow_screenshots: bool,
    pub reduce_motion: bool,
    pub sidebar_collapsed: bool,
    pub remembered_email: Option<String>,
    pub last_server: Server,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: "System".into(),
            language: None,
            zoom: 1.0,
            show_website_icons: true,
            show_quick_copy: false,
            clear_clipboard_after: Some(Duration::from_secs(30)),
            minimize_on_copy: false,
            run_in_background: true,
            open_at_login: false,
            tray_icon: true,
            ssh_agent: false,
            ssh_prompt: SshPrompt::Always,
            browser_integration: false,
            allow_screenshots: true,
            reduce_motion: false,
            sidebar_collapsed: false,
            remembered_email: None,
            last_server: Server::UnitedStates,
        }
    }
}

/// Where the engine keeps its files. Tests point it at a temporary directory.
#[derive(Clone, Debug)]
pub struct Paths {
    /// `settings.json` and `themes/`.
    pub config: PathBuf,
    /// Encrypted vaults, one file per account.
    pub data: PathBuf,
    /// Website icons.
    pub cache: PathBuf,
}

// ----------------------------------------------------------------- icons

/// A website's icon, or the reason there is none, so the view can draw a
/// placeholder without asking again.
#[derive(Clone, Debug)]
pub enum WebsiteIcon {
    Image(PathBuf),
    None,
}

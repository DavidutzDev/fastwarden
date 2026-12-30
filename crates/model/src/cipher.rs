use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Secret;

/// The numbers are the server's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum CipherKind {
    Login = 1,
    SecureNote = 2,
    Card = 3,
    Identity = 4,
    SshKey = 5,
    BankAccount = 6,
    DriversLicense = 7,
    Passport = 8,
}

impl CipherKind {
    pub const ALL: [Self; 8] = [
        Self::Login,
        Self::Card,
        Self::Identity,
        Self::SecureNote,
        Self::SshKey,
        Self::BankAccount,
        Self::DriversLicense,
        Self::Passport,
    ];

    pub fn from_number(number: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| *kind as i64 == number)
    }
}

/// One vault item, decrypted.
#[derive(Clone, Debug, PartialEq)]
pub struct Cipher {
    /// `None` until the server has stored the item.
    pub id: Option<Uuid>,
    pub organization_id: Option<Uuid>,
    pub folder_id: Option<Uuid>,
    pub collection_ids: Vec<Uuid>,
    pub name: String,
    pub notes: Secret,
    pub favorite: bool,
    /// Ask for the master password before showing or using the secrets.
    pub reprompt: bool,
    pub data: CipherData,
    pub fields: Vec<CustomField>,
    pub attachments: Vec<Attachment>,
    /// Newest first.
    pub password_history: Vec<PasswordHistoryEntry>,
    pub created_at: Option<OffsetDateTime>,
    pub revised_at: Option<OffsetDateTime>,
    pub deleted_at: Option<OffsetDateTime>,
    pub archived_at: Option<OffsetDateTime>,
    pub access: CipherAccess,
    /// Some part of the item could not be decrypted. It is listed, but can
    /// only be deleted.
    pub broken: bool,
}

impl Cipher {
    pub fn new(data: CipherData) -> Self {
        Self {
            id: None,
            organization_id: None,
            folder_id: None,
            collection_ids: Vec::new(),
            name: String::new(),
            notes: Secret::default(),
            favorite: false,
            reprompt: false,
            data,
            fields: Vec::new(),
            attachments: Vec::new(),
            password_history: Vec::new(),
            created_at: None,
            revised_at: None,
            deleted_at: None,
            archived_at: None,
            access: CipherAccess::default(),
            broken: false,
        }
    }

    pub fn kind(&self) -> CipherKind {
        self.data.kind()
    }

    pub fn login(&self) -> Option<&Login> {
        match &self.data {
            CipherData::Login(login) => Some(login),
            _ => None,
        }
    }

    pub fn is_deleted(&self) -> bool {
        self.deleted_at.is_some()
    }

    pub fn is_archived(&self) -> bool {
        self.archived_at.is_some()
    }
}

/// What the signed-in user may do with an item. Everything, for their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CipherAccess {
    pub edit: bool,
    pub view_password: bool,
    pub delete: bool,
    pub restore: bool,
    /// May change which collections hold the item.
    pub manage: bool,
}

impl Default for CipherAccess {
    fn default() -> Self {
        Self {
            edit: true,
            view_password: true,
            delete: true,
            restore: true,
            manage: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum CipherData {
    Login(Login),
    SecureNote,
    Card(Card),
    Identity(Box<Identity>),
    SshKey(SshKey),
    BankAccount(Box<BankAccount>),
    DriversLicense(Box<DriversLicense>),
    Passport(Box<Passport>),
}

impl CipherData {
    pub fn empty(kind: CipherKind) -> Self {
        match kind {
            CipherKind::Login => Self::Login(Login::default()),
            CipherKind::SecureNote => Self::SecureNote,
            CipherKind::Card => Self::Card(Card::default()),
            CipherKind::Identity => Self::Identity(Box::default()),
            CipherKind::SshKey => Self::SshKey(SshKey::default()),
            CipherKind::BankAccount => Self::BankAccount(Box::default()),
            CipherKind::DriversLicense => Self::DriversLicense(Box::default()),
            CipherKind::Passport => Self::Passport(Box::default()),
        }
    }

    pub fn kind(&self) -> CipherKind {
        match self {
            Self::Login(_) => CipherKind::Login,
            Self::SecureNote => CipherKind::SecureNote,
            Self::Card(_) => CipherKind::Card,
            Self::Identity(_) => CipherKind::Identity,
            Self::SshKey(_) => CipherKind::SshKey,
            Self::BankAccount(_) => CipherKind::BankAccount,
            Self::DriversLicense(_) => CipherKind::DriversLicense,
            Self::Passport(_) => CipherKind::Passport,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Login {
    pub username: String,
    pub password: Secret,
    pub password_revised_at: Option<OffsetDateTime>,
    /// A base32 secret, an `otpauth://` URI or a `steam://` URI, as typed.
    pub totp: Secret,
    pub uris: Vec<LoginUri>,
    pub autofill_on_page_load: Option<bool>,
    /// The extension may answer a browser's own password prompt with this
    /// login. Fastwarden only keeps the choice.
    pub http_authentication: Option<bool>,
    pub passkeys: Vec<Passkey>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginUri {
    pub uri: String,
    /// `None` follows the user's default.
    pub match_rule: Option<UriMatch>,
}

/// The numbers are the server's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum UriMatch {
    Domain = 0,
    Host = 1,
    StartsWith = 2,
    Exact = 3,
    RegularExpression = 4,
    Never = 5,
}

impl UriMatch {
    pub const ALL: [Self; 6] = [
        Self::Domain,
        Self::Host,
        Self::StartsWith,
        Self::Exact,
        Self::RegularExpression,
        Self::Never,
    ];

    pub fn from_number(number: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|rule| *rule as i64 == number)
    }
}

/// A FIDO2 credential stored in a login. The fields keep the server's text
/// form, so an item survives a round trip unchanged.
#[derive(Clone, Debug, PartialEq)]
pub struct Passkey {
    pub credential_id: String,
    pub key_type: String,
    pub key_algorithm: String,
    pub key_curve: String,
    /// The PKCS#8 private key, base64url.
    pub key_value: Secret,
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_handle: Option<String>,
    pub user_name: Option<String>,
    pub user_display_name: Option<String>,
    pub counter: String,
    pub discoverable: String,
    pub created_at: OffsetDateTime,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Card {
    pub cardholder_name: String,
    /// `Visa`, `Mastercard`, `Amex`, `Discover`, `Diners Club`, `JCB`,
    /// `Maestro`, `UnionPay`, `RuPay` or `Other`.
    pub brand: String,
    pub number: Secret,
    /// `1` to `12`, without a leading zero.
    pub exp_month: String,
    pub exp_year: String,
    pub code: Secret,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    pub title: String,
    pub first_name: String,
    pub middle_name: String,
    pub last_name: String,
    pub address1: String,
    pub address2: String,
    pub address3: String,
    pub city: String,
    pub state: String,
    pub postal_code: String,
    pub country: String,
    pub company: String,
    pub email: String,
    pub phone: String,
    pub ssn: Secret,
    pub username: String,
    pub passport_number: Secret,
    pub license_number: Secret,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SshKey {
    /// OpenSSH private key format, PEM armored, without a passphrase.
    pub private_key: Secret,
    /// `ssh-ed25519 AAAA...`, without a comment.
    pub public_key: String,
    /// `SHA256:...`
    pub fingerprint: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BankAccount {
    pub bank_name: String,
    pub name_on_account: String,
    pub account_type: String,
    pub account_number: Secret,
    pub routing_number: String,
    pub branch_number: String,
    pub pin: Secret,
    pub swift_code: String,
    pub iban: Secret,
    pub bank_contact_phone: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DriversLicense {
    pub first_name: String,
    pub middle_name: String,
    pub last_name: String,
    /// Dates are `YYYY-MM-DD`.
    pub date_of_birth: String,
    pub license_number: Secret,
    pub issuing_country: String,
    pub issuing_state: String,
    pub issue_date: String,
    pub issuing_authority: String,
    pub expiration_date: String,
    pub license_class: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Passport {
    pub surname: String,
    pub given_name: String,
    pub date_of_birth: String,
    pub sex: String,
    pub birth_place: String,
    pub nationality: String,
    pub passport_number: Secret,
    pub passport_type: String,
    pub issuing_country: String,
    pub issuing_authority: String,
    pub issue_date: String,
    pub expiration_date: String,
    pub national_identification_number: Secret,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomField {
    pub name: String,
    pub value: FieldValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldValue {
    Text(String),
    Hidden(Secret),
    Boolean(bool),
    /// Mirrors another value of the item. The number is the server's
    /// `linkedId`: 100 username, 101 password, 300.. card, 400.. identity.
    Linked(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attachment {
    pub id: String,
    pub file_name: String,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordHistoryEntry {
    /// A replaced hidden field is stored here too, as `name: value`.
    pub password: Secret,
    pub last_used_at: OffsetDateTime,
}

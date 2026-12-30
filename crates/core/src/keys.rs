//! The keys of an unlocked account.

use std::collections::HashMap;

use fastwarden_crypto::{
    EncString, Kdf, MasterKey, PrivateKey, SecurityState, SharedKeyPurpose, SigningKey,
    SymmetricKey, VerifyingKey, verify_public_key,
};
use fastwarden_model::Uuid;
use serde_json::{Value, json};

use crate::{Error, Result, json::Json};

impl From<fastwarden_crypto::Error> for Error {
    fn from(error: fastwarden_crypto::Error) -> Self {
        Self::Crypto(error.to_string())
    }
}

/// Every key inside wipes itself when the last holder drops it.
pub struct Keys {
    pub user: SymmetricKey,
    pub private: Option<PrivateKey>,
    pub organizations: HashMap<Uuid, SymmetricKey>,
    pub signing: Option<SigningKey>,
    /// 0 for the first generation of accounts. From 2 on, items are sealed
    /// as one blob.
    pub security_version: u64,
}

impl Keys {
    /// `keys` is `accountKeys`, or the older `privateKey` alone. A key of an
    /// organization that does not open leaves that organization out.
    pub fn open(user: SymmetricKey, keys: &Value, profile: &Value) -> Result<Self> {
        let pair = keys.part("publicKeyEncryptionKeyPair");
        let wrapped = pair
            .and_then(|pair| pair.text("wrappedPrivateKey"))
            .or_else(|| keys.text("privateKey"));
        let private = match wrapped {
            Some(wrapped) => Some(PrivateKey::unwrap_with(&user, &wrapped.parse()?)?),
            None => None,
        };
        let mut signing = None;
        let mut security_version = 0;
        if user.is_v2() {
            // The server could swap any of these, so each is checked against
            // the one before: user key, signing key, state and public key.
            let missing = || Error::Crypto("the account's signing keys are missing".into());
            let signature = keys.part("signatureKeyPair").ok_or_else(missing)?;
            let key = SigningKey::unwrap_with(
                &user,
                &signature
                    .text("wrappedSigningKey")
                    .ok_or_else(missing)?
                    .parse()?,
            )?;
            let verifying = key.verifying_key();
            let claimed = signature.text("verifyingKey").ok_or_else(missing)?;
            if VerifyingKey::from_base64(claimed)?.to_base64()? != verifying.to_base64()? {
                return Err(Error::Crypto(
                    "the account's signing keys do not match".into(),
                ));
            }
            let state = keys
                .part("securityState")
                .and_then(|state| state.text("securityState"))
                .ok_or_else(missing)?;
            security_version = SecurityState::verify(state, &verifying)?.version;
            if let (Some(signed), Some(private)) =
                (pair.and_then(|pair| pair.text("signedPublicKey")), &private)
                && verify_public_key(signed, &verifying)?.encode()?
                    != private.public_key().encode()?
            {
                return Err(Error::Crypto("the account's public key was changed".into()));
            }
            signing = Some(key);
        }
        let mut organizations = HashMap::new();
        if let Some(private) = &private {
            for organization in profile.list("organizations") {
                let (Some(id), Some(shared)) = (organization.id("id"), organization.text("key"))
                else {
                    continue;
                };
                match private.open(shared, SharedKeyPurpose::Organization) {
                    Ok(key) => {
                        organizations.insert(id, key);
                    }
                    Err(error) => tracing::warn!("the key of organization {id}: {error}"),
                }
            }
        }
        Ok(Self {
            user,
            private,
            organizations,
            signing,
            security_version,
        })
    }

    /// The key that protects items of this owner.
    pub fn owner(&self, organization: Option<Uuid>) -> Result<&SymmetricKey> {
        match organization {
            None => Ok(&self.user),
            Some(id) => self
                .organizations
                .get(&id)
                .ok_or_else(|| Error::Crypto("the organization's key is missing".into())),
        }
    }

    /// An item's own key, or its owner's when it has none.
    pub fn item(&self, raw: &Value) -> Result<SymmetricKey> {
        let owner = self.owner(raw.id("organizationId"))?;
        match raw.text("key") {
            Some(wrapped) => Ok(owner.unwrap_key(&wrapped.parse()?)?),
            None => Ok(owner.clone()),
        }
    }
}

/// Reads `kdf`, `kdfIterations` and so on, or the newer `{kdfType, ..}`.
pub fn read_kdf(value: &Value) -> Result<Kdf> {
    let (kind, prefix) = match value.number("kdfType") {
        Some(kind) => (kind, false),
        None => (value.number("kdf").unwrap_or(0), true),
    };
    let get = |long: &str, short: &str| {
        value
            .number(if prefix { long } else { short })
            .and_then(|number| u32::try_from(number).ok())
    };
    let weak = || Error::Crypto("the key derivation settings are incomplete".into());
    let iterations = get("kdfIterations", "iterations").ok_or_else(weak)?;
    let kdf = match kind {
        0 => Kdf::Pbkdf2 { iterations },
        1 => Kdf::Argon2id {
            iterations,
            memory_mib: get("kdfMemory", "memory").ok_or_else(weak)?,
            parallelism: get("kdfParallelism", "parallelism").ok_or_else(weak)?,
        },
        _ => return Err(Error::Crypto("the key derivation is not known".into())),
    };
    kdf.check_from_server()?;
    Ok(kdf)
}

/// `{kdfType, iterations, memory, parallelism}`
pub fn write_kdf(kdf: &Kdf) -> Value {
    match *kdf {
        Kdf::Pbkdf2 { iterations } => json!({
            "kdfType": 0, "iterations": iterations, "memory": null, "parallelism": null
        }),
        Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => json!({
            "kdfType": 1, "iterations": iterations, "memory": memory_mib, "parallelism": parallelism
        }),
    }
}

/// The same with the older names, as part of a larger request.
pub fn write_flat_kdf(kdf: &Kdf, into: &mut Value) {
    let short = write_kdf(kdf);
    for (long, short_name) in [
        ("kdf", "kdfType"),
        ("kdfIterations", "iterations"),
        ("kdfMemory", "memory"),
        ("kdfParallelism", "parallelism"),
    ] {
        into[long] = short[short_name].clone();
    }
}

/// Slow on purpose, so it runs where it blocks nobody.
pub async fn derive(
    password: fastwarden_model::Secret,
    salt: String,
    kdf: Kdf,
) -> Result<MasterKey> {
    tokio::task::spawn_blocking(move || MasterKey::derive(password.expose(), &salt, &kdf))
        .await
        .map_err(|error| Error::Crypto(error.to_string()))?
        .map_err(Error::from)
}

/// A key pair for a new account or a trusted device.
pub async fn new_key_pair() -> Result<PrivateKey> {
    tokio::task::spawn_blocking(PrivateKey::generate)
        .await
        .map_err(|error| Error::Crypto(error.to_string()))?
        .map_err(Error::from)
}

/// Opens the user key with the master key. The wrong password shows as a MAC
/// that does not match.
pub fn open_user_key(master: &MasterKey, wrapped: &str) -> Result<SymmetricKey> {
    let wrapped: EncString = wrapped.parse()?;
    master
        .unwrap_user_key(&wrapped)
        .map_err(|error| match error {
            fastwarden_crypto::Error::Mac | fastwarden_crypto::Error::InvalidKey => {
                Error::WrongPassword
            }
            other => other.into(),
        })
}

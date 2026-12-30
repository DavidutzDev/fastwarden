//! The passwords that browsers on this computer have saved. Read only after
//! the user pressed the button for one profile.

use fastwarden_core::model::Secret;
use fastwarden_platform::browser_profiles::{
    BrowserKind, BrowserProfile, KeyringError, find_profiles, safe_storage_secret,
};
use fastwarden_transfer::import::{ImportError, Imported, browser};
use zeroize::Zeroizing;

use crate::share::read_file;

const LARGEST: u64 = 512 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserError {
    /// The files are gone or cannot be read.
    Files,
    /// The user did not unlock the keyring.
    KeyringLocked,
    Import(ImportError),
}

impl From<ImportError> for BrowserError {
    fn from(error: ImportError) -> Self {
        Self::Import(error)
    }
}

pub fn real_profiles() -> Vec<BrowserProfile> {
    std::env::var_os("HOME")
        .map(|home| find_profiles(home.as_ref()))
        .unwrap_or_default()
}

/// Call it off the main thread: it reads files and derives keys.
pub async fn real_passwords(
    profile: BrowserProfile,
    password: Option<Secret>,
) -> Result<Imported, BrowserError> {
    let file = |name: &str| -> Result<Zeroizing<Vec<u8>>, BrowserError> {
        read_file(&profile.path.join(name), LARGEST).map_err(|error| {
            tracing::warn!("cannot read {name} of a browser profile: {error}");
            BrowserError::Files
        })
    };
    if profile.kind == BrowserKind::Firefox {
        let (logins, keys) = (file("logins.json")?, file("key4.db")?);
        let password = password.as_ref().map(Secret::expose);
        return Ok(browser::firefox(&logins, &keys, password)?);
    }
    let mut databases = vec![file("Login Data")?];
    let second = "Login Data For Account";
    if profile.path.join(second).is_file() {
        databases.push(file(second)?);
    }
    let secret = match profile.safe_storage {
        Some(storage) => match safe_storage_secret(storage).await {
            Ok(secret) => secret,
            Err(KeyringError::Locked) => return Err(BrowserError::KeyringLocked),
            // Without a keyring the browser used its fixed password. What
            // cannot be read then becomes a warning.
            Err(KeyringError::Failed(error)) => {
                tracing::warn!("keyring: {error}");
                None
            }
        },
        None => None,
    };
    let databases: Vec<&[u8]> = databases.iter().map(|content| content.as_slice()).collect();
    Ok(browser::chromium(
        &databases,
        secret.as_ref().map(|secret| secret.as_slice()),
    )?)
}

//! The system keyring, through the Secret Service.

use std::{future::Future, time::Duration};

use fastwarden_model::Uuid;
use zeroize::Zeroizing;

use crate::{AccountId, Error, Result};

#[derive(Clone, Copy, Debug)]
pub enum Entry {
    RefreshToken,
    /// For unlocking after polkit said yes.
    SystemUnlock,
    /// For an account that never locks.
    StaysUnlocked,
    /// Opens the user key on a device that was approved after SSO.
    DeviceKey,
}

impl Entry {
    fn name(self) -> &'static str {
        match self {
            Self::RefreshToken => "refresh-token",
            Self::SystemUnlock => "system-unlock",
            Self::StaysUnlocked => "stays-unlocked",
            Self::DeviceKey => "device-key",
        }
    }
}

#[derive(Clone)]
pub struct Keyring {
    /// Keeps two installations of the same user apart, such as one with
    /// `FASTWARDEN_HOME` set.
    device: Uuid,
    enabled: bool,
}

/// A keyring that wants its password asks for it in a window of its own, so
/// this leaves time to type. It only has to end at some point.
const PATIENCE: Duration = Duration::from_secs(90);

impl Keyring {
    pub fn new(device: Uuid, enabled: bool) -> Self {
        Self { device, enabled }
    }

    async fn with<T, F>(&self, work: impl FnOnce(oo7::Keyring) -> F) -> Result<T>
    where
        F: Future<Output = oo7::Result<T>>,
    {
        let gone = |text: String| Error::Storage(format!("the system keyring: {text}"));
        if !self.enabled {
            return Err(gone("it is turned off".into()));
        }
        let work = async {
            let keyring = oo7::Keyring::host().await?;
            if keyring.is_locked().await? {
                keyring.unlock().await?;
            }
            work(keyring).await
        };
        match tokio::time::timeout(PATIENCE, work).await {
            Ok(result) => result.map_err(|error| gone(error.to_string())),
            Err(_) => Err(gone("it does not answer".into())),
        }
    }

    pub async fn get(
        &self,
        account: AccountId,
        entry: Entry,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let (id, device) = (account.to_string(), self.device.to_string());
        self.with(async move |keyring| {
            let items = keyring
                .search_items(&attributes(&id, &device, entry))
                .await?;
            match items.first() {
                Some(item) => {
                    if item.is_locked().await? {
                        item.unlock().await?;
                    }
                    Ok(Some(Zeroizing::new(
                        item.secret().await?.as_bytes().to_vec(),
                    )))
                }
                None => Ok(None),
            }
        })
        .await
    }

    pub async fn set(&self, account: AccountId, entry: Entry, secret: &[u8]) -> Result<()> {
        let (id, device) = (account.to_string(), self.device.to_string());
        let secret = oo7::Secret::blob(secret);
        self.with(async move |keyring| {
            let label = format!("Fastwarden {}", entry.name());
            keyring
                .create_item(&label, &attributes(&id, &device, entry), secret, true)
                .await
        })
        .await
    }

    pub async fn delete(&self, account: AccountId, entry: Entry) -> Result<()> {
        let (id, device) = (account.to_string(), self.device.to_string());
        self.with(async move |keyring| keyring.delete(&attributes(&id, &device, entry)).await)
            .await
    }
}

fn attributes<'a>(account: &'a str, device: &'a str, entry: Entry) -> [(&'a str, &'a str); 4] {
    [
        ("application", "fastwarden"),
        ("account", account),
        ("installation", device),
        ("entry", entry.name()),
    ]
}

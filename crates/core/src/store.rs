//! The files. What the server keeps encrypted stays encrypted here.

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};

use fastwarden_model::{OffsetDateTime, Secret, Uuid};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::{AccountId, AccountSettings, Error, Result, Server};

/// `accounts.json`: what belongs to this installation and not to one account.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Index {
    /// How servers recognize this installation.
    pub device: Uuid,
    pub accounts: Vec<AccountId>,
    pub active: Option<AccountId>,
    /// Tokens that skip two-step login, by `server email`. The system keyring
    /// has the ones without a value here.
    pub remembered: BTreeMap<String, Option<Secret>>,
}

impl Default for Index {
    fn default() -> Self {
        Self {
            device: Uuid::new_v4(),
            accounts: Vec::new(),
            active: None,
            remembered: BTreeMap::new(),
        }
    }
}

/// `{id}.json`: the account itself.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AccountFile {
    pub id: AccountId,
    pub email: String,
    pub name: Option<String>,
    pub server: Server,
    pub avatar_color: Option<String>,
    pub premium: bool,
    pub signed_out: bool,
    pub last_sync: Option<OffsetDateTime>,
    pub settings: AccountSettings,
    /// How the master password opens `user_key`, in the server's form.
    pub kdf: Value,
    pub salt: Option<String>,
    /// What the password hash was last sent with. A sync does not lower it and
    /// a sign-out keeps it, because the server controls both.
    pub login_email: String,
    pub login_kdf: Value,
    pub user_key: Option<String>,
    /// The private key and, for newer accounts, the signing keys. Encrypted
    /// with the user key.
    pub keys: Value,
    /// The newest one seen. An older one from the server is refused,
    /// also after a sign-out.
    pub security_version: u64,
    /// Only when there is no system keyring to hold it.
    pub refresh_token: Option<Secret>,
    /// The user key behind the PIN. Kept in memory only when the master
    /// password must be typed after each start.
    pub pin_envelope: Option<String>,
    /// The PIN behind the user key, to make that envelope again.
    pub pin: Option<String>,
    pub pin_failures: u32,
    pub system_unlock: bool,
    /// The system keyring holds the user key itself for it, and not a key that
    /// is useless without the running program.
    pub system_at_rest: bool,
    /// The system keyring holds the key for an account that never locks.
    pub stays_unlocked: bool,
    pub private: BTreeMap<String, String>,
}

/// `{id}.vault.json`: the last sync, as the server sent it.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultFile {
    /// Milliseconds, from the server.
    pub revision: i64,
    pub profile: Value,
    pub policies: Vec<Value>,
    pub ciphers: BTreeMap<Uuid, Arc<Value>>,
    pub folders: BTreeMap<Uuid, Arc<Value>>,
    pub collections: BTreeMap<Uuid, Arc<Value>>,
    pub sends: BTreeMap<Uuid, Arc<Value>>,
}

pub fn storage(path: &Path, error: impl std::fmt::Display) -> Error {
    let name = path
        .file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy();
    Error::Storage(format!("{name}: {error}"))
}

/// `None` when there is no such file. A damaged one is an error, so that it
/// is never overwritten by an empty one.
pub fn read<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|error| storage(path, error)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(storage(path, error)),
    }
}

/// Never leaves half a file behind, and only the user can read it.
pub fn write(path: &Path, value: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|error| storage(path, error))?;
    write_bytes(path, &bytes).map_err(|error| storage(path, error))
}

pub fn write_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let folder = path.parent().unwrap_or(Path::new("."));
    private_folder(folder)?;
    let temporary = temporary_beside(path);
    let result = (|| {
        let mut file = create_private(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        // The rename itself is only safe once the folder is on disk.
        fs::File::open(folder)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub fn temporary_beside(path: &Path) -> PathBuf {
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(format!(".{}.tmp", Uuid::new_v4().simple()));
    path.with_file_name(name)
}

/// Fails when the file exists.
pub fn create_private(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

pub fn private_folder(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

pub fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(storage(path, error)),
        _ => Ok(()),
    }
}

/// A file that disappears again unless it is kept.
pub struct Temporary {
    path: PathBuf,
    kept: bool,
}

impl Temporary {
    pub fn new(path: PathBuf) -> Self {
        Self { path, kept: false }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Gives the file its name. Refuses to replace another file.
    pub fn keep_as(mut self, target: &Path) -> std::io::Result<()> {
        fs::hard_link(&self.path, target).or_else(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => Err(error),
            // Some file systems have no hard links.
            _ if target.exists() => Err(std::io::ErrorKind::AlreadyExists.into()),
            _ => {
                fs::rename(&self.path, target)?;
                self.kept = true;
                Ok(())
            }
        })
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        if !self.kept {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn files_are_private_and_whole() {
        let folder = std::env::temp_dir().join(format!("fastwarden-store-{}", Uuid::new_v4()));
        let path = folder.join("a.json");
        assert!(read::<Index>(&path).unwrap().is_none());
        let index = Index::default();
        write(&path, &index).unwrap();
        write(&path, &index).unwrap();
        assert_eq!(read::<Index>(&path).unwrap().unwrap().device, index.device);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&folder).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
        fs::write(&path, b"{").unwrap();
        assert!(matches!(read::<Index>(&path), Err(Error::Storage(_))));

        let half = Temporary::new(temporary_beside(&path));
        create_private(half.path()).unwrap();
        assert!(half.keep_as(&path).is_err());
        let half = Temporary::new(temporary_beside(&path));
        create_private(half.path()).unwrap();
        half.keep_as(&folder.join("b")).unwrap();
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 2);
        fs::remove_dir_all(&folder).unwrap();
    }
}

//! Finding the profiles of installed browsers, to import passwords from them.
//!
//! Chromium encrypts its passwords with a secret from the keyring. This module
//! finds the files and that secret. Reading the files is the importer's job.

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};

use serde::Deserialize;
use zbus::{Connection, proxy};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserKind {
    /// Passwords in the SQLite file `Login Data`.
    Chromium,
    /// Passwords in `logins.json`, their key in `key4.db`.
    Firefox,
}

/// A profile that has saved passwords.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserProfile {
    /// Such as "Google Chrome" or "Firefox (Flatpak)".
    pub browser: String,
    pub kind: BrowserKind,
    /// The name that the browser shows.
    pub name: String,
    pub path: PathBuf,
    /// For [`safe_storage_secret`]. `None` for Firefox.
    pub safe_storage: Option<SafeStorage>,
}

/// Which keyring entry a Chromium browser uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SafeStorage {
    /// The attribute `application` in the Secret Service.
    application: &'static str,
    /// The start of the folder and entry names in KWallet.
    wallet: &'static str,
}

const CHROME: SafeStorage = SafeStorage {
    application: "chrome",
    wallet: "Chrome",
};
const CHROMIUM: SafeStorage = SafeStorage {
    application: "chromium",
    wallet: "Chromium",
};
const BRAVE: SafeStorage = SafeStorage {
    application: "brave",
    wallet: "Brave",
};

/// Name, folder in the configuration directory, Flatpak id, keyring entry. Vivaldi,
/// Edge and Opera kept the entries of the browser they are built from.
const CHROMIUMS: [(&str, &str, &str, SafeStorage); 6] = [
    (
        "Google Chrome",
        "google-chrome",
        "com.google.Chrome",
        CHROME,
    ),
    ("Chromium", "chromium", "org.chromium.Chromium", CHROMIUM),
    (
        "Brave",
        "BraveSoftware/Brave-Browser",
        "com.brave.Browser",
        BRAVE,
    ),
    ("Vivaldi", "vivaldi", "com.vivaldi.Vivaldi", CHROME),
    (
        "Microsoft Edge",
        "microsoft-edge",
        "com.microsoft.Edge",
        CHROMIUM,
    ),
    ("Opera", "opera", "com.opera.Opera", CHROMIUM),
];

/// Name and folders with a `profiles.ini`, in the home directory.
const FIREFOXES: [(&str, &[&str]); 6] = [
    ("Firefox", &[".mozilla/firefox", ".config/mozilla/firefox"]),
    (
        "Firefox (Flatpak)",
        &[
            ".var/app/org.mozilla.firefox/.mozilla/firefox",
            ".var/app/org.mozilla.firefox/config/mozilla/firefox",
        ],
    ),
    ("Zen", &[".zen", ".config/zen"]),
    (
        "Zen (Flatpak)",
        &[
            ".var/app/app.zen_browser.zen/.zen",
            ".var/app/app.zen_browser.zen/config/zen",
        ],
    ),
    ("LibreWolf", &[".librewolf", ".config/librewolf/librewolf"]),
    (
        "LibreWolf (Flatpak)",
        &[".var/app/io.gitlab.librewolf-community/.librewolf"],
    ),
];

/// The profiles with saved passwords below `home`.
pub fn find_profiles(home: &Path) -> Vec<BrowserProfile> {
    let mut profiles = Vec::new();
    for (name, folder, flatpak, safe_storage) in CHROMIUMS {
        add_chromium(
            &mut profiles,
            name.to_owned(),
            &home.join(".config").join(folder),
            safe_storage,
        );
        let sandboxed = home
            .join(".var/app")
            .join(flatpak)
            .join("config")
            .join(folder);
        add_chromium(
            &mut profiles,
            format!("{name} (Flatpak)"),
            &sandboxed,
            safe_storage,
        );
    }
    for (name, folders) in FIREFOXES {
        for folder in folders {
            add_firefox(&mut profiles, name, &home.join(folder));
        }
    }
    profiles
}

#[derive(Default, Deserialize)]
struct LocalState {
    #[serde(default)]
    profile: LocalProfiles,
}

#[derive(Default, Deserialize)]
struct LocalProfiles {
    #[serde(default)]
    info_cache: HashMap<String, LocalProfile>,
}

#[derive(Deserialize)]
struct LocalProfile {
    #[serde(default)]
    name: String,
}

fn add_chromium(
    profiles: &mut Vec<BrowserProfile>,
    browser: String,
    dir: &Path,
    safe_storage: SafeStorage,
) {
    let state = fs::read(dir.join("Local State")).ok();
    let state: LocalState = state
        .and_then(|state| serde_json::from_slice(&state).ok())
        .unwrap_or_default();
    // Opera has its only profile in the folder itself.
    let folders = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path());
    let mut found: Vec<_> = folders
        .chain([dir.to_owned()])
        .filter(|path| path.join("Login Data").is_file())
        .collect();
    found.sort();
    for path in found {
        let folder = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let name = state
            .profile
            .info_cache
            .get(&folder)
            .map(|profile| profile.name.clone());
        profiles.push(BrowserProfile {
            browser: browser.clone(),
            kind: BrowserKind::Chromium,
            name: name.filter(|name| !name.is_empty()).unwrap_or(folder),
            path,
            safe_storage: Some(safe_storage),
        });
    }
}

fn add_firefox(profiles: &mut Vec<BrowserProfile>, browser: &str, dir: &Path) {
    let Ok(ini) = fs::read_to_string(dir.join("profiles.ini")) else {
        return;
    };
    for section in ini
        .split("\n[")
        .filter(|section| section.trim_start_matches('[').starts_with("Profile"))
    {
        let value = |key: &str| {
            section
                .lines()
                .find_map(|line| line.split_once('=').filter(|(name, _)| *name == key))
                .map(|(_, v)| v.trim())
        };
        let Some(path) = value("Path") else { continue };
        // An absolute path replaces the folder.
        let path = dir.join(path);
        if path.join("logins.json").is_file() && !profiles.iter().any(|known| known.path == path) {
            profiles.push(BrowserProfile {
                browser: browser.to_owned(),
                kind: BrowserKind::Firefox,
                name: value("Name").unwrap_or("default").to_owned(),
                path,
                safe_storage: None,
            });
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum KeyringError {
    /// The user closed the dialog that unlocks the keyring.
    #[error("the keyring stayed locked")]
    Locked,
    #[error("the keyring failed: {0}")]
    Failed(String),
}

/// Reads the secret of a Chromium browser, from the Secret Service or else from
/// KWallet. This can show the dialog that unlocks the keyring.
///
/// `None` means that there is no entry. The browser then used its fixed fallback
/// password, and the entries start with `v10`.
pub async fn safe_storage_secret(
    storage: SafeStorage,
) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
    let session = Connection::session()
        .await
        .map_err(|error| KeyringError::Failed(error.to_string()))?;
    safe_storage_secret_on(&session, storage).await
}

/// The same on another bus.
pub async fn safe_storage_secret_on(
    session: &Connection,
    storage: SafeStorage,
) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
    let from_service = secret_service(session, storage.application).await;
    if let Ok(Some(secret)) = from_service {
        return Ok(Some(secret));
    }
    for (service, path) in [
        ("org.kde.kwalletd6", "/modules/kwalletd6"),
        ("org.kde.kwalletd5", "/modules/kwalletd5"),
    ] {
        match kwallet(session, service, path, storage.wallet).await {
            Ok(Some(secret)) => return Ok(Some(secret)),
            Ok(None) => {}
            Err(error) => tracing::debug!(%error, service, "KWallet does not answer"),
        }
    }
    from_service
}

async fn secret_service(
    session: &Connection,
    application: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
    let failed = |error: oo7::dbus::Error| match error {
        oo7::dbus::Error::Dismissed => KeyringError::Locked,
        other => KeyringError::Failed(other.to_string()),
    };
    let service = oo7::dbus::Service::new_with_connection(session)
        .await
        .map_err(failed)?;
    for collection in service.collections().await.map_err(failed)? {
        for item in collection
            .search_items(&[("application", application)])
            .await
            .map_err(failed)?
        {
            // Chromium also has an entry that only tests the keyring.
            if !item
                .label()
                .await
                .map_err(failed)?
                .ends_with("Safe Storage")
            {
                continue;
            }
            if item.is_locked().await.map_err(failed)? {
                item.unlock(None).await.map_err(failed)?;
            }
            let secret = item.secret().await.map_err(failed)?;
            return Ok(Some(Zeroizing::new(secret.as_bytes().to_vec())));
        }
    }
    Ok(None)
}

#[proxy(interface = "org.kde.KWallet")]
trait KWallet {
    #[zbus(name = "networkWallet")]
    fn network_wallet(&self) -> zbus::Result<String>;
    #[zbus(name = "open")]
    fn open(&self, wallet: &str, window: i64, app: &str) -> zbus::Result<i32>;
    #[zbus(name = "hasEntry")]
    fn has_entry(&self, handle: i32, folder: &str, key: &str, app: &str) -> zbus::Result<bool>;
    #[zbus(name = "readPassword")]
    fn read_password(
        &self,
        handle: i32,
        folder: &str,
        key: &str,
        app: &str,
    ) -> zbus::Result<String>;
    #[zbus(name = "close")]
    fn close(&self, handle: i32, force: bool, app: &str) -> zbus::Result<i32>;
}

async fn kwallet(
    session: &Connection,
    service: &'static str,
    path: &'static str,
    name: &str,
) -> zbus::Result<Option<Zeroizing<Vec<u8>>>> {
    let wallet: KWalletProxy<'_> = KWalletProxy::builder(session)
        .destination(service)
        .path(path)
        .build()
        .await?;
    let handle = wallet
        .open(&wallet.network_wallet().await?, 0, crate::APP_ID)
        .await?;
    if handle < 0 {
        return Ok(None);
    }
    let (folder, key) = (format!("{name} Keys"), format!("{name} Safe Storage"));
    let secret = if wallet
        .has_entry(handle, &folder, &key, crate::APP_ID)
        .await?
    {
        let password = wallet
            .read_password(handle, &folder, &key, crate::APP_ID)
            .await?;
        Some(Zeroizing::new(password.into_bytes()))
    } else {
        None
    };
    let _ = wallet.close(handle, false, crate::APP_ID).await;
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, content: &str) {
        crate::files::write_private(path, content.as_bytes()).unwrap();
    }

    #[test]
    fn finds_profiles_with_passwords() {
        let home = tempfile::tempdir().unwrap();
        let config = home.path().join(".config");
        write(
            &config.join("chromium/Local State"),
            r#"{"profile":{"info_cache":{"Default":{"name":"Work"}}}}"#,
        );
        write(&config.join("chromium/Default/Login Data"), "");
        write(&config.join("chromium/Profile 1/Login Data"), "");
        write(&config.join("chromium/System Profile/Preferences"), "");
        write(&config.join("opera/Login Data"), "");
        let firefox = home.path().join(".mozilla/firefox");
        write(
            &firefox.join("profiles.ini"),
            "[Install1]\nDefault=a.default\n\n[Profile0]\nName=mine\nIsRelative=1\nPath=a.default\n\n[Profile1]\nName=empty\nPath=b\n",
        );
        write(&firefox.join("a.default/logins.json"), "{}");

        let found = find_profiles(home.path());
        let names: Vec<_> = found
            .iter()
            .map(|p| (p.browser.as_str(), p.name.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("Chromium", "Work"),
                ("Chromium", "Profile 1"),
                ("Opera", "opera"),
                ("Firefox", "mine")
            ]
        );
        assert_eq!(found[0].safe_storage, Some(CHROMIUM));
        assert_eq!(found[3].path, firefox.join("a.default"));
    }
}

//! The files that tell a browser where the proxy is.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use serde::Deserialize;
use serde_json::json;

/// The name that the extension asks for. It is fixed, so only one of Fastwarden and the
/// official app can serve a browser.
const HOST: &str = "com.8bit.bitwarden";
const PROXY: &str = "fastwarden-browser-proxy";

/// The ids of the extension in the stores of Chrome (stable and beta), Edge and Opera.
pub const CHROMIUM_EXTENSIONS: [&str; 4] = [
    "nngceckbapebfimnlniiiahkandclblb",
    "hccnnhgbibccigepcmlgppchkpfdophk",
    "jbkfoedolllekgbhcbcoahefnbanhhlh",
    "ccnckbpmaceehanjmeomladnmlffdjgn",
];
pub const FIREFOX_EXTENSION: &str = "{446900e4-71c2-419f-a6a7-df9c091e268b}";

/// The browsers whose manifests can be installed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Browser {
    /// Zen reads the same folder.
    Firefox,
    Zen,
    Librewolf,
    Chromium,
    Chrome,
    Brave,
    Vivaldi,
    Edge,
    FirefoxFlatpak,
    ZenFlatpak,
    LibrewolfFlatpak,
    ChromiumFlatpak,
    ChromeFlatpak,
    BraveFlatpak,
    VivaldiFlatpak,
    EdgeFlatpak,
}

struct Place {
    name: &'static str,
    /// In the home directory. One of them exists when the browser was used.
    used: &'static [&'static str],
    /// In the home directory.
    manifests: &'static str,
    flatpak: Option<&'static str>,
}

impl Browser {
    pub const ALL: [Self; 16] = [
        Self::Firefox,
        Self::Zen,
        Self::Librewolf,
        Self::Chromium,
        Self::Chrome,
        Self::Brave,
        Self::Vivaldi,
        Self::Edge,
        Self::FirefoxFlatpak,
        Self::ZenFlatpak,
        Self::LibrewolfFlatpak,
        Self::ChromiumFlatpak,
        Self::ChromeFlatpak,
        Self::BraveFlatpak,
        Self::VivaldiFlatpak,
        Self::EdgeFlatpak,
    ];

    fn place(self) -> Place {
        let native = |name, used, manifests| Place {
            name,
            used,
            manifests,
            flatpak: None,
        };
        let flatpak = |name, used, manifests, id| Place {
            name,
            used,
            manifests,
            flatpak: Some(id),
        };
        match self {
            // Firefox keeps profiles in either folder, but reads manifests only from
            // the older one.
            Self::Firefox => native(
                "Firefox",
                &[".mozilla/firefox", ".config/mozilla/firefox"],
                ".mozilla/native-messaging-hosts",
            ),
            Self::Zen => native(
                "Zen",
                &[".zen", ".config/zen"],
                ".mozilla/native-messaging-hosts",
            ),
            Self::Librewolf => native(
                "LibreWolf",
                &[".librewolf", ".config/librewolf"],
                ".librewolf/native-messaging-hosts",
            ),
            Self::Chromium => native(
                "Chromium",
                &[".config/chromium"],
                ".config/chromium/NativeMessagingHosts",
            ),
            Self::Chrome => native(
                "Google Chrome",
                &[".config/google-chrome"],
                ".config/google-chrome/NativeMessagingHosts",
            ),
            Self::Brave => native(
                "Brave",
                &[".config/BraveSoftware/Brave-Browser"],
                ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
            ),
            Self::Vivaldi => native(
                "Vivaldi",
                &[".config/vivaldi"],
                ".config/vivaldi/NativeMessagingHosts",
            ),
            Self::Edge => native(
                "Microsoft Edge",
                &[".config/microsoft-edge"],
                ".config/microsoft-edge/NativeMessagingHosts",
            ),
            Self::FirefoxFlatpak => flatpak(
                "Firefox (Flatpak)",
                &[".var/app/org.mozilla.firefox"],
                ".var/app/org.mozilla.firefox/.mozilla/native-messaging-hosts",
                "org.mozilla.firefox",
            ),
            Self::ZenFlatpak => flatpak(
                "Zen (Flatpak)",
                &[".var/app/app.zen_browser.zen"],
                ".var/app/app.zen_browser.zen/.mozilla/native-messaging-hosts",
                "app.zen_browser.zen",
            ),
            Self::LibrewolfFlatpak => flatpak(
                "LibreWolf (Flatpak)",
                &[".var/app/io.gitlab.librewolf-community"],
                ".var/app/io.gitlab.librewolf-community/.librewolf/native-messaging-hosts",
                "io.gitlab.librewolf-community",
            ),
            Self::ChromiumFlatpak => flatpak(
                "Chromium (Flatpak)",
                &[".var/app/org.chromium.Chromium"],
                ".var/app/org.chromium.Chromium/config/chromium/NativeMessagingHosts",
                "org.chromium.Chromium",
            ),
            Self::ChromeFlatpak => flatpak(
                "Google Chrome (Flatpak)",
                &[".var/app/com.google.Chrome"],
                ".var/app/com.google.Chrome/config/google-chrome/NativeMessagingHosts",
                "com.google.Chrome",
            ),
            Self::BraveFlatpak => flatpak(
                "Brave (Flatpak)",
                &[".var/app/com.brave.Browser"],
                ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
                "com.brave.Browser",
            ),
            Self::VivaldiFlatpak => flatpak(
                "Vivaldi (Flatpak)",
                &[".var/app/com.vivaldi.Vivaldi"],
                ".var/app/com.vivaldi.Vivaldi/config/vivaldi/NativeMessagingHosts",
                "com.vivaldi.Vivaldi",
            ),
            Self::EdgeFlatpak => flatpak(
                "Microsoft Edge (Flatpak)",
                &[".var/app/com.microsoft.Edge"],
                ".var/app/com.microsoft.Edge/config/microsoft-edge/NativeMessagingHosts",
                "com.microsoft.Edge",
            ),
        }
    }

    pub fn name(self) -> &'static str {
        self.place().name
    }

    fn is_firefox(self) -> bool {
        self.place().manifests.ends_with("native-messaging-hosts")
    }

    /// Where a Flatpak browser can reach the app. Its sandbox hides the runtime
    /// directory, so the socket is in the folder that the browser may see.
    pub fn sandbox_socket(self, home: &Path) -> Option<PathBuf> {
        let id = self.place().flatpak?;
        Some(home.join(".var/app").join(id).join("fastwarden.sock"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestState {
    NotInstalled,
    /// It points to our proxy, and the proxy exists.
    Installed,
    /// It points to our proxy, which is gone. Install it again.
    Broken,
    /// It belongs to another program, most likely the official app.
    Foreign,
}

#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    /// The official app would lose this browser. Ask the user, then replace it.
    #[error("another program serves this browser")]
    Foreign,
    #[error("the manifest could not be changed: {0}")]
    Io(#[from] io::Error),
}

/// Installs and removes manifests in one home directory.
#[derive(Clone, Debug)]
pub struct Manifests {
    home: PathBuf,
    proxy: PathBuf,
}

#[derive(Deserialize)]
struct Existing {
    path: PathBuf,
}

impl Manifests {
    /// `proxy` is the `fastwarden-browser-proxy` to start. Flatpak browsers get a copy
    /// of it, which only runs there if it is linked statically.
    pub fn new(home: impl Into<PathBuf>, proxy: impl Into<PathBuf>) -> Self {
        Self {
            home: home.into(),
            proxy: proxy.into(),
        }
    }

    /// The browsers that this user has started before.
    pub fn detected(&self) -> Vec<Browser> {
        let used = |browser: &Browser| {
            browser
                .place()
                .used
                .iter()
                .any(|dir| self.home.join(dir).is_dir())
        };
        Browser::ALL.into_iter().filter(used).collect()
    }

    pub fn state(&self, browser: Browser) -> ManifestState {
        let Ok(manifest) = fs::read(self.file(browser)) else {
            return ManifestState::NotInstalled;
        };
        match serde_json::from_slice::<Existing>(&manifest) {
            Ok(existing) if existing.path.file_name().is_some_and(|name| name == PROXY) => {
                if existing.path.exists() {
                    ManifestState::Installed
                } else {
                    ManifestState::Broken
                }
            }
            _ => ManifestState::Foreign,
        }
    }

    /// `replace` takes the browser away from another program. The official app
    /// takes it back when it starts with its browser integration turned on.
    pub fn install(&self, browser: Browser, replace: bool) -> Result<(), ManifestError> {
        if self.state(browser) == ManifestState::Foreign && !replace {
            return Err(ManifestError::Foreign);
        }
        let proxy = match self.sandbox_proxy(browser) {
            Some(copy) => {
                crate::files::write(&copy, &fs::read(&self.proxy)?, 0o700)?;
                copy
            }
            None => self.proxy.clone(),
        };
        let mut manifest = json!({
            "name": HOST, "description": "Unlocks Bitwarden with Fastwarden", "path": proxy, "type": "stdio",
        });
        if browser.is_firefox() {
            manifest["allowed_extensions"] = json!([FIREFOX_EXTENSION]);
        } else {
            let origins = CHROMIUM_EXTENSIONS.map(|id| format!("chrome-extension://{id}/"));
            manifest["allowed_origins"] = json!(origins);
        }
        Ok(crate::files::write_private(
            &self.file(browser),
            format!("{manifest:#}\n").as_bytes(),
        )?)
    }

    /// Removes our manifest. One of another program stays. Zen and Firefox share
    /// theirs.
    pub fn remove(&self, browser: Browser) -> io::Result<()> {
        if matches!(
            self.state(browser),
            ManifestState::Installed | ManifestState::Broken
        ) {
            fs::remove_file(self.file(browser))?;
        }
        match self.sandbox_proxy(browser).map(fs::remove_file) {
            Some(Err(error)) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    fn file(&self, browser: Browser) -> PathBuf {
        self.home
            .join(browser.place().manifests)
            .join(format!("{HOST}.json"))
    }

    /// Next to the socket, where the proxy looks first.
    fn sandbox_proxy(&self, browser: Browser) -> Option<PathBuf> {
        Some(browser.sandbox_socket(&self.home)?.with_file_name(PROXY))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installs_and_removes_for_every_browser() {
        let home = tempfile::tempdir().unwrap();
        let proxy = home.path().join("bin").join(PROXY);
        crate::files::write(&proxy, b"proxy", 0o755).unwrap();
        let manifests = Manifests::new(home.path(), &proxy);
        assert_eq!(manifests.detected(), []);
        fs::create_dir_all(home.path().join(".config/chromium")).unwrap();
        assert_eq!(manifests.detected(), [Browser::Chromium]);

        for browser in Browser::ALL {
            assert_eq!(manifests.state(browser), ManifestState::NotInstalled);
            manifests.install(browser, false).unwrap();
            assert_eq!(manifests.state(browser), ManifestState::Installed);
            let text = fs::read(manifests.file(browser)).unwrap();
            let manifest: serde_json::Value = serde_json::from_slice(&text).unwrap();
            assert_eq!(manifest["name"], HOST);
            assert_ne!(
                manifest.get("allowed_extensions").is_some(),
                manifest.get("allowed_origins").is_some()
            );
            manifests.remove(browser).unwrap();
            assert_eq!(manifests.state(browser), ManifestState::NotInstalled);
        }
    }

    #[test]
    fn asks_before_it_replaces_the_official_app() {
        let home = tempfile::tempdir().unwrap();
        let manifests = Manifests::new(home.path(), "/opt/fastwarden-browser-proxy");
        let official = br#"{"name":"com.8bit.bitwarden","path":"/opt/Bitwarden/desktop_proxy"}"#;
        crate::files::write_private(&manifests.file(Browser::Chrome), official).unwrap();
        assert_eq!(manifests.state(Browser::Chrome), ManifestState::Foreign);
        assert!(matches!(
            manifests.install(Browser::Chrome, false),
            Err(ManifestError::Foreign)
        ));
        manifests.remove(Browser::Chrome).unwrap();
        assert_eq!(fs::read(manifests.file(Browser::Chrome)).unwrap(), official);
        manifests.install(Browser::Chrome, true).unwrap();
        assert_eq!(manifests.state(Browser::Chrome), ManifestState::Broken);
    }
}

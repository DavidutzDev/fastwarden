//! Starting with the desktop session, without a portal.

use std::{io, path::PathBuf};

use zbus::{Connection, proxy};

/// The unit that `packaging/fastwarden.service` installs.
pub const UNIT: &str = "fastwarden.service";

/// An entry in `~/.config/autostart`, which most desktops start. Hyprland and Sway
/// only do when their session runs through systemd.
#[derive(Clone, Debug)]
pub struct AutostartEntry {
    file: PathBuf,
}

impl AutostartEntry {
    pub fn new() -> io::Result<Self> {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute());
        let config = config.or_else(|| Some(std::env::home_dir()?.join(".config")));
        let config =
            config.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no home directory"))?;
        Ok(Self::in_dir(config.join("autostart")))
    }

    pub fn in_dir(dir: impl Into<PathBuf>) -> Self {
        Self {
            file: dir.into().join(format!("{}.desktop", crate::APP_ID)),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.file.exists()
    }

    /// `command` is the program and its arguments. Prefer a name on `PATH` to a
    /// path that an update removes, such as one in the Nix store.
    pub fn enable(&self, command: &[&str]) -> io::Result<()> {
        if command.is_empty()
            || command
                .iter()
                .any(|part| part.chars().any(char::is_control))
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a command"));
        }
        let command: Vec<_> = command.iter().map(|part| quote(part)).collect();
        let entry = format!(
            "[Desktop Entry]\nType=Application\nName=Fastwarden\nIcon={}\nExec={}\nX-GNOME-Autostart-enabled=true\n",
            crate::APP_ID,
            command.join(" ")
        );
        crate::files::write_private(&self.file, entry.as_bytes())
    }

    pub fn disable(&self) -> io::Result<()> {
        match std::fs::remove_file(&self.file) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}

/// Quotes an argument for `Exec`. The value is unescaped twice, once as a string
/// and once as a command, so a backslash there takes four.
fn quote(argument: &str) -> String {
    let mut quoted = String::from("\"");
    for c in argument.chars() {
        match c {
            '"' | '`' | '$' => quoted.extend(["\\\\", c.encode_utf8(&mut [0; 4])]),
            '\\' => quoted.push_str("\\\\\\\\"),
            '%' => quoted.push_str("%%"),
            _ => quoted.push(c),
        }
    }
    quoted.push('"');
    quoted
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnitState {
    Enabled,
    Disabled,
    /// Something else manages the unit, such as home-manager or an administrator,
    /// so the app cannot switch it.
    Managed,
    NotInstalled,
}

#[proxy(
    interface = "org.freedesktop.systemd1.Manager",
    default_service = "org.freedesktop.systemd1",
    default_path = "/org/freedesktop/systemd1"
)]
trait SystemdManager {
    fn get_unit_file_state(&self, file: &str) -> zbus::Result<String>;
    #[allow(clippy::type_complexity)]
    fn enable_unit_files(
        &self,
        files: &[&str],
        runtime: bool,
        force: bool,
    ) -> zbus::Result<(bool, Vec<(String, String, String)>)>;
    fn disable_unit_files(
        &self,
        files: &[&str],
        runtime: bool,
    ) -> zbus::Result<Vec<(String, String, String)>>;
    fn reload(&self) -> zbus::Result<()>;
}

/// The systemd user unit [`UNIT`].
#[derive(Clone, Debug)]
pub struct AutostartUnit {
    systemd: SystemdManagerProxy<'static>,
}

impl AutostartUnit {
    /// Asks the systemd of this session.
    pub async fn connect() -> zbus::Result<Self> {
        Self::new(&Connection::session().await?).await
    }

    /// `session` is a connection to the session bus.
    pub async fn new(session: &Connection) -> zbus::Result<Self> {
        Ok(Self {
            systemd: SystemdManagerProxy::new(session).await?,
        })
    }

    pub async fn state(&self) -> zbus::Result<UnitState> {
        match self.systemd.get_unit_file_state(UNIT).await {
            Ok(state) => Ok(match state.as_str() {
                "enabled" => UnitState::Enabled,
                "disabled" => UnitState::Disabled,
                _ => UnitState::Managed,
            }),
            Err(zbus::Error::FDO(error)) if matches!(*error, zbus::fdo::Error::FileNotFound(_)) => {
                Ok(UnitState::NotInstalled)
            }
            Err(error) => Err(error),
        }
    }

    /// Takes effect at the next login. The running app stays as it is.
    pub async fn set_enabled(&self, enabled: bool) -> zbus::Result<()> {
        if enabled {
            self.systemd
                .enable_unit_files(&[UNIT], false, false)
                .await?;
        } else {
            self.systemd.disable_unit_files(&[UNIT], false).await?;
        }
        self.systemd.reload().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_an_entry_and_removes_it() {
        let dir = tempfile::tempdir().unwrap();
        let entry = AutostartEntry::in_dir(dir.path().join("autostart"));
        assert!(!entry.is_enabled());
        entry
            .enable(&["/opt/my apps/fastwarden", "--background", "50%$x\\"])
            .unwrap();
        assert!(entry.is_enabled());
        let text = std::fs::read_to_string(&entry.file).unwrap();
        assert!(
            text.contains(
                "Exec=\"/opt/my apps/fastwarden\" \"--background\" \"50%%\\\\$x\\\\\\\\\"\n"
            ),
            "{text}"
        );
        assert!(entry.enable(&["fastwarden\nExec=evil"]).is_err());
        entry.disable().unwrap();
        entry.disable().unwrap();
        assert!(!entry.is_enabled());
    }
}

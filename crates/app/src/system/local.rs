//! Choices that belong to this computer and not to the settings file: which
//! socket the SSH agent listens on, whether the global shortcut is on, and the
//! permission to type that the desktop gave.
//!
//! They are apart from `settings.json` because that file may be read-only, when
//! home-manager writes it, and because a permission is not a preference.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SshSocket {
    /// `$XDG_RUNTIME_DIR/fastwarden/ssh-agent.sock`
    #[default]
    Own,
    /// The path of the official app, which existing configurations name.
    Bitwarden,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Choices {
    pub ssh_socket: SshSocket,
    pub global_shortcut: bool,
    /// Works once. The desktop gives a new one each time.
    pub typing_permission: Option<String>,
}

#[derive(Debug)]
pub struct Local {
    choices: Choices,
    file: Option<PathBuf>,
}

impl Local {
    /// Without a `file`, nothing outlives the process.
    pub fn open(file: Option<PathBuf>) -> Self {
        let read = |file: &PathBuf| serde_json::from_slice(&std::fs::read(file).ok()?).ok();
        Self {
            choices: file.as_ref().and_then(read).unwrap_or_default(),
            file,
        }
    }

    pub fn get(&self) -> &Choices {
        &self.choices
    }

    pub fn change(&mut self, change: impl FnOnce(&mut Choices)) {
        let before = self.choices.clone();
        change(&mut self.choices);
        if self.choices == before {
            return;
        }
        if let Some(file) = &self.file
            && let Err(error) = serde_json::to_vec_pretty(&self.choices)
                .map_err(std::io::Error::from)
                .and_then(|text| fastwarden_platform::write_private(file, &text))
        {
            tracing::warn!("{}: {error}", file.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_is_there_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let file = Some(dir.path().join("fastwarden/desktop.json"));
        let mut local = Local::open(file.clone());
        assert_eq!(local.get(), &Choices::default());
        local.change(|choices| choices.ssh_socket = SshSocket::Bitwarden);
        assert_eq!(Local::open(file).get().ssh_socket, SshSocket::Bitwarden);
    }
}

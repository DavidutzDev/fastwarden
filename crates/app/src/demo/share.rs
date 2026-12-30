//! Sends, imports and exports, invented.

use std::{path::PathBuf, time::Duration};

use fastwarden_core::{
    Error, ImportBatch, PolicyLimits, Result,
    model::{Folder, OffsetDateTime, Secret, Send, SendAuth, SendContent, Uuid},
};
use fastwarden_platform::browser_profiles::{BrowserKind, BrowserProfile};
use fastwarden_transfer::import::{self, ImportError, Imported, Options};

use super::{Demo, pause};
use crate::{
    share::backend::{Decrypt, Encrypt},
    transfer::BrowserError,
};

/// `--demo limited`: no premium, and an organization with strict rules.
pub fn limited() -> PolicyLimits {
    PolicyLimits {
        hide_email_disabled: true,
        export_disabled: true,
        personal_ownership_disabled: true,
        ..Default::default()
    }
}

/// `--demo no-send`
pub fn without_send() -> PolicyLimits {
    PolicyLimits {
        send_disabled: true,
        ..Default::default()
    }
}

/// One Send for each state a row can show.
pub fn more_sends(sends: &mut Vec<Send>) {
    let Some(first) = sends.first().cloned() else {
        return;
    };
    let now = OffsetDateTime::now_utc();
    let day = Duration::from_secs(86_400);
    let mut add = |number: u128, name: &str, change: &dyn Fn(&mut Send)| {
        let mut send = first.clone();
        send.id = Some(Uuid::from_u128(7_100 + number));
        send.name = name.into();
        send.max_access_count = None;
        send.access_count = 0;
        change(&mut send);
        sends.push(send);
    };
    add(1, "Door code for the plumber", &|send| {
        send.auth = SendAuth::PasswordSet;
        send.max_access_count = Some(3);
        send.deletes_at = now + Duration::from_secs(5 * 3600);
        send.notes = "Change the code on Monday.".into();
    });
    add(2, "Budget 2026", &|send| {
        send.auth = SendAuth::Emails(vec!["ines@example.org".into(), "paul@example.net".into()]);
        send.content = SendContent::File {
            id: Some("invented".into()),
            file_name: "budget-2026.ods".into(),
            size: 2_480_000,
        };
        send.hide_email = true;
        send.deletes_at = now + 14 * day;
    });
    add(3, "Old meeting notes", &|send| {
        send.disabled = true;
        send.deletes_at = now + 3 * day;
    });
    add(4, "Concert tickets", &|send| {
        send.max_access_count = Some(2);
        send.access_count = 2;
        send.deletes_at = now + 9 * day;
    });
    add(5, "Server handover", &|send| {
        send.auth = SendAuth::PasswordSet;
        send.expires_at = Some(now - day);
        send.deletes_at = now + 2 * day;
    });
}

fn plain_text(text: &str) -> Option<Secret> {
    let digits = text.strip_prefix("2.demo|")?;
    let bytes = digits
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    String::from_utf8(bytes).ok().map(Secret::from)
}

impl Demo {
    pub async fn save_send(
        &self,
        mut send: Send,
        file: Option<PathBuf>,
        progress: impl Fn(f32),
    ) -> Result<Send> {
        if let Some(file) = file {
            std::fs::File::open(file).map_err(|error| Error::Storage(error.to_string()))?;
            self.count(progress).await?;
        } else {
            pause(500).await;
        }
        if matches!(send.auth, SendAuth::NewPassword(_)) {
            send.auth = SendAuth::PasswordSet;
        }
        send.revised_at = Some(OffsetDateTime::now_utc());
        let id = *send.id.get_or_insert_with(Uuid::new_v4);
        let name = &id.simple().to_string()[..10];
        send.access_id = Some(name.into());
        send.link = Some(format!("https://vault.example.org/#/send/{name}/invented").into());
        let saved = send.clone();
        self.edit_vault(|vault| {
            match vault.sends.iter_mut().find(|other| other.id == Some(id)) {
                Some(old) => {
                    // As the servers do: only an explicit call removes it.
                    if old.auth == SendAuth::PasswordSet && send.auth == SendAuth::Anyone {
                        send.auth = SendAuth::PasswordSet;
                    }
                    *old = send;
                }
                None => vault.sends.push(send),
            }
        })?;
        Ok(saved)
    }

    pub async fn delete_send(&self, id: Uuid) -> Result<()> {
        pause(300).await;
        self.edit_vault(|vault| vault.sends.retain(|send| send.id != Some(id)))
    }

    pub async fn remove_send_password(&self, id: Uuid) -> Result<()> {
        pause(300).await;
        self.edit_vault(|vault| {
            for send in &mut vault.sends {
                if send.id == Some(id) {
                    send.auth = SendAuth::Anyone;
                }
            }
        })
    }

    pub async fn import(
        &self,
        batch: ImportBatch,
        progress: impl Fn(usize, usize),
    ) -> Result<usize> {
        let count = batch.ciphers.len();
        for part in 0..5 {
            progress(count * part / 5, count);
            pause(300).await;
        }
        self.edit_vault(|vault| {
            let groups: Vec<Uuid> = batch.groups.iter().map(|_| Uuid::new_v4()).collect();
            if batch.organization.is_none() {
                for (id, name) in groups.iter().zip(&batch.groups) {
                    vault.folders.push(Folder {
                        id: *id,
                        name: name.clone(),
                    });
                }
            }
            for (at, mut cipher) in batch.ciphers.into_iter().enumerate() {
                cipher.id = Some(Uuid::new_v4());
                cipher.organization_id = batch.organization;
                let group = batch
                    .links
                    .iter()
                    .find(|(item, _)| *item == at)
                    .and_then(|(_, group)| groups.get(*group).copied());
                if batch.organization.is_some() {
                    cipher.collection_ids = batch.target.into_iter().collect();
                } else {
                    cipher.folder_id = group.or(batch.target);
                }
                vault.ciphers.push(cipher);
            }
        })?;
        Ok(count)
    }

    /// Hexadecimal, so that a demo file can be read again. Not encryption.
    pub fn export_encryptor(&self, _: Option<Uuid>) -> Encrypt {
        Box::new(|text| {
            let digits: String = text.bytes().map(|byte| format!("{byte:02x}")).collect();
            format!("2.demo|{digits}")
        })
    }

    pub fn export_decryptor(&self) -> Decrypt {
        Box::new(|text, _| plain_text(text))
    }

    pub fn browser_profiles(&self) -> Vec<BrowserProfile> {
        let profile = |browser: &str, kind, name: &str| BrowserProfile {
            browser: browser.into(),
            kind,
            name: name.into(),
            path: PathBuf::new(),
            safe_storage: None,
        };
        vec![
            profile("Google Chrome", BrowserKind::Chromium, "Camille"),
            profile("Firefox", BrowserKind::Firefox, "default-release"),
        ]
    }

    /// Firefox asks for a password here. Any works except `wrong`.
    pub async fn browser_passwords(
        &self,
        profile: BrowserProfile,
        password: Option<Secret>,
    ) -> Result<Imported, BrowserError> {
        pause(700).await;
        if profile.kind == BrowserKind::Firefox {
            match password.as_ref().map(Secret::expose) {
                None => return Err(ImportError::PasswordNeeded.into()),
                Some("wrong") => return Err(ImportError::WrongPassword.into()),
                Some(_) => {}
            }
        }
        let table = "name,url,username,password,note\n\
            Garden forum,https://garden.example.org,camille,invented-Pq5,\n\
            Bakery,https://bakery.example.com,camille@example.org,invented-Zt8,Closed on Mondays\n\
            Library,https://library.example.net,C2041,invented-Hn3,\n";
        Ok(import::import(
            "chromecsv",
            table.as_bytes(),
            &mut Options::default(),
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_files_can_be_read_again() {
        let text = "Clé, 12 €";
        let digits: String = text.bytes().map(|byte| format!("{byte:02x}")).collect();
        let read = plain_text(&format!("2.demo|{digits}"));
        assert_eq!(read, Some(Secret::from(text)));
        assert_eq!(plain_text("2.other|61"), None);
        assert_eq!(plain_text("2.demo|6é"), None);
    }
}

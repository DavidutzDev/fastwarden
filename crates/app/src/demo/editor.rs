//! Saving items, files and small values, invented.
//!
//! A new name that starts with `conflict` makes another device change the item
//! first. Any forwarding token works except `wrong`.

use std::{collections::HashMap, path::PathBuf};

use fastwarden_core::{
    Error, Event, GeneratorPolicy, PolicyLimits, Result,
    model::{Attachment, Cipher, CipherData, OffsetDateTime, PasswordHistoryEntry, Secret, Uuid},
};
use fastwarden_transfer::generator::HttpRequest;

use super::{Demo, pause};

#[derive(Default)]
pub struct State {
    private: HashMap<String, Secret>,
    pub policies: PolicyLimits,
    /// Items another device has changed already, so the next try works.
    raced: Vec<Uuid>,
}

/// `--demo policy`: an organization with rules for new items and passwords.
pub fn strict() -> PolicyLimits {
    PolicyLimits {
        personal_ownership_disabled: true,
        card_type_disabled: true,
        generator: Some(GeneratorPolicy {
            min_length: 18,
            special: true,
            min_numbers: 2,
            min_words: 5,
            ..Default::default()
        }),
        ..Default::default()
    }
}

impl Demo {
    pub fn policies(&self) -> PolicyLimits {
        self.state().editor.policies.clone()
    }

    pub fn private_value(&self, name: &str) -> Option<Secret> {
        self.state().editor.private.get(name).cloned()
    }

    pub fn set_private_value(&self, name: &str, value: Option<Secret>) {
        let private = &mut self.state().editor.private;
        match value {
            Some(value) => private.insert(name.into(), value),
            None => private.remove(name),
        };
    }

    pub async fn save_cipher(&self, mut cipher: Cipher) -> Result<Cipher> {
        pause(500).await;
        let now = OffsetDateTime::now_utc();
        if self.state().offline {
            return Err(Error::Network("connection refused".into()));
        }
        let Some(id) = cipher.id else {
            cipher.id = Some(Uuid::new_v4());
            cipher.created_at = Some(now);
            cipher.revised_at = Some(now);
            let stored = cipher.clone();
            self.edit_vault(|vault| vault.ciphers.push(stored))?;
            return Ok(cipher);
        };
        let stored = self
            .vault()
            .and_then(|vault| vault.cipher(id).cloned())
            .ok_or(Error::NotFound)?;
        if cipher.name.starts_with("conflict") && !self.state().editor.raced.contains(&id) {
            self.state().editor.raced.push(id);
            // The other device's change arrives with the next sync.
            let mut state = self.state();
            let vault = std::sync::Arc::make_mut(&mut state.vault);
            if let Some(item) = vault.ciphers.iter_mut().find(|item| item.id == Some(id)) {
                item.notes = "Written on another device.".into();
                item.revised_at = Some(now);
            }
            return Err(Error::Conflict);
        }
        if stored.revised_at != cipher.revised_at {
            return Err(Error::Conflict);
        }
        if let (CipherData::Login(new), CipherData::Login(old)) = (&mut cipher.data, &stored.data)
            && new.password != old.password
        {
            new.password_revised_at = Some(now);
            if !old.password.is_empty() {
                cipher.password_history.insert(
                    0,
                    PasswordHistoryEntry {
                        password: old.password.clone(),
                        last_used_at: now,
                    },
                );
                cipher.password_history.truncate(5);
            }
        }
        cipher.revised_at = Some(now);
        let new = cipher.clone();
        self.edit_vault(|vault| {
            if let Some(item) = vault.ciphers.iter_mut().find(|item| item.id == Some(id)) {
                *item = new;
            }
        })?;
        Ok(cipher)
    }

    pub async fn add_attachment(
        &self,
        cipher: Uuid,
        file: PathBuf,
        progress: impl Fn(f32),
    ) -> Result<()> {
        let size = std::fs::metadata(&file)
            .map_err(|error| Error::Storage(error.to_string()))?
            .len();
        self.count(progress).await?;
        let attachment = Attachment {
            id: Uuid::new_v4().to_string(),
            file_name: file
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            size,
        };
        self.edit_items(&[cipher], |item| item.attachments.push(attachment.clone()))
    }

    pub async fn delete_attachment(&self, cipher: Uuid, attachment: String) -> Result<()> {
        pause(300).await;
        self.edit_items(&[cipher], |item| {
            item.attachments.retain(|file| file.id != attachment)
        })
    }

    /// A transfer that takes two seconds.
    pub async fn count(&self, progress: impl Fn(f32)) -> Result<()> {
        for part in 0..20 {
            progress(part as f32 / 20.);
            pause(100).await;
        }
        if self.state().offline {
            return Err(Error::Network("connection refused".into()));
        }
        Ok(())
    }

    pub async fn two_step_directory(&self) -> Option<(u16, Vec<u8>)> {
        pause(500).await;
        let list = br#"[
            ["GitLab", {"domain": "gitlab.com", "documentation": "https://docs.gitlab.com/user/profile/account/two_factor_authentication/"}],
            ["Etsy", {"domain": "etsy.com"}],
            ["Amazon", {"domain": "amazon.com", "additional-domains": ["amazon.fr"]}]
        ]"#;
        (!self.state().offline).then(|| (200, list.to_vec()))
    }

    pub async fn ask_forwarder(&self, request: HttpRequest) -> Option<(u16, Vec<u8>)> {
        pause(500).await;
        if self.state().offline {
            return None;
        }
        if request
            .headers
            .iter()
            .any(|(_, value)| value.contains("wrong"))
        {
            return Some((401, Vec::new()));
        }
        let name = &Uuid::new_v4().simple().to_string()[..8];
        let address = format!("{name}@alias.example.net");
        // Every service finds its answer in this one.
        let answer = serde_json::json!({
            "data": { "email": address },
            "address": name,
            "full_address": address,
            "alias": address,
            "name": name,
            "primaryAccounts": { "https://www.fastmail.com/dev/maskedemail": "u1" },
            "methodResponses": [["", { "created": { "new": { "email": address } } }, "0"]],
        });
        Some((200, answer.to_string().into_bytes()))
    }

    /// As a sync that brings in what other devices did.
    pub(super) fn announce_vault(&self) {
        let account = self
            .state()
            .accounts
            .iter()
            .find(|account| account.active)
            .map(|account| account.id);
        if let Some(account) = account {
            self.tell(Event::Vault(account));
        }
    }
}

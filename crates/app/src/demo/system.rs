//! What the settings and the desktop see of the invented accounts.

use std::{sync::Arc, time::Duration};

use fastwarden_core::{
    AccountId, AccountSettings, Device, Error, Event, KdfChoice, KeyRecipient, LockState,
    LoginRequest, RecipientKind, Result, SystemEvent, Timeout,
    model::{OffsetDateTime, Secret, Uuid, Vault},
};
use zeroize::Zeroizing;

use super::{Demo, pause};

/// A real key, so that ssh can use the demo. Made for this file, trusted nowhere.
pub const PRIVATE_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACDQKCH5+PLA9HhvZIjHZdSOtvFowTRxxXANktqMzyXUDgAAAIiggpx1oIKc
dQAAAAtzc2gtZWQyNTUxOQAAACDQKCH5+PLA9HhvZIjHZdSOtvFowTRxxXANktqMzyXUDg
AAAECMZrK6frAf7c7NRli/6rc/wsZo4wLZAv/2nvYlVf8E8dAoIfn48sD0eG9kiMdl1I62
8WjBNHHFcA2S2ozPJdQOAAAAAAECAwQF
-----END OPENSSH PRIVATE KEY-----
";
pub const PUBLIC_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINAoIfn48sD0eG9kiMdl1I628WjBNHHFcA2S2ozPJdQO";
pub const KEY_FINGERPRINT: &str = "SHA256:DM+Ah2o/gyO+W69LiCoiiACUWLqHzWShvjB73YtlwOQ";

/// Part of the demo's state.
pub struct State {
    settings: AccountSettings,
    pending: Vec<LoginRequest>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            settings: AccountSettings {
                timeout: Timeout::Minutes(15),
                ..AccountSettings::default()
            },
            pending: vec![LoginRequest {
                id: Uuid::from_u128(9_001),
                account: Uuid::from_u128(1),
                email: "alice@example.org".into(),
                fingerprint: "velvet-anchor-drizzle-copper-meadow".into(),
                public_key: String::new(),
                device: "Android phone".into(),
                ip: "203.0.113.24".into(),
                location: Some("France".into()),
                created_at: OffsetDateTime::now_utc(),
            }],
        }
    }
}

impl Demo {
    /// Another device asks to be let in, a moment after the start.
    pub fn ask_soon(&self) {
        let (events, request) = (self.events.clone(), self.state().system.pending[0].clone());
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(2));
            let _ = events.send(Event::LoginRequest(Box::new(request)));
        });
    }

    pub fn vault_of(&self, account: AccountId) -> Option<Arc<Vault>> {
        let state = self.state();
        state
            .accounts
            .iter()
            .any(|summary| summary.id == account && summary.state == LockState::Unlocked)
            .then(|| state.vault.clone())
    }

    /// Locks for everything, so that each signal can be seen to arrive.
    pub async fn system_event(&self, event: SystemEvent) {
        tracing::info!("the demo locks: {event:?}");
        let _ = self.lock_all().await;
    }

    pub fn account_settings(&self) -> AccountSettings {
        self.state().system.settings.clone()
    }

    pub fn update_account_settings(&self, change: impl FnOnce(&mut AccountSettings)) {
        change(&mut self.state().system.settings);
        self.tell(Event::Settings);
    }

    pub fn fingerprint(&self) -> Option<String> {
        Some("copper-lantern-orbit-velvet-spruce".into())
    }

    pub fn user_key(&self, account: AccountId) -> Result<Zeroizing<Vec<u8>>> {
        self.vault_of(account)
            .map(|_| Zeroizing::new((0..64).collect()))
            .ok_or(Error::Locked)
    }

    pub async fn login_requests(&self) -> Result<Vec<LoginRequest>> {
        pause(300).await;
        self.online()?;
        Ok(self.state().system.pending.clone())
    }

    pub async fn answer_login_request(&self, answered: LoginRequest, _: bool) -> Result<()> {
        pause(400).await;
        self.online()?;
        let pending = &mut self.state().system.pending;
        let before = pending.len();
        pending.retain(|request| request.id != answered.id);
        if pending.len() == before {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    pub async fn devices(&self) -> Result<Vec<Device>> {
        pause(500).await;
        self.online()?;
        let ago = |hours: u64| Some(OffsetDateTime::now_utc() - Duration::from_secs(hours * 3600));
        let device = |id: u128, name: &str, kind: &str, first: u64, last: u64| Device {
            id: Uuid::from_u128(id),
            name: name.into(),
            kind: kind.into(),
            current: false,
            trusted: false,
            first_login: ago(first),
            last_active: ago(last),
            pending_request: None,
        };
        Ok(vec![
            Device {
                pending_request: self
                    .state()
                    .system
                    .pending
                    .first()
                    .map(|request| request.id),
                ..device(12, "Android phone", "Android", 0, 0)
            },
            Device {
                current: true,
                trusted: true,
                ..device(10, "Fastwarden", "Linux", 9 * 24, 0)
            },
            Device {
                trusted: true,
                ..device(11, "Firefox", "Browser extension", 400 * 24, 5)
            },
        ])
    }

    pub async fn handle_callback_url(&self, url: String) -> Result<()> {
        pause(200).await;
        if url.contains("unknown") {
            return Err(Error::Invalid("no sign-in is waiting for this link".into()));
        }
        Ok(())
    }

    pub async fn set_pin(&self, pin: Option<Secret>) -> Result<()> {
        pause(300).await;
        self.set_methods(|methods| methods.pin = pin.is_some());
        Ok(())
    }

    pub async fn set_system_unlock(&self, on: bool) -> Result<()> {
        pause(300).await;
        self.set_methods(|methods| methods.system = on);
        Ok(())
    }

    fn set_methods(&self, change: impl Fn(&mut fastwarden_core::UnlockMethods)) {
        for summary in &mut self.state().accounts {
            if summary.active {
                change(&mut summary.methods);
            }
        }
        self.tell(Event::Accounts);
    }

    pub async fn change_password(
        &self,
        current: Secret,
        _: Secret,
        _: Option<String>,
        _: Option<Vec<KeyRecipient>>,
    ) -> Result<()> {
        self.with_password(current).await
    }

    pub async fn key_recipients(&self) -> Result<Vec<KeyRecipient>> {
        pause(300).await;
        self.online()?;
        Ok(vec![KeyRecipient {
            kind: RecipientKind::EmergencyContact,
            id: Uuid::from_u128(77),
            name: "bob@example.org".into(),
            fingerprint: "marble-lantern-orbit-thicket-spoon".into(),
            public_key: String::new(),
        }])
    }

    pub async fn change_kdf(&self, password: Secret, _: KdfChoice) -> Result<()> {
        self.with_password(password).await
    }

    pub async fn delete_account(&self, password: Secret) -> Result<()> {
        self.with_password(password).await?;
        let active = self.accounts().into_iter().find(|account| account.active);
        match active {
            Some(account) => self.remove_account(account.id).await,
            None => Err(Error::SignedOut),
        }
    }

    async fn with_password(&self, password: Secret) -> Result<()> {
        pause(700).await;
        if password.expose() == "wrong" {
            return Err(Error::WrongPassword);
        }
        self.online()
    }

    fn online(&self) -> Result<()> {
        if self.state().offline {
            Err(Error::Network("connection refused".into()))
        } else {
            Ok(())
        }
    }
}

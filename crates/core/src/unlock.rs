//! Opening an account that is signed in, without the server.

use std::{
    sync::Arc,
    time::{Instant, SystemTime},
};

use fastwarden_crypto::{EncString, PinEnvelope, SymmetricKey};
use fastwarden_model::Secret;

use crate::{
    keyring::Entry,
    keys::{derive, open_user_key, read_kdf},
    state::{Account, Inner, blocking, lock},
    *,
};

const PIN_ATTEMPTS: u32 = 5;

impl Inner {
    /// Opens the user key with the master password. Works offline: a wrong
    /// password does not open it, so no hash has to be stored.
    pub async fn password_key(&self, account: &Account, password: Secret) -> Result<SymmetricKey> {
        let (kdf, salt, wrapped) = {
            let file = &account.live().file;
            if file.signed_out {
                return Err(Error::SignedOut);
            }
            let wrapped = file
                .user_key
                .clone()
                .ok_or_else(|| Error::Invalid("this account has no master password".into()))?;
            (
                read_kdf(&file.kdf)?,
                file.salt.clone().unwrap_or(file.email.clone()),
                wrapped,
            )
        };
        let master = derive(password, salt, kdf).await?;
        open_user_key(&master, &wrapped)
    }

    pub async fn unlock_with_password(
        self: &Arc<Self>,
        account: &Arc<Account>,
        password: Secret,
    ) -> Result<()> {
        let key = self.password_key(account, password).await?;
        self.unlocked(account, key, true).await
    }

    pub async fn unlock_with_pin(
        self: &Arc<Self>,
        account: &Arc<Account>,
        pin: Secret,
    ) -> Result<()> {
        let envelope = {
            let live = account.live();
            if live.file.signed_out {
                return Err(Error::SignedOut);
            }
            live.pin()
                .cloned()
                .ok_or_else(|| Error::Invalid("PIN unlock is off".into()))?
        };
        // Counted before the attempt, so that stopping the program in the
        // middle of one gives no free tries.
        let failures = {
            let mut live = account.live();
            live.file.pin_failures += 1;
            live.file.pin_failures
        };
        self.save_account(account)?;
        let opened = blocking(move || {
            Ok(PinEnvelope::from_base64(&envelope).and_then(|envelope| envelope.open(&pin)))
        })
        .await?;
        match opened {
            Ok(key) => {
                account.live().file.pin_failures = 0;
                self.unlocked(account, key, false).await
            }
            Err(fastwarden_crypto::Error::Mac) => {
                let attempts_left = PIN_ATTEMPTS.saturating_sub(failures);
                if attempts_left == 0 {
                    self.forget_pin(account)?;
                }
                Err(Error::WrongPin { attempts_left })
            }
            Err(error) => {
                self.forget_pin(account)?;
                Err(error.into())
            }
        }
    }

    pub async fn unlock_with_system(self: &Arc<Self>, account: &Arc<Account>) -> Result<()> {
        {
            let live = account.live();
            if live.file.signed_out {
                return Err(Error::SignedOut);
            }
            if !live.methods().system {
                return Err(Error::Invalid(match live.file.system_unlock {
                    true => "the master password is needed once after each start".into(),
                    false => "system unlock is off".into(),
                }));
            }
        }
        let bytes = self.keyring.get(account.id, Entry::SystemUnlock).await?;
        let Some(bytes) = bytes else {
            account.live().file.system_unlock = false;
            self.save_account(account)?;
            self.emit(Event::Accounts);
            return Err(Error::Storage(
                "the system keyring no longer has the key".into(),
            ));
        };
        self.unlocked(account, SymmetricKey::from_bytes(&bytes)?, false)
            .await
    }

    /// At the start, for an account whose timeout is "never".
    pub async fn stay_unlocked(self: &Arc<Self>, account: &Arc<Account>) {
        let result = async {
            let bytes = self.keyring.get(account.id, Entry::StaysUnlocked).await?;
            let bytes = bytes.ok_or(Error::Locked)?;
            self.unlocked(account, SymmetricKey::from_bytes(&bytes)?, false)
                .await
        };
        if let Err(error) = result.await {
            tracing::info!("the account stays locked: {error}");
        }
    }

    pub async fn unlocked(
        self: &Arc<Self>,
        account: &Arc<Account>,
        key: SymmetricKey,
        with_password: bool,
    ) -> Result<()> {
        self.install(account, key, with_password)?;
        // Or the timeout that locked it would lock it again at once.
        *lock(&self.touched) = (Instant::now(), SystemTime::now());
        account.live().file.pin_failures = 0;
        self.save_account(account)?;
        self.rebuild(account).await?;
        self.emit(Event::Accounts);
        self.listen(account);
        let (inner, account) = (self.clone(), account.clone());
        self.handle().spawn(async move {
            if let Err(error) = inner.restore_pin(&account).await {
                tracing::warn!("PIN unlock: {error}");
            }
            inner.keep_unlocked_key(&account).await;
            if let Err(error) = inner.sync_account(&account, false).await {
                tracing::info!("the sync after unlocking: {error}");
            }
        });
        Ok(())
    }

    /// Makes the PIN envelope that only lives in memory, after the master
    /// password was typed.
    async fn restore_pin(&self, account: &Account) -> Result<()> {
        let (sealed, keys) = {
            let live = account.live();
            match (&live.file.pin, &live.keys) {
                (Some(pin), Some(keys)) if live.pin().is_none() && live.opened => {
                    (pin.parse::<EncString>()?, keys.clone())
                }
                _ => return Ok(()),
            }
        };
        let pin = keys.user.decrypt_text(&sealed)?;
        let envelope =
            blocking(move || Ok(PinEnvelope::seal(&keys.user, &pin)?.to_base64())).await?;
        account.live().pin_envelope = Some(envelope);
        self.emit(Event::Accounts);
        Ok(())
    }

    pub fn forget_pin(&self, account: &Account) -> Result<()> {
        {
            let mut live = account.live();
            live.pin_envelope = None;
            live.file.pin_envelope = None;
            live.file.pin = None;
            live.file.pin_failures = 0;
        }
        self.emit(Event::Accounts);
        self.save_account(account)
    }

    pub async fn set_pin(&self, account: &Account, pin: Option<Secret>) -> Result<()> {
        let Some(pin) = pin else {
            return self.forget_pin(account);
        };
        if account.live().limits.pin_disabled {
            return Err(Error::Policy(
                "An organization does not allow PIN unlock.".into(),
            ));
        }
        if pin.chars().count() < 4 {
            return Err(Error::Invalid("the PIN needs at least 4 characters".into()));
        }
        let keys = account.keys()?;
        let sealed = keys.user.encrypt_text(&pin)?.to_string();
        let envelope =
            blocking(move || Ok(PinEnvelope::seal(&keys.user, &pin)?.to_base64())).await?;
        {
            let mut live = account.live();
            live.file.pin = Some(sealed);
            live.file.pin_failures = 0;
            // On disk, a PIN could be tried without limit by whoever has the
            // file, so by default it stays in memory.
            let on_disk = !live.file.settings.password_on_restart;
            live.file.pin_envelope = on_disk.then(|| envelope.clone());
            live.pin_envelope = (!on_disk).then_some(envelope);
        }
        self.emit(Event::Accounts);
        self.save_account(account)
    }

    /// Moves the PIN envelope when `password_on_restart` changed.
    pub fn place_pin(&self, account: &Account) {
        let mut live = account.live();
        if live.file.settings.password_on_restart {
            if let Some(envelope) = live.file.pin_envelope.take() {
                live.pin_envelope = Some(envelope);
            }
        } else if let Some(envelope) = live.pin_envelope.take() {
            live.file.pin_envelope = Some(envelope);
        }
    }

    pub async fn set_system_unlock(&self, account: &Account, on: bool) -> Result<()> {
        if on {
            let keys = account.keys()?;
            self.keyring
                .set(account.id, Entry::SystemUnlock, &keys.user.encode())
                .await?;
        } else {
            self.keyring.delete(account.id, Entry::SystemUnlock).await?;
        }
        account.live().file.system_unlock = on;
        self.emit(Event::Accounts);
        self.save_account(account)
    }

    /// An account that never locks has its key in the system keyring. Without
    /// a keyring it locks at the next start.
    pub async fn keep_unlocked_key(&self, account: &Account) {
        let (wanted, stored, keys) = {
            let live = account.live();
            (
                live.timeout().0 == Timeout::Never,
                live.file.stays_unlocked,
                live.keys.clone(),
            )
        };
        let result = match (wanted, stored, keys) {
            (true, false, Some(keys)) => {
                self.keyring
                    .set(account.id, Entry::StaysUnlocked, &keys.user.encode())
                    .await
            }
            (false, true, _) => self.keyring.delete(account.id, Entry::StaysUnlocked).await,
            _ => return,
        };
        match result {
            Ok(()) => account.live().file.stays_unlocked = wanted,
            Err(error) => tracing::warn!("{error}"),
        }
        if let Err(error) = self.save_account(account) {
            tracing::warn!("{error}");
        }
    }
}

//! The accounts in memory, and the one place where they change.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak, atomic::AtomicU64},
    time::{Duration, Instant, SystemTime},
};

use fastwarden_crypto::{EncString, SymmetricKey};
use fastwarden_model::{OffsetDateTime, Secret, Uuid};
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use tokio::{sync::broadcast, task::AbortHandle};

use crate::{
    decode::{Decoded, decode},
    http::{Session, TokenKeeper},
    json::{Json, parse_date},
    keyring::{Entry, Keyring},
    keys::{Keys, read_kdf},
    signin::Pending,
    store::{self, AccountFile, Index, VaultFile},
    urls::Urls,
    *,
};

/// A panic elsewhere must not lock the user out of the rest.
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct Inner {
    runtime: Option<tokio::runtime::Runtime>,
    pub paths: Paths,
    pub http: reqwest::Client,
    /// Without the limit on silence: while a large file goes up, the server
    /// says nothing for minutes.
    pub uploads: reqwest::Client,
    /// For downloads without a password or token. Follows redirects.
    pub web: reqwest::Client,
    pub events: broadcast::Sender<Event>,
    pub keyring: Keyring,
    pub device: Uuid,
    pub state: Mutex<State>,
    /// Order of the writes of `accounts.json` and `settings.json`.
    disk: Mutex<()>,
    /// The last input. Both clocks: one stops while the computer sleeps, the
    /// other jumps when it is set.
    pub touched: Mutex<(Instant, SystemTime)>,
    pub login: tokio::sync::Mutex<Option<Pending>>,
    /// Grows when a sign-in is cancelled, so that its late answer is dropped.
    pub login_round: AtomicU64,
    pub icons: tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

pub struct State {
    pub index: Index,
    pub settings: AppSettings,
    pub accounts: HashMap<AccountId, Arc<Account>>,
}

pub struct Account {
    pub id: AccountId,
    live: Mutex<Live>,
    disk: Mutex<()>,
    /// Held by a sync and by each change on the server, so that a sync that
    /// began before a change does not undo it here.
    pub changes: tokio::sync::Mutex<()>,
    /// Held while the keyring entry for system unlock and what belongs to it
    /// here are read or replaced, so that the two always fit together.
    pub system: tokio::sync::Mutex<()>,
}

pub struct Live {
    pub file: AccountFile,
    pub vault: Arc<VaultFile>,
    pub session: Option<Arc<Session>>,
    pub keys: Option<Arc<Keys>>,
    pub decoded: Option<Decoded>,
    /// The PIN envelope that is not on disk.
    pub pin_envelope: Option<String>,
    /// The user key, encrypted with a random key that only the system keyring
    /// has. Neither the keyring nor this memory opens the vault alone.
    pub system_envelope: Option<EncString>,
    /// Unlocked with the master password since the start.
    pub opened: bool,
    pub syncing: bool,
    pub limits: PolicyLimits,
    pub listener: Option<AbortHandle>,
    /// Another object took over the account, or it was removed. This one must
    /// no longer write its files.
    pub gone: bool,
}

impl Live {
    pub fn state(&self) -> LockState {
        match (&self.keys, self.file.signed_out) {
            (_, true) => LockState::SignedOut,
            (None, _) => LockState::Locked,
            (Some(_), _) => LockState::Unlocked,
        }
    }

    pub fn pin(&self) -> Option<&String> {
        self.pin_envelope
            .as_ref()
            .or(self.file.pin_envelope.as_ref())
            .filter(|_| !self.limits.pin_disabled)
    }

    pub fn methods(&self) -> UnlockMethods {
        UnlockMethods {
            master_password: self.file.user_key.is_some(),
            pin: self.pin().is_some(),
            system: self.file.system_unlock
                && match self.system_at_rest() {
                    true => self.file.system_at_rest,
                    false => self.system_envelope.is_some(),
                },
        }
    }

    /// Whether system unlock has to work right after a start. Then nothing in
    /// memory can take part, and the keyring needs the user key itself.
    pub fn system_at_rest(&self) -> bool {
        !self.file.settings.password_on_restart || self.file.user_key.is_none()
    }

    /// What the account chose, within what its organizations allow.
    pub fn timeout(&self) -> (Timeout, TimeoutAction) {
        let choice = self.file.settings.timeout;
        let timeout = self
            .limits
            .max_timeout
            .map_or(choice, |max| policy::limit(choice, max));
        (
            timeout,
            self.limits
                .forced_action
                .unwrap_or(self.file.settings.timeout_action),
        )
    }
}

impl Account {
    pub fn new(file: AccountFile, vault: VaultFile) -> Self {
        let limits = policy::limits(&vault);
        Self {
            id: file.id,
            live: Mutex::new(Live {
                file,
                vault: Arc::new(vault),
                session: None,
                keys: None,
                decoded: None,
                pin_envelope: None,
                system_envelope: None,
                opened: false,
                syncing: false,
                limits,
                listener: None,
                gone: false,
            }),
            disk: Mutex::default(),
            changes: tokio::sync::Mutex::default(),
            system: tokio::sync::Mutex::default(),
        }
    }

    /// Never keep the guard over an `await` or slow work.
    pub fn live(&self) -> MutexGuard<'_, Live> {
        lock(&self.live)
    }

    pub fn keys(&self) -> Result<Arc<Keys>> {
        let live = self.live();
        match (&live.keys, live.file.signed_out) {
            (Some(keys), false) => Ok(keys.clone()),
            (_, true) => Err(Error::SignedOut),
            _ => Err(Error::Locked),
        }
    }

    pub fn session(&self) -> Result<Arc<Session>> {
        self.live().session.clone().ok_or(Error::SignedOut)
    }
}

/// An unlocked account in the middle of a change.
pub struct Open {
    pub account: Arc<Account>,
    pub session: Arc<Session>,
    pub keys: Arc<Keys>,
}

impl Open {
    pub fn raw(&self, id: Uuid) -> Result<Arc<Value>> {
        self.account
            .live()
            .vault
            .ciphers
            .get(&id)
            .cloned()
            .ok_or(Error::NotFound)
    }
}

/// Gives all accounts the same settings. Before they were shared, each account had
/// its own. No account gets to stay open longer than it did.
fn share_lock_settings(files: &mut [AccountFile], active: Option<AccountId>) {
    let Some(mut shared) = files
        .iter()
        .find(|file| Some(file.id) == active)
        .or(files.first())
        .map(|file| file.settings.clone())
    else {
        return;
    };
    for file in files.iter().filter(|file| !file.signed_out) {
        shared.timeout = policy::limit(shared.timeout, file.settings.timeout);
        shared.password_on_restart |= file.settings.password_on_restart;
    }
    for file in files {
        if shared.password_on_restart && !file.settings.password_on_restart {
            // The next unlock with the master password makes it again, in memory.
            file.pin_envelope = None;
        }
        file.settings = shared.clone();
    }
}

impl Inner {
    pub fn open(paths: Paths, use_keyring: bool) -> Result<Arc<Self>> {
        for folder in [&paths.data, &paths.cache] {
            store::private_folder(folder).map_err(|error| store::storage(folder, error))?;
        }
        let settings = match store::read(&paths.config.join("settings.json")) {
            Ok(settings) => settings.unwrap_or_default(),
            // A typo in a file people edit by hand must not keep them out.
            Err(error) => {
                tracing::warn!("{error}, so the default settings are used");
                AppSettings::default()
            }
        };
        let index_path = paths.data.join("accounts.json");
        let index: Index = match store::read(&index_path)? {
            Some(index) => index,
            None => {
                let index = Index::default();
                store::write(&index_path, &index)?;
                index
            }
        };
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("fastwarden-engine")
            .enable_all()
            .build()
            .map_err(|error| Error::Storage(error.to_string()))?;
        let inner = Self {
            runtime: Some(runtime),
            http: http::client(http::Use::Server)?,
            uploads: http::client(http::Use::Uploads)?,
            web: http::client(http::Use::Web)?,
            events: broadcast::channel(256).0,
            keyring: Keyring::new(index.device, use_keyring),
            device: index.device,
            disk: Mutex::default(),
            touched: Mutex::new((Instant::now(), SystemTime::now())),
            login: tokio::sync::Mutex::default(),
            login_round: AtomicU64::new(0),
            icons: tokio::sync::Mutex::default(),
            state: Mutex::new(State {
                index,
                settings,
                accounts: HashMap::new(),
            }),
            paths,
        };
        let inner = Arc::new(inner);
        inner.load_accounts()?;
        inner.clean_up();
        inner.start_clock();
        Ok(inner)
    }

    fn load_accounts(self: &Arc<Self>) -> Result<()> {
        let (ids, active) = {
            let state = lock(&self.state);
            (state.index.accounts.clone(), state.index.active)
        };
        let mut files = Vec::new();
        for id in ids {
            if let Some(mut file) = store::read::<AccountFile>(&self.account_path(id))? {
                file.id = id;
                files.push(file);
            }
        }
        share_lock_settings(&mut files, active);
        for file in files {
            let id = file.id;
            // The server has all of this, so a damaged copy is only fetched again.
            let vault = store::read(&self.vault_path(id)).unwrap_or_else(|error| {
                tracing::warn!("{error}, so the vault will be fetched again");
                None
            });
            let account = Arc::new(Account::new(file, vault.unwrap_or_default()));
            if !account.live().file.signed_out {
                self.connect(&account, None)?;
                let (timeout, action) = account.live().timeout();
                if action == TimeoutAction::SignOut && timeout != Timeout::Never {
                    self.forget_session(&account)?;
                } else if account.live().file.stays_unlocked {
                    let (inner, account) = (self.clone(), account.clone());
                    self.handle()
                        .spawn(async move { inner.stay_unlocked(&account).await });
                }
            }
            lock(&self.state).accounts.insert(id, account);
        }
        let mut state = lock(&self.state);
        let State {
            index, accounts, ..
        } = &mut *state;
        index.accounts.retain(|id| accounts.contains_key(id));
        if index.active.is_none_or(|id| !accounts.contains_key(&id)) {
            index.active = index.accounts.first().copied();
        }
        Ok(())
    }

    /// Encrypted transfers a crash left behind.
    fn clean_up(&self) {
        let _ = std::fs::remove_dir_all(self.transfer_folder());
    }

    pub fn transfer_folder(&self) -> PathBuf {
        self.paths.data.join("transfers")
    }

    pub fn handle(&self) -> &tokio::runtime::Handle {
        self.runtime
            .as_ref()
            .expect("the runtime lives as long as the engine")
            .handle()
    }

    pub fn emit(&self, event: Event) {
        // Nobody listening is fine.
        let _ = self.events.send(event);
    }

    fn account_path(&self, id: AccountId) -> PathBuf {
        self.paths.data.join(format!("{id}.json"))
    }

    fn vault_path(&self, id: AccountId) -> PathBuf {
        self.paths.data.join(format!("{id}.vault.json"))
    }

    pub fn account(&self, id: AccountId) -> Result<Arc<Account>> {
        lock(&self.state)
            .accounts
            .get(&id)
            .cloned()
            .ok_or(Error::NotFound)
    }

    pub fn accounts(&self) -> Vec<Arc<Account>> {
        let state = lock(&self.state);
        state
            .index
            .accounts
            .iter()
            .filter_map(|id| state.accounts.get(id).cloned())
            .collect()
    }

    /// Every account has the same ones, also those that are signed out.
    pub fn lock_settings(&self) -> LockSettings {
        self.accounts()
            .first()
            .map(|account| account.live().file.settings.clone())
            .unwrap_or_default()
    }

    pub fn active(&self) -> Result<Arc<Account>> {
        let state = lock(&self.state);
        state
            .index
            .active
            .and_then(|id| state.accounts.get(&id).cloned())
            .ok_or(Error::SignedOut)
    }

    /// The active account, ready for a change.
    pub fn active_open(&self) -> Result<Open> {
        self.opened(self.active()?)
    }

    pub fn opened(&self, account: Arc<Account>) -> Result<Open> {
        Ok(Open {
            keys: account.keys()?,
            session: account.session()?,
            account,
        })
    }

    pub fn save_index(&self) -> Result<()> {
        let _order = lock(&self.disk);
        let index = lock(&self.state).index.clone();
        store::write(&self.paths.data.join("accounts.json"), &index)
    }

    pub fn save_settings(&self) -> Result<()> {
        let _order = lock(&self.disk);
        let path = self.paths.config.join("settings.json");
        // home-manager points it at a file it owns. Replacing the link would
        // undo the user's configuration.
        if path.is_symlink() {
            return Err(Error::Storage(
                "settings.json is a link, probably made by home-manager, so the change only lasts until the next start".into(),
            ));
        }
        let settings = lock(&self.state).settings.clone();
        let bytes =
            serde_json::to_vec_pretty(&settings).map_err(|error| store::storage(&path, error))?;
        store::write_bytes(&path, &bytes).map_err(|error| store::storage(&path, error))
    }

    /// Writes the small file, not the vault.
    pub fn save_account(&self, account: &Account) -> Result<()> {
        let _order = lock(&account.disk);
        let file = {
            let live = account.live();
            if live.gone {
                return Ok(());
            }
            live.file.clone()
        };
        store::write(&self.account_path(account.id), &file)
    }

    /// Writes both files, away from the async threads.
    pub async fn save_vault(self: &Arc<Self>, account: &Arc<Account>) -> Result<()> {
        let (inner, account) = (self.clone(), account.clone());
        blocking(move || {
            {
                let _order = lock(&account.disk);
                let (vault, gone) = {
                    let live = account.live();
                    (live.vault.clone(), live.file.signed_out || live.gone)
                };
                // Signing out deleted the file, and it must stay deleted.
                if gone {
                    return Ok(());
                }
                store::write(&inner.vault_path(account.id), &*vault)?;
            }
            inner.save_account(&account)
        })
        .await
    }

    pub fn delete_files(&self, account: &Account, all: bool) -> Result<()> {
        let _order = lock(&account.disk);
        store::remove(&self.vault_path(account.id))?;
        if all {
            store::remove(&self.account_path(account.id))?;
        }
        Ok(())
    }

    /// Gives the account a session. `None` makes one that reads its refresh
    /// token when first used.
    pub fn connect(
        self: &Arc<Self>,
        account: &Arc<Account>,
        session: Option<Arc<Session>>,
    ) -> Result<()> {
        let session = match session {
            Some(session) => session,
            None => {
                let urls = Urls::new(&account.live().file.server)?;
                Arc::new(Session::new(self.http.clone(), urls))
            }
        };
        session.keep_with(Keeper {
            inner: Arc::downgrade(self),
            account: Arc::downgrade(account),
        });
        let mut live = account.live();
        live.session = Some(session);
        // It listens with the old session's token.
        if let Some(listener) = live.listener.take() {
            listener.abort();
        }
        drop(live);
        Ok(())
    }

    /// Decrypts what changed and tells the interface.
    pub async fn rebuild(self: &Arc<Self>, account: &Arc<Account>) -> Result<()> {
        loop {
            let (vault, keys, before, session) = {
                let live = account.live();
                let (Some(keys), Some(session)) = (&live.keys, &live.session) else {
                    break;
                };
                (
                    live.vault.clone(),
                    keys.clone(),
                    live.decoded.clone(),
                    session.clone(),
                )
            };
            let decoded = {
                let (vault, keys) = (vault.clone(), keys.clone());
                blocking(move || Ok(decode(&vault, &keys, before.as_ref(), &session.urls.send)))
                    .await?
            };
            let mut live = account.live();
            // Locked or changed in the meantime: this result is out of date.
            let same = Arc::ptr_eq(&live.vault, &vault)
                && live
                    .keys
                    .as_ref()
                    .is_some_and(|now| Arc::ptr_eq(now, &keys));
            if same {
                live.decoded = Some(decoded);
                break;
            }
        }
        self.emit(Event::Vault(account.id));
        Ok(())
    }

    /// Changes the stored vault, then disk and memory follow.
    pub async fn change_vault(
        self: &Arc<Self>,
        account: &Arc<Account>,
        change: impl FnOnce(&mut VaultFile),
    ) -> Result<()> {
        change(Arc::make_mut(&mut account.live().vault));
        self.rebuild(account).await?;
        self.save_vault(account).await
    }

    // ------------------------------------------------------------- sync

    pub async fn sync_account(self: &Arc<Self>, account: &Arc<Account>, force: bool) -> Result<()> {
        let _changes = account.changes.lock().await;
        account.live().syncing = true;
        self.emit(Event::Sync {
            account: account.id,
            result: None,
        });
        let result = self.sync_now(account, force).await;
        account.live().syncing = false;
        let outcome = result.as_ref().map(|_| ()).map_err(Error::to_string);
        self.emit(Event::Sync {
            account: account.id,
            result: Some(outcome),
        });
        result
    }

    /// The caller holds `changes`.
    pub async fn sync_now(self: &Arc<Self>, account: &Arc<Account>, force: bool) -> Result<()> {
        let session = account.session()?;
        let answer = session.get("/accounts/revision-date").await?;
        // A number, or a date on some servers.
        let revision = answer
            .as_i64()
            .or_else(|| answer.as_str()?.trim_matches('"').parse().ok())
            .or_else(|| {
                let date = answer.as_str().and_then(parse_date)?;
                i64::try_from(date.unix_timestamp_nanos() / 1_000_000).ok()
            })
            .unwrap_or(0);
        if !force && revision != 0 && account.live().vault.revision == revision {
            account.live().file.last_sync = Some(OffsetDateTime::now_utc());
            self.emit(Event::Accounts);
            return self.save_account(account);
        }
        let answer = session.vault().await?;
        self.apply_sync(account, answer, revision).await
    }

    pub async fn apply_sync(
        self: &Arc<Self>,
        account: &Arc<Account>,
        mut answer: Value,
        revision: i64,
    ) -> Result<()> {
        let mut take = |name: &str| answer.get_mut(name).map(Value::take).unwrap_or_default();
        let profile = take("profile");
        if profile.id("id") != Some(account.id) {
            return Err(Error::Invalid(
                "the server answered for another account".into(),
            ));
        }
        let by_id = |list: Value| {
            let Value::Array(list) = list else {
                return Default::default();
            };
            list.into_iter()
                .filter_map(|raw| Some((raw.id("id")?, Arc::new(raw))))
                .collect()
        };
        let mut vault = VaultFile {
            revision,
            ciphers: by_id(take("ciphers")),
            folders: by_id(take("folders")),
            collections: by_id(take("collections")),
            sends: by_id(take("sends")),
            policies: match take("policies") {
                Value::Array(list) => list,
                _ => Vec::new(),
            },
            profile: Value::Null,
        };
        let decryption = take("userDecryption");
        let account_keys = key_material(&profile);

        let (keys, old) = {
            let live = account.live();
            (live.keys.clone(), live.vault.clone())
        };
        let new_keys = match &keys {
            Some(keys) => {
                let new = Keys::open(keys.user.clone(), &account_keys, &profile)?;
                not_older(new.security_version, keys.security_version)?;
                Some(new)
            }
            None => None,
        };
        // An item that did not change keeps its place in memory, and is not
        // decrypted again.
        for (id, raw) in &mut vault.ciphers {
            if let Some(old) = old.ciphers.get(id).filter(|old| *old == raw) {
                *raw = old.clone();
            }
        }
        let same_organizations = |new: &Keys, old: &Keys| new.organizations == old.organizations;
        {
            let mut live = account.live();
            if live.file.signed_out {
                return Err(Error::SignedOut);
            }
            if let (Some(new), Some(now), Some(old)) = (new_keys, &live.keys, &keys)
                && Arc::ptr_eq(now, old)
            {
                if !same_organizations(&new, old) {
                    live.decoded = None;
                }
                live.file.security_version = new.security_version;
                live.keys = Some(Arc::new(new));
            }
            let file = &mut live.file;
            if let Some(email) = profile.text("email") {
                file.email = email.to_lowercase();
            }
            file.name = profile.text("name").map(str::to_owned);
            file.avatar_color = profile.text("avatarColor").map(str::to_owned);
            file.premium = profile.flag("premium").unwrap_or(false)
                || profile.flag("premiumFromOrganization").unwrap_or(false);
            file.keys = account_keys;
            if let Some(unlock) = decryption.part("masterPasswordUnlock") {
                take_password_unlock(file, unlock);
                // Raised on another device.
                if read_kdf(&file.kdf).is_ok_and(|kdf| !kdf.is_outdated()) {
                    file.login_kdf = file.kdf.clone();
                }
            } else if let Some(key) = profile.text("key").filter(|_| file.user_key.is_some()) {
                file.user_key = Some(key.to_owned());
            }
            file.last_sync = Some(OffsetDateTime::now_utc());
            vault.profile = profile;
            live.limits = policy::limits(&vault);
            if live.limits.pin_disabled {
                live.pin_envelope = None;
                live.file.pin_envelope = None;
                live.file.pin = None;
            }
            live.vault = Arc::new(vault);
        }
        self.emit(Event::Accounts);
        self.rebuild(account).await?;
        self.save_vault(account).await
    }

    // ------------------------------------------------- lock and sign out

    /// Forgets keys and decrypted items.
    pub fn lock_account(self: &Arc<Self>, account: &Arc<Account>) -> Result<()> {
        let stranded = {
            let live = account.live();
            if live.keys.is_none() {
                return Ok(());
            }
            let methods = live.methods();
            !(methods.master_password || methods.pin || methods.system)
        };
        if stranded {
            // Nothing could open it again.
            return self.end_session(account, false);
        }
        {
            let mut live = account.live();
            live.keys = None;
            live.decoded = None;
        }
        self.emit(Event::Accounts);
        self.emit(Event::Vault(account.id));
        Ok(())
    }

    /// Signs out here and says so.
    pub fn end_session(self: &Arc<Self>, account: &Arc<Account>, by_server: bool) -> Result<()> {
        if account.live().file.signed_out {
            return Ok(());
        }
        let email = account.live().file.email.clone();
        let result = self.forget_session(account);
        self.emit(Event::SignedOut {
            account: account.id,
            email,
            by_server,
        });
        self.emit(Event::Accounts);
        self.emit(Event::Vault(account.id));
        result
    }

    /// Everything goes, except what the list of accounts shows.
    pub fn forget_session(self: &Arc<Self>, account: &Arc<Account>) -> Result<()> {
        {
            let mut live = account.live();
            if let Some(listener) = live.listener.take() {
                listener.abort();
            }
            live.session = None;
            live.keys = None;
            live.decoded = None;
            live.pin_envelope = None;
            live.system_envelope = None;
            live.opened = false;
            live.limits = PolicyLimits::default();
            live.vault = Arc::default();
            let old = std::mem::take(&mut live.file);
            live.file = AccountFile {
                id: old.id,
                email: old.email,
                name: old.name,
                server: old.server,
                avatar_color: old.avatar_color,
                premium: old.premium,
                settings: old.settings,
                login_email: old.login_email,
                login_kdf: old.login_kdf,
                security_version: old.security_version,
                signed_out: true,
                ..Default::default()
            };
        }
        let (keyring, id) = (self.keyring.clone(), account.id);
        self.handle().spawn(async move {
            // The device key stays: it is what lets a trusted device back in.
            for entry in [
                Entry::RefreshToken,
                Entry::SystemUnlock,
                Entry::StaysUnlocked,
            ] {
                if let Err(error) = keyring.delete(id, entry).await {
                    tracing::debug!("{error}");
                    break;
                }
            }
        });
        self.save_account(account)?;
        self.delete_files(account, false)
    }

    // --------------------------------------------------------- timeouts

    fn start_clock(self: &Arc<Self>) {
        let inner = Arc::downgrade(self);
        self.handle().spawn(async move {
            let mut rounds = 0u64;
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let Some(inner) = inner.upgrade() else { return };
                inner.check_timeouts();
                rounds += 1;
                // The notifications carry changes. This covers a server or a
                // proxy without WebSocket.
                if rounds.is_multiple_of(30 * 60) {
                    for account in inner.accounts() {
                        if account.live().keys.is_some() {
                            let inner = inner.clone();
                            tokio::spawn(async move {
                                let _ = inner.sync_account(&account, false).await;
                            });
                        }
                    }
                }
            }
        });
    }

    fn check_timeouts(self: &Arc<Self>) {
        let (at, wall) = *lock(&self.touched);
        let idle = at.elapsed().max(wall.elapsed().unwrap_or_default());
        self.time_out(|timeout| match timeout {
            // Long enough to move from the keyboard to the mouse.
            Timeout::Immediately => idle >= Duration::from_secs(5),
            Timeout::Minutes(minutes) => idle >= Duration::from_secs(u64::from(minutes) * 60),
            _ => false,
        });
    }

    pub fn time_out(self: &Arc<Self>, due: impl Fn(Timeout) -> bool) {
        for account in self.accounts() {
            let (state, (timeout, action)) = {
                let live = account.live();
                (live.state(), live.timeout())
            };
            if state == LockState::SignedOut || !due(timeout) {
                continue;
            }
            let result = match (action, state) {
                (TimeoutAction::SignOut, _) => self.end_session(&account, false),
                (TimeoutAction::Lock, LockState::Unlocked) => self.lock_account(&account),
                _ => Ok(()),
            };
            if let Err(error) = result {
                tracing::warn!("the timeout: {error}");
            }
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        // A task can hold the last reference, and a runtime must not wait for
        // its own thread.
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// The account's own keys as the server sends them, old or new.
pub fn key_material(from: &Value) -> Value {
    match from.part("accountKeys") {
        Some(keys) => keys.clone(),
        None => json!({ "privateKey": from.get("privateKey") }),
    }
}

/// `masterPasswordUnlock`, in answers of sign-in and sync.
pub fn take_password_unlock(file: &mut AccountFile, unlock: &Value) {
    let wrapped = unlock
        .text("masterKeyWrappedUserKey")
        .or_else(|| unlock.text("masterKeyEncryptedUserKey"));
    if let (Some(wrapped), Some(kdf)) = (wrapped, unlock.part("kdf")) {
        file.user_key = Some(wrapped.to_owned());
        file.kdf = kdf.clone();
        file.salt = unlock.text("salt").map(str::to_owned);
    }
}

/// Runs slow work on a thread made for it.
pub async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    match tokio::task::spawn_blocking(work).await {
        Ok(result) => result,
        Err(error) => Err(Error::Invalid(format!("an internal task failed: {error}"))),
    }
}

/// Keeps an account's refresh token in the system keyring, or in its file
/// when there is none.
struct Keeper {
    inner: Weak<Inner>,
    account: Weak<Account>,
}

impl TokenKeeper for Keeper {
    fn load(&self) -> BoxFuture<'static, Result<Option<Secret>>> {
        let (inner, account) = (self.inner.upgrade(), self.account.upgrade());
        Box::pin(async move {
            let (Some(inner), Some(account)) = (inner, account) else {
                return Err(Error::Cancelled);
            };
            let stored = account.live().file.refresh_token.clone();
            if stored.is_some() {
                return Ok(stored);
            }
            let bytes = inner.keyring.get(account.id, Entry::RefreshToken).await?;
            Ok(bytes.and_then(|bytes| std::str::from_utf8(&bytes).ok().map(Secret::from)))
        })
    }

    fn store(&self, refresh: Secret) -> BoxFuture<'static, ()> {
        let (inner, account) = (self.inner.upgrade(), self.account.upgrade());
        Box::pin(async move {
            if let (Some(inner), Some(account)) = (inner, account) {
                inner.store_refresh_token(&account, refresh).await;
            }
        })
    }

    fn ended(&self) {
        if let (Some(inner), Some(account)) = (self.inner.upgrade(), self.account.upgrade()) {
            let handle = inner.handle().clone();
            handle.spawn(async move {
                if let Err(error) = inner.end_session(&account, true) {
                    tracing::warn!("{error}");
                }
            });
        }
    }
}

impl Inner {
    pub async fn store_refresh_token(&self, account: &Account, refresh: Secret) {
        let kept = self
            .keyring
            .set(account.id, Entry::RefreshToken, refresh.as_bytes())
            .await;
        if let Err(error) = &kept {
            tracing::info!("{error}, so the token goes to a file only this user can read");
        }
        account.live().file.refresh_token = kept.is_err().then_some(refresh);
        if let Err(error) = self.save_account(account) {
            tracing::warn!("{error}");
        }
    }

    /// Puts opened keys into the account.
    pub fn install(
        self: &Arc<Self>,
        account: &Arc<Account>,
        user: SymmetricKey,
        with_password: bool,
    ) -> Result<()> {
        let (material, vault) = {
            let live = account.live();
            (live.file.keys.clone(), live.vault.clone())
        };
        let keys = Keys::open(user, &material, &vault.profile)?;
        let mut live = account.live();
        if live.file.signed_out {
            return Err(Error::SignedOut);
        }
        not_older(keys.security_version, live.file.security_version)?;
        live.file.security_version = keys.security_version;
        live.keys = Some(Arc::new(keys));
        live.decoded = None;
        live.opened |= with_password;
        Ok(())
    }
}

/// A server that brings back an older state could hide that a key was replaced.
fn not_older(new: u64, known: u64) -> Result<()> {
    match new < known {
        true => Err(Error::Tampered(Tampering::OlderKeys)),
        false => Ok(()),
    }
}

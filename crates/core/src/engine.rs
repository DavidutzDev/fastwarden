use std::{path::PathBuf, sync::Arc, time::Duration};

use fastwarden_model::{Cipher, Secret, Send, Uuid, Vault};
use reqwest::Method;
use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

use crate::{
    files::Progress,
    http::network,
    state::{Account, Inner, lock},
    urls::Urls,
    *,
};

/// See the crate documentation.
#[derive(Clone)]
pub struct Engine {
    inner: Arc<Inner>,
}

/// Cancels a task when its caller stops waiting for it.
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Engine {
    /// Runs on the engine's own threads, so any executor can wait for it. The
    /// work goes on when the caller stops waiting: a change that is already on
    /// its way to the server must also arrive in the local vault.
    async fn run<T, F>(&self, work: impl FnOnce(Arc<Inner>) -> F) -> Result<T>
    where
        T: std::marker::Send + 'static,
        F: Future<Output = Result<T>> + std::marker::Send + 'static,
    {
        finished(self.inner.handle().spawn(work(self.inner.clone())).await)
    }

    /// The same for transfers, which stop with their caller.
    async fn run_while_wanted<T, F>(&self, work: impl FnOnce(Arc<Inner>) -> F) -> Result<T>
    where
        T: std::marker::Send + 'static,
        F: Future<Output = Result<T>> + std::marker::Send + 'static,
    {
        let task = self.inner.handle().spawn(work(self.inner.clone()));
        let _stop = AbortOnDrop(task.abort_handle());
        finished(task.await)
    }

    fn summary(&self, account: &Account, active: Option<AccountId>) -> AccountSummary {
        let live = account.live();
        AccountSummary {
            id: account.id,
            email: live.file.email.clone(),
            name: live.file.name.clone(),
            server_name: Urls::new(&live.file.server)
                .map(|urls| urls.name())
                .unwrap_or_default(),
            server: live.file.server.clone(),
            avatar_color: live.file.avatar_color.clone(),
            state: live.state(),
            active: active == Some(account.id),
            premium: live.file.premium,
            last_sync: live.file.last_sync,
            syncing: live.syncing,
            methods: live.methods(),
        }
    }
}

fn finished<T>(result: std::result::Result<Result<T>, tokio::task::JoinError>) -> Result<T> {
    result.unwrap_or_else(|error| match error.is_cancelled() {
        true => Err(Error::Cancelled),
        // Without the panic's text, which could quote data.
        false => Err(Error::Invalid("an internal task failed".into())),
    })
}

/// Start, state and events.
impl Engine {
    /// Reads the accounts and settings. Contacts nobody until asked.
    pub fn open(paths: Paths) -> Result<Self> {
        Ok(Self {
            inner: Inner::open(paths, true)?,
        })
    }

    /// Never touches the system keyring, as if there were none. For tests,
    /// which must not write into the user's real one.
    pub fn open_without_keyring(paths: Paths) -> Result<Self> {
        Ok(Self {
            inner: Inner::open(paths, false)?,
        })
    }

    /// The XDG directories, or `FASTWARDEN_HOME` when set.
    pub fn default_paths() -> Paths {
        let set = |name: &str| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
        };
        if let Some(home) = set("FASTWARDEN_HOME") {
            return Paths {
                config: home.join("config"),
                data: home.join("data"),
                cache: home.join("cache"),
            };
        }
        let home = set("HOME").unwrap_or_else(|| PathBuf::from("/"));
        let folder = |name: &str, usual: &str| {
            set(name)
                .unwrap_or_else(|| home.join(usual))
                .join("fastwarden")
        };
        Paths {
            config: folder("XDG_CONFIG_HOME", ".config"),
            data: folder("XDG_DATA_HOME", ".local/share"),
            cache: folder("XDG_CACHE_HOME", ".cache"),
        }
    }

    /// Every event from now on, for as long as the receiver lives.
    pub fn events(&self) -> tokio::sync::broadcast::Receiver<Event> {
        self.inner.events.subscribe()
    }

    /// Accounts in the order they were added. The official client allows
    /// five; there is no limit here.
    pub fn accounts(&self) -> Vec<AccountSummary> {
        let active = lock(&self.inner.state).index.active;
        self.inner
            .accounts()
            .iter()
            .map(|account| self.summary(account, active))
            .collect()
    }

    pub fn active(&self) -> Option<AccountSummary> {
        let account = self.inner.active().ok()?;
        Some(self.summary(&account, Some(account.id)))
    }

    pub async fn switch_account(&self, account: AccountId) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| {
            inner.account(account)?;
            lock(&inner.state).index.active = Some(account);
            inner.save_index()?;
            inner.emit(Event::Accounts);
            inner.emit(Event::Vault(account));
            Ok(())
        })
        .await
    }

    /// The active account's vault, or `None` while it is locked.
    pub fn vault(&self) -> Option<Arc<Vault>> {
        let account = self.inner.active().ok()?;
        let live = account.live();
        live.decoded.as_ref().map(|decoded| decoded.vault.clone())
    }

    pub fn vault_of(&self, account: AccountId) -> Option<Arc<Vault>> {
        let account = self.inner.account(account).ok()?;
        let live = account.live();
        live.decoded.as_ref().map(|decoded| decoded.vault.clone())
    }

    /// Any input in the window. Restarts the vault timeout.
    pub fn touch(&self) {
        *lock(&self.inner.touched) = (std::time::Instant::now(), std::time::SystemTime::now());
    }

    /// The computer went to sleep, the screen locked, or the session went
    /// idle. Locks or signs out the accounts whose timeout says so.
    pub async fn system_event(&self, event: SystemEvent) {
        self.inner.time_out(|timeout| match (timeout, event) {
            (Timeout::Immediately | Timeout::OnSystemIdle, _) => true,
            (Timeout::OnSleep, SystemEvent::Sleep) => true,
            (Timeout::OnScreenLock, SystemEvent::ScreenLocked) => true,
            (Timeout::Minutes(minutes), SystemEvent::Idle(idle)) => {
                idle >= Duration::from_secs(u64::from(minutes) * 60)
            }
            _ => false,
        });
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemEvent {
    Sleep,
    ScreenLocked,
    Idle(Duration),
}

/// Signing in and out.
impl Engine {
    pub async fn login(&self, login: PasswordLogin) -> Result<LoginStep> {
        self.run(async move |inner: Arc<Inner>| inner.login(login).await)
            .await
    }

    /// Continues the sign-in `login` started.
    pub async fn answer_two_factor(&self, answer: TwoFactorAnswer) -> Result<LoginStep> {
        self.run(async move |inner: Arc<Inner>| inner.answer_two_factor(answer).await)
            .await
    }

    /// Mails a two-factor code, again if asked again.
    pub async fn send_two_factor_email(&self) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| inner.send_two_factor_email().await)
            .await
    }

    /// The page to open for Duo or for a security key in the browser. The
    /// answer arrives through `handle_callback_url`. `remember` skips the
    /// second step on this device for a while.
    pub async fn two_factor_browser_url(
        &self,
        method: TwoFactorMethod,
        remember: bool,
    ) -> Result<String> {
        self.run(async move |inner: Arc<Inner>| {
            inner.two_factor_browser_url(method, remember).await
        })
        .await
    }

    /// The WebAuthn request options of the sign-in in progress, as JSON, for a
    /// security key that is touched here. The signed answer goes to
    /// `answer_two_factor` as the code.
    pub async fn webauthn_challenge(&self) -> Option<String> {
        self.run(async move |inner: Arc<Inner>| Ok(inner.webauthn_challenge().await))
            .await
            .ok()?
    }

    pub async fn verify_new_device(&self, code: Secret) -> Result<LoginStep> {
        self.run(async move |inner: Arc<Inner>| inner.verify_new_device(code).await)
            .await
    }

    pub async fn resend_new_device_code(&self) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| inner.resend_new_device_code().await)
            .await
    }

    /// Asks the account's other devices to approve this one. Returns the
    /// fingerprint at once; `Event::LoginStep` brings the outcome.
    pub async fn login_with_device(&self, server: Server, email: String) -> Result<DeviceLogin> {
        self.run(async move |inner: Arc<Inner>| inner.login_with_device(server, email).await)
            .await
    }

    /// After SSO on an untrusted device: ask an admin or another device.
    pub async fn request_decryption(&self, admin: bool) -> Result<DeviceLogin> {
        self.run(async move |inner: Arc<Inner>| inner.request_decryption(admin).await)
            .await
    }

    /// After SSO on an untrusted device: use the master password instead.
    pub async fn decrypt_with_password(&self, password: Secret, trust: bool) -> Result<LoginStep> {
        self.run(async move |inner: Arc<Inner>| inner.decrypt_with_password(password, trust).await)
            .await
    }

    /// The page to open for SSO. `Event::LoginStep` brings the outcome.
    pub async fn sso_url(
        &self,
        server: Server,
        email: String,
        organization_identifier: String,
    ) -> Result<String> {
        self.run(async move |inner: Arc<Inner>| {
            inner.sso_url(server, email, organization_identifier).await
        })
        .await
    }

    /// `bitwarden://` links the browser hands back: SSO, Duo, WebAuthn.
    pub async fn handle_callback_url(&self, url: String) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| inner.handle_callback_url(url).await)
            .await
    }

    pub async fn confirm_key_connector(&self, accept: bool) -> Result<LoginStep> {
        self.run(async move |inner: Arc<Inner>| inner.confirm_key_connector(accept).await)
            .await
    }

    /// Answers `LoginStep::SetPassword`.
    pub async fn set_password(&self, password: Secret, hint: Option<String>) -> Result<LoginStep> {
        self.run(async move |inner: Arc<Inner>| inner.set_password(password, hint).await)
            .await
    }

    /// Answers `LoginStep::ChangePassword`.
    pub async fn replace_password(
        &self,
        current: Secret,
        new: Secret,
        hint: Option<String>,
    ) -> Result<LoginStep> {
        self.run(async move |inner: Arc<Inner>| inner.replace_password(current, new, hint).await)
            .await
    }

    /// Forgets the sign-in in progress.
    pub async fn cancel_login(&self) {
        self.inner.cancel_login();
    }

    /// Mails a link that finishes the registration. A server without mail
    /// answers with a token at once, for `finish_registration`.
    pub async fn start_registration(
        &self,
        server: Server,
        email: String,
        name: String,
        marketing: bool,
    ) -> Result<Option<Secret>> {
        self.run(async move |inner: Arc<Inner>| {
            inner
                .start_registration(server, email, name, marketing)
                .await
        })
        .await
    }

    pub async fn finish_registration(
        &self,
        server: Server,
        email: String,
        token: Secret,
        password: Secret,
        hint: Option<String>,
    ) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| {
            inner
                .finish_registration(server, email, token, password, hint)
                .await
        })
        .await
    }

    pub async fn send_password_hint(&self, server: Server, email: String) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| inner.send_password_hint(server, email).await)
            .await
    }

    /// Keeps the account in the list, signed out.
    pub async fn sign_out(&self, account: AccountId) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| {
            let account = inner.account(account)?;
            inner.forget_session(&account)?;
            inner.emit(Event::Accounts);
            inner.emit(Event::Vault(account.id));
            Ok(())
        })
        .await
    }

    /// Signs out and deletes everything stored for the account here.
    pub async fn remove_account(&self, account: AccountId) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| {
            let account = inner.account(account)?;
            inner.remove_account(&account).await
        })
        .await
    }

    // Requests from other devices.

    pub async fn login_requests(&self) -> Result<Vec<LoginRequest>> {
        self.run(async move |inner: Arc<Inner>| inner.login_requests(&inner.active()?).await)
            .await
    }

    /// Approving gives the user key to the key whose fingerprint `request`
    /// shows, and to no other.
    pub async fn answer_login_request(&self, request: LoginRequest, approve: bool) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| inner.answer_login_request(request, approve).await)
            .await
    }

    pub async fn devices(&self) -> Result<Vec<Device>> {
        self.run(async move |inner: Arc<Inner>| inner.devices().await)
            .await
    }
}

/// Locking and unlocking.
impl Engine {
    pub async fn unlock_with_password(&self, account: AccountId, password: Secret) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| {
            inner
                .unlock_with_password(&inner.account(account)?, password)
                .await
        })
        .await
    }

    pub async fn unlock_with_pin(&self, account: AccountId, pin: Secret) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| {
            inner.unlock_with_pin(&inner.account(account)?, pin).await
        })
        .await
    }

    /// Does not ask anyone: the caller must have the yes of polkit first. The
    /// key is read from the system keyring, which any program of the user can
    /// read while it is unlocked.
    pub async fn unlock_with_system(&self, account: AccountId) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| {
            inner.unlock_with_system(&inner.account(account)?).await
        })
        .await
    }

    /// Wipes the keys and drops the decrypted items. An `Arc<Vault>` handed
    /// out before lives until its holder drops it. An account nothing could
    /// open again is signed out instead.
    pub async fn lock(&self, account: AccountId) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| inner.lock_account(&inner.account(account)?))
            .await
    }

    pub async fn lock_all(&self) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| {
            // One that fails must not leave the others open.
            let results: Vec<_> = inner
                .accounts()
                .iter()
                .map(|account| inner.lock_account(account))
                .collect();
            results.into_iter().collect()
        })
        .await
    }

    /// Checks the active account's master password, for re-prompts and
    /// exports. Works offline.
    pub async fn verify_password(&self, password: Secret) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| {
            let account = inner.active()?;
            let key = inner.password_key(&account, password).await?;
            match account.keys() {
                Ok(keys) if keys.user != key => Err(Error::WrongPassword),
                _ => Ok(()),
            }
        })
        .await
    }

    /// `None` turns PIN unlock off.
    pub async fn set_pin(&self, pin: Option<Secret>) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| inner.set_pin(&*inner.active()?, pin).await)
            .await
    }

    /// Stores the user key in the system keyring, or removes it.
    pub async fn set_system_unlock(&self, on: bool) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| {
            inner.set_system_unlock(&*inner.active()?, on).await
        })
        .await
    }

    /// The encoded user key: 64 bytes, or the padded COSE form of newer
    /// accounts. For the browser extension, after the user agreed.
    pub fn user_key(&self, account: AccountId) -> Result<Zeroizing<Vec<u8>>> {
        let keys = self
            .inner
            .account(account)?
            .keys()
            .map_err(|_| Error::Locked)?;
        Ok(keys.user.encode())
    }
}

/// The vault. All of these act on the active account, store the result, and
/// announce `Event::Vault`.
impl Engine {
    pub async fn sync(&self) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| inner.sync_account(&inner.active()?, true).await)
            .await
    }

    /// Creates when `id` is `None`. Returns the stored item. Fills in the
    /// password history itself.
    ///
    /// Saves the content, the folder and the favorite mark. `share` changes
    /// the owner and `set_collections` the collections; an item with another
    /// owner than the stored one is refused. `revised_at` must be the one the
    /// item was read with: when the server has a newer version, the answer is
    /// `Error::Conflict`.
    pub async fn save_cipher(&self, cipher: Cipher) -> Result<Cipher> {
        self.run(async move |inner: Arc<Inner>| inner.save_cipher(cipher).await)
            .await
    }

    /// Works on items the user may only read, too.
    pub async fn set_favorite(&self, id: Uuid, favorite: bool) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| inner.set_favorite(id, favorite).await)
            .await
    }

    pub async fn move_to_folder(&self, ids: Vec<Uuid>, folder: Option<Uuid>) -> Result<()> {
        self.many(Method::PUT, "/ciphers/move", ids, Some(folder))
            .await
    }

    async fn many(
        &self,
        method: Method,
        path: &'static str,
        ids: Vec<Uuid>,
        folder: Option<Option<Uuid>>,
    ) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| inner.change_many(method, path, ids, folder).await)
            .await
    }

    /// Gives personal items to an organization. Re-encrypts them and their
    /// attachments.
    pub async fn share(
        &self,
        ids: Vec<Uuid>,
        organization: Uuid,
        collections: Vec<Uuid>,
    ) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| inner.share(ids, organization, collections).await)
            .await
    }

    pub async fn set_collections(&self, id: Uuid, collections: Vec<Uuid>) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| inner.set_collections(id, collections).await)
            .await
    }

    /// Moves to the trash.
    pub async fn trash(&self, ids: Vec<Uuid>) -> Result<()> {
        self.many(Method::PUT, "/ciphers/delete", ids, None).await
    }

    pub async fn restore(&self, ids: Vec<Uuid>) -> Result<()> {
        self.many(Method::PUT, "/ciphers/restore", ids, None).await
    }

    pub async fn delete_forever(&self, ids: Vec<Uuid>) -> Result<()> {
        self.many(Method::DELETE, "/ciphers", ids, None).await
    }

    pub async fn archive(&self, ids: Vec<Uuid>, archived: bool) -> Result<()> {
        let path = if archived {
            "/ciphers/archive"
        } else {
            "/ciphers/unarchive"
        };
        self.many(Method::PUT, path, ids, None).await
    }

    pub async fn save_folder(&self, id: Option<Uuid>, name: String) -> Result<Uuid> {
        self.run(async move |inner: Arc<Inner>| inner.save_folder(id, name).await)
            .await
    }

    pub async fn delete_folder(&self, id: Uuid) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| inner.delete_folder(id).await)
            .await
    }

    /// `progress` gets 0.0 to 1.0.
    ///
    /// Dropping the future cancels the upload, removes the encrypted copy from
    /// the disk, and deletes the half-made attachment on the server when it
    /// can be reached.
    pub async fn add_attachment(
        &self,
        cipher: Uuid,
        file: PathBuf,
        progress: impl Fn(f32) + std::marker::Send + 'static,
    ) -> Result<()> {
        let progress = Progress::new(progress);
        self.run_while_wanted(async move |inner: Arc<Inner>| {
            inner.add_attachment(cipher, file, progress).await
        })
        .await
    }

    /// Decrypts into `target`, a file that does not exist yet. It appears
    /// once it is complete. Dropping the future leaves nothing behind.
    pub async fn save_attachment(
        &self,
        cipher: Uuid,
        attachment: String,
        target: PathBuf,
        progress: impl Fn(f32) + std::marker::Send + 'static,
    ) -> Result<()> {
        let progress = Progress::new(progress);
        self.run_while_wanted(async move |inner: Arc<Inner>| {
            inner
                .save_attachment(cipher, attachment, target, progress)
                .await
        })
        .await
    }

    pub async fn delete_attachment(&self, cipher: Uuid, attachment: String) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| inner.delete_attachment(cipher, attachment).await)
            .await
    }

    /// Creates folders and items as the importers do, 500 items per request.
    /// The pairs link an item's index to a folder's or collection's index. A
    /// folder with the same name is used again.
    pub async fn import(&self, import: ImportBatch) -> Result<usize> {
        self.import_with_progress(import, |_, _| {}).await
    }

    /// `progress` gets the number of items the server has, and the total. When
    /// a later request fails, the error's text says how many items the server
    /// already took.
    pub async fn import_with_progress(
        &self,
        import: ImportBatch,
        progress: impl Fn(usize, usize) + std::marker::Send + 'static,
    ) -> Result<usize> {
        self.run(async move |inner: Arc<Inner>| inner.import(import, progress).await)
            .await
    }

    /// Website icon for a login's first usable URI. Cached on disk. Asks
    /// nobody when the setting is off.
    pub async fn icon(&self, uri: String) -> WebsiteIcon {
        self.run(async move |inner: Arc<Inner>| Ok(inner.icon(uri).await))
            .await
            .unwrap_or(WebsiteIcon::None)
    }

    /// How often a password appears in known breaches, by k-anonymity: only
    /// the first five characters of its SHA-1 leave the computer.
    pub async fn breach_count(&self, password: Secret) -> Result<u64> {
        self.run(async move |inner: Arc<Inner>| {
            let hash: String = Sha1::digest(password.as_bytes())
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect();
            let (start, rest) = hash.split_at(5);
            let response = inner
                .web
                .get(format!("https://api.pwnedpasswords.com/range/{start}"))
                // Hides the size of the answer, which would narrow it down.
                .header("Add-Padding", "true")
                .send()
                .await
                .map_err(network)?;
            if !response.status().is_success() {
                return Err(http::refusal(response.status(), &serde_json::Value::Null));
            }
            let answer = http::body(response, MAX_RANGE).await?;
            Ok(count_in_range(&String::from_utf8_lossy(&answer), rest))
        })
        .await
    }
}

/// The real answers have about 100 kB.
const MAX_RANGE: usize = 4 * 1024 * 1024;

fn count_in_range(answer: &str, rest: &str) -> u64 {
    answer
        .lines()
        .filter_map(|line| line.trim().split_once(':'))
        .find(|(end, _)| end.eq_ignore_ascii_case(rest))
        .and_then(|(_, count)| count.parse().ok())
        .unwrap_or(0)
}

#[derive(Clone, Debug, Default)]
pub struct ImportBatch {
    pub ciphers: Vec<Cipher>,
    /// Folder names, or collection names when `organization` is set.
    pub groups: Vec<String>,
    /// `(cipher index, group index)`
    pub links: Vec<(usize, usize)>,
    pub organization: Option<Uuid>,
    /// Put everything below this folder or collection.
    pub target: Option<Uuid>,
}

/// Sends.
impl Engine {
    /// `file` is the content of a new file Send.
    ///
    /// `SendAuth::Anyone` on a Send that has a password removes the password.
    /// Dropping the future cancels an upload, removes the encrypted copy from
    /// the disk, and deletes the half-made Send on the server when it can be
    /// reached.
    pub async fn save_send(
        &self,
        send: Send,
        file: Option<PathBuf>,
        progress: impl Fn(f32) + std::marker::Send + 'static,
    ) -> Result<Send> {
        let progress = Progress::new(progress);
        self.run_while_wanted(async move |inner: Arc<Inner>| {
            inner.save_send(send, file, progress).await
        })
        .await
    }

    pub async fn delete_send(&self, id: Uuid) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| inner.delete_send(id).await)
            .await
    }

    /// Succeeds when there is none.
    pub async fn remove_send_password(&self, id: Uuid) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| inner.remove_send_password(id).await)
            .await
    }
}

/// Encrypts one text of an export.
pub type Encryptor = Box<dyn FnMut(&str) -> String + std::marker::Send>;
/// Decrypts one text. The second text is the item's own wrapped key, when it
/// has one.
pub type Decryptor = Box<dyn FnMut(&str, Option<&str>) -> Option<Secret> + std::marker::Send>;

/// Exports only this account, or an organization's members, can read.
impl Engine {
    /// The closure keeps a copy of the key until it is dropped, even when the
    /// account locks in between.
    pub fn export_encryptor(&self, organization: Option<Uuid>) -> Result<Encryptor> {
        let keys = self.inner.active()?.keys()?;
        let key = keys.owner(organization)?.clone();
        // Encrypting fails only when the key cannot encrypt at all, which
        // must not turn into plain text in the file.
        key.encrypt_text("")?;
        Ok(Box::new(move |text| {
            key.encrypt_text(text)
                .map(|sealed| sealed.to_string())
                .unwrap_or_default()
        }))
    }

    /// Tries the user key, then the keys of the organizations. The closure
    /// keeps copies of them until it is dropped.
    pub fn export_decryptor(&self) -> Result<Decryptor> {
        let (user, organizations) = self.inner.export_keys()?;
        let keys: Vec<_> = std::iter::once(user)
            .chain(organizations.into_values())
            .collect();
        Ok(Box::new(move |text, item_key| {
            let sealed = text.parse().ok()?;
            let wrapped = match item_key {
                Some(wrapped) => Some(wrapped.parse().ok()?),
                None => None,
            };
            keys.iter().find_map(|key| {
                let plain = match &wrapped {
                    Some(wrapped) => key.unwrap_key(wrapped).ok()?.decrypt_text(&sealed),
                    None => key.decrypt_text(&sealed),
                };
                Some(plain.ok()?.as_str().into())
            })
        }))
    }
}

/// Settings and the account.
impl Engine {
    pub fn settings(&self) -> AppSettings {
        lock(&self.inner.state).settings.clone()
    }

    /// Writes the file and announces `Event::Settings`. When `settings.json`
    /// is a link, as home-manager makes it, the change only holds until the
    /// next start and the answer is `Error::Storage`.
    pub fn update_settings(&self, change: impl FnOnce(&mut AppSettings)) -> Result<()> {
        change(&mut lock(&self.inner.state).settings);
        self.inner.emit(Event::Settings);
        self.inner.save_settings()
    }

    /// Whether some account's session token is in a file, because no system
    /// keyring took it.
    pub fn has_no_keyring(&self) -> bool {
        self.inner
            .accounts()
            .iter()
            .any(|account| account.live().file.refresh_token.is_some())
    }

    /// Of the active account.
    pub fn account_settings(&self) -> AccountSettings {
        self.inner
            .active()
            .map(|account| account.live().file.settings.clone())
            .unwrap_or_default()
    }

    /// Of any account, or the defaults when there is no such account.
    pub fn account_settings_of(&self, account: AccountId) -> AccountSettings {
        self.inner
            .account(account)
            .map(|account| account.live().file.settings.clone())
            .unwrap_or_default()
    }

    /// Of the active account. Announces `Event::Settings`.
    pub fn update_account_settings(&self, change: impl FnOnce(&mut AccountSettings)) {
        let Ok(account) = self.inner.active() else {
            return;
        };
        change(&mut account.live().file.settings);
        self.inner.place_pin(&account);
        if let Err(error) = self.inner.save_account(&account) {
            tracing::warn!("{error}");
        }
        self.inner.emit(Event::Settings);
        self.inner.emit(Event::Accounts);
        let inner = self.inner.clone();
        self.inner.handle().spawn(async move {
            inner.settle_system_unlock(&account).await;
            inner.keep_unlocked_key(&account).await;
        });
    }

    pub fn policies(&self) -> PolicyLimits {
        self.inner
            .active()
            .map(|account| account.live().limits.clone())
            .unwrap_or_default()
    }

    /// Five words that identify the account's public key.
    pub fn fingerprint(&self) -> Option<String> {
        let account = self.inner.active().ok()?;
        let public = account.keys().ok()?.private.as_ref()?.public_key();
        fastwarden_crypto::fingerprint(&account.id.to_string(), &public).ok()
    }

    /// The web vault of the active account's server, or of `last_server`.
    pub fn web_vault_url(&self) -> String {
        let server = match self.inner.active() {
            Ok(account) => account.live().file.server.clone(),
            Err(_) => self.settings().last_server,
        };
        Urls::new(&server)
            .map(|urls| urls.web_vault)
            .unwrap_or_default()
    }

    /// Ends every other session, and signs this one in again. When the server
    /// wants a second step for that, the account is signed out and
    /// `Event::SignedOut` says so.
    ///
    /// `rotate` also replaces the user key. It holds the
    /// [`key_recipients`](Self::key_recipients) whose fingerprints the user
    /// confirmed. An error, and no change, when the server names another one.
    pub async fn change_password(
        &self,
        current: Secret,
        new: Secret,
        hint: Option<String>,
        rotate: Option<Vec<KeyRecipient>>,
    ) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| {
            inner.change_password(current, new, hint, rotate).await
        })
        .await
    }

    /// Who would get the new user key.
    pub async fn key_recipients(&self) -> Result<Vec<KeyRecipient>> {
        self.run(async move |inner: Arc<Inner>| {
            let open = inner.active_open()?;
            let found = inner.key_recipients(&open).await?;
            Ok(found.into_iter().map(|(recipient, _)| recipient).collect())
        })
        .await
    }

    /// Ends every session like `change_password`.
    pub async fn change_kdf(&self, password: Secret, kdf: KdfChoice) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| inner.change_kdf(password, kdf).await)
            .await
    }

    pub async fn delete_account(&self, password: Secret) -> Result<()> {
        self.run(async move |inner: Arc<Inner>| inner.delete_account(password).await)
            .await
    }

    /// Small encrypted values the interface keeps with the account, such as
    /// the generator's history. Wiped on sign-out.
    pub fn private_value(&self, name: &str) -> Option<Secret> {
        self.inner.private_value(name)
    }

    /// Does nothing while the account is locked.
    pub fn set_private_value(&self, name: &str, value: Option<Secret>) {
        if let Err(error) = self.inner.set_private_value(name, value) {
            tracing::warn!("{error}");
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdfChoice {
    Pbkdf2 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_mib: u32,
        parallelism: u32,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breaches_are_counted() {
        let answer =
            "0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:12\r\n";
        assert_eq!(
            count_in_range(answer, "00d4f6e8fa6eecad2a3aa415eec418d38ec"),
            12
        );
        assert_eq!(count_in_range(answer, "FFFF"), 0);
    }
}

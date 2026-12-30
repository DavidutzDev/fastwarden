//! Every way to sign in. One attempt is a [`Pending`], which goes forward
//! until the user key is known and the account can be added.

use std::sync::{Arc, atomic::Ordering};

use fastwarden_crypto::{
    EncString, HashPurpose, Kdf, MasterKey, PrivateKey, PublicKey, SharedKeyPurpose, SymmetricKey,
    encode_base64, fingerprint,
};
use fastwarden_model::{Secret, Uuid};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

use crate::{
    http::{DEVICE_TYPE, MAX_ANSWER, Session, body, network, read, refuse_redirect},
    json::{Json, camel},
    keyring::Entry,
    keys::{derive, new_key_pair, open_user_key, read_kdf, write_flat_kdf, write_kdf},
    policy::{password_policy, satisfies},
    state::{Account, Inner, key_material, lock, take_password_unlock},
    store::{AccountFile, VaultFile},
    urls::Urls,
    *,
};

const CALLBACK: &str = "bitwarden";

pub struct Pending {
    round: u64,
    server: Server,
    email: String,
    remember_email: bool,
    session: Arc<Session>,
    /// What proves who is signing in, sent again with each added code.
    grant: Vec<(&'static str, Secret)>,
    master: Option<Master>,
    challenge: Value,
    sso_email_token: Option<Secret>,
    /// `state` and PKCE verifier of the page that is open in the browser.
    browser: Option<(Secret, Secret)>,
    /// Asked for with the second step that is open in the browser.
    remember_device: bool,
    organization: Option<String>,
    request: Option<Request>,
    /// The token answer, once there is one.
    answer: Value,
    /// Known, but the password has to change first.
    user_key: Option<SymmetricKey>,
    weak_password: bool,
}

struct Master {
    key: MasterKey,
    hash: Secret,
    password: Secret,
    kdf: Kdf,
    salt: String,
}

/// A login request other devices are asked to approve.
#[derive(Clone)]
struct Request {
    id: Uuid,
    access_code: Secret,
    private: Arc<PrivateKey>,
}

fn invalid<T>(text: &str) -> Result<T> {
    Err(Error::Invalid(text.into()))
}

/// 256 bits, safe in an address.
fn random_text() -> Secret {
    use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
    BASE64_URL_SAFE_NO_PAD
        .encode(*fastwarden_crypto::random::<32>())
        .into()
}

fn encoded(text: &str) -> String {
    url::form_urlencoded::byte_serialize(text.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

impl Master {
    async fn new(password: Secret, kdf: Kdf, salt: String) -> Result<Self> {
        let key = derive(password.clone(), salt.clone(), kdf).await?;
        let hash = key
            .password_hash(&password, HashPurpose::Server)
            .as_str()
            .into();
        Ok(Self {
            key,
            hash,
            password,
            kdf,
            salt,
        })
    }

    /// The two halves servers take for a new password.
    pub fn data(&self, user_key: &SymmetricKey) -> Result<(Value, Value)> {
        password_data(&self.key, &self.hash, &self.kdf, &self.salt, user_key)
    }
}

pub fn password_data(
    master: &MasterKey,
    hash: &Secret,
    kdf: &Kdf,
    salt: &str,
    user_key: &SymmetricKey,
) -> Result<(Value, Value)> {
    let salt = salt.trim().to_lowercase();
    let authentication = json!({
        "salt": salt, "kdf": write_kdf(kdf), "masterPasswordAuthenticationHash": hash,
    });
    let mut unlock = json!({
        "salt": salt, "kdf": write_kdf(kdf),
        "masterKeyWrappedUserKey": master.wrap_user_key(user_key)?.to_string(),
    });
    if let Some(id) = user_key.id().filter(|_| user_key.is_v2()) {
        unlock["containedKeyId"] = json!(id.to_string());
    }
    Ok((authentication, unlock))
}

impl Inner {
    fn pending(&self, server: Server, email: &str) -> Result<Pending> {
        let urls = Urls::new(&server)?;
        Ok(Pending {
            round: self.login_round.fetch_add(1, Ordering::SeqCst) + 1,
            session: Arc::new(Session::new(self.http.clone(), urls)),
            server,
            email: email.trim().to_lowercase(),
            remember_email: false,
            grant: Vec::new(),
            master: None,
            challenge: Value::Null,
            sso_email_token: None,
            browser: None,
            remember_device: false,
            organization: None,
            request: None,
            answer: Value::Null,
            user_key: None,
            weak_password: false,
        })
    }

    /// Refuses the late answer of a sign-in that was given up.
    fn still(&self, pending: &Pending) -> Result<()> {
        match self.login_round.load(Ordering::SeqCst) == pending.round {
            true => Ok(()),
            false => Err(Error::Cancelled),
        }
    }

    /// Accounts are kept under the id the server gives them. A second server
    /// that uses the id of another one's account must not replace it.
    fn same_server(&self, id: AccountId, server: &Server) -> Result<()> {
        match self.account(id) {
            Ok(known) if !urls::same_server(&known.live().file.server, server) => Err(Error::Invalid(
                "an account from another server address has the same id. Remove it from Fastwarden first."
                    .into(),
            )),
            _ => Ok(()),
        }
    }

    /// The key derivation comes from the server before it proved anything. One
    /// that asks for less than this account had could guess the password from
    /// the hash. Nobody can choose so little any more, so it is no real change.
    fn not_weakened(&self, server: &Server, email: &str, kdf: &Kdf) -> Result<()> {
        let weakened = kdf.is_outdated()
            && self.accounts().iter().any(|account| {
                let live = account.live();
                urls::same_server(&live.file.server, server)
                    && (live.file.login_email == email || live.file.email == email)
                    && read_kdf(&live.file.login_kdf).is_ok_and(|known| known != *kdf)
            });
        match weakened {
            true => Err(Error::Tampered(Tampering::WeakerPassword)),
            false => Ok(()),
        }
    }

    pub async fn prelogin(&self, urls: &Urls, email: &str) -> Result<(Kdf, String)> {
        let ask = async |path: &str| {
            let url = format!("{}/accounts/prelogin{path}", urls.identity);
            let request = self.http.post(url).json(&json!({ "email": email }));
            read(request.send().await.map_err(network)?).await
        };
        let answer = match ask("/password").await {
            // Servers from before the longer name.
            Err(Error::Server {
                status: 404 | 405, ..
            }) => ask("").await?,
            other => other?,
        };
        let kdf = read_kdf(answer.part("kdfSettings").unwrap_or(&answer))?;
        let salt = answer.text("salt").unwrap_or(email).to_owned();
        Ok((kdf, salt))
    }

    // ------------------------------------------------ password and codes

    pub async fn login(self: &Arc<Self>, login: PasswordLogin) -> Result<LoginStep> {
        let mut slot = self.login.lock().await;
        let mut pending = self.pending(login.server, &login.email)?;
        pending.remember_email = login.remember_email;
        let (kdf, salt) = self.prelogin(&pending.session.urls, &pending.email).await?;
        self.not_weakened(&pending.server, &pending.email, &kdf)?;
        let master = Master::new(login.password, kdf, salt).await?;
        pending.grant = password_grant(&pending.email, &master.hash);
        pending.master = Some(master);
        let step = self.attempt(&mut pending, &[]).await;
        self.still(&pending)?;
        *slot = Some(pending);
        step
    }

    /// Goes on with the sign-in that waits for something.
    async fn go_on(
        self: &Arc<Self>,
        work: impl AsyncFnOnce(&Arc<Self>, &mut Pending) -> Result<LoginStep>,
    ) -> Result<LoginStep> {
        let mut slot = self.login.lock().await;
        let pending = slot.as_mut().ok_or(Error::Cancelled)?;
        self.still(pending)?;
        let step = work(self, pending).await;
        self.still(pending)?;
        if matches!(step, Ok(LoginStep::Done(_))) {
            *slot = None;
        }
        step
    }

    pub async fn answer_two_factor(self: &Arc<Self>, answer: TwoFactorAnswer) -> Result<LoginStep> {
        self.go_on(async |inner, pending| {
            let provider = match &answer.method {
                TwoFactorMethod::Authenticator => "0",
                TwoFactorMethod::Email { .. } => "1",
                TwoFactorMethod::Duo {
                    organization: false,
                } => "2",
                TwoFactorMethod::YubiKey => "3",
                TwoFactorMethod::Duo { organization: true } => "6",
                TwoFactorMethod::WebAuthn => "7",
                TwoFactorMethod::RecoveryCode => "8",
            };
            // People copy codes with the spaces that make them readable.
            let code: String = match &answer.method {
                TwoFactorMethod::WebAuthn | TwoFactorMethod::Duo { .. } => {
                    answer.code.expose().to_owned()
                }
                _ => answer.code.chars().filter(|c| !c.is_whitespace()).collect(),
            };
            let extra = [
                ("twoFactorProvider", provider.into()),
                ("twoFactorToken", code.into()),
                (
                    "twoFactorRemember",
                    if answer.remember { "1" } else { "0" }.into(),
                ),
            ];
            inner.attempt(pending, &extra).await
        })
        .await
    }

    pub async fn verify_new_device(self: &Arc<Self>, code: Secret) -> Result<LoginStep> {
        self.go_on(async |inner, pending| {
            let code = Secret::from(code.trim());
            inner.attempt(pending, &[("newDeviceOtp", code)]).await
        })
        .await
    }

    pub async fn send_two_factor_email(&self) -> Result<()> {
        let slot = self.login.lock().await;
        self.mail_code(slot.as_ref().ok_or(Error::Cancelled)?).await
    }

    async fn mail_code(&self, pending: &Pending) -> Result<()> {
        let mut body = json!({ "email": pending.email, "deviceIdentifier": self.device });
        if let Some(master) = &pending.master {
            body["masterPasswordHash"] = json!(master.hash);
        }
        if let Some(request) = &pending.request {
            body["authRequestId"] = json!(request.id);
            body["authRequestAccessCode"] = json!(request.access_code);
        }
        if let Some(token) = &pending.sso_email_token {
            body["ssoEmail2FaSessionToken"] = json!(token);
        }
        self.anonymous(&pending.session, "/two-factor/send-email-login", &body)
            .await?;
        Ok(())
    }

    pub async fn resend_new_device_code(&self) -> Result<()> {
        let slot = self.login.lock().await;
        let pending = slot.as_ref().ok_or(Error::Cancelled)?;
        let master = pending.master.as_ref().ok_or(Error::Cancelled)?;
        let body = json!({ "email": pending.email, "masterPasswordHash": master.hash });
        self.anonymous(&pending.session, "/accounts/resend-new-device-otp", &body)
            .await?;
        Ok(())
    }

    /// A request to the API before there is a token.
    async fn anonymous(&self, session: &Session, path: &str, body: &Value) -> Result<Value> {
        let request = self
            .http
            .post(format!("{}{path}", session.urls.api))
            .json(body);
        read(request.send().await.map_err(network)?).await
    }

    /// Asks for a token, and follows the answer.
    async fn attempt(
        self: &Arc<Self>,
        pending: &mut Pending,
        extra: &[(&'static str, Secret)],
    ) -> Result<LoginStep> {
        let device = self.device.to_string();
        let remembered_name = format!("{} {}", pending.session.urls.identity, pending.email);
        let mut form: Vec<(&str, &str)> = vec![
            ("scope", "api offline_access"),
            ("client_id", "desktop"),
            ("deviceType", DEVICE_TYPE),
            ("deviceIdentifier", &device),
            ("deviceName", "Fastwarden"),
        ];
        form.extend(
            pending
                .grant
                .iter()
                .chain(extra)
                .map(|(name, value)| (*name, value.expose())),
        );
        let remembered = self.remembered_token(&remembered_name).await;
        if let Some(token) = remembered.as_ref().filter(|_| extra.is_empty()) {
            form.push(("twoFactorProvider", "5"));
            form.push(("twoFactorToken", token.expose()));
            form.push(("twoFactorRemember", "0"));
        }
        let response = self
            .http
            .post(format!("{}/connect/token", pending.session.urls.identity))
            .form(&form)
            .send()
            .await
            .map_err(network)?;
        drop(form);
        let status = response.status();
        refuse_redirect(&response)?;
        let bytes = Zeroizing::new(body(response, MAX_ANSWER).await?);
        let answer = serde_json::from_slice(&bytes)
            .map(camel)
            .unwrap_or_default();
        self.still(pending)?;
        if status.is_success() {
            pending.session.accept(&answer).await?;
            if let Some(token) = answer.text("twoFactorToken") {
                self.remember_token(remembered_name, token.into()).await?;
            }
            pending.answer = answer;
            return self.follow(pending).await;
        }
        let challenge = answer
            .part("twoFactorProviders2")
            .filter(|list| list.as_object().is_some_and(|list| !list.is_empty()));
        if let Some(challenge) = challenge {
            if remembered.is_some() {
                // It ran out, or two-step login was set up again.
                self.forget_token(&remembered_name).await?;
            }
            pending.challenge = challenge.clone();
            pending.sso_email_token = answer.text("ssoEmail2faSessionToken").map(Secret::from);
            // A second challenge means the code was wrong.
            if !extra.is_empty() {
                return Err(http::refusal(status, &answer));
            }
            let methods = methods(challenge);
            // It comes first when there is nothing else, and the step says
            // that a code was sent. Servers leave the sending to clients
            // since 2025.5. Another method may still work without the mail.
            if matches!(methods[0], TwoFactorMethod::Email { .. })
                && let Err(error) = self.mail_code(pending).await
            {
                tracing::warn!("the sign-in code could not be sent: {error}");
            }
            return Ok(LoginStep::TwoFactor(TwoFactorChallenge { methods }));
        }
        let error = http::refusal(status, &answer);
        let new_device = answer.get("deviceVerified").is_some()
            || matches!(&error, Error::Server { message, .. }
                if message.to_lowercase().contains("new device verification required"));
        if new_device && !extra.iter().any(|(name, _)| *name == "newDeviceOtp") {
            return Ok(LoginStep::NewDevice);
        }
        Err(error)
    }

    // -------------------------------------------- from token to user key

    /// There is a token. Finds a way to the user key.
    async fn follow(self: &Arc<Self>, pending: &mut Pending) -> Result<LoginStep> {
        let answer = pending.answer.clone();
        let none = Value::Null;
        let options = answer.part("userDecryptionOptions").unwrap_or(&none);
        let unlock = options.part("masterPasswordUnlock");
        let wrapped = unlock
            .and_then(|unlock| {
                unlock
                    .text("masterKeyWrappedUserKey")
                    .or_else(|| unlock.text("masterKeyEncryptedUserKey"))
            })
            .or_else(|| answer.text("key"));

        if let Some(request) = pending.request.clone() {
            return self.follow_request(pending, &request).await;
        }
        if let (Some(master), Some(wrapped)) = (&pending.master, wrapped) {
            let key = open_user_key(&master.key, wrapped)?;
            let policy = answer.part("masterPasswordPolicy");
            pending.weak_password = policy
                .filter(|policy| policy.flag("enforceOnLogin") == Some(true))
                .and_then(password_policy)
                .is_some_and(|policy| !satisfies(&master.password, &pending.email, &policy));
            return self.found(pending, key).await;
        }
        let trusted = options.part("trustedDeviceOption");
        if let Some(trusted) = trusted
            && let Some(key) = self.trusted_device_key(pending, trusted).await
        {
            return self.found(pending, key).await;
        }
        let connector = options
            .part("keyConnectorOption")
            .and_then(|option| option.text("keyConnectorUrl"))
            .or_else(|| answer.text("keyConnectorUrl"));
        if let Some(url) = connector {
            return match wrapped {
                Some(wrapped) => {
                    let master = self.key_from_connector(pending, url).await?;
                    let key = open_user_key(&master, wrapped)?;
                    self.found(pending, key).await
                }
                None => Ok(LoginStep::ConfirmKeyConnector {
                    url: url.to_owned(),
                }),
            };
        }
        let has_password = options
            .flag("hasMasterPassword")
            .unwrap_or(wrapped.is_some());
        let has_keys = has_keys(&answer);
        if let Some(trusted) = trusted {
            if leaves_trusted_devices(&answer) {
                // A new key here would make the vault unreadable for good.
                return invalid(
                    "Your organization no longer uses trusted devices, and this device was never trusted. Sign in on a trusted device to set a master password, or ask an administrator.",
                );
            }
            if !has_keys && !has_password {
                return self.first_trusted_login(pending).await;
            }
            return Ok(LoginStep::Decryption(DecryptionOptions {
                another_device: trusted.flag("hasLoginApprovingDevice").unwrap_or(false),
                admin_approval: trusted.flag("hasAdminApproval").unwrap_or(false),
                master_password: has_password,
                new_user: false,
            }));
        }
        if has_password {
            return Ok(LoginStep::Decryption(DecryptionOptions {
                master_password: true,
                ..Default::default()
            }));
        }
        if has_keys {
            // The account has a vault. A first password would come with a new
            // key, which cannot open it.
            return invalid("the server offers no way to decrypt this account");
        }
        self.ask_for_password(pending).await
    }

    /// The user key is known. Is there still a reason to stop?
    async fn found(
        self: &Arc<Self>,
        pending: &mut Pending,
        key: SymmetricKey,
    ) -> Result<LoginStep> {
        pending.user_key = Some(key);
        if leaves_trusted_devices(&pending.answer) {
            return self.ask_for_password(pending).await;
        }
        let policy = || {
            pending
                .answer
                .part("masterPasswordPolicy")
                .and_then(password_policy)
        };
        if pending.answer.flag("forcePasswordReset") == Some(true) {
            return Ok(LoginStep::ChangePassword {
                reason: PasswordChangeReason::AdminReset,
                policy: policy(),
            });
        }
        if pending.weak_password {
            return Ok(LoginStep::ChangePassword {
                reason: PasswordChangeReason::WeakerThanPolicy,
                policy: policy(),
            });
        }
        self.finish(pending).await
    }

    /// Fetches the vault and adds the account.
    async fn finish(self: &Arc<Self>, pending: &mut Pending) -> Result<LoginStep> {
        let key = pending.user_key.clone().ok_or(Error::Cancelled)?;
        let session = pending.session.clone();
        let revision = session
            .get("/accounts/revision-date")
            .await?
            .as_i64()
            .unwrap_or(0);
        let sync = session.vault().await?;
        let profile = sync.part("profile");
        let id = profile
            .and_then(|profile| profile.id("id"))
            .ok_or_else(|| Error::Invalid("the server sent no profile".into()))?;
        self.still(pending)?;

        self.same_server(id, &pending.server)?;
        let known = self.account(id).ok();
        let old = known.as_ref().map(|known| known.live().file.clone());
        // Keys that the new account does not know about.
        let stale: Vec<Entry> = old
            .iter()
            .flat_map(|old| {
                [
                    old.system_unlock.then_some(Entry::SystemUnlock),
                    old.stays_unlocked.then_some(Entry::StaysUnlocked),
                ]
            })
            .flatten()
            .collect();
        let mut file = AccountFile {
            id,
            email: pending.email.clone(),
            server: pending.server.clone(),
            settings: old
                .as_ref()
                .map(|old| old.settings.clone())
                .unwrap_or_default(),
            keys: key_material(&pending.answer),
            login_email: pending.email.clone(),
            login_kdf: match (&pending.master, &old) {
                (Some(master), _) => write_kdf(&master.kdf),
                (None, Some(old)) => old.login_kdf.clone(),
                (None, None) => Value::Null,
            },
            security_version: old.as_ref().map_or(0, |old| old.security_version),
            ..Default::default()
        };
        // Signed in a second time without signing out: what the user key
        // protects stays, when it is still the same key.
        if let Some(old) = old.filter(|old| !old.signed_out) {
            let opens = |text: &String| {
                text.parse()
                    .is_ok_and(|sealed: EncString| key.decrypt_text(&sealed).is_ok())
            };
            if old.pin.as_ref().is_some_and(opens) {
                file.pin = old.pin;
                file.pin_envelope = old.pin_envelope;
            }
            file.private = old
                .private
                .into_iter()
                .filter(|(_, value)| opens(value))
                .collect();
        }
        let options = pending.answer.part("userDecryptionOptions");
        if let Some(unlock) = options.and_then(|options| options.part("masterPasswordUnlock")) {
            take_password_unlock(&mut file, unlock);
        } else if let Some(master) = &pending.master {
            file.kdf = write_kdf(&master.kdf);
            file.salt = Some(master.salt.clone());
            file.user_key = Some(master.key.wrap_user_key(&key)?.to_string());
        } else if options.and_then(|options| options.flag("hasMasterPassword")) == Some(true)
            && pending.answer.part("kdf").is_some()
        {
            // Signed in through another device, but the password exists.
            read_kdf(&pending.answer)?;
            let mut kdf = json!({});
            for (long, short) in [
                ("kdf", "kdfType"),
                ("kdfIterations", "iterations"),
                ("kdfMemory", "memory"),
                ("kdfParallelism", "parallelism"),
            ] {
                kdf[short] = pending.answer[long].clone();
            }
            file.kdf = kdf;
            file.user_key = pending.answer.text("key").map(str::to_owned);
        }

        let account = Arc::new(Account::new(file, VaultFile::default()));
        self.connect(&account, Some(session.clone()))?;
        self.install(&account, key, pending.master.is_some())?;
        self.apply_sync(&account, sync, revision).await?;
        if let Some(refresh) = session.refresh_token().await {
            self.store_refresh_token(&account, refresh).await;
        }
        self.still(pending)?;
        if let Some(known) = known {
            let mut known = known.live();
            known.gone = true;
            known.keys = None;
            known.decoded = None;
            if let Some(listener) = known.listener.take() {
                listener.abort();
            }
        }
        {
            let mut state = lock(&self.state);
            if !state.index.accounts.contains(&id) {
                state.index.accounts.push(id);
            }
            state.index.active = Some(id);
            state.accounts.insert(id, account.clone());
            state.settings.last_server = pending.server.clone();
            if pending.master.is_some() {
                state.settings.remembered_email =
                    pending.remember_email.then(|| pending.email.clone());
            }
        }
        self.save_index()?;
        if let Err(error) = self.save_settings() {
            tracing::info!("{error}");
        }
        *lock(&self.touched) = (std::time::Instant::now(), std::time::SystemTime::now());
        self.emit(Event::Settings);
        self.emit(Event::Accounts);
        self.emit(Event::Vault(id));
        self.listen(&account);
        let inner = self.clone();
        self.handle().spawn(async move {
            {
                let _system = account.system.lock().await;
                // Not when it was turned on again in the meantime.
                let on = account.live().file.system_unlock;
                for entry in stale {
                    if !(on && matches!(entry, Entry::SystemUnlock))
                        && let Err(error) = inner.keyring.delete(id, entry).await
                    {
                        tracing::warn!("{error}");
                    }
                }
            }
            inner.keep_unlocked_key(&account).await;
        });
        Ok(LoginStep::Done(id))
    }

    // ------------------------------------------------- two-step tokens

    /// Without an answer from the keyring, the second step is asked for.
    async fn remembered_token(&self, name: &str) -> Option<Secret> {
        let entry = lock(&self.state).index.remembered.get(name).cloned()?;
        if entry.is_some() {
            return entry;
        }
        match self.keyring.get(owner(name), Entry::TwoFactor).await {
            Ok(bytes) => Some(std::str::from_utf8(&bytes?).ok()?.into()),
            Err(error) => {
                tracing::warn!("{error}");
                None
            }
        }
    }

    async fn remember_token(&self, name: String, token: Secret) -> Result<()> {
        let kept = self
            .keyring
            .set(owner(&name), Entry::TwoFactor, token.as_bytes())
            .await;
        if let Err(error) = &kept {
            tracing::info!("{error}, so the token goes to a file only this user can read");
        }
        lock(&self.state)
            .index
            .remembered
            .insert(name, kept.is_err().then_some(token));
        self.save_index()
    }

    async fn forget_token(&self, name: &str) -> Result<()> {
        let entry = lock(&self.state).index.remembered.remove(name);
        self.save_index()?;
        if let Some(None) = entry
            && let Err(error) = self.keyring.delete(owner(name), Entry::TwoFactor).await
        {
            tracing::warn!("{error}");
        }
        Ok(())
    }

    // ---------------------------------------------------- set a password

    /// Asks for a first master password.
    async fn ask_for_password(&self, pending: &mut Pending) -> Result<LoginStep> {
        let organization = pending.organization.clone().unwrap_or_default();
        let policy = async {
            let status = pending
                .session
                .get(&format!(
                    "/organizations/{}/auto-enroll-status",
                    encoded(&organization)
                ))
                .await
                .ok()?;
            let path = format!(
                "/organizations/{}/policies/master-password",
                status.id("id")?
            );
            let answer = pending.session.get(&path).await.ok()?;
            if answer.flag("enabled") == Some(false) {
                return None;
            }
            password_policy(answer.part("data").unwrap_or(&answer))
        };
        // Without the policy the server still refuses what is too weak.
        let policy = policy.await;
        Ok(LoginStep::SetPassword {
            organization,
            policy,
        })
    }

    pub async fn set_password(
        self: &Arc<Self>,
        password: Secret,
        hint: Option<String>,
    ) -> Result<LoginStep> {
        self.go_on(async |inner, pending| {
            if pending.answer.is_null() {
                return Err(Error::Cancelled);
            }
            let master = Master::new(password, Kdf::default(), pending.email.clone()).await?;
            let offboarding = leaves_trusted_devices(&pending.answer);
            if let (true, Some(key)) = (offboarding, &pending.user_key) {
                let (authentication, unlock) = master.data(key)?;
                let body = json!({
                    "authenticationData": authentication, "unlockData": unlock,
                    "masterPasswordHint": hint,
                });
                pending
                    .session
                    .put("/accounts/update-tde-offboarding-password", &body)
                    .await?;
            } else {
                if has_keys(&pending.answer) {
                    return invalid("this account has keys already");
                }
                let key = SymmetricKey::generate();
                let private = new_key_pair().await?;
                let wrapped_private = private.wrap_with(&key)?.to_string();
                let mut body = json!({
                    "masterPasswordHash": master.hash,
                    "masterPasswordHint": hint,
                    "key": master.key.wrap_user_key(&key)?.to_string(),
                    "orgIdentifier": pending.organization,
                    "keys": {
                        "publicKey": private.public_key().to_base64()?,
                        "encryptedPrivateKey": wrapped_private,
                    },
                });
                write_flat_kdf(&master.kdf, &mut body);
                pending
                    .session
                    .post("/accounts/set-password", &body)
                    .await?;
                pending.answer["privateKey"] = json!(wrapped_private);
                pending.user_key = Some(key);
                inner.enroll(pending).await;
            }
            pending.master = Some(master);
            pending.answer["userDecryptionOptions"] = Value::Null;
            inner.finish(pending).await
        })
        .await
    }

    pub async fn replace_password(
        self: &Arc<Self>,
        current: Secret,
        new: Secret,
        hint: Option<String>,
    ) -> Result<LoginStep> {
        self.go_on(async |inner, pending| {
            let key = pending.user_key.clone().ok_or(Error::Cancelled)?;
            let old = match &pending.master {
                Some(old) if old.password != current => return Err(Error::WrongPassword),
                Some(old) => (old.kdf, old.salt.clone(), Some(old.hash.clone())),
                None => (Kdf::default(), pending.email.clone(), None),
            };
            let master = Master::new(new, old.0, old.1).await?;
            let forced = pending.answer.flag("forcePasswordReset") == Some(true);
            match (forced, old.2) {
                (false, Some(old)) => {
                    send_new_password(
                        &pending.session,
                        "/accounts/password",
                        Some(&old),
                        &master,
                        &key,
                        hint,
                    )
                    .await?;
                }
                _ => {
                    send_new_password(
                        &pending.session,
                        "/accounts/update-temp-password",
                        None,
                        &master,
                        &key,
                        hint,
                    )
                    .await?;
                }
            }
            // The old tokens died with the old password.
            pending.grant = password_grant(&pending.email, &master.hash);
            pending.master = Some(master);
            pending.request = None;
            pending.user_key = None;
            inner.attempt(pending, &[]).await
        })
        .await
    }

    // -------------------------------------------------- trusted devices

    async fn trusted_device_key(&self, pending: &Pending, option: &Value) -> Option<SymmetricKey> {
        let user = token_user(&pending.answer)?;
        self.same_server(user, &pending.server).ok()?;
        let device_key = self.keyring.get(user, Entry::DeviceKey).await.ok()??;
        let open = || -> Result<SymmetricKey> {
            let device_key = SymmetricKey::from_bytes(&device_key)?;
            let missing = || Error::NotFound;
            let private: EncString = option
                .text("encryptedPrivateKey")
                .ok_or_else(missing)?
                .parse()?;
            let shared = option.text("encryptedUserKey").ok_or_else(missing)?;
            let private = PrivateKey::unwrap_with(&device_key, &private)?;
            Ok(private.open(shared, SharedKeyPurpose::TrustedDevice)?)
        };
        match open() {
            Ok(key) => Some(key),
            Err(error) => {
                // The trust was withdrawn. A key that opens nothing is no use.
                tracing::info!("this device is no longer trusted: {error}");
                let _ = self.keyring.delete(user, Entry::DeviceKey).await;
                if option.text("encryptedUserKey").is_none() {
                    let _ = pending
                        .session
                        .post("/devices/lost-trust", &json!({}))
                        .await;
                }
                None
            }
        }
    }

    /// Lets this device open the account alone from now on. The key goes to
    /// the system keyring. Without one the device stays untrusted, because a
    /// key in a plain file would undo the encryption of the vault.
    async fn trust_device(&self, pending: &Pending) -> Result<()> {
        let user = token_user(&pending.answer).ok_or(Error::NotFound)?;
        self.same_server(user, &pending.server)?;
        let user_key = pending.user_key.as_ref().ok_or(Error::Locked)?;
        let device_key = SymmetricKey::generate();
        let private = new_key_pair().await?;
        let public = private.public_key();
        let body = json!({
            "encryptedUserKey": public.share(user_key, SharedKeyPurpose::TrustedDevice)?,
            "encryptedPublicKey": user_key.encrypt(&public.encode()?)?.to_string(),
            "encryptedPrivateKey": private.wrap_with(&device_key)?.to_string(),
        });
        self.keyring
            .set(user, Entry::DeviceKey, &device_key.encode())
            .await?;
        let path = format!("/devices/{}/keys", self.device);
        let result = pending.session.put(&path, &body).await;
        if result.is_err() {
            let _ = self.keyring.delete(user, Entry::DeviceKey).await;
        }
        result.map(|_| ())
    }

    async fn try_to_trust(&self, pending: &Pending) {
        if let Err(error) = self.trust_device(pending).await {
            tracing::warn!("this device could not be trusted: {error}");
        }
    }

    /// The account was just made by the organization and has no keys.
    async fn first_trusted_login(self: &Arc<Self>, pending: &mut Pending) -> Result<LoginStep> {
        let key = SymmetricKey::generate();
        let private = new_key_pair().await?;
        let wrapped = private.wrap_with(&key)?.to_string();
        let body = json!({
            "publicKey": private.public_key().to_base64()?, "encryptedPrivateKey": wrapped,
        });
        pending.session.post("/accounts/keys", &body).await?;
        pending.answer["privateKey"] = json!(wrapped);
        pending.user_key = Some(key);
        self.enroll(pending).await;
        self.try_to_trust(pending).await;
        self.finish(pending).await
    }

    /// Gives the organization's admins the way back in that they ask for.
    async fn enroll(&self, pending: &Pending) {
        let result = async {
            let (Some(identifier), Some(key)) = (&pending.organization, &pending.user_key) else {
                return Ok(());
            };
            let session = &pending.session;
            let path = format!("/organizations/{}/auto-enroll-status", encoded(identifier));
            let status = session.get(&path).await?;
            let (Some(id), Some(true)) = (status.id("id"), status.flag("resetPasswordEnabled"))
            else {
                return Ok(());
            };
            let user = token_user(&pending.answer).ok_or(Error::NotFound)?;
            let answer = session
                .get(&format!("/organizations/{id}/public-key"))
                .await?;
            let public = PublicKey::from_base64(answer.text("publicKey").ok_or(Error::NotFound)?)?;
            let body = json!({
                "resetPasswordKey": public.share(key, SharedKeyPurpose::AccountRecovery)?,
            });
            let path = format!("/organizations/{id}/users/{user}/reset-password-enrollment");
            session.put(&path, &body).await?;
            Ok::<_, Error>(())
        };
        if let Err(error) = result.await {
            tracing::warn!("the enrollment in account recovery: {error}");
        }
    }

    pub async fn decrypt_with_password(
        self: &Arc<Self>,
        password: Secret,
        trust: bool,
    ) -> Result<LoginStep> {
        self.go_on(async |inner, pending| {
            if pending.answer.is_null() {
                return Err(Error::Cancelled);
            }
            let mut file = AccountFile::default();
            if let Some(unlock) = pending
                .answer
                .part("userDecryptionOptions")
                .and_then(|options| options.part("masterPasswordUnlock"))
            {
                take_password_unlock(&mut file, unlock);
            } else {
                file.user_key = pending.answer.text("key").map(str::to_owned);
                file.kdf = pending.answer.clone();
            }
            let wrapped = file
                .user_key
                .ok_or_else(|| Error::Invalid("this account has no master password".into()))?;
            let kdf = read_kdf(&file.kdf)?;
            let salt = file.salt.unwrap_or_else(|| pending.email.clone());
            let master = Master::new(password, kdf, salt).await?;
            let key = open_user_key(&master.key, &wrapped)?;
            pending.master = Some(master);
            pending.user_key = Some(key.clone());
            if trust {
                inner.try_to_trust(pending).await;
            }
            inner.found(pending, key).await
        })
        .await
    }

    // --------------------------------------- approval by another device

    pub async fn login_with_device(
        self: &Arc<Self>,
        server: Server,
        email: String,
    ) -> Result<DeviceLogin> {
        let mut slot = self.login.lock().await;
        let mut pending = self.pending(server, &email)?;
        let login = self.ask_devices(&mut pending, false).await?;
        self.still(&pending)?;
        self.wait_for_approval(&pending, false);
        *slot = Some(pending);
        Ok(login)
    }

    pub async fn request_decryption(self: &Arc<Self>, admin: bool) -> Result<DeviceLogin> {
        let mut slot = self.login.lock().await;
        let pending = slot.as_mut().ok_or(Error::Cancelled)?;
        self.still(pending)?;
        if pending.answer.is_null() {
            return Err(Error::Cancelled);
        }
        // A new round, so that an earlier request is no longer waited for.
        pending.round = self.login_round.fetch_add(1, Ordering::SeqCst) + 1;
        let login = self.ask_devices(pending, admin).await?;
        self.wait_for_approval(pending, true);
        Ok(login)
    }

    async fn ask_devices(&self, pending: &mut Pending, admin: bool) -> Result<DeviceLogin> {
        let signed_in = !pending.answer.is_null();
        let private = new_key_pair().await?;
        let public = private.public_key();
        let access_code = random_text();
        let body = json!({
            "email": pending.email,
            "deviceIdentifier": self.device,
            "publicKey": public.to_base64()?,
            "accessCode": access_code,
            "type": if admin { 2 } else if signed_in { 1 } else { 0 },
        });
        let answer = match admin {
            true => {
                pending
                    .session
                    .post("/auth-requests/admin-request", &body)
                    .await?
            }
            false => {
                self.anonymous(&pending.session, "/auth-requests", &body)
                    .await?
            }
        };
        let id = answer
            .id("id")
            .ok_or_else(|| Error::Invalid("the server did not take the request".into()))?;
        pending.request = Some(Request {
            id,
            access_code,
            private: Arc::new(private),
        });
        Ok(DeviceLogin {
            fingerprint: fingerprint(&pending.email, &public)?,
            admin,
        })
    }

    /// Asks the server every few seconds. The result comes as an event.
    fn wait_for_approval(self: &Arc<Self>, pending: &Pending, signed_in: bool) {
        let Some(request) = pending.request.clone() else {
            return;
        };
        let (round, session) = (pending.round, pending.session.clone());
        let weak = Arc::downgrade(self);
        self.handle().spawn(async move {
            let url = format!("{}/auth-requests/{}/response", session.urls.api, request.id);
            let mut failures = 0;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                let Some(inner) = weak.upgrade() else { return };
                if inner.login_round.load(Ordering::SeqCst) != round {
                    return;
                }
                let ask = inner
                    .http
                    .get(&url)
                    .query(&[("code", request.access_code.expose())]);
                let answer = match ask.send().await.map_err(network) {
                    Ok(response) => read(response).await,
                    Err(error) => Err(error),
                };
                let result = match answer {
                    Ok(answer) if answer.flag("requestApproved") == Some(true) => {
                        let key = answer.text("key").map(str::to_owned);
                        inner.approved(key, signed_in).await
                    }
                    Ok(answer) if answer.part("responseDate").is_some() => {
                        invalid("The other device refused the request.")
                    }
                    Ok(_) => {
                        failures = 0;
                        continue;
                    }
                    // A lost connection may come back.
                    Err(Error::Network(_)) if failures < 20 => {
                        failures += 1;
                        continue;
                    }
                    Err(error) => Err(error),
                };
                if !matches!(result, Err(Error::Cancelled)) {
                    inner.emit(Event::LoginStep(Box::new(result)));
                }
                return;
            }
        });
    }

    async fn approved(self: &Arc<Self>, key: Option<String>, signed_in: bool) -> Result<LoginStep> {
        self.go_on(async |inner, pending| {
            let request = pending.request.clone().ok_or(Error::Cancelled)?;
            let Some(key) = key else {
                return invalid("The other device approved without sending the key.");
            };
            pending.challenge = json!({ "approvedKey": key });
            if signed_in {
                return inner.follow_request(pending, &request).await;
            }
            pending.grant = vec![
                ("grant_type", "password".into()),
                ("username", pending.email.as_str().into()),
                ("password", request.access_code.clone()),
                ("authRequest", request.id.to_string().into()),
            ];
            pending.user_key = Some(request.private.open(&key, SharedKeyPurpose::AuthRequest)?);
            inner.attempt(pending, &[]).await
        })
        .await
    }

    /// Another device sent the user key.
    async fn follow_request(
        self: &Arc<Self>,
        pending: &mut Pending,
        request: &Request,
    ) -> Result<LoginStep> {
        let key = match (&pending.user_key, pending.challenge.text("approvedKey")) {
            (Some(key), _) => key.clone(),
            (None, Some(shared)) => request
                .private
                .open(shared, SharedKeyPurpose::AuthRequest)?,
            (None, None) => return Err(Error::Cancelled),
        };
        pending.user_key = Some(key.clone());
        let trusted = pending
            .answer
            .part("userDecryptionOptions")
            .is_some_and(|options| options.part("trustedDeviceOption").is_some());
        if trusted {
            self.try_to_trust(pending).await;
        }
        self.found(pending, key).await
    }

    // --------------------------------------------------- in the browser

    pub async fn sso_url(
        &self,
        server: Server,
        email: String,
        organization: String,
    ) -> Result<String> {
        let mut slot = self.login.lock().await;
        let mut pending = self.pending(server, &email)?;
        let organization = organization.trim().to_owned();
        let urls = &pending.session.urls;
        // Says now, and not in the browser, that the identifier is unknown.
        let check = self
            .http
            .get(format!("{}/sso/prevalidate", urls.identity))
            .query(&[("domainHint", &organization)]);
        read(check.send().await.map_err(network)?).await?;
        self.still(&pending)?;
        let (state, verifier) = (random_text(), random_text());
        let challenge = {
            use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
            BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
        };
        let url = format!(
            "{}/#/sso?clientId=desktop&redirectUri={}&state={}&codeChallenge={challenge}&email={}&identifier={}",
            urls.web_vault,
            encoded(&format!("{CALLBACK}://sso-callback")),
            state.expose(),
            encoded(&pending.email),
            encoded(&organization),
        );
        pending.organization = Some(organization);
        pending.browser = Some((state, verifier));
        *slot = Some(pending);
        Ok(url)
    }

    pub async fn two_factor_browser_url(
        &self,
        method: TwoFactorMethod,
        remember: bool,
    ) -> Result<String> {
        let mut slot = self.login.lock().await;
        let pending = slot.as_mut().ok_or(Error::Cancelled)?;
        pending.remember_device = remember;
        let web_vault = &pending.session.urls.web_vault;
        match method {
            TwoFactorMethod::Duo { organization } => {
                let page = pending
                    .challenge
                    .part(if organization { "6" } else { "2" })
                    .and_then(|duo| duo.text("authUrl"))
                    .ok_or_else(|| Error::Invalid("the server sent no Duo page".into()))?;
                // The page redirects there, so it has to be a real web page.
                if !page.starts_with("https://") {
                    return invalid("the server sent an unusable Duo page");
                }
                let message = json!({
                    "title": "Fastwarden",
                    "message": "You can close this tab and go back to Fastwarden.",
                    "isCountdown": false,
                });
                Ok(format!(
                    "{web_vault}/duo-redirect-connector.html?duoFramelessUrl={}&handOffMessage={}",
                    encoded(page),
                    encoded(&message.to_string()),
                ))
            }
            TwoFactorMethod::WebAuthn => {
                let challenge = pending
                    .challenge
                    .part("7")
                    .ok_or_else(|| Error::Invalid("the server sent no challenge".into()))?;
                let callback = format!("{CALLBACK}://webauthn-callback");
                let data = json!({
                    "callbackUri": callback,
                    "data": challenge.to_string(),
                    "headerText": "Fastwarden",
                    "btnText": "Use the security key",
                    "btnReturnText": "Back to Fastwarden",
                });
                Ok(format!(
                    "{web_vault}/webauthn-mobile-connector.html?data={}&parent={}&v=2",
                    encoded(&fastwarden_crypto::encode_base64(data.to_string())),
                    encoded(&callback),
                ))
            }
            _ => invalid("this method does not use the browser"),
        }
    }

    pub async fn webauthn_challenge(&self) -> Option<String> {
        let slot = self.login.lock().await;
        Some(slot.as_ref()?.challenge.part("7")?.to_string())
    }

    pub async fn handle_callback_url(self: &Arc<Self>, address: String) -> Result<()> {
        // Never in an error text: it holds a code.
        let address = Zeroizing::new(address);
        let url = Url::parse(&address)
            .ok()
            .filter(|url| url.scheme() == CALLBACK)
            .ok_or_else(|| Error::Invalid("this is not a sign-in link".into()))?;
        let get = |name: &str| {
            url.query_pairs()
                .find(|(key, _)| key == name)
                .map(|(_, value)| Secret::new(value))
        };
        // Whoever made the link wrote its text, so nobody gets to read it.
        if get("error").is_some() {
            return invalid("the browser reported a failure");
        }
        let missing = || Error::Invalid("the link from the browser is incomplete".into());
        let result = match url.host_str() {
            Some("sso-callback") => {
                let (code, state) = (
                    get("code").ok_or_else(missing)?,
                    get("state").ok_or_else(missing)?,
                );
                self.go_on(async |inner, pending| {
                    // Any page can open such a link. Only the one that was
                    // asked for knows the state. The server may add to it.
                    let known = pending.browser.as_ref().is_some_and(|(own, _)| {
                        state.expose() == own.expose()
                            || state.starts_with(&format!("{}_", own.expose()))
                    });
                    if !known {
                        return invalid("the link belongs to another sign-in");
                    }
                    let (_, verifier) = pending.browser.take().ok_or(Error::Cancelled)?;
                    pending.grant = vec![
                        ("grant_type", "authorization_code".into()),
                        ("code", code),
                        ("code_verifier", verifier),
                        ("redirect_uri", format!("{CALLBACK}://sso-callback").into()),
                    ];
                    inner.attempt(pending, &[]).await
                })
                .await
            }
            Some("duo-callback") => {
                let (code, state) = (
                    get("code").ok_or_else(missing)?,
                    get("state").ok_or_else(missing)?,
                );
                let (organization, remember) = {
                    let slot = self.login.lock().await;
                    let asked = |provider| {
                        slot.as_ref()
                            .is_some_and(|pending| pending.challenge.part(provider).is_some())
                    };
                    let organization = match (asked("2"), asked("6")) {
                        (true, _) => false,
                        (false, true) => true,
                        (false, false) => return invalid("no sign-in waits for Duo"),
                    };
                    let remember = slot.as_ref().is_some_and(|open| open.remember_device);
                    (organization, remember)
                };
                let token = Secret::new(format!("{}|{}", code.expose(), state.expose()));
                self.answer_two_factor(TwoFactorAnswer {
                    method: TwoFactorMethod::Duo { organization },
                    code: token,
                    remember,
                })
                .await
            }
            Some("webauthn-callback") => {
                let data = get("data").ok_or_else(missing)?;
                let remember = {
                    let slot = self.login.lock().await;
                    slot.as_ref()
                        .filter(|pending| pending.challenge.part("7").is_some())
                        .map(|pending| pending.remember_device)
                };
                let Some(remember) = remember else {
                    return invalid("no sign-in waits for a security key");
                };
                self.answer_two_factor(TwoFactorAnswer {
                    method: TwoFactorMethod::WebAuthn,
                    code: data,
                    remember,
                })
                .await
            }
            _ => return invalid("this is not a sign-in link"),
        };
        if !matches!(result, Err(Error::Cancelled)) {
            self.emit(Event::LoginStep(Box::new(result)));
        }
        Ok(())
    }

    // --------------------------------------------------- Key Connector

    async fn connector(&self, pending: &Pending, url: &str, body: Option<Value>) -> Result<Value> {
        // It gets the access token and the key, so nobody may listen.
        let local = Url::parse(url).ok().is_some_and(|url| {
            url.scheme() == "https" || matches!(url.host_str(), Some("localhost" | "127.0.0.1"))
        });
        if !local {
            return invalid("the Key Connector's address does not start with https");
        }
        let url = format!("{}/user-keys", url.trim_end_matches('/'));
        let response = pending
            .session
            .send(|| match &body {
                Some(body) => self.http.post(&url).json(body),
                None => self.http.get(&url),
            })
            .await?;
        read(response).await
    }

    async fn key_from_connector(&self, pending: &Pending, url: &str) -> Result<MasterKey> {
        let answer = self.connector(pending, url, None).await?;
        let key = answer.text("key").ok_or_else(|| {
            Error::Invalid("the Key Connector has no key for this account".into())
        })?;
        Ok(MasterKey::from_bytes(&Zeroizing::new(
            fastwarden_crypto::decode_base64(key)?,
        ))?)
    }

    pub async fn confirm_key_connector(self: &Arc<Self>, accept: bool) -> Result<LoginStep> {
        if !accept {
            self.cancel_login();
            return Err(Error::Cancelled);
        }
        self.go_on(async |inner, pending| {
            let url = {
                let options = pending.answer.part("userDecryptionOptions");
                options
                    .and_then(|options| options.part("keyConnectorOption"))
                    .and_then(|option| option.text("keyConnectorUrl"))
                    .or_else(|| pending.answer.text("keyConnectorUrl"))
                    .ok_or(Error::Cancelled)?
                    .to_owned()
            };
            if has_keys(&pending.answer) {
                return invalid("this account has keys already");
            }
            let master = MasterKey::random();
            let key = SymmetricKey::generate();
            let private = new_key_pair().await?;
            let wrapped = private.wrap_with(&key)?.to_string();
            let body = json!({ "key": master.to_base64().as_str() });
            inner.connector(pending, &url, Some(body)).await?;
            let mut body = json!({
                "key": master.wrap_user_key(&key)?.to_string(),
                "keys": {
                    "publicKey": private.public_key().to_base64()?,
                    "encryptedPrivateKey": wrapped,
                },
                "orgIdentifier": pending.organization,
            });
            // Not used, but the server wants some.
            write_flat_kdf(&Kdf::default(), &mut body);
            pending
                .session
                .post("/accounts/set-key-connector-key", &body)
                .await?;
            pending.answer["privateKey"] = json!(wrapped);
            pending.user_key = Some(key);
            inner.finish(pending).await
        })
        .await
    }

    pub fn cancel_login(self: &Arc<Self>) {
        self.login_round.fetch_add(1, Ordering::SeqCst);
        let inner = self.clone();
        // A request on its way may still hold the slot.
        self.handle().spawn(async move {
            let mut slot = inner.login.lock().await;
            if slot
                .as_ref()
                .is_some_and(|pending| inner.still(pending).is_err())
            {
                *slot = None;
            }
        });
    }

    // ----------------------------------------------------- registration

    pub async fn start_registration(
        &self,
        server: Server,
        email: String,
        name: String,
        marketing: bool,
    ) -> Result<Option<Secret>> {
        let urls = Urls::new(&server)?;
        let body = json!({
            "email": email.trim().to_lowercase(),
            "name": Some(name.trim()).filter(|name| !name.is_empty()),
            "receiveMarketingEmails": marketing,
        });
        let url = format!(
            "{}/accounts/register/send-verification-email",
            urls.identity
        );
        let request = self.http.post(url).json(&body);
        let answer = read(request.send().await.map_err(network)?).await?;
        Ok(answer
            .as_str()
            .filter(|token| !token.is_empty())
            .map(Secret::from))
    }

    pub async fn finish_registration(
        &self,
        server: Server,
        email: String,
        token: Secret,
        password: Secret,
        hint: Option<String>,
    ) -> Result<()> {
        let urls = Urls::new(&server)?;
        let email = email.trim().to_lowercase();
        let master = Master::new(password, Kdf::default(), email.clone()).await?;
        let key = SymmetricKey::generate();
        let private = new_key_pair().await?;
        let mut body = json!({
            "email": email,
            "emailVerificationToken": token,
            "masterPasswordHash": master.hash,
            "masterPasswordHint": hint,
            "userSymmetricKey": master.key.wrap_user_key(&key)?.to_string(),
            "userAsymmetricKeys": {
                "publicKey": private.public_key().to_base64()?,
                "encryptedPrivateKey": private.wrap_with(&key)?.to_string(),
            },
        });
        write_flat_kdf(&master.kdf, &mut body);
        let url = format!("{}/accounts/register/finish", urls.identity);
        read(
            self.http
                .post(url)
                .json(&body)
                .send()
                .await
                .map_err(network)?,
        )
        .await?;
        Ok(())
    }

    pub async fn send_password_hint(&self, server: Server, email: String) -> Result<()> {
        let session = Session::new(self.http.clone(), Urls::new(&server)?);
        let body = json!({ "email": email.trim().to_lowercase() });
        self.anonymous(&session, "/accounts/password-hint", &body)
            .await?;
        Ok(())
    }

    // ------------------------------------- after a new master password

    /// Changing the password ends every session, this one too. Signs in again
    /// with the new one. When the server wants a second step, the account is
    /// signed out and the user signs in by hand.
    pub async fn sign_in_again(
        self: &Arc<Self>,
        account: &Arc<Account>,
        hash: Secret,
    ) -> Result<()> {
        let (server, email) = {
            let live = account.live();
            (live.file.server.clone(), live.file.email.clone())
        };
        let session = Arc::new(Session::new(self.http.clone(), Urls::new(&server)?));
        let device = self.device.to_string();
        let name = format!("{} {email}", session.urls.identity);
        let remembered = self.remembered_token(&name).await;
        let grant = password_grant(&email, &hash);
        let mut form: Vec<(&str, &str)> = vec![
            ("scope", "api offline_access"),
            ("client_id", "desktop"),
            ("deviceType", DEVICE_TYPE),
            ("deviceIdentifier", &device),
            ("deviceName", "Fastwarden"),
        ];
        form.extend(grant.iter().map(|(name, value)| (*name, value.expose())));
        if let Some(token) = &remembered {
            form.push(("twoFactorProvider", "5"));
            form.push(("twoFactorToken", token.expose()));
        }
        let url = format!("{}/connect/token", session.urls.identity);
        let answer = read(
            self.http
                .post(url)
                .form(&form)
                .send()
                .await
                .map_err(network)?,
        )
        .await;
        match answer {
            Ok(answer) => {
                self.connect(account, Some(session.clone()))?;
                session.accept(&answer).await?;
                self.listen(account);
                Ok(())
            }
            Err(Error::Server { .. }) => {
                tracing::info!("the server wants a complete sign-in after the change");
                self.end_session(account, true)
            }
            Err(error) => Err(error),
        }
    }
}

/// Any program can list the attributes in the keyring, so they do not say
/// which address signs in where.
fn owner(name: &str) -> String {
    encode_base64(Sha256::digest(name))
}

fn password_grant(email: &str, hash: &Secret) -> Vec<(&'static str, Secret)> {
    vec![
        ("grant_type", "password".into()),
        ("username", email.into()),
        ("password", hash.clone()),
    ]
}

async fn send_new_password(
    session: &Session,
    path: &str,
    old_hash: Option<&Secret>,
    master: &Master,
    key: &SymmetricKey,
    hint: Option<String>,
) -> Result<()> {
    change_password_request(session, path, old_hash, master.data(key)?, hint).await
}

/// Newer servers take the password's data in two halves. Older ones do not
/// know them, and refuse the request because the old fields are missing.
pub async fn change_password_request(
    session: &Session,
    path: &str,
    old_hash: Option<&Secret>,
    (authentication, unlock): (Value, Value),
    hint: Option<String>,
) -> Result<()> {
    use reqwest::Method;
    let method = if old_hash.is_some() {
        Method::POST
    } else {
        Method::PUT
    };
    let mut older = json!({
        "newMasterPasswordHash": authentication["masterPasswordAuthenticationHash"],
        "key": unlock["masterKeyWrappedUserKey"],
        "masterPasswordHint": hint,
    });
    let mut newer = json!({
        "authenticationData": authentication, "unlockData": unlock, "masterPasswordHint": hint,
    });
    if let Some(hash) = old_hash {
        older["masterPasswordHash"] = json!(hash);
        newer["masterPasswordHash"] = json!(hash);
    }
    match session.call(method.clone(), path, Some(&newer)).await {
        Err(Error::Server { status: 422, .. }) => session.call(method, path, Some(&older)).await,
        other => other,
    }
    .map(|_| ())
}

/// The user id in the access token. Only used to find local data: the server
/// checks the token itself.
fn token_user(answer: &Value) -> Option<Uuid> {
    use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
    let claims = answer.text("access_token")?.split('.').nth(1)?;
    let claims: Value =
        serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(claims).ok()?).ok()?;
    claims.id("sub")
}

/// The organization went back from trusted devices to master passwords, and
/// the user has none yet.
fn leaves_trusted_devices(answer: &Value) -> bool {
    answer.part("userDecryptionOptions").is_some_and(|options| {
        options.flag("hasMasterPassword") != Some(true)
            && options
                .part("trustedDeviceOption")
                .is_some_and(|option| option.flag("isTdeOffboarding") == Some(true))
    })
}

fn has_keys(answer: &Value) -> bool {
    let material = key_material(answer);
    material.part("publicKeyEncryptionKeyPair").is_some() || material.text("privateKey").is_some()
}

fn methods(challenge: &Value) -> Vec<TwoFactorMethod> {
    let mut methods = Vec::new();
    // The order the official clients prefer: the hardest to phish first.
    for provider in ["7", "6", "2", "3", "0", "1"] {
        let Some(data) = challenge.get(provider) else {
            continue;
        };
        methods.push(match provider {
            "7" => TwoFactorMethod::WebAuthn,
            "6" => TwoFactorMethod::Duo { organization: true },
            "2" => TwoFactorMethod::Duo {
                organization: false,
            },
            "3" => TwoFactorMethod::YubiKey,
            "0" => TwoFactorMethod::Authenticator,
            _ => TwoFactorMethod::Email {
                address: data.text("email").map(str::to_owned),
            },
        });
    }
    methods.push(TwoFactorMethod::RecoveryCode);
    methods
}

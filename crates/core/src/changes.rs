//! Changes to the account itself, and requests from other devices.

use std::{collections::HashMap, sync::Arc};

use fastwarden_crypto::{
    EncString, HashPurpose, Kdf, MasterKey, PublicKey, SharedKeyPurpose, SymmetricKey, fingerprint,
};
use fastwarden_model::{OffsetDateTime, Secret, Uuid};
use reqwest::Method;
use serde_json::{Value, json};

use crate::{
    codec::rekey,
    json::Json,
    keyring::Entry,
    keys::{Keys, derive, open_user_key, read_kdf, write_flat_kdf, write_kdf},
    signin::{change_password_request, password_data},
    state::{Account, Inner, Open},
    *,
};

/// The current master password, checked, with what it opened.
struct Proof {
    hash: Secret,
    kdf: Kdf,
    salt: String,
}

impl Inner {
    async fn prove(&self, open: &Open, password: &Secret) -> Result<Proof> {
        let (kdf, salt, wrapped) = {
            let live = open.account.live();
            let wrapped = live
                .file
                .user_key
                .clone()
                .ok_or_else(|| Error::Invalid("this account has no master password".into()))?;
            let salt = live.file.salt.clone().unwrap_or(live.file.email.clone());
            (read_kdf(&live.file.kdf)?, salt, wrapped)
        };
        let master = derive(password.clone(), salt.clone(), kdf).await?;
        if open_user_key(&master, &wrapped)? != open.keys.user {
            return Err(Error::WrongPassword);
        }
        let hash = master
            .password_hash(password, HashPurpose::Server)
            .as_str()
            .into();
        Ok(Proof { hash, kdf, salt })
    }

    pub async fn change_password(
        self: &Arc<Self>,
        current: Secret,
        new: Secret,
        hint: Option<String>,
        rotate: Option<Vec<KeyRecipient>>,
    ) -> Result<()> {
        let open = self.active_open()?;
        let _changes = open.account.changes.lock().await;
        let proof = self.prove(&open, &current).await?;
        let master = derive(new.clone(), proof.salt.clone(), proof.kdf).await?;
        let hash: Secret = master
            .password_hash(&new, HashPurpose::Server)
            .as_str()
            .into();
        if let Some(confirmed) = &rotate {
            let new_key = self
                .rotate_key(&open, &proof, &master, &hash, hint, confirmed)
                .await?;
            self.new_user_key(&open, &new_key).await?;
        } else {
            let data = password_data(&master, &hash, &proof.kdf, &proof.salt, &open.keys.user)?;
            change_password_request(
                &open.session,
                "/accounts/password",
                Some(&proof.hash),
                data,
                hint,
            )
            .await?;
        }
        {
            let user = open.account.keys()?.user.clone();
            open.account.live().file.user_key = Some(master.wrap_user_key(&user)?.to_string());
        }
        self.save_account(&open.account)?;
        self.sign_in_again(&open.account, hash).await?;
        if rotate.is_some() {
            self.sync_now(&open.account, true).await?;
        }
        Ok(())
    }

    pub async fn change_kdf(self: &Arc<Self>, password: Secret, choice: KdfChoice) -> Result<()> {
        let kdf = match choice {
            KdfChoice::Pbkdf2 { iterations } => Kdf::Pbkdf2 { iterations },
            KdfChoice::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => Kdf::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            },
        };
        kdf.check_new()?;
        let open = self.active_open()?;
        let _changes = open.account.changes.lock().await;
        let proof = self.prove(&open, &password).await?;
        let master = derive(password.clone(), proof.salt.clone(), kdf).await?;
        let hash: Secret = master
            .password_hash(&password, HashPurpose::Server)
            .as_str()
            .into();
        let (authentication, unlock) =
            password_data(&master, &hash, &kdf, &proof.salt, &open.keys.user)?;
        let newer = json!({
            "masterPasswordHash": proof.hash,
            "authenticationData": authentication,
            "unlockData": unlock,
        });
        match open.session.post("/accounts/kdf", &newer).await {
            Err(Error::Server { status: 422, .. }) => {
                let mut older = json!({
                    "masterPasswordHash": proof.hash,
                    "newMasterPasswordHash": hash,
                    "key": unlock["masterKeyWrappedUserKey"],
                });
                write_flat_kdf(&kdf, &mut older);
                open.session.post("/accounts/kdf", &older).await?;
            }
            other => {
                other?;
            }
        }
        {
            let mut live = open.account.live();
            live.file.kdf = write_kdf(&kdf);
            live.file.login_kdf = write_kdf(&kdf);
            live.file.user_key = unlock.text("masterKeyWrappedUserKey").map(str::to_owned);
        }
        self.save_account(&open.account)?;
        self.sign_in_again(&open.account, hash).await
    }

    /// Makes a new user key and encrypts everything the old one protects
    /// again, in one request the server takes as a whole or not at all.
    async fn rotate_key(
        self: &Arc<Self>,
        open: &Open,
        proof: &Proof,
        master: &MasterKey,
        hash: &Secret,
        hint: Option<String>,
        confirmed: &[KeyRecipient],
    ) -> Result<SymmetricKey> {
        // The server refuses when something is missing, so start from the
        // newest state.
        self.sync_now(&open.account, true).await?;
        let keys = open.account.keys()?;
        let session = &open.session;
        let new = match keys.user.is_v2() {
            true => SymmetricKey::generate_v2(),
            false => SymmetricKey::generate(),
        };
        let private = keys
            .private
            .as_ref()
            .ok_or_else(|| Error::Crypto("the account has no private key".into()))?;
        let vault = open.account.live().vault.clone();

        let mut ciphers = Vec::new();
        for (id, raw) in vault
            .ciphers
            .iter()
            .filter(|(_, raw)| raw.id("organizationId").is_none())
        {
            if codec::read_cipher(raw, &keys).is_none_or(|cipher| cipher.broken) {
                return Err(Error::Invalid(
                    "an item cannot be decrypted and would be lost. Delete it first.".into(),
                ));
            }
            if raw
                .list("attachments")
                .iter()
                .any(|file| file.text("key").is_none())
            {
                self.give_attachments_keys(open, *id).await?;
            }
        }
        let vault = match Arc::ptr_eq(&vault, &open.account.live().vault) {
            true => vault,
            false => open.account.live().vault.clone(),
        };
        for raw in vault
            .ciphers
            .values()
            .filter(|raw| raw.id("organizationId").is_none())
        {
            ciphers.push(rotated_cipher(raw, &keys, &new, open.account.id)?);
        }
        let mut folders = Vec::new();
        for (id, raw) in &vault.folders {
            let mut name = json!({ "id": id, "name": raw["name"] });
            rekey(&mut name, &keys.user, &new)?;
            folders.push(name);
        }
        let mut sends = Vec::new();
        for raw in vault.sends.values() {
            let mut send = (**raw).clone();
            let sealed: EncString = raw.text("key").ok_or(Error::NotFound)?.parse()?;
            // Everything else in a Send hangs on this key, which stays.
            let key = fastwarden_crypto::SendKey::unwrap_with(&keys.user, &sealed)?;
            send["key"] = json!(key.wrap_with(&new)?.to_string());
            sends.push(send);
        }

        let unlock = self.rotated_shares(open, &keys, &new, confirmed).await?;
        let public = private.public_key();
        let wrapped_private = private.wrap_with(&new)?.to_string();
        let mut account_keys = json!({
            "userKeyEncryptedAccountPrivateKey": wrapped_private,
            "accountPublicKey": public.to_base64()?,
        });
        if let Some(signing) = &keys.signing {
            let material = open.account.live().file.keys.clone();
            let verifying = signing.verifying_key();
            account_keys["publicKeyEncryptionKeyPair"] = json!({
                "wrappedPrivateKey": wrapped_private,
                "publicKey": public.to_base64()?,
                "signedPublicKey": fastwarden_crypto::sign_public_key(&public, signing)?,
            });
            account_keys["signatureKeyPair"] = json!({
                "signatureAlgorithm": "mldsa44",
                "wrappedSigningKey": signing.wrap_with(&new)?.to_string(),
                "verifyingKey": verifying.to_base64()?,
            });
            account_keys["securityState"] = material["securityState"].clone();
        }
        let mut password = json!({
            "email": open.account.live().file.email,
            "masterKeyAuthenticationHash": hash,
            "masterKeyEncryptedUserKey": master.wrap_user_key(&new)?.to_string(),
            "masterPasswordHint": hint,
            "masterPasswordSalt": proof.salt.trim().to_lowercase(),
        });
        let kdf = write_kdf(&proof.kdf);
        password["kdfType"] = kdf["kdfType"].clone();
        password["kdfIterations"] = kdf["iterations"].clone();
        password["kdfMemory"] = kdf["memory"].clone();
        password["kdfParallelism"] = kdf["parallelism"].clone();
        let mut body = json!({
            "oldMasterKeyAuthenticationHash": proof.hash,
            "accountKeys": account_keys,
            "accountData": { "ciphers": ciphers, "folders": folders, "sends": sends },
        });
        if keys.user.is_v2() {
            let id = |key: &SymmetricKey| key.id().map(|id| id.to_string());
            password["containedKeyId"] = json!(id(&new));
            body["oldUserKeyId"] = json!(id(&keys.user));
            body["newUserKeyId"] = json!(id(&new));
        }
        body["accountUnlockData"] = unlock;
        body["accountUnlockData"]["masterPasswordUnlockData"] = password;
        session
            .post("/accounts/key-management/rotate-user-account-keys", &body)
            .await?;
        Ok(new)
    }

    /// Organizations that may reset the password and confirmed emergency
    /// contacts, each with what the server wants back beside the key.
    pub async fn key_recipients(&self, open: &Open) -> Result<Vec<(KeyRecipient, Value)>> {
        let session = &open.session;
        let mut found = Vec::new();
        let mut add = |kind, id: Uuid, name: &str, answer: &Value, extra| -> Result<()> {
            let public_key = answer.text("publicKey").ok_or(Error::NotFound)?.to_owned();
            let recipient = KeyRecipient {
                kind,
                id,
                name: name.to_owned(),
                fingerprint: fingerprint(&id.to_string(), &PublicKey::from_base64(&public_key)?)?,
                public_key,
            };
            found.push((recipient, extra));
            Ok(())
        };
        let profile = open.account.live().vault.profile.clone();
        for organization in profile
            .list("organizations")
            .iter()
            .filter(|entry| entry.flag("resetPasswordEnrolled") == Some(true))
        {
            let id = organization.id("id").ok_or(Error::NotFound)?;
            let answer = session
                .get(&format!("/organizations/{id}/public-key"))
                .await?;
            add(
                RecipientKind::Organization,
                id,
                organization.text("name").unwrap_or_default(),
                &answer,
                json!({ "organizationId": id }),
            )?;
        }
        for contact in session.get("/emergency-access/trusted").await?.list("data") {
            // From confirmed on, the contact holds the key.
            if contact.number("status").unwrap_or(0) < 2 {
                continue;
            }
            let id = contact.id("id").ok_or(Error::NotFound)?;
            let grantee = contact.id("granteeId").ok_or(Error::NotFound)?;
            let answer = session.get(&format!("/users/{grantee}/public-key")).await?;
            let name = contact.text("email").or(contact.text("name"));
            add(
                RecipientKind::EmergencyContact,
                grantee,
                name.unwrap_or_default(),
                &answer,
                json!({
                    "id": id,
                    "type": contact["type"],
                    "waitTimeDays": contact["waitTimeDays"],
                }),
            )?;
        }
        Ok(found)
    }

    /// The new user key for everyone who holds the old one: `confirmed`
    /// organizations and contacts, trusted devices and passkeys.
    ///
    /// The server could slip in a key of its own to get the new user key, so
    /// anyone the user did not confirm stops the rotation.
    async fn rotated_shares(
        &self,
        open: &Open,
        keys: &Keys,
        new: &SymmetricKey,
        confirmed: &[KeyRecipient],
    ) -> Result<Value> {
        let session = &open.session;
        let mut unlock = json!({
            "emergencyAccessUnlockData": [],
            "organizationAccountRecoveryUnlockData": [],
            "passkeyUnlockData": [],
            "deviceKeyUnlockData": [],
        });
        let push = |unlock: &mut Value, name: &str, value: Value| {
            if let Some(list) = unlock[name].as_array_mut() {
                list.push(value);
            }
        };
        for (recipient, mut entry) in self.key_recipients(open).await? {
            let known = confirmed.iter().any(|known| {
                (known.kind, known.id, &known.public_key)
                    == (recipient.kind, recipient.id, &recipient.public_key)
            });
            if !known {
                return Err(Error::Tampered(Tampering::Unconfirmed));
            }
            let public = PublicKey::from_base64(&recipient.public_key)?;
            let (list, name, purpose) = match recipient.kind {
                RecipientKind::Organization => (
                    "organizationAccountRecoveryUnlockData",
                    "resetPasswordKey",
                    SharedKeyPurpose::AccountRecovery,
                ),
                RecipientKind::EmergencyContact => (
                    "emergencyAccessUnlockData",
                    "keyEncrypted",
                    SharedKeyPurpose::EmergencyAccess,
                ),
            };
            entry[name] = json!(public.share(new, purpose)?);
            push(&mut unlock, list, entry);
        }
        let data = match session
            .get("/accounts/key-management/key-rotation-data")
            .await
        {
            Ok(data) => data,
            // Servers without it have no trusted devices or passkeys either.
            Err(Error::Server {
                status: 404 | 405, ..
            }) => Value::Null,
            Err(error) => return Err(error),
        };
        for (from, to, id_name, purpose) in [
            (
                "trustedDeviceKeyData",
                "deviceKeyUnlockData",
                "deviceId",
                SharedKeyPurpose::TrustedDevice,
            ),
            (
                "passkeyKeyData",
                "passkeyUnlockData",
                "id",
                SharedKeyPurpose::Passkey,
            ),
        ] {
            for entry in data.list(from) {
                // Encrypted with the old user key, so nobody could swap it.
                let sealed: EncString = entry
                    .text("encryptedPublicKey")
                    .ok_or(Error::NotFound)?
                    .parse()?;
                let public = keys.user.decrypt(&sealed)?;
                let share = PublicKey::decode(&public)?.share(new, purpose)?;
                let entry = json!({
                    id_name: entry["id"],
                    "encryptedUserKey": share,
                    "encryptedPublicKey": new.encrypt(&public)?.to_string(),
                });
                push(&mut unlock, to, entry);
            }
        }
        Ok(unlock)
    }

    /// After a rotation: everything here that hangs on the user key.
    async fn new_user_key(self: &Arc<Self>, open: &Open, new: &SymmetricKey) -> Result<()> {
        let old = open.account.keys()?;
        let (system, stays) = {
            let mut live = open.account.live();
            let mut keys = live.file.keys.clone();
            // The private keys inside stay the same. The next sync brings
            // them from the server, this keeps the account usable until then.
            for (part, name) in [
                ("", "privateKey"),
                ("publicKeyEncryptionKeyPair", "wrappedPrivateKey"),
                ("signatureKeyPair", "wrappedSigningKey"),
            ] {
                let place = if part.is_empty() {
                    &mut keys
                } else {
                    &mut keys[part]
                };
                if let Some(sealed) = place.text(name).map(str::parse::<EncString>) {
                    let plain = old.user.decrypt(&sealed?)?;
                    place[name] = json!(new.encrypt(&plain)?.to_string());
                }
            }
            live.file.keys = keys;
            let private = std::mem::take(&mut live.file.private);
            for (name, value) in private {
                if let Ok(plain) = value
                    .parse()
                    .and_then(|sealed| old.user.decrypt_text(&sealed))
                {
                    live.file
                        .private
                        .insert(name, new.encrypt_text(&plain)?.to_string());
                }
            }
            live.keys = Some(Arc::new(Keys {
                user: new.clone(),
                private: match &old.private {
                    Some(private) => {
                        Some(fastwarden_crypto::PrivateKey::decode(&private.encode()?)?)
                    }
                    None => None,
                },
                organizations: old.organizations.clone(),
                signing: None,
                security_version: old.security_version,
            }));
            live.decoded = None;
            (live.file.system_unlock, live.file.stays_unlocked)
        };
        // The PIN would open the old key.
        self.forget_pin(&open.account)?;
        if system {
            let _system = open.account.system.lock().await;
            if let Err(error) = self.store_system_key(&open.account, new).await {
                tracing::warn!("system unlock: {error}");
                open.account.live().file.system_unlock = false;
            }
        }
        if stays
            && let Err(error) = self
                .keyring
                .set(open.account.id, Entry::StaysUnlocked, &new.encode())
                .await
        {
            tracing::warn!("{error}");
            open.account.live().file.stays_unlocked = false;
        }
        Ok(())
    }

    pub async fn delete_account(self: &Arc<Self>, password: Secret) -> Result<()> {
        let open = self.active_open()?;
        let proof = self.prove(&open, &password).await?;
        let body = json!({ "masterPasswordHash": proof.hash });
        open.session.delete("/accounts", Some(&body)).await?;
        self.remove_account(&open.account).await
    }

    pub async fn remove_account(self: &Arc<Self>, account: &Arc<Account>) -> Result<()> {
        self.forget_session(account)?;
        account.live().gone = true;
        self.delete_files(account, true)?;
        {
            let mut state = crate::state::lock(&self.state);
            state.accounts.remove(&account.id);
            state.index.accounts.retain(|id| *id != account.id);
            if state.index.active == Some(account.id) {
                state.index.active = state.index.accounts.first().copied();
            }
        }
        self.save_index()?;
        self.emit(Event::Accounts);
        self.emit(Event::Vault(account.id));
        // Last, because a keyring can take its time to answer or to fail.
        let (keyring, id) = (self.keyring.clone(), account.id);
        self.handle().spawn(async move {
            if let Err(error) = keyring.delete(id, Entry::DeviceKey).await {
                tracing::debug!("{error}");
            }
        });
        Ok(())
    }

    // ------------------------------------------------ other devices

    pub async fn login_requests(&self, account: &Arc<Account>) -> Result<Vec<LoginRequest>> {
        let session = account.session()?;
        let email = account.live().file.email.clone();
        let answer = match session.get("/auth-requests/pending").await {
            Err(Error::Server {
                status: 404 | 405, ..
            }) => session.get("/auth-requests").await?,
            other => other?,
        };
        let now = OffsetDateTime::now_utc();
        let requests = answer.list("data").iter().filter_map(|raw| {
            let created_at = raw.date("creationDate")?;
            let open = raw.part("responseDate").is_none()
                && raw.flag("requestApproved") != Some(true)
                // The server forgets them after 15 minutes.
                && now - created_at < time::Duration::minutes(15);
            let public_key = raw.text("publicKey")?.to_owned();
            let public = PublicKey::from_base64(&public_key).ok()?;
            open.then_some(LoginRequest {
                id: raw.id("id")?,
                account: account.id,
                fingerprint: fingerprint(&email, &public).ok()?,
                public_key,
                email: email.clone(),
                device: raw.text("requestDeviceType").unwrap_or("?").to_owned(),
                ip: raw.text("requestIpAddress").unwrap_or_default().to_owned(),
                location: raw.text("requestCountryName").map(str::to_owned),
                created_at,
            })
        });
        Ok(requests.collect())
    }

    pub async fn answer_login_request(
        self: &Arc<Self>,
        request: LoginRequest,
        approve: bool,
    ) -> Result<()> {
        // Not always the active account: a notification can come for any.
        let open = self.opened(self.account(request.account)?)?;
        let path = format!("/auth-requests/{}", request.id);
        let raw = match open.session.get(&path).await {
            // Vaultwarden answers 400.
            Err(Error::Server {
                status: 400 | 404, ..
            }) => return Err(Error::NotFound),
            other => other?,
        };
        let key = if approve {
            // The server may answer with another key than the one whose
            // fingerprint the user compared, to get the user key itself.
            if raw.text("publicKey") != Some(&request.public_key) {
                return Err(Error::Tampered(Tampering::DeviceKey));
            }
            PublicKey::from_base64(&request.public_key)?
                .share(&open.keys.user, SharedKeyPurpose::AuthRequest)?
        } else {
            // An empty text, because Vaultwarden insists on one.
            String::new()
        };
        let body = json!({
            "deviceIdentifier": self.device,
            "key": key,
            "masterPasswordHash": null,
            "requestApproved": approve,
        });
        open.session.put(&path, &body).await?;
        Ok(())
    }

    pub async fn devices(&self) -> Result<Vec<Device>> {
        let session = self.active()?.session()?;
        let answer = session.call(Method::GET, "/devices", None).await?;
        let devices = answer.list("data").iter().filter_map(|raw| {
            Some(Device {
                id: raw.id("id")?,
                name: raw.text("name").unwrap_or_default().to_owned(),
                kind: device_kind(raw.number("type").unwrap_or(-1)).to_owned(),
                current: raw.id("identifier") == Some(self.device),
                trusted: raw.flag("isTrusted").unwrap_or(false),
                first_login: raw.date("creationDate"),
                last_active: raw.date("lastActivityDate"),
                pending_request: raw
                    .part("devicePendingAuthRequest")
                    .and_then(|request| request.id("id")),
            })
        });
        Ok(devices.collect())
    }

    // ------------------------------------------------ private values

    pub fn private_value(&self, name: &str) -> Option<Secret> {
        let account = self.active().ok()?;
        let live = account.live();
        let sealed = live.file.private.get(name)?.parse().ok()?;
        Some(
            live.keys
                .as_ref()?
                .user
                .decrypt_text(&sealed)
                .ok()?
                .as_str()
                .into(),
        )
    }

    pub fn set_private_value(&self, name: &str, value: Option<Secret>) -> Result<()> {
        let account = self.active()?;
        let sealed = match value {
            Some(value) => Some(account.keys()?.user.encrypt_text(&value)?.to_string()),
            None => None,
        };
        {
            let values = &mut account.live().file.private;
            match sealed {
                Some(sealed) => values.insert(name.to_owned(), sealed),
                None => values.remove(name),
            };
        }
        self.save_account(&account)
    }

    pub fn export_keys(&self) -> Result<(SymmetricKey, HashMap<Uuid, SymmetricKey>)> {
        let keys = self.active()?.keys()?;
        Ok((keys.user.clone(), keys.organizations.clone()))
    }
}

/// An item for the rotation request. With a key of its own only that key
/// changes. Without one, everything inside does.
fn rotated_cipher(raw: &Value, keys: &Keys, new: &SymmetricKey, user: Uuid) -> Result<Value> {
    let mut item = raw.clone();
    if let Some(wrapped) = raw.text("key") {
        let key = keys.user.unwrap_key(&wrapped.parse()?)?;
        item["key"] = json!(new.wrap(&key)?.to_string());
    } else {
        rekey(&mut item, &keys.user, new)?;
        let files: serde_json::Map<_, _> = item
            .list("attachments")
            .iter()
            .filter_map(|file| {
                let new = json!({ "fileName": file["fileName"], "key": file["key"] });
                Some((file.text("id")?.to_owned(), new))
            })
            .collect();
        if !files.is_empty() {
            item["attachments2"] = Value::Object(files);
        }
    }
    item["encryptedFor"] = json!(user);
    item["lastKnownRevisionDate"] = raw["revisionDate"].clone();
    for name in ["attachments", "permissions", "object", "collectionIds"] {
        json::object(&mut item).remove(name);
    }
    if !item["data"].is_string() {
        json::object(&mut item).remove("data");
    }
    Ok(item)
}

fn device_kind(number: i64) -> &'static str {
    match number {
        0 | 15 => "Android",
        1 => "iOS",
        2 => "Chrome extension",
        3 => "Firefox extension",
        4 => "Opera extension",
        5 => "Edge extension",
        6 | 16 => "Windows",
        7 => "macOS",
        8 => "Linux",
        9 => "Chrome",
        10 => "Firefox",
        11 => "Opera",
        12 => "Edge",
        13 => "Internet Explorer",
        17 => "Safari",
        18 => "Vivaldi",
        19 => "Vivaldi extension",
        20 => "Safari extension",
        21 => "SDK",
        22 => "Server",
        23 => "Windows CLI",
        24 => "macOS CLI",
        25 => "Linux CLI",
        26 => "DuckDuckGo",
        27 => "DuckDuckGo extension",
        _ => "Unknown",
    }
}

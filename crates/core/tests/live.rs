//! Drives the engine against a real, private Vaultwarden.
//!
//! `nix develop -c cargo test -p fastwarden-core --test live -- --ignored`
//!
//! Each test starts its own server on a free port with a temporary folder, and
//! never touches the system keyring. `rbw_reads_and_writes_the_same_vault`
//! also needs rbw: put `nix shell nixpkgs#rbw --command` in front.

use std::{
    future::Future,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    task::Context,
    time::Duration,
};

use fastwarden_core::{model::*, *};
use fastwarden_crypto::{HashPurpose, Kdf, MasterKey, PrivateKey, SharedKeyPurpose, SymmetricKey};
use serde_json::{Value, json};

use common::{done, until, wait};

mod common;

const PASSWORD: &str = "correct horse battery";

struct Live {
    folder: PathBuf,
    port: u16,
    server: Option<Child>,
}

impl Live {
    fn start() -> Self {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let folder = std::env::temp_dir().join(format!("fastwarden-live-{}", Uuid::new_v4()));
        std::fs::create_dir_all(folder.join("server")).unwrap();
        let mut live = Self {
            folder,
            port,
            server: None,
        };
        live.start_server();
        live
    }

    fn start_server(&mut self) {
        let log = std::fs::File::create(self.folder.join("server.log")).unwrap();
        self.server = Some(
            Command::new("vaultwarden")
                .env("DATA_FOLDER", self.folder.join("server"))
                .env("ROCKET_ADDRESS", "127.0.0.1")
                .env("ROCKET_PORT", self.port.to_string())
                .env("DOMAIN", self.url())
                .env("WEB_VAULT_ENABLED", "false")
                .env("SIGNUPS_ALLOWED", "true")
                // One address signs in more often here than any person would.
                .env("LOGIN_RATELIMIT_MAX_BURST", "1000")
                .env("I_REALLY_WANT_VOLATILE_STORAGE", "true")
                .stdin(Stdio::null())
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .expect("vaultwarden is in the dev shell"),
        );
        for _ in 0..200 {
            if std::net::TcpStream::connect(("127.0.0.1", self.port)).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("vaultwarden did not start");
    }

    fn stop_server(&mut self) {
        if let Some(mut server) = self.server.take() {
            let _ = server.kill();
            let _ = server.wait();
        }
    }

    fn url(&self) -> String {
        format!("http://localhost:{}", self.port)
    }

    fn server(&self) -> Server {
        Server::SelfHosted(SelfHosted {
            base: self.url(),
            ..Default::default()
        })
    }

    fn paths(&self, name: &str) -> Paths {
        let base = self.folder.join(name);
        Paths {
            config: base.join("config"),
            data: base.join("data"),
            cache: base.join("cache"),
        }
    }

    fn engine(&self, name: &str) -> Engine {
        Engine::open_without_keyring(self.paths(name)).unwrap()
    }

    fn register(&self, engine: &Engine, email: &str) {
        let token =
            wait(engine.start_registration(self.server(), email.into(), "Alice".into(), false))
                .unwrap()
                .expect("a server without mail answers with the token");
        wait(engine.finish_registration(self.server(), email.into(), token, PASSWORD.into(), None))
            .unwrap();
    }

    fn login(&self, email: &str, password: &str) -> PasswordLogin {
        PasswordLogin {
            server: self.server(),
            email: email.into(),
            password: password.into(),
            remember_email: true,
        }
    }

    /// Signed in and ready.
    fn client(&self, name: &str, email: &str) -> (Engine, AccountId) {
        let engine = self.engine(name);
        let id = done(wait(engine.login(self.login(email, PASSWORD))));
        (engine, id)
    }

    /// Requests the engine has no method for, made with nothing but the
    /// crypto crate.
    fn raw(&self, email: &str, password: &str) -> Raw {
        let master = MasterKey::derive(password, email, &Kdf::default()).unwrap();
        let hash = master
            .password_hash(password, HashPurpose::Server)
            .to_string();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let mut raw = Raw {
            runtime,
            url: self.url(),
            token: String::new(),
            hash: hash.clone(),
            key: None,
        };
        let answer = raw.form(&[
            ("grant_type", "password"),
            ("username", email),
            ("password", &hash),
            ("scope", "api offline_access"),
            ("client_id", "desktop"),
            ("deviceType", "8"),
            ("deviceIdentifier", &Uuid::new_v4().to_string()),
            ("deviceName", "raw"),
        ]);
        raw.token = answer["access_token"].as_str().unwrap().into();
        let wrapped = answer["Key"].as_str().unwrap().parse().unwrap();
        raw.key = Some(master.unwrap_user_key(&wrapped).unwrap());
        raw
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.stop_server();
        if std::thread::panicking() {
            eprintln!("kept: {}", self.folder.display());
        } else {
            let _ = std::fs::remove_dir_all(&self.folder);
        }
    }
}

struct Raw {
    runtime: tokio::runtime::Runtime,
    url: String,
    token: String,
    hash: String,
    key: Option<SymmetricKey>,
}

impl Raw {
    fn form(&self, form: &[(&str, &str)]) -> Value {
        let request = reqwest::Client::new()
            .post(format!("{}/identity/connect/token", self.url))
            .header("Bitwarden-Client-Version", "2026.11.1")
            .form(form);
        self.runtime
            .block_on(async { request.send().await.unwrap().json().await.unwrap() })
    }

    fn call(&self, method: &str, path: &str, body: Value) -> Value {
        let request = reqwest::Client::new()
            .request(method.parse().unwrap(), format!("{}/api{path}", self.url))
            .header("Bitwarden-Client-Version", "2026.11.1")
            .bearer_auth(&self.token)
            .json(&body);
        self.runtime.block_on(async {
            let response = request.send().await.unwrap();
            let status = response.status();
            let text = response.text().await.unwrap();
            assert!(status.is_success(), "{path}: {status} {text}");
            serde_json::from_str(&text).unwrap_or(Value::Null)
        })
    }
}

fn login_item(name: &str) -> Cipher {
    let mut cipher = Cipher::new(CipherData::Login(Login {
        username: "alice".into(),
        password: "first-password".into(),
        totp: "JBSWY3DPEHPK3PXP".into(),
        uris: vec![LoginUri {
            uri: "https://example.org/login".into(),
            match_rule: Some(UriMatch::Host),
        }],
        ..Default::default()
    }));
    cipher.name = name.into();
    cipher
}

fn every_kind() -> Vec<Cipher> {
    let mut items = vec![login_item("Login")];
    if let CipherData::Login(login) = &mut items[0].data {
        login.passkeys.push(Passkey {
            credential_id: "5b1a8c9e-0000-4000-8000-000000000001".into(),
            key_type: "public-key".into(),
            key_algorithm: "ECDSA".into(),
            key_curve: "P-256".into(),
            key_value: "bm90LWEta2V5".into(),
            rp_id: "example.org".into(),
            rp_name: Some("Example".into()),
            user_handle: Some("aGFuZGxl".into()),
            user_name: Some("alice".into()),
            user_display_name: None,
            counter: "0".into(),
            discoverable: "true".into(),
            created_at: OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
        });
    }
    items[0].fields = vec![
        CustomField {
            name: "Team".into(),
            value: FieldValue::Text("Platform".into()),
        },
        CustomField {
            name: "Token".into(),
            value: FieldValue::Hidden("hidden-value".into()),
        },
        CustomField {
            name: "On".into(),
            value: FieldValue::Boolean(true),
        },
        CustomField {
            name: "Name".into(),
            value: FieldValue::Linked(100),
        },
    ];
    let mut add = |name: &str, data: CipherData| {
        let mut cipher = Cipher::new(data);
        cipher.name = name.into();
        cipher.notes = "Two\nlines".into();
        items.push(cipher);
    };
    add("Note", CipherData::SecureNote);
    add(
        "Card",
        CipherData::Card(Card {
            cardholder_name: "ALICE".into(),
            brand: "Visa".into(),
            number: "4111111111111111".into(),
            exp_month: "9".into(),
            exp_year: "2029".into(),
            code: "123".into(),
        }),
    );
    add(
        "Identity",
        CipherData::Identity(Box::new(Identity {
            first_name: "Alice".into(),
            ssn: "123".into(),
            city: "Lyon".into(),
            ..Default::default()
        })),
    );
    add(
        "SSH",
        CipherData::SshKey(SshKey {
            private_key: "-----BEGIN OPENSSH PRIVATE KEY-----".into(),
            public_key: "ssh-ed25519 AAAA".into(),
            fingerprint: "SHA256:x".into(),
        }),
    );
    add(
        "Bank",
        CipherData::BankAccount(Box::new(BankAccount {
            bank_name: "Bank".into(),
            iban: "FR76".into(),
            ..Default::default()
        })),
    );
    add(
        "License",
        CipherData::DriversLicense(Box::new(DriversLicense {
            first_name: "Alice".into(),
            license_number: "850".into(),
            ..Default::default()
        })),
    );
    add(
        "Passport",
        CipherData::Passport(Box::new(Passport {
            surname: "Martin".into(),
            passport_number: "12AB".into(),
            ..Default::default()
        })),
    );
    items
}

/// Without what the server decides.
fn content(cipher: &Cipher) -> Cipher {
    Cipher {
        id: None,
        created_at: None,
        revised_at: None,
        ..cipher.clone()
    }
}

fn files_below(folder: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
        match entry.path() {
            path if path.is_dir() => found.extend(files_below(&path)),
            path => found.push(path),
        }
    }
    found
}

fn assert_nowhere(folder: &Path, texts: &[&str]) {
    for path in files_below(folder) {
        let bytes = std::fs::read(&path).unwrap();
        for text in texts {
            assert!(
                !bytes
                    .windows(text.len())
                    .any(|part| part == text.as_bytes()),
                "{text} is in {}",
                path.display()
            );
        }
    }
}

#[test]
#[ignore = "starts a server"]
fn items() {
    let mut live = Live::start();
    let engine = live.engine("one");
    let mut events = engine.events();
    live.register(&engine, "alice@example.org");
    let wrong = wait(engine.login(live.login("alice@example.org", "wrong")));
    assert!(
        matches!(wrong, Err(Error::Server { status: 400, .. })),
        "{wrong:?}"
    );
    let id = done(wait(
        engine.login(live.login(" Alice@Example.org", PASSWORD)),
    ));
    let account = engine.active().unwrap();
    assert_eq!((account.id, account.state), (id, LockState::Unlocked));
    assert_eq!(account.server_name, format!("localhost:{}", live.port));
    assert_eq!(
        engine.settings().remembered_email.as_deref(),
        Some("alice@example.org")
    );
    assert_eq!(engine.fingerprint().unwrap().split('-').count(), 5);
    assert_eq!(engine.user_key(id).unwrap().len(), 64);
    assert!(
        std::iter::from_fn(|| events.try_recv().ok()).any(|event| matches!(event, Event::Vault(_)))
    );

    // Every kind, and which ones this server knows.
    let mut saved = Vec::new();
    for item in every_kind() {
        match wait(engine.save_cipher(item.clone())) {
            Ok(stored) => {
                assert_eq!(content(&stored), item);
                saved.push(stored);
            }
            Err(Error::Server { status, message }) => {
                println!("the server refuses {:?}: {status} {message}", item.kind());
                assert!(item.kind() as u8 > 5 && !message.is_empty());
            }
            other => panic!("{other:?}"),
        }
    }
    println!(
        "accepted: {:?}",
        saved.iter().map(Cipher::kind).collect::<Vec<_>>()
    );

    // Folders, favorite, and an edit that fills the history.
    let folder = wait(engine.save_folder(None, "Work".into())).unwrap();
    assert_eq!(
        wait(engine.save_folder(Some(folder), "Work/Servers".into())).unwrap(),
        folder
    );
    let first = saved[0].id.unwrap();
    wait(engine.move_to_folder(vec![first], Some(folder))).unwrap();
    wait(engine.set_favorite(first, true)).unwrap();
    let vault = engine.vault().unwrap();
    let mut item = vault.cipher(first).unwrap().clone();
    assert_eq!((item.folder_id, item.favorite), (Some(folder), true));
    if let CipherData::Login(login) = &mut item.data {
        login.password = "second-password".into();
    }
    let item = wait(engine.save_cipher(item)).unwrap();
    assert_eq!(item.password_history[0].password.expose(), "first-password");
    assert_eq!((item.folder_id, item.favorite), (Some(folder), true));

    // A second client sees the same, and is told about changes at once.
    let (other, _) = live.client("two", "alice@example.org");
    let seen = other.vault().unwrap();
    assert_eq!(seen.ciphers.len(), saved.len());
    assert_eq!(seen.cipher(first), Some(&item));
    assert_eq!(seen.folders[0].name, "Work/Servers");
    std::thread::sleep(Duration::from_secs(2));
    let fresh = wait(engine.save_cipher(login_item("From the first"))).unwrap();
    until("a new item", || {
        other.vault().unwrap().cipher(fresh.id.unwrap()).is_some()
    });
    let mut changed = other.vault().unwrap().cipher(first).unwrap().clone();
    changed.name = "Changed by the second".into();
    // The server forgives a second.
    std::thread::sleep(Duration::from_millis(1500));
    wait(other.save_cipher(changed)).unwrap();
    let mut stale = item.clone();
    stale.name = "Too late".into();
    let conflict = wait(engine.save_cipher(stale));
    assert!(matches!(conflict, Err(Error::Conflict)), "{conflict:?}");
    until("the change", || {
        engine.vault().unwrap().cipher(first).unwrap().name == "Changed by the second"
    });
    wait(other.delete_forever(vec![fresh.id.unwrap()])).unwrap();
    until("the deletion", || {
        engine.vault().unwrap().cipher(fresh.id.unwrap()).is_none()
    });

    // Trash, restore, archive.
    wait(engine.trash(vec![first])).unwrap();
    assert!(engine.vault().unwrap().cipher(first).unwrap().is_deleted());
    wait(engine.restore(vec![first])).unwrap();
    assert!(!engine.vault().unwrap().cipher(first).unwrap().is_deleted());
    match wait(engine.archive(vec![first], true)) {
        Ok(()) => {
            let archived = engine.vault().unwrap().cipher(first).unwrap().clone();
            assert!(archived.is_archived());
            let still = wait(engine.save_cipher(archived)).unwrap();
            assert!(still.is_archived(), "an edit took it out of the archive");
            wait(engine.archive(vec![first], false)).unwrap();
            assert!(!engine.vault().unwrap().cipher(first).unwrap().is_archived());
        }
        other => panic!("archive: {other:?}"),
    }
    let mut owner = engine.vault().unwrap().cipher(first).unwrap().clone();
    owner.organization_id = Some(Uuid::new_v4());
    assert!(matches!(
        wait(engine.save_cipher(owner)),
        Err(Error::Invalid(_))
    ));
    wait(engine.delete_folder(folder)).unwrap();
    assert_eq!(
        engine.vault().unwrap().cipher(first).unwrap().folder_id,
        None
    );

    let mut item = engine.vault().unwrap().cipher(first).unwrap().clone();
    if let CipherData::Login(login) = &mut item.data {
        login.password = "third-password".into();
    }
    wait(engine.save_cipher(item)).unwrap();
    engine.set_private_value("history", Some("private-value".into()));
    wait(engine.sync()).unwrap();
    let before = engine.vault().unwrap();

    // Locked, nothing is left. The files never had plain text.
    wait(engine.lock_all()).unwrap();
    assert!(engine.vault().is_none() && engine.private_value("history").is_none());
    assert!(matches!(engine.user_key(id), Err(Error::Locked)));
    assert!(matches!(
        wait(engine.save_folder(None, "x".into())),
        Err(Error::Locked)
    ));
    assert_nowhere(
        &live.folder.join("one"),
        &[
            PASSWORD,
            "first-password",
            "third-password",
            "private-value",
            "Changed by",
            "4111111",
        ],
    );
    drop(engine);
    live.stop_server();

    // Offline, from the disk alone.
    let engine = live.engine("one");
    assert_eq!(engine.active().unwrap().state, LockState::Locked);
    assert!(matches!(
        wait(engine.unlock_with_password(id, "wrong".into())),
        Err(Error::WrongPassword)
    ));
    wait(engine.unlock_with_password(id, PASSWORD.into())).unwrap();
    assert_eq!(engine.vault().unwrap().ciphers, before.ciphers);
    assert_eq!(
        engine.private_value("history").unwrap().expose(),
        "private-value"
    );
    assert!(matches!(wait(engine.sync()), Err(Error::Network(_))));
    assert!(matches!(
        wait(engine.verify_password("no".into())),
        Err(Error::WrongPassword)
    ));
    wait(engine.verify_password(PASSWORD.into())).unwrap();

    // The PIN: in memory only, on disk when asked, off after five mistakes.
    wait(engine.set_pin(Some("4826".into()))).unwrap();
    wait(engine.lock(id)).unwrap();
    wait(engine.unlock_with_pin(id, "4826".into())).unwrap();
    drop(engine);
    let engine = live.engine("one");
    assert!(!engine.active().unwrap().methods.pin);
    wait(engine.unlock_with_password(id, PASSWORD.into())).unwrap();
    until("the PIN comes back", || {
        engine.active().unwrap().methods.pin
    });
    engine.update_account_settings(|settings| settings.password_on_restart = false);
    drop(engine);
    let engine = live.engine("one");
    for left in (0..5).rev() {
        match wait(engine.unlock_with_pin(id, "0000".into())) {
            Err(Error::WrongPin { attempts_left }) => assert_eq!(attempts_left, left),
            other => panic!("{other:?}"),
        }
    }
    assert!(!engine.active().unwrap().methods.pin);
    assert!(wait(engine.unlock_with_pin(id, "4826".into())).is_err());
    assert!(matches!(
        wait(engine.unlock_with_system(id)),
        Err(Error::Invalid(_))
    ));

    // The timeout.
    wait(engine.unlock_with_password(id, PASSWORD.into())).unwrap();
    engine.update_account_settings(|settings| settings.timeout = Timeout::OnSleep);
    assert_eq!(engine.account_settings_of(id).timeout, Timeout::OnSleep);
    wait(engine.system_event(SystemEvent::ScreenLocked));
    assert!(engine.vault().is_some());
    wait(engine.system_event(SystemEvent::Sleep));
    assert!(engine.vault().is_none());

    // Signed out, the vault leaves the disk and the account stays listed.
    wait(engine.sign_out(id)).unwrap();
    assert_eq!(engine.active().unwrap().state, LockState::SignedOut);
    assert!(
        !live
            .paths("one")
            .data
            .join(format!("{id}.vault.json"))
            .exists()
    );
    live.start_server();
    done(wait(
        engine.login(live.login("alice@example.org", PASSWORD)),
    ));
    assert_eq!(engine.accounts().len(), 1);
    assert_eq!(engine.vault().unwrap().ciphers.len(), before.ciphers.len());
    wait(engine.remove_account(id)).unwrap();
    assert!(engine.accounts().is_empty());
}

#[test]
#[ignore = "starts a server"]
fn files_and_sends() {
    let live = Live::start();
    live.register(&live.engine("one"), "alice@example.org");
    let (engine, _) = live.client("one", "alice@example.org");
    let item = wait(engine.save_cipher(login_item("With files")))
        .unwrap()
        .id
        .unwrap();
    let source = live.folder.join("report é.txt");
    let bytes: Vec<u8> = (0..3_000_000u32).map(|at| (at * 7 % 251) as u8).collect();
    std::fs::write(&source, &bytes).unwrap();

    let told = Arc::new(Mutex::new(Vec::new()));
    let listen = told.clone();
    wait(engine.add_attachment(item, source.clone(), move |part| {
        listen.lock().unwrap().push(part)
    }))
    .unwrap();
    let told = std::mem::take(&mut *told.lock().unwrap());
    assert!(told.is_sorted() && told.last() == Some(&1.), "{told:?}");
    let attachment = engine.vault().unwrap().cipher(item).unwrap().attachments[0].clone();
    assert_eq!(attachment.file_name, "report é.txt");
    let target = live.folder.join("back.txt");
    wait(engine.save_attachment(item, attachment.id.clone(), target.clone(), |_| {})).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), bytes);
    let again = wait(engine.save_attachment(item, attachment.id.clone(), target, |_| {}));
    assert!(matches!(again, Err(Error::Invalid(_))));

    // An edit keeps the file. Then it goes.
    let mut edited = engine.vault().unwrap().cipher(item).unwrap().clone();
    edited.name = "Edited".into();
    assert_eq!(
        wait(engine.save_cipher(edited)).unwrap().attachments,
        std::slice::from_ref(&attachment)
    );
    wait(engine.delete_attachment(item, attachment.id)).unwrap();
    assert!(
        engine
            .vault()
            .unwrap()
            .cipher(item)
            .unwrap()
            .attachments
            .is_empty()
    );

    // Sends.
    let tomorrow = OffsetDateTime::now_utc() + Duration::from_secs(86_400);
    let send = Send {
        id: None,
        access_id: None,
        name: "Text".into(),
        notes: "note".into(),
        content: SendContent::Text {
            text: "send-secret".into(),
            hidden: true,
        },
        max_access_count: Some(3),
        access_count: 0,
        auth: SendAuth::NewPassword("send-password".into()),
        disabled: false,
        hide_email: false,
        revised_at: None,
        expires_at: None,
        deletes_at: tomorrow,
        link: None,
    };
    let mut stored = wait(engine.save_send(send.clone(), None, |_| {})).unwrap();
    assert_eq!(
        (&stored.auth, &stored.content),
        (&SendAuth::PasswordSet, &send.content)
    );
    let link = stored.link.clone().unwrap();
    assert!(link.starts_with(&format!(
        "{}/#/send/{}/",
        live.url(),
        stored.access_id.clone().unwrap()
    )));
    let raw = live.raw("alice@example.org", PASSWORD);
    // As someone with the link and nothing else.
    let key = {
        let kept = raw.call(
            "GET",
            &format!("/sends/{}", stored.id.unwrap()),
            Value::Null,
        );
        let wrapped = kept["key"].as_str().unwrap().parse().unwrap();
        fastwarden_crypto::SendKey::unwrap_with(raw.key.as_ref().unwrap(), &wrapped).unwrap()
    };
    let access_id = stored.access_id.clone().unwrap();
    assert_eq!(
        link.expose(),
        &*key.link(&format!("{}/#/send/", live.url()), &access_id)
    );
    let open = |password: Option<&str>| {
        let hash = password.map(|password| key.password_hash(password).to_string());
        let mut form = vec![
            ("grant_type", "send_access"),
            ("client_id", "send"),
            ("scope", "api.send.access"),
            ("send_id", &access_id),
        ];
        form.extend(hash.as_deref().map(|hash| ("password_hash_b64", hash)));
        let answer = raw.form(&form);
        let token = answer["access_token"].as_str()?.to_owned();
        let request = reqwest::Client::new()
            .post(format!("{}/api/sends/access", live.url()))
            .bearer_auth(token);
        let answer: Value = raw
            .runtime
            .block_on(async { request.send().await.unwrap().json().await.unwrap() });
        let sealed = answer["text"]["text"].as_str().unwrap().parse().unwrap();
        Some(key.content_key().decrypt_text(&sealed).unwrap().to_string())
    };
    assert_eq!(open(None), None);
    assert_eq!(open(Some("wrong")), None);
    assert_eq!(open(Some("send-password")).as_deref(), Some("send-secret"));
    stored.auth = SendAuth::PasswordSet;
    stored.name = "Renamed".into();
    let kept = wait(engine.save_send(stored.clone(), None, |_| {})).unwrap();
    assert_eq!(
        (kept.name.as_str(), &kept.auth, &kept.link),
        ("Renamed", &SendAuth::PasswordSet, &stored.link)
    );
    assert_eq!(open(None), None);
    let free = wait(engine.save_send(
        Send {
            auth: SendAuth::Anyone,
            ..kept
        },
        None,
        |_| {},
    ))
    .unwrap();
    assert_eq!(free.auth, SendAuth::Anyone);
    assert_eq!(open(None).as_deref(), Some("send-secret"));
    wait(engine.remove_send_password(free.id.unwrap())).unwrap();

    let file = Send {
        content: SendContent::File {
            id: None,
            file_name: String::new(),
            size: 0,
        },
        auth: SendAuth::Anyone,
        ..send
    };
    let file = wait(engine.save_send(file, Some(source.clone()), |_| {})).unwrap();
    assert!(
        matches!(&file.content, SendContent::File { file_name, .. } if file_name == "report é.txt")
    );
    wait(engine.sync()).unwrap();
    assert_eq!(engine.vault().unwrap().sends.len(), 2);
    wait(engine.delete_send(file.id.unwrap())).unwrap();
    assert_eq!(engine.vault().unwrap().sends.len(), 1);

    // An upload that is given up half way leaves nothing anywhere.
    let large = live.folder.join("large.bin");
    std::fs::File::create(&large)
        .unwrap()
        .set_len(200 * 1024 * 1024)
        .unwrap();
    for stop_at in [0.05, 0.4] {
        let reached = Arc::new(Mutex::new(0f32));
        let tell = reached.clone();
        let mut upload = Box::pin(engine.add_attachment(item, large.clone(), move |part| {
            *tell.lock().unwrap() = part;
        }));
        let waker = std::task::Waker::noop();
        until("the upload", || {
            assert!(
                upload
                    .as_mut()
                    .poll(&mut Context::from_waker(waker))
                    .is_pending()
            );
            *reached.lock().unwrap() >= stop_at
        });
        drop(upload);
        until("the copy goes", || {
            files_below(&live.paths("one").data.join("transfers")).is_empty()
        });
    }
    until("the half goes", || {
        raw.call("GET", &format!("/ciphers/{item}"), Value::Null)["attachments"]
            .as_array()
            .is_none_or(Vec::is_empty)
    });
}

#[test]
#[ignore = "starts a server"]
fn organization_and_import() {
    let live = Live::start();
    live.register(&live.engine("one"), "alice@example.org");
    let raw = live.raw("alice@example.org", PASSWORD);
    let profile = raw.call("GET", "/sync", Value::Null)["profile"].clone();
    let private = PrivateKey::unwrap_with(
        raw.key.as_ref().unwrap(),
        &profile["privateKey"].as_str().unwrap().parse().unwrap(),
    )
    .unwrap();
    let organization_key = SymmetricKey::generate();
    let organization_private = PrivateKey::generate().unwrap();
    raw.call(
        "POST",
        "/organizations",
        json!({
            "name": "Atelier",
            "billingEmail": "alice@example.org",
            "planType": 0,
            "collectionName": organization_key.encrypt_text("Shared").unwrap().to_string(),
            "key": private.public_key().share(&organization_key, SharedKeyPurpose::Organization).unwrap(),
            "keys": {
                "publicKey": organization_private.public_key().to_base64().unwrap(),
                "encryptedPrivateKey": organization_private.wrap_with(&organization_key).unwrap().to_string(),
            },
        }),
    );

    let (engine, _) = live.client("one", "alice@example.org");
    let vault = engine.vault().unwrap();
    assert_eq!(vault.organizations[0].name, "Atelier");
    assert_eq!(vault.organizations[0].role, OrganizationRole::Owner);
    let (organization, collection) = (vault.organizations[0].id, vault.collections[0].id);
    assert_eq!(vault.collections[0].name, "Shared");

    // An item as old clients wrote them: no key of its own, one file with a
    // key and one without.
    let user_key = raw.key.as_ref().unwrap();
    let seal = |text: &str| user_key.encrypt_text(text).unwrap().to_string();
    let old = raw.call(
        "POST",
        "/ciphers",
        json!({
            "type": 1, "name": seal("Old"), "notes": null, "favorite": false, "reprompt": 0,
            "login": { "username": seal("bob"), "password": seal("old-secret"), "totp": null, "uris": null },
        }),
    );
    let old: Uuid = old["id"].as_str().unwrap().parse().unwrap();
    let file = live.folder.join("file.txt");
    std::fs::write(&file, "attached").unwrap();
    wait(engine.sync()).unwrap();
    wait(engine.add_attachment(old, file.clone(), |_| {})).unwrap();
    let keyless = {
        let path = live.folder.join("sealed");
        let mut target = std::fs::File::create(&path).unwrap();
        fastwarden_crypto::FileEncryptor::new(user_key)
            .unwrap()
            .run(&mut &b"no key"[..], &mut target, |_| {})
            .unwrap();
        std::fs::read(path).unwrap()
    };
    let part = reqwest::multipart::Part::bytes(keyless).file_name(seal("keyless.txt"));
    let request = reqwest::Client::new()
        .post(format!("{}/api/ciphers/{old}/attachment", live.url()))
        .bearer_auth(&raw.token)
        .multipart(reqwest::multipart::Form::new().part("data", part));
    let status = raw
        .runtime
        .block_on(async { request.send().await.unwrap().status() });
    println!("an attachment without a key: {status}");

    let modern = wait(engine.save_cipher(login_item("Modern"))).unwrap();
    wait(engine.add_attachment(modern.id.unwrap(), file.clone(), |_| {})).unwrap();
    let bulk = wait(engine.save_cipher(login_item("Bulk"))).unwrap();
    wait(engine.sync()).unwrap();
    let all = vec![old, modern.id.unwrap(), bulk.id.unwrap()];
    wait(engine.share(all.clone(), organization, vec![collection])).unwrap();
    let (other, _) = live.client("two", "alice@example.org");
    for engine in [&engine, &other] {
        let vault = engine.vault().unwrap();
        for id in &all {
            let item = vault.cipher(*id).unwrap();
            assert_eq!(item.organization_id, Some(organization));
            assert_eq!(item.collection_ids, [collection]);
            assert!(!item.broken && item.access.manage);
            for attachment in &item.attachments {
                let target = live.folder.join(Uuid::new_v4().to_string());
                wait(engine.save_attachment(*id, attachment.id.clone(), target.clone(), |_| {}))
                    .unwrap();
                let wanted = if attachment.file_name == "keyless.txt" {
                    "no key"
                } else {
                    "attached"
                };
                assert_eq!(std::fs::read_to_string(target).unwrap(), wanted);
            }
        }
        assert_eq!(
            vault
                .cipher(old)
                .unwrap()
                .login()
                .unwrap()
                .password
                .expose(),
            "old-secret"
        );
        assert_eq!(
            vault.cipher(old).unwrap().attachments.len(),
            if status.is_success() { 2 } else { 1 }
        );
    }
    assert!(wait(engine.share(all, organization, vec![collection])).is_err());

    // A new item straight into the organization, an edit, and collections.
    let mut item = login_item("Of the organization");
    item.organization_id = Some(organization);
    item.collection_ids = vec![collection];
    let mut item = wait(engine.save_cipher(item)).unwrap();
    item.name = "Edited".into();
    let item = wait(engine.save_cipher(item)).unwrap();
    assert_eq!(item.collection_ids, [collection]);
    let second = raw.call(
        "POST",
        &format!("/organizations/{organization}/collections"),
        json!({
            "name": organization_key.encrypt_text("Second").unwrap().to_string(),
            "groups": [], "users": [],
        }),
    );
    let second: Uuid = second["id"].as_str().unwrap().parse().unwrap();
    wait(engine.set_collections(item.id.unwrap(), vec![second])).unwrap();
    wait(engine.sync()).unwrap();
    assert_eq!(
        engine
            .vault()
            .unwrap()
            .cipher(item.id.unwrap())
            .unwrap()
            .collection_ids,
        [second]
    );

    // Export keys: made with one, read with the other, by the owner's key.
    let mut read = engine.export_decryptor().unwrap();
    for owner in [None, Some(organization)] {
        let sealed = engine.export_encryptor(owner).unwrap()("text");
        assert_eq!(read(&sealed, None).unwrap().expose(), "text");
    }
    let item_key = SymmetricKey::generate();
    let wrapped = organization_key.wrap(&item_key).unwrap().to_string();
    let sealed = item_key.encrypt_text("inside").unwrap().to_string();
    assert_eq!(read(&sealed, Some(&wrapped)).unwrap().expose(), "inside");
    assert!(read(&sealed, None).is_none() && read("x", None).is_none());

    // Two requests' worth of items, below an existing folder.
    let target = wait(engine.save_folder(None, "Imported".into())).unwrap();
    let batch = |organization, target| ImportBatch {
        ciphers: (0..620)
            .map(|at| login_item(&format!("Item {at}")))
            .collect(),
        groups: vec!["A".into(), "B".into()],
        links: (0..600).map(|at| (at, at % 2)).collect(),
        organization,
        target,
    };
    let told = Arc::new(Mutex::new(Vec::new()));
    let listen = told.clone();
    let count = wait(
        engine.import_with_progress(batch(None, Some(target)), move |done, total| {
            listen.lock().unwrap().push((done, total));
        }),
    )
    .unwrap();
    assert_eq!(count, 620);
    assert_eq!(*told.lock().unwrap(), [(0, 620), (500, 620), (620, 620)]);
    let vault = engine.vault().unwrap();
    let names: Vec<_> = vault
        .folders
        .iter()
        .map(|folder| folder.name.as_str())
        .collect();
    assert_eq!(names, ["Imported", "Imported/A", "Imported/B"]);
    let inside = |id| {
        vault
            .ciphers
            .iter()
            .filter(|item| item.folder_id == Some(id))
            .count()
    };
    assert_eq!(
        vault
            .folders
            .iter()
            .map(|folder| inside(folder.id))
            .collect::<Vec<_>>(),
        [20, 300, 300]
    );
    assert_eq!(
        wait(engine.import(batch(Some(organization), None))).unwrap(),
        620
    );
    let vault = engine.vault().unwrap();
    let inside = |name: &str| {
        let id = vault
            .collections
            .iter()
            .find(|collection| collection.name == name)
            .unwrap()
            .id;
        vault
            .ciphers
            .iter()
            .filter(|item| item.collection_ids.contains(&id))
            .count()
    };
    assert_eq!((inside("A"), inside("B")), (300, 300));
    assert_eq!(vault.collections.len(), 4);
}

/// RFC 6238, so that the test can answer for the authenticator app.
fn totp(secret: &[u8]) -> String {
    use sha1::{Digest, Sha1};
    let step = OffsetDateTime::now_utc().unix_timestamp() as u64 / 30;
    let pad = |with: u8| {
        let mut block = [with; 64];
        block
            .iter_mut()
            .zip(secret)
            .for_each(|(byte, key)| *byte ^= key);
        block
    };
    let inner = Sha1::new()
        .chain_update(pad(0x36))
        .chain_update(step.to_be_bytes())
        .finalize();
    let hash = Sha1::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize();
    let at = usize::from(hash[19] & 15);
    let number = u32::from_be_bytes(hash[at..at + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", number % 1_000_000)
}

#[test]
#[ignore = "starts a server"]
fn account_changes() {
    let live = Live::start();
    let email = "alice@example.org";
    live.register(&live.engine("one"), email);
    let (engine, id) = live.client("one", email);
    let item = wait(engine.save_cipher(login_item("Kept"))).unwrap();
    wait(engine.save_folder(None, "Folder".into())).unwrap();
    let file = live.folder.join("file.txt");
    std::fs::write(&file, "attached").unwrap();
    wait(engine.add_attachment(item.id.unwrap(), file, |_| {})).unwrap();
    // An item without a key of its own, so that the rotation has to reach
    // inside.
    let raw = live.raw(email, PASSWORD);
    let seal = |text: &str| {
        raw.key
            .as_ref()
            .unwrap()
            .encrypt_text(text)
            .unwrap()
            .to_string()
    };
    raw.call(
        "POST",
        "/ciphers",
        json!({
            "type": 2, "name": seal("Old note"), "notes": seal("inside"), "secureNote": { "type": 0 },
        }),
    );
    let tomorrow = OffsetDateTime::now_utc() + Duration::from_secs(86_400);
    let send = Send {
        id: None,
        access_id: None,
        name: "Send".into(),
        notes: String::new(),
        content: SendContent::Text {
            text: "text".into(),
            hidden: false,
        },
        max_access_count: None,
        access_count: 0,
        auth: SendAuth::Anyone,
        disabled: false,
        hide_email: false,
        revised_at: None,
        expires_at: None,
        deletes_at: tomorrow,
        link: None,
    };
    let send = wait(engine.save_send(send, None, |_| {})).unwrap();
    wait(engine.sync()).unwrap();
    engine.set_private_value("history", Some("mine".into()));
    let state = |engine: &Engine| {
        let vault = engine.vault().unwrap();
        let names: Vec<_> = vault.ciphers.iter().map(|item| item.name.clone()).collect();
        assert!(vault.ciphers.iter().all(|item| !item.broken));
        (names, vault.folders.len(), vault.sends[0].link.clone())
    };
    let wanted = (
        vec!["Kept".to_owned(), "Old note".to_owned()],
        1,
        send.link.clone(),
    );
    assert_eq!(state(&engine), wanted);

    // A new password. The other client is thrown out, this one stays.
    let (other, _) = live.client("two", email);
    let mut events = other.events();
    let wrong = wait(engine.change_password("no".into(), "new password 1".into(), None, None));
    assert!(matches!(wrong, Err(Error::WrongPassword)));
    std::thread::sleep(Duration::from_secs(1));
    wait(engine.change_password(PASSWORD.into(), "new password 1".into(), None, None)).unwrap();
    wait(engine.sync()).unwrap();
    assert_eq!(state(&engine), wanted);
    until("the other client is signed out", || {
        let _ = wait(other.sync());
        other.active().unwrap().state == LockState::SignedOut
    });
    let told = std::iter::from_fn(|| events.try_recv().ok())
        .any(|event| matches!(event, Event::SignedOut { .. }));
    assert!(told);
    wait(engine.lock(id)).unwrap();
    assert!(wait(engine.unlock_with_password(id, PASSWORD.into())).is_err());
    wait(engine.unlock_with_password(id, "new password 1".into())).unwrap();

    // With a new user key, everything is encrypted again.
    let old_key = engine.user_key(id).unwrap();
    wait(engine.change_password(
        "new password 1".into(),
        "new password 2".into(),
        None,
        Some(Vec::new()),
    ))
    .unwrap();
    assert_ne!(engine.user_key(id).unwrap(), old_key);
    assert_eq!(state(&engine), wanted);
    assert_eq!(engine.private_value("history").unwrap().expose(), "mine");
    done(wait(other.login(live.login(email, "new password 2"))));
    assert_eq!(state(&other), wanted);
    let kept = other
        .vault()
        .unwrap()
        .cipher(item.id.unwrap())
        .unwrap()
        .clone();
    let target = live.folder.join("back.txt");
    wait(other.save_attachment(
        kept.id.unwrap(),
        kept.attachments[0].id.clone(),
        target.clone(),
        |_| {},
    ))
    .unwrap();
    assert_eq!(std::fs::read_to_string(target).unwrap(), "attached");

    // Another key derivation.
    let kdf = KdfChoice::Argon2id {
        iterations: 3,
        memory_mib: 32,
        parallelism: 2,
    };
    let weak = KdfChoice::Pbkdf2 { iterations: 1000 };
    assert!(wait(engine.change_kdf("new password 2".into(), weak)).is_err());
    wait(engine.change_kdf("new password 2".into(), kdf)).unwrap();
    wait(engine.sync()).unwrap();
    wait(engine.lock(id)).unwrap();
    wait(engine.unlock_with_password(id, "new password 2".into())).unwrap();
    assert_eq!(state(&engine), wanted);

    // A second client asks this one to let it in.
    let mut login = live.login(email, "new password 2");
    done(wait(other.login(login.clone())));
    wait(other.sign_out(id)).unwrap();
    let mut asked = engine.events();
    let mut outcome = other.events();
    std::thread::sleep(Duration::from_secs(2));
    let request = wait(other.login_with_device(live.server(), email.into())).unwrap();
    let mut seen = None;
    until("the request", || {
        while let Ok(event) = asked.try_recv() {
            if let Event::LoginRequest(request) = event {
                seen = Some(request);
            }
        }
        seen.is_some()
    });
    let seen = seen.unwrap();
    assert_eq!(seen.fingerprint, request.fingerprint);
    assert_eq!(wait(engine.login_requests()).unwrap()[0].id, seen.id);
    let swapped = LoginRequest {
        public_key: PrivateKey::generate()
            .unwrap()
            .public_key()
            .to_base64()
            .unwrap(),
        ..(*seen).clone()
    };
    assert!(matches!(
        wait(engine.answer_login_request(swapped, true)),
        Err(Error::Tampered(Tampering::DeviceKey))
    ));
    let gone = LoginRequest {
        id: Uuid::new_v4(),
        ..(*seen).clone()
    };
    assert!(matches!(
        wait(engine.answer_login_request(gone, true)),
        Err(Error::NotFound)
    ));
    wait(engine.answer_login_request(*seen, true)).unwrap();
    until("the approval", || {
        std::iter::from_fn(|| outcome.try_recv().ok()).any(|event| {
            matches!(event, Event::LoginStep(step) if matches!(*step, Ok(LoginStep::Done(_))))
        })
    });
    assert_eq!(state(&other), wanted);
    let methods = other.active().unwrap().methods;
    assert!(methods.master_password, "the password still unlocks");
    wait(other.lock(id)).unwrap();
    wait(other.unlock_with_password(id, "new password 2".into())).unwrap();
    let devices = wait(engine.devices()).unwrap();
    assert_eq!(devices.iter().filter(|device| device.current).count(), 1);
    assert!(devices.iter().any(|device| device.kind == "Linux"));
    // Refused.
    wait(other.sign_out(id)).unwrap();
    wait(other.login_with_device(live.server(), email.into())).unwrap();
    until("the second request", || {
        !wait(engine.login_requests()).unwrap().is_empty()
    });
    let request = wait(engine.login_requests()).unwrap().remove(0);
    wait(engine.answer_login_request(request, false)).unwrap();
    until("the refusal", || {
        std::iter::from_fn(|| outcome.try_recv().ok())
            .any(|event| matches!(event, Event::LoginStep(step) if step.is_err()))
    });

    // Two-step login.
    let api = {
        let master = MasterKey::derive(
            "new password 2",
            email,
            &Kdf::Argon2id {
                iterations: 3,
                memory_mib: 32,
                parallelism: 2,
            },
        )
        .unwrap();
        let hash = master
            .password_hash("new password 2", HashPurpose::Server)
            .to_string();
        let mut api = Raw {
            hash: hash.clone(),
            ..raw
        };
        let answer = api.form(&[
            ("grant_type", "password"),
            ("username", email),
            ("password", &hash),
            ("scope", "api offline_access"),
            ("client_id", "desktop"),
            ("deviceType", "8"),
            ("deviceIdentifier", &Uuid::new_v4().to_string()),
            ("deviceName", "raw"),
        ]);
        api.token = answer["access_token"].as_str().unwrap().into();
        api
    };
    let offer = api.call(
        "POST",
        "/two-factor/get-authenticator",
        json!({ "masterPasswordHash": api.hash }),
    );
    println!(
        "the authenticator offer has: {:?}",
        offer.as_object().unwrap().keys()
    );
    // Older and newer servers put it in different places.
    let text = offer["key"]
        .as_str()
        .or(offer["authenticator"]["key"].as_str())
        .unwrap();
    let secret = from_base32(text);
    api.call(
        "POST",
        "/two-factor/authenticator",
        json!({
            "key": text, "token": totp(&secret), "masterPasswordHash": api.hash,
            "userVerificationToken": offer["userVerificationToken"],
        }),
    );
    login.remember_email = false;
    let step = wait(other.login(login.clone())).unwrap();
    let LoginStep::TwoFactor(challenge) = step else {
        panic!("{step:?}")
    };
    assert_eq!(
        challenge.methods,
        [
            TwoFactorMethod::Authenticator,
            TwoFactorMethod::RecoveryCode
        ]
    );
    let answer = |code: String| TwoFactorAnswer {
        method: TwoFactorMethod::Authenticator,
        code: code.into(),
        remember: true,
    };
    let wrong = wait(other.answer_two_factor(answer("000000".into())));
    assert!(matches!(wrong, Err(Error::Server { .. })), "{wrong:?}");
    // The server takes each code once, and the setup used the current one.
    let start = OffsetDateTime::now_utc().unix_timestamp() / 30;
    while OffsetDateTime::now_utc().unix_timestamp() / 30 == start {
        std::thread::sleep(Duration::from_millis(200));
    }
    done(wait(other.answer_two_factor(answer(totp(&secret)))));
    wait(other.sign_out(id)).unwrap();
    done(wait(other.login(login)));

    // Given up, a sign-in is forgotten.
    let third = live.engine("three");
    assert!(matches!(
        wait(third.login(live.login(email, "new password 2"))),
        Ok(LoginStep::TwoFactor(_))
    ));
    wait(third.cancel_login());
    assert!(matches!(
        wait(third.answer_two_factor(answer(totp(&secret)))),
        Err(Error::Cancelled)
    ));

    wait(engine.delete_account("new password 2".into())).unwrap();
    assert!(engine.accounts().is_empty());
    assert!(wait(third.login(live.login(email, "new password 2"))).is_err());
}

fn from_base32(text: &str) -> Vec<u8> {
    let bits: String = text
        .bytes()
        .filter_map(|letter| {
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
                .iter()
                .position(|b| *b == letter)
        })
        .map(|at| format!("{at:05b}"))
        .collect();
    bits.as_bytes()
        .as_chunks::<8>()
        .0
        .iter()
        .map(|eight| eight.iter().fold(0, |all, bit| all * 2 + (bit - b'0')))
        .collect()
}

#[test]
fn a_linked_settings_file_is_left_alone() {
    let folder = std::env::temp_dir().join(format!("fastwarden-link-{}", Uuid::new_v4()));
    let paths = Paths {
        config: folder.join("config"),
        data: folder.join("data"),
        cache: folder.join("cache"),
    };
    std::fs::create_dir_all(&paths.config).unwrap();
    let store = folder.join("store.json");
    std::fs::write(&store, r#"{"theme":"Mocha"}"#).unwrap();
    let link = paths.config.join("settings.json");
    std::os::unix::fs::symlink(&store, &link).unwrap();
    let engine = Engine::open_without_keyring(paths).unwrap();
    assert_eq!(engine.settings().theme, "Mocha");
    let result = engine.update_settings(|settings| settings.theme = "Latte".into());
    assert!(matches!(result, Err(Error::Storage(_))));
    assert_eq!(engine.settings().theme, "Latte");
    assert!(link.is_symlink());
    assert_eq!(
        std::fs::read_to_string(&store).unwrap(),
        r#"{"theme":"Mocha"}"#
    );
    std::fs::remove_dir_all(&folder).unwrap();
}

/// Runs `rbw` with a home of its own. It is an independent client, so both
/// have to agree on every step from the password to the item.
struct Rbw {
    home: PathBuf,
}

impl Rbw {
    fn new(live: &Live, email: &str) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let home = live.folder.join("rbw");
        std::fs::create_dir_all(home.join("run")).unwrap();
        std::fs::set_permissions(home.join("run"), PermissionsExt::from_mode(0o700)).unwrap();
        // Stands in for the window that asks for the password.
        let pinentry = home.join("pinentry");
        let script = format!(
            "#!/bin/sh\necho OK\nwhile read -r word rest; do\n\
             [ \"$word\" = GETPIN ] && echo 'D {PASSWORD}'\necho OK\n\
             [ \"$word\" = BYE ] && exit\ndone\n"
        );
        std::fs::write(&pinentry, script).unwrap();
        std::fs::set_permissions(&pinentry, PermissionsExt::from_mode(0o700)).unwrap();
        let rbw = Self { home };
        rbw.run(&["config", "set", "email", email], "");
        rbw.run(&["config", "set", "base_url", &live.url()], "");
        rbw.run(
            &["config", "set", "pinentry", pinentry.to_str().unwrap()],
            "",
        );
        rbw
    }

    fn command(&self, words: &[&str]) -> Command {
        let mut command = Command::new("rbw");
        command
            .args(words)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join("config"))
            .env("XDG_DATA_HOME", self.home.join("data"))
            .env("XDG_CACHE_HOME", self.home.join("cache"))
            .env("XDG_RUNTIME_DIR", self.home.join("run"));
        command
    }

    #[track_caller]
    fn run(&self, words: &[&str], input: &str) -> String {
        use std::io::Write;
        let mut child = self
            .command(words)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("rbw is on the PATH");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{words:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }
}

impl Drop for Rbw {
    fn drop(&mut self) {
        let _ = self.command(&["stop-agent"]).output();
    }
}

#[test]
#[ignore = "starts a server, and needs rbw on the PATH"]
fn rbw_reads_and_writes_the_same_vault() {
    let live = Live::start();
    let engine = live.engine("one");
    live.register(&engine, "alice@example.org");
    let (engine, _) = live.client("two", "alice@example.org");
    let folder = wait(engine.save_folder(None, "Work".into())).unwrap();
    for mut item in every_kind() {
        if item.kind() == CipherKind::Login {
            item.folder_id = Some(folder);
            item.notes = "A note\nwith é and 日本".into();
        }
        wait(engine.save_cipher(item)).unwrap();
    }

    let rbw = Rbw::new(&live, "alice@example.org");
    rbw.run(&["login"], "");
    rbw.run(&["sync"], "");
    let read = |name: &str| -> Value {
        serde_json::from_str(&rbw.run(&["get", "--raw", name], "")).unwrap()
    };
    println!("rbw lists: {}", rbw.run(&["list"], "").replace('\n', ", "));
    let login = read("Login");
    assert_eq!(login["folder"], "Work");
    assert_eq!(login["notes"], "A note\nwith é and 日本");
    assert_eq!(login["data"]["username"], "alice");
    assert_eq!(login["data"]["password"], "first-password");
    assert_eq!(login["data"]["totp"], "JBSWY3DPEHPK3PXP");
    assert_eq!(login["data"]["uris"][0]["uri"], "https://example.org/login");
    assert_eq!(login["fields"][1]["value"], "hidden-value");
    let card = read("Card");
    assert_eq!(card["data"]["number"], "4111111111111111");
    assert_eq!(read("Identity")["data"]["city"], "Lyon");
    assert_eq!(read("Note")["notes"], "Two\nlines");

    // The other way: a new item, then an edit of one of ours.
    rbw.run(
        &["add", "From rbw", "bob", "--uri", "https://rbw.example.org"],
        "rbw-password\nrbw note\n",
    );
    rbw.run(&["edit", "Login"], "edited-by-rbw\nother note\n");
    wait(engine.sync()).unwrap();
    let vault = engine.vault().unwrap();
    let by_name = |name: &str| vault.ciphers.iter().find(|item| item.name == name).unwrap();
    let added = by_name("From rbw");
    let CipherData::Login(data) = &added.data else {
        panic!("a login")
    };
    assert_eq!(
        (data.username.as_str(), data.password.expose()),
        ("bob", "rbw-password")
    );
    assert_eq!(data.uris[0].uri.as_str(), "https://rbw.example.org");
    assert_eq!(added.notes.expose(), "rbw note");
    let edited = by_name("Login");
    let CipherData::Login(data) = &edited.data else {
        panic!("a login")
    };
    assert_eq!(data.password.expose(), "edited-by-rbw");
    assert_eq!(
        edited.password_history[0].password.expose(),
        "first-password"
    );
}

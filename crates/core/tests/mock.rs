//! Sign-ins Vaultwarden cannot show, against a small server played by the
//! test: SSO, trusted devices, Key Connector, new devices, and passwords that
//! have to change. The server's side follows what the official clients expect
//! and proves nothing about a real server.
//!
//! `accounts_of_the_official_sdk` needs `FASTWARDEN_TEST_VECTORS`, the
//! `test-vectors` directory of a sdk-internal checkout.
//! The tests named `the_keyring_` need a private session bus with a keyring.
//! With `HOME`, `XDG_RUNTIME_DIR` and the other XDG folders in a temporary
//! one, and `FASTWARDEN_TEST_KEYRING=1`, run in `dbus-run-session`:
//! `printf x | gnome-keyring-daemon --unlock --components=secrets --foreground &`
//! and then this test's program with `--ignored the_keyring`.

use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use base64::{Engine as _, prelude::BASE64_URL_SAFE_NO_PAD};
use common::{done, until, wait};
use fastwarden_core::{model::*, *};
use fastwarden_crypto::{
    EncString, Kdf, MasterKey, PrivateKey, PublicKey, SharedKeyPurpose, SymmetricKey, decode_base64,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

mod common;

const EMAIL: &str = "alice@example.org";
const PASSWORD: &str = "correct horse battery";
const ORGANIZATION: &str = "0a1b2c3d-0000-4000-8000-000000000001";

// ------------------------------------------------------------- the server

#[derive(Clone, Debug)]
struct Call {
    /// `POST /api/ciphers`, without the query.
    what: String,
    query: HashMap<String, String>,
    body: Vec<u8>,
}

impl Call {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("JSON")
    }

    fn form(&self) -> HashMap<String, String> {
        url::form_urlencoded::parse(&self.body)
            .into_owned()
            .collect()
    }
}

struct Reply(u16, Vec<u8>);

fn ok(value: Value) -> Reply {
    Reply(200, value.to_string().into_bytes())
}

fn refused(value: Value) -> Reply {
    Reply(400, value.to_string().into_bytes())
}

type Routes = Box<dyn FnMut(&Call) -> Option<Reply> + std::marker::Send>;

/// Answers with `routes`, and 404 where they have nothing. Lives until the
/// test program ends.
struct Mock {
    port: u16,
    calls: Arc<Mutex<Vec<Call>>>,
    folder: PathBuf,
}

impl Mock {
    fn start(
        routes: impl FnMut(&Call, u16) -> Option<Reply> + std::marker::Send + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let calls: Arc<Mutex<Vec<Call>>> = Arc::default();
        let mut routes = routes;
        let routes: Arc<Mutex<Routes>> =
            Arc::new(Mutex::new(Box::new(move |call| routes(call, port))));
        let seen = calls.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (routes, seen) = (routes.clone(), seen.clone());
                std::thread::spawn(move || serve(stream, &routes, &seen));
            }
        });
        let folder = std::env::temp_dir().join(format!("fastwarden-mock-{}", Uuid::new_v4()));
        Self {
            port,
            calls,
            folder,
        }
    }

    fn server(&self) -> Server {
        let base = format!("http://127.0.0.1:{}", self.port);
        Server::SelfHosted(SelfHosted {
            base,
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

    fn login(&self, engine: &Engine, email: &str, password: &str) -> Result<LoginStep> {
        wait(engine.login(PasswordLogin {
            server: self.server(),
            email: email.into(),
            password: password.into(),
            remember_email: false,
        }))
    }

    /// From the button to the link the browser hands back.
    fn sso(&self, engine: &Engine, email: &str) -> Result<LoginStep> {
        let mut events = engine.events();
        let page = wait(engine.sso_url(self.server(), email.into(), "acme".into())).unwrap();
        let state = parameter(&page, "state");
        let link = format!("bitwarden://sso-callback?code=the-code&state={state}");
        wait(engine.handle_callback_url(link)).unwrap();
        outcome(&mut events)
    }

    fn all(&self, what: &str) -> Vec<Call> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| call.what == what)
            .cloned()
            .collect()
    }

    #[track_caller]
    fn last(&self, what: &str) -> Call {
        self.all(what)
            .pop()
            .unwrap_or_else(|| panic!("nobody asked for {what}"))
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        // The engine's last writes may still be on their way.
        std::thread::sleep(std::time::Duration::from_millis(200));
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn serve(stream: TcpStream, routes: &Mutex<Routes>, seen: &Mutex<Vec<Call>>) {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let mut words = line.split_whitespace();
    let (method, target) = (words.next().unwrap(), words.next().unwrap());
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut call = Call {
        what: format!("{method} {path}"),
        query: url::form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect(),
        body: Vec::new(),
    };
    let mut length = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let Some((name, value)) = line.trim().split_once(": ") else {
            break;
        };
        if name.eq_ignore_ascii_case("content-length") {
            length = value.parse().unwrap();
        }
    }
    call.body = vec![0; length];
    reader.read_exact(&mut call.body).unwrap();
    seen.lock().unwrap().push(call.clone());
    let reply = routes.lock().unwrap()(&call);
    let Reply(status, body) = reply.unwrap_or_else(|| Reply(404, b"{}".to_vec()));
    let mut stream = reader.into_inner();
    let head = format!(
        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&body);
}

fn parameter(url: &str, name: &str) -> String {
    let (_, query) = url.split_once("?").unwrap();
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
        .unwrap()
}

#[track_caller]
fn outcome(events: &mut tokio::sync::broadcast::Receiver<Event>) -> Result<LoginStep> {
    let mut found = None;
    until("the outcome of the sign-in", || {
        while let Ok(event) = events.try_recv() {
            if let Event::LoginStep(step) = event {
                found = Some(*step);
            }
        }
        found.is_some()
    });
    found.unwrap()
}

// --------------------------------------------------------------- accounts

/// What the server knows about one user.
#[derive(Clone)]
struct User {
    id: Uuid,
    /// Fields of the token answer besides the tokens.
    answer: Value,
    sync: Value,
}

impl User {
    fn new() -> Self {
        let id = Uuid::new_v4();
        Self {
            id,
            answer: json!({
                "UserDecryptionOptions": { "HasMasterPassword": false, "Object": "userDecryptionOptions" },
            }),
            sync: json!({
                "profile": { "id": id, "email": EMAIL, "name": "Alice", "organizations": [] },
                "ciphers": [], "folders": [], "collections": [], "sends": [], "policies": [],
            }),
        }
    }

    fn with_password(password: &str, key: &SymmetricKey, private: &PrivateKey) -> Self {
        let mut user = Self::new();
        user.set_password(password, key);
        user.set_private(&private.wrap_with(key).unwrap().to_string());
        user
    }

    fn set_password(&mut self, password: &str, key: &SymmetricKey) {
        let master = MasterKey::derive(password, EMAIL, &Kdf::default()).unwrap();
        let Kdf::Pbkdf2 { iterations } = Kdf::default() else {
            panic!("another default")
        };
        self.answer["UserDecryptionOptions"] = json!({
            "HasMasterPassword": true,
            "MasterPasswordUnlock": {
                "Salt": EMAIL,
                "Kdf": { "KdfType": 0, "Iterations": iterations },
                "MasterKeyEncryptedUserKey": master.wrap_user_key(key).unwrap().to_string(),
            },
        });
    }

    fn set_private(&mut self, wrapped: &str) {
        self.answer["PrivateKey"] = json!(wrapped);
        self.sync["profile"]["privateKey"] = json!(wrapped);
    }

    fn token(&self) -> Reply {
        let claims = BASE64_URL_SAFE_NO_PAD.encode(json!({ "sub": self.id }).to_string());
        let mut answer = self.answer.clone();
        answer["access_token"] = json!(format!("e30.{claims}.x"));
        answer["refresh_token"] = json!("refresh");
        answer["expires_in"] = json!(3600);
        ok(answer)
    }

    /// The routes every sign-in needs once it has a token.
    fn common(&self, call: &Call) -> Option<Reply> {
        Some(match call.what.as_str() {
            "POST /identity/accounts/prelogin/password" => {
                let Kdf::Pbkdf2 { iterations } = Kdf::default() else {
                    panic!("another default")
                };
                ok(json!({ "kdf": 0, "kdfIterations": iterations }))
            }
            "GET /identity/sso/prevalidate" => ok(json!({ "token": "x" })),
            "GET /api/accounts/revision-date" => ok(json!(1)),
            "GET /api/sync" => ok(self.sync.clone()),
            "GET /api/organizations/acme/auto-enroll-status" => {
                ok(json!({ "id": ORGANIZATION, "resetPasswordEnabled": true }))
            }
            _ => return None,
        })
    }
}

fn unlocks(engine: &Engine, id: AccountId, password: &str) -> Result<()> {
    wait(engine.lock(id)).unwrap();
    assert!(engine.vault().is_none() && matches!(engine.user_key(id), Err(Error::Locked)));
    wait(engine.unlock_with_password(id, password.into()))
}

// ------------------------------------------------------------------ tests

#[test]
fn a_new_device_needs_the_mailed_code() {
    let key = SymmetricKey::generate();
    let user = User::with_password(PASSWORD, &key, &PrivateKey::generate().unwrap());
    let id = user.id;
    let mock = Mock::start(move |call, _| match call.what.as_str() {
        "POST /identity/connect/token" => Some(match call.form().get("newDeviceOtp") {
            Some(code) if code == "123456" => user.token(),
            Some(_) => refused(json!({ "ErrorModel": { "Message": "Invalid new device OTP." } })),
            None => refused(json!({
                "error": "device_error",
                "ErrorModel": { "Message": "New device verification required." },
            })),
        }),
        "POST /api/accounts/resend-new-device-otp" => Some(Reply(200, Vec::new())),
        _ => user.common(call),
    });
    let engine = mock.engine("one");
    assert!(matches!(
        mock.login(&engine, EMAIL, PASSWORD),
        Ok(LoginStep::NewDevice)
    ));
    wait(engine.resend_new_device_code()).unwrap();
    let body = mock.last("POST /api/accounts/resend-new-device-otp").json();
    assert_eq!(body["email"], EMAIL);
    let wrong = wait(engine.verify_new_device("000000".into()));
    assert!(
        matches!(&wrong, Err(Error::Server { message, .. }) if message.contains("Invalid")),
        "{wrong:?}"
    );
    assert_eq!(done(wait(engine.verify_new_device(" 123456 ".into()))), id);
    assert_eq!(*engine.user_key(id).unwrap(), *key.encode());
}

/// Both reasons to replace a password, and both requests.
/// Servers leave the first mail to the client. A mail that cannot be sent
/// must not end the sign-in, because the recovery code still works.
#[test]
fn a_code_by_mail_is_asked_for_only_when_it_is_the_only_method() {
    for (providers, mails, works) in [
        (json!({ "1": { "email": "al***@example.org" } }), 1, true),
        (json!({ "1": { "email": "al***@example.org" } }), 1, false),
        (
            json!({ "0": null, "1": { "email": "al***@example.org" } }),
            0,
            true,
        ),
    ] {
        let user = User::new();
        let mock = Mock::start(move |call, _| match call.what.as_str() {
            "POST /identity/connect/token" => {
                Some(refused(json!({ "TwoFactorProviders2": providers })))
            }
            "POST /api/two-factor/send-email-login" if works => Some(Reply(200, Vec::new())),
            "POST /api/two-factor/send-email-login" => Some(refused(json!({ "message": "no" }))),
            _ => user.common(call),
        });
        let engine = mock.engine("one");
        let step = mock.login(&engine, EMAIL, PASSWORD);
        assert!(matches!(step, Ok(LoginStep::TwoFactor(_))), "{step:?}");
        let asked = mock.all("POST /api/two-factor/send-email-login");
        assert_eq!(asked.len(), mails);
        for call in asked {
            assert_eq!(call.json()["email"], EMAIL);
            assert!(call.json()["masterPasswordHash"].is_string());
        }
    }
}

#[test]
fn a_password_has_to_change() {
    const NEW: &str = "a much longer sentence than before";
    for by_admin in [false, true] {
        let key = SymmetricKey::generate();
        let mut user = User::with_password(PASSWORD, &key, &PrivateKey::generate().unwrap());
        user.answer["ForcePasswordReset"] = json!(by_admin);
        user.answer["MasterPasswordPolicy"] = json!({ "MinLength": 25, "EnforceOnLogin": true });
        let id = user.id;
        let mut hash = None;
        let new_key = key.clone();
        let mock = Mock::start(move |call, _| match call.what.as_str() {
            "POST /identity/connect/token" => Some(match &hash {
                Some(hash) if call.form().get("password") != Some(hash) => {
                    refused(json!({ "message": "wrong" }))
                }
                _ => user.token(),
            }),
            "POST /api/accounts/password" | "PUT /api/accounts/update-temp-password" => {
                let body = call.json();
                hash = body["authenticationData"]["masterPasswordAuthenticationHash"]
                    .as_str()
                    .map(str::to_owned);
                user.set_password(NEW, &new_key);
                user.answer["ForcePasswordReset"] = json!(false);
                Some(Reply(200, Vec::new()))
            }
            _ => user.common(call),
        });
        let engine = mock.engine("one");
        let wanted = match by_admin {
            true => PasswordChangeReason::AdminReset,
            false => PasswordChangeReason::WeakerThanPolicy,
        };
        match mock.login(&engine, EMAIL, PASSWORD) {
            Ok(LoginStep::ChangePassword { reason, policy }) => {
                assert_eq!((reason, policy.unwrap().min_length), (wanted, 25));
            }
            other => panic!("{other:?}"),
        }
        assert!(
            engine.accounts().is_empty(),
            "nothing is stored before the change"
        );
        let wrong = wait(engine.replace_password("wrong".into(), NEW.into(), None));
        assert!(matches!(wrong, Err(Error::WrongPassword)));
        assert_eq!(
            done(wait(engine.replace_password(
                PASSWORD.into(),
                NEW.into(),
                None
            ))),
            id
        );
        assert_eq!(
            mock.all("POST /api/accounts/password").len(),
            usize::from(!by_admin)
        );
        assert!(matches!(
            unlocks(&engine, id, PASSWORD),
            Err(Error::WrongPassword)
        ));
        unlocks(&engine, id, NEW).unwrap();
        assert_eq!(*engine.user_key(id).unwrap(), *key.encode());
    }
}

#[test]
fn sso_then_a_first_password() {
    let recovery = PrivateKey::generate().unwrap();
    let recovery_public = recovery.public_key().to_base64().unwrap();
    let user = User::new();
    let id = user.id;
    let mock = Mock::start(move |call, _| match call.what.as_str() {
        "POST /identity/connect/token" => Some(user.token()),
        "GET /api/organizations/0a1b2c3d-0000-4000-8000-000000000001/policies/master-password" => {
            Some(ok(json!({ "enabled": true, "data": { "minLength": 12 } })))
        }
        "GET /api/organizations/0a1b2c3d-0000-4000-8000-000000000001/public-key" => {
            Some(ok(json!({ "publicKey": recovery_public })))
        }
        "POST /api/accounts/set-password" => Some(Reply(200, Vec::new())),
        what if what.ends_with("/reset-password-enrollment") => Some(Reply(200, Vec::new())),
        _ => user.common(call),
    });
    let engine = mock.engine("one");

    // A link nobody asked for, then one with another state.
    let mut events = engine.events();
    let page = wait(engine.sso_url(mock.server(), EMAIL.into(), "acme".into())).unwrap();
    let forged = "bitwarden://sso-callback?code=evil&state=other".to_owned();
    wait(engine.handle_callback_url(forged)).unwrap();
    assert!(matches!(outcome(&mut events), Err(Error::Invalid(_))));
    // No second factor was asked for, and nobody sees what a link says.
    for link in [
        "bitwarden://duo-callback?code=evil&state=other",
        "bitwarden://webauthn-callback?data=evil",
        "bitwarden://sso-callback?error=evil",
    ] {
        match wait(engine.handle_callback_url(link.into())) {
            Err(Error::Invalid(reason)) => assert!(!reason.contains("evil"), "{reason}"),
            other => panic!("{link}: {other:?}"),
        }
    }
    assert!(mock.all("POST /identity/connect/token").is_empty());

    let link = format!(
        "bitwarden://sso-callback?code=the-code&state={}",
        parameter(&page, "state")
    );
    wait(engine.handle_callback_url(link)).unwrap();
    match outcome(&mut events) {
        Ok(LoginStep::SetPassword {
            organization,
            policy,
        }) => {
            assert_eq!(
                (organization.as_str(), policy.unwrap().min_length),
                ("acme", 12)
            );
        }
        other => panic!("{other:?}"),
    }
    let form = mock.last("POST /identity/connect/token").form();
    assert_eq!(
        (form["grant_type"].as_str(), form["code"].as_str()),
        ("authorization_code", "the-code")
    );
    let challenge = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(&form["code_verifier"]));
    assert_eq!(parameter(&page, "codeChallenge"), challenge);

    assert_eq!(done(wait(engine.set_password(PASSWORD.into(), None))), id);
    let body = mock.last("POST /api/accounts/set-password").json();
    assert_eq!(body["orgIdentifier"], "acme");
    let user_key = engine.user_key(id).unwrap();
    let wrapped: EncString = body["keys"]["encryptedPrivateKey"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let key = SymmetricKey::from_bytes(&user_key).unwrap();
    let private = PrivateKey::unwrap_with(&key, &wrapped).unwrap();
    assert_eq!(
        body["keys"]["publicKey"],
        private.public_key().to_base64().unwrap()
    );
    // The organization can recover the account.
    let enrolled = mock.last(&format!(
        "PUT /api/organizations/{ORGANIZATION}/users/{id}/reset-password-enrollment"
    ));
    let shared = enrolled.json()["resetPasswordKey"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        recovery
            .open(&shared, SharedKeyPurpose::AccountRecovery)
            .unwrap()
            == key
    );
    unlocks(&engine, id, PASSWORD).unwrap();
}

#[test]
fn key_connector_for_a_new_and_a_known_user() {
    let user = User::new();
    let id = user.id;
    let mut connector_key = None;
    let mut user = user;
    let mock = Mock::start(move |call, port| match call.what.as_str() {
        "POST /identity/connect/token" => {
            user.answer["UserDecryptionOptions"]["KeyConnectorOption"] =
                json!({ "KeyConnectorUrl": format!("http://127.0.0.1:{port}/connector/") });
            Some(user.token())
        }
        "POST /connector/user-keys" => {
            connector_key = Some(call.json()["key"].clone());
            Some(Reply(200, Vec::new()))
        }
        "GET /connector/user-keys" => connector_key.as_ref().map(|key| ok(json!({ "key": key }))),
        "POST /api/accounts/set-key-connector-key" => {
            let body = call.json();
            user.answer["Key"] = body["key"].clone();
            user.set_private(body["keys"]["encryptedPrivateKey"].as_str().unwrap());
            Some(Reply(200, Vec::new()))
        }
        _ => user.common(call),
    });
    let first = mock.engine("one");
    match mock.sso(&first, EMAIL) {
        Ok(LoginStep::ConfirmKeyConnector { url }) => assert!(url.contains("/connector")),
        other => panic!("{other:?}"),
    }
    assert!(
        mock.all("POST /connector/user-keys").is_empty(),
        "not before the user agreed"
    );
    assert_eq!(done(wait(first.confirm_key_connector(true))), id);

    let second = mock.engine("two");
    assert_eq!(done(mock.sso(&second, EMAIL)), id);
    assert_eq!(*first.user_key(id).unwrap(), *second.user_key(id).unwrap());
    assert!(!second.active().unwrap().methods.master_password);
}

/// Plays the approving side of `request_decryption`.
fn approve(call: &Call, key: &SymmetricKey, public: &mut Option<String>) -> Option<Reply> {
    match call.what.as_str() {
        "POST /api/auth-requests" | "POST /api/auth-requests/admin-request" => {
            *public = call.json()["publicKey"].as_str().map(str::to_owned);
            Some(ok(json!({ "id": Uuid::new_v4() })))
        }
        what if what.starts_with("GET /api/auth-requests/") && what.ends_with("/response") => {
            assert!(!call.query["code"].is_empty());
            let public = PublicKey::from_base64(public.as_ref()?).unwrap();
            let shared = public.share(key, SharedKeyPurpose::AuthRequest).unwrap();
            Some(ok(json!({
                "requestApproved": true, "responseDate": "2030-01-01T00:00:00Z", "key": shared,
            })))
        }
        _ => None,
    }
}

/// Without a keyring this device cannot be trusted, so somebody has to
/// approve each sign-in, but everything else works.
#[test]
fn trusted_devices_without_a_keyring() {
    let key = SymmetricKey::generate();
    let mut user = User::with_password(PASSWORD, &key, &PrivateKey::generate().unwrap());
    user.answer["UserDecryptionOptions"]["TrustedDeviceOption"] =
        json!({ "HasAdminApproval": true, "HasLoginApprovingDevice": true });
    let id = user.id;
    let (server_key, mut public) = (key.clone(), None);
    let mock = Mock::start(move |call, _| {
        if call.what == "POST /identity/connect/token" {
            return Some(user.token());
        }
        approve(call, &server_key, &mut public).or_else(|| user.common(call))
    });
    for admin in [false, true] {
        let engine = mock.engine(if admin { "admin" } else { "device" });
        match mock.sso(&engine, EMAIL) {
            Ok(LoginStep::Decryption(options)) => {
                assert!(
                    options.another_device && options.admin_approval && options.master_password
                );
            }
            other => panic!("{other:?}"),
        }
        let mut events = engine.events();
        let request = wait(engine.request_decryption(admin)).unwrap();
        assert_eq!(
            (request.admin, request.fingerprint.split('-').count()),
            (admin, 5)
        );
        assert_eq!(done(outcome(&mut events)), id);
        assert_eq!(*engine.user_key(id).unwrap(), *key.encode());
        unlocks(&engine, id, PASSWORD).unwrap();
    }
    assert_eq!(mock.all("POST /api/auth-requests/admin-request").len(), 1);

    let engine = mock.engine("password");
    assert!(matches!(
        mock.sso(&engine, EMAIL),
        Ok(LoginStep::Decryption(_))
    ));
    let wrong = wait(engine.decrypt_with_password("wrong".into(), true));
    assert!(matches!(wrong, Err(Error::WrongPassword)));
    assert_eq!(
        done(wait(engine.decrypt_with_password(PASSWORD.into(), true))),
        id
    );
}

/// An account with a vault must never get a second user key.
#[test]
fn an_account_keeps_its_key() {
    for offboarding in [true, false] {
        let key = SymmetricKey::generate();
        let mut user = User::new();
        user.set_private(
            &PrivateKey::generate()
                .unwrap()
                .wrap_with(&key)
                .unwrap()
                .to_string(),
        );
        if offboarding {
            user.answer["UserDecryptionOptions"]["TrustedDeviceOption"] =
                json!({ "IsTdeOffboarding": true });
        }
        let mock = Mock::start(move |call, _| match call.what.as_str() {
            "POST /identity/connect/token" => Some(user.token()),
            _ => user.common(call),
        });
        let engine = mock.engine("one");
        assert!(matches!(mock.sso(&engine, EMAIL), Err(Error::Invalid(_))));
        assert!(wait(engine.set_password(PASSWORD.into(), None)).is_err());
        assert!(mock.all("POST /api/accounts/set-password").is_empty());
    }
}

/// The answer comes back from the browser, long after the box was ticked.
#[test]
fn a_security_key_in_the_browser_can_remember_the_device() {
    for remember in [true, false] {
        let key = SymmetricKey::generate();
        let user = User::with_password(PASSWORD, &key, &PrivateKey::generate().unwrap());
        let mock = Mock::start(move |call, _| match call.what.as_str() {
            "POST /identity/connect/token" if call.form().contains_key("twoFactorToken") => {
                Some(user.token())
            }
            "POST /identity/connect/token" => Some(refused(json!({
                "error": "invalid_grant",
                "error_description": "Two factor required.",
                "TwoFactorProviders": ["7"],
                "TwoFactorProviders2": { "7": { "challenge": "abc" } },
            }))),
            _ => user.common(call),
        });
        let engine = mock.engine("one");
        let step = mock.login(&engine, EMAIL, PASSWORD).unwrap();
        assert!(matches!(step, LoginStep::TwoFactor { .. }), "{step:?}");
        wait(engine.two_factor_browser_url(TwoFactorMethod::WebAuthn, remember)).unwrap();
        let mut events = engine.events();
        wait(engine.handle_callback_url("bitwarden://webauthn-callback?data=signed".into()))
            .unwrap();
        done(outcome(&mut events));
        let form = mock.last("POST /identity/connect/token").form();
        let wanted = if remember { "1" } else { "0" };
        assert_eq!(form["twoFactorRemember"], wanted);
        assert_eq!(form["twoFactorToken"], "signed");
    }
}

/// Signs in twice, the second time with the token of the first. Then the
/// server refuses the token, which has to be gone afterwards.
fn remembers_the_device(open: impl Fn(&Mock) -> Engine, in_file: bool) {
    let key = SymmetricKey::generate();
    let user = User::with_password(PASSWORD, &key, &PrivateKey::generate().unwrap());
    let id = user.id;
    let expired = Arc::new(AtomicBool::new(false));
    let refuse = expired.clone();
    let mock = Mock::start(move |call, _| match call.what.as_str() {
        "POST /identity/connect/token" => {
            let form = call.form();
            Some(match form.get("twoFactorToken").map(String::as_str) {
                Some("123456") => {
                    let mut user = user.clone();
                    user.answer["TwoFactorToken"] = json!("skips-the-second-step");
                    user.token()
                }
                Some("skips-the-second-step") if !refuse.load(Ordering::Relaxed) => user.token(),
                _ => refused(json!({ "TwoFactorProviders2": { "0": null } })),
            })
        }
        _ => user.common(call),
    });
    let index = || std::fs::read_to_string(mock.paths("one").data.join("accounts.json")).unwrap();
    let engine = open(&mock);
    let step = mock.login(&engine, EMAIL, PASSWORD);
    assert!(matches!(step, Ok(LoginStep::TwoFactor(_))), "{step:?}");
    let code = engine.answer_two_factor(TwoFactorAnswer {
        method: TwoFactorMethod::Authenticator,
        code: "123456".into(),
        remember: true,
    });
    assert_eq!(done(wait(code)), id);
    assert_eq!(index().contains("skips-the-second-step"), in_file);
    drop(engine);
    let engine = open(&mock);
    assert_eq!(done(mock.login(&engine, EMAIL, PASSWORD)), id);
    expired.store(true, Ordering::Relaxed);
    let step = mock.login(&engine, EMAIL, PASSWORD);
    assert!(matches!(step, Ok(LoginStep::TwoFactor(_))), "{step:?}");
    assert!(!index().contains(EMAIL), "the token is forgotten");
}

#[test]
fn without_a_keyring_a_file_remembers_the_device() {
    remembers_the_device(|mock| mock.engine("one"), true);
}

// -------------------------------------------------------- hostile servers

/// A server that wants the new user key names an emergency contact of its own,
/// or swaps the key of a real one after the user compared its fingerprint.
#[test]
fn a_new_user_key_goes_only_to_confirmed_people() {
    let key = SymmetricKey::generate();
    let user = User::with_password(PASSWORD, &key, &PrivateKey::generate().unwrap());
    let contact = PrivateKey::generate().unwrap();
    let public = Arc::new(Mutex::new(contact.public_key().to_base64().unwrap()));
    let shown = public.clone();
    let mock = Mock::start(move |call, _| match call.what.as_str() {
        "POST /identity/connect/token" => Some(user.token()),
        "GET /api/emergency-access/trusted" => Some(ok(json!({ "data": [
            { "id": Uuid::from_u128(5), "granteeId": Uuid::from_u128(6), "status": 2,
              "type": 0, "waitTimeDays": 1, "email": "bob@example.org" },
        ]}))),
        "GET /api/users/00000000-0000-0000-0000-000000000006/public-key" => {
            Some(ok(json!({ "publicKey": *shown.lock().unwrap() })))
        }
        "POST /api/accounts/key-management/rotate-user-account-keys" => {
            Some(Reply(200, Vec::new()))
        }
        _ => user.common(call),
    });
    const ROTATE: &str = "POST /api/accounts/key-management/rotate-user-account-keys";
    let engine = mock.engine("one");
    done(mock.login(&engine, EMAIL, PASSWORD));
    let change = |confirmed| {
        wait(engine.change_password(
            PASSWORD.into(),
            "a new master password".into(),
            None,
            Some(confirmed),
        ))
    };
    assert!(matches!(
        change(Vec::new()),
        Err(Error::Tampered(Tampering::Unconfirmed))
    ));
    let people = wait(engine.key_recipients()).unwrap();
    assert_eq!(people.len(), 1);
    assert_eq!(people[0].name, "bob@example.org");
    let own = PrivateKey::generate().unwrap().public_key();
    let real = std::mem::replace(&mut *public.lock().unwrap(), own.to_base64().unwrap());
    assert!(matches!(
        change(people.clone()),
        Err(Error::Tampered(Tampering::Unconfirmed))
    ));
    assert!(mock.all(ROTATE).is_empty(), "nothing left the computer");

    *public.lock().unwrap() = real;
    // The rotation itself works. This server then forgets it, so what
    // follows it may fail.
    let _ = change(people);
    let sent = mock.last(ROTATE).json();
    let shared = sent["accountUnlockData"]["emergencyAccessUnlockData"][0]["keyEncrypted"]
        .as_str()
        .unwrap()
        .to_owned();
    let new = contact
        .open(&shared, SharedKeyPurpose::EmergencyAccess)
        .unwrap();
    assert_ne!(*new.encode(), *key.encode());
}

/// The server also controls what a sync stores, and when a session ends.
#[test]
fn a_known_account_gets_no_weaker_key_derivation() {
    for way in ["again", "signed out", "sync", "email"] {
        let key = SymmetricKey::generate();
        let user = User::with_password(PASSWORD, &key, &PrivateKey::generate().unwrap());
        let id = user.id;
        let hostile = Arc::new(AtomicBool::new(false));
        let turned = hostile.clone();
        let mock = Mock::start(move |call, _| {
            let hostile = turned.load(Ordering::SeqCst);
            match call.what.as_str() {
                "POST /identity/connect/token" => Some(user.token()),
                "POST /identity/accounts/prelogin/password" if hostile => {
                    Some(ok(json!({ "kdf": 0, "kdfIterations": 5000 })))
                }
                "GET /api/accounts/revision-date" if hostile => Some(ok(json!(99))),
                what if hostile && what.starts_with("GET /api/sync") => {
                    let Reply(status, body) = user.common(call)?;
                    let mut body: Value = serde_json::from_slice(&body).unwrap();
                    if way == "email" {
                        body["profile"]["email"] = json!("other@example.org");
                    }
                    body["userDecryption"] = json!({ "masterPasswordUnlock": {
                        "kdf": { "kdfType": 0, "iterations": 5000 },
                        "masterKeyWrappedUserKey": "2.a|b|c",
                        "salt": EMAIL,
                    }});
                    Some(Reply(status, body.to_string().into_bytes()))
                }
                _ => user.common(call),
            }
        });
        let engine = mock.engine("one");
        done(mock.login(&engine, EMAIL, PASSWORD));
        hostile.store(true, Ordering::SeqCst);
        match way {
            "signed out" => wait(engine.sign_out(id)).unwrap(),
            "sync" | "email" => {
                wait(engine.sync()).unwrap();
                let email = &engine.accounts()[0].email;
                assert_eq!(email == EMAIL, way == "sync");
            }
            _ => {}
        }
        let refused = mock.login(&engine, EMAIL, PASSWORD);
        assert!(
            matches!(refused, Err(Error::Tampered(Tampering::WeakerPassword))),
            "{way}: {refused:?}"
        );
        assert_eq!(mock.all("POST /identity/connect/token").len(), 1, "{way}");
    }
}

#[test]
fn a_second_server_cannot_replace_an_account() {
    let key = SymmetricKey::generate();
    let user = User::with_password(PASSWORD, &key, &PrivateKey::generate().unwrap());
    let id = user.id;
    let [good, bad] = [user.clone(), user].map(|user| {
        Mock::start(move |call, _| match call.what.as_str() {
            "POST /identity/connect/token" => Some(user.token()),
            _ => user.common(call),
        })
    });
    let engine = good.engine("one");
    done(good.login(&engine, EMAIL, PASSWORD));
    assert!(matches!(
        bad.login(&engine, EMAIL, PASSWORD),
        Err(Error::Invalid(_))
    ));
    let server = format!("127.0.0.1:{}", good.port);
    assert_eq!(engine.accounts().len(), 1);
    assert_eq!(engine.active().unwrap().server_name, server);
    unlocks(&engine, id, PASSWORD).unwrap();
    // The same server with another spelling is no second server.
    done(wait(engine.login(PasswordLogin {
        server: Server::SelfHosted(SelfHosted {
            base: format!("HTTP://{server}/"),
            ..Default::default()
        }),
        email: EMAIL.into(),
        password: PASSWORD.into(),
        remember_email: false,
    })));
}

/// The newest key state seen is on disk, so a restart does not forget it.
#[test]
fn older_account_keys_are_refused_after_a_restart() {
    let key = SymmetricKey::generate();
    let user = User::with_password(PASSWORD, &key, &PrivateKey::generate().unwrap());
    let id = user.id;
    let mock = Mock::start(move |call, _| match call.what.as_str() {
        "POST /identity/connect/token" => Some(user.token()),
        _ => user.common(call),
    });
    let engine = mock.engine("one");
    done(mock.login(&engine, EMAIL, PASSWORD));
    drop(engine);

    let mut changed = 0;
    let mut folders = vec![mock.paths("one").data];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
                continue;
            }
            let Ok(mut file) = serde_json::from_slice::<Value>(&std::fs::read(&path).unwrap())
            else {
                continue;
            };
            if let Some(version) = file.get_mut("security_version") {
                assert_eq!(*version, json!(0));
                *version = json!(5);
                std::fs::write(&path, file.to_string()).unwrap();
                changed += 1;
            }
        }
    }
    assert_eq!(changed, 1);
    let engine = mock.engine("one");
    let old = |refused: &Result<_>| matches!(refused, Err(Error::Tampered(Tampering::OlderKeys)));
    assert!(old(&wait(engine.unlock_with_password(id, PASSWORD.into()))));
    assert!(matches!(engine.user_key(id), Err(Error::Locked)));
    // Nor by signing in, before or after a sign-out.
    assert!(old(&mock.login(&engine, EMAIL, PASSWORD).map(|_| ())));
    wait(engine.sign_out(id)).unwrap();
    assert!(old(&mock.login(&engine, EMAIL, PASSWORD).map(|_| ())));
    assert!(engine.vault().is_none());
}

/// The password hash must not follow a redirect.
#[test]
fn a_redirect_is_refused() {
    let mock = Mock::start(|_, _| Some(Reply(307, Vec::new())));
    let engine = mock.engine("one");
    let refused = mock.login(&engine, EMAIL, PASSWORD);
    assert!(matches!(refused, Err(Error::Redirected(_))), "{refused:?}");
}

// ------------------------------------------------------- the SDK's accounts

fn vectors(folder: &str) -> Vec<Value> {
    let root =
        PathBuf::from(std::env::var("FASTWARDEN_TEST_VECTORS").expect("FASTWARDEN_TEST_VECTORS"));
    let files = std::fs::read_dir(root.join(folder)).expect("the vectors");
    files
        .map(|file| serde_json::from_slice(&std::fs::read(file.unwrap().path()).unwrap()).unwrap())
        .collect()
}

fn text(value: &Value) -> &str {
    value.as_str().expect("text")
}

fn vector_kdf(value: &Value) -> Value {
    let argon = &value["argon2id"];
    match argon.is_object() {
        true => json!({
            "kdfType": 1, "iterations": argon["iterations"], "memory": argon["memory"],
            "parallelism": argon["parallelism"],
        }),
        false => json!({ "kdfType": 0, "iterations": value["pBKDF2"]["iterations"] }),
    }
}

/// The vector as a server would hold it.
fn vector_user(vector: &Value) -> User {
    let account = &vector["account"];
    let raw = &vector["rawCryptographicState"];
    let state = &account["accountCryptographicState"];
    let (v1, v2) = (&state["V1"], &state["V2"]);
    let mut user = User::new();
    user.id = text(&account["userId"]).parse().unwrap();
    user.answer["UserDecryptionOptions"] = json!({ "HasMasterPassword": false });
    for method in vector["unlockMethods"].as_array().unwrap() {
        let password = &method["masterPasswordUnlock"]["master_password_unlock"];
        if password.is_object() {
            user.answer["UserDecryptionOptions"] = json!({
                "HasMasterPassword": true,
                "MasterPasswordUnlock": {
                    "salt": password["salt"], "kdf": vector_kdf(&password["kdf"]),
                    "masterKeyWrappedUserKey": password["masterKeyWrappedUserKey"],
                },
            });
        }
        if method["keyConnector"].is_object() {
            user.answer["key"] = method["keyConnector"]["user_key"].clone();
        }
        if method["deviceKey"].is_object() {
            user.answer["UserDecryptionOptions"]["TrustedDeviceOption"] =
                json!({ "HasLoginApprovingDevice": true });
        }
    }
    let (wrapped, keys) = match v2.is_object() {
        true => (
            &v2["private_key"],
            json!({
                "publicKeyEncryptionKeyPair": {
                    "wrappedPrivateKey": v2["private_key"], "publicKey": raw["publicKey"],
                    "signedPublicKey": v2["signed_public_key"],
                },
                "signatureKeyPair": {
                    "wrappedSigningKey": v2["signing_key"], "verifyingKey": raw["verifyingKey"],
                },
                "securityState": {
                    "securityState": v2["security_state"],
                    "securityVersion": account["securityVersion"],
                },
            }),
        ),
        false => (&v1["private_key"], Value::Null),
    };
    user.answer["privateKey"] = wrapped.clone();
    user.answer["accountKeys"] = keys.clone();
    let organizations: Vec<_> = account["organizationKeys"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(id, key)| json!({ "id": id, "name": "Acme", "key": key, "enabled": true, "status": 2, "type": 0 }))
        .collect();
    let sealed = |name: &str| -> Vec<Value> {
        let list = vector["vault"][name].as_array().into_iter().flatten();
        list.map(|entry| entry["encrypted"].clone()).collect()
    };
    user.sync = json!({
        "profile": {
            "id": user.id, "email": account["email"], "privateKey": wrapped, "accountKeys": keys,
            "organizations": organizations,
        },
        "ciphers": sealed("ciphers"), "folders": sealed("folders"), "sends": sealed("sends"),
        "collections": [], "policies": [],
    });
    user
}

fn compare_with_vector(vault: &Vault, vector: &Value) {
    let plain = |name: &str| -> Vec<Value> {
        let list = vector["vault"][name].as_array().into_iter().flatten();
        list.map(|entry| entry["decrypted"].clone()).collect()
    };
    let ciphers = plain("ciphers");
    assert_eq!(vault.ciphers.len(), ciphers.len());
    for wanted in &ciphers {
        let cipher = vault
            .cipher(text(&wanted["id"]).parse().unwrap())
            .expect("the item");
        assert!(!cipher.broken);
        assert_eq!(cipher.name, text(&wanted["name"]));
        assert_eq!(
            cipher.notes.expose(),
            wanted["notes"].as_str().unwrap_or_default()
        );
        let CipherData::Login(login) = &cipher.data else {
            panic!("{:?}", cipher.kind())
        };
        assert_eq!(login.username.as_str(), text(&wanted["login"]["username"]));
        assert_eq!(login.password.expose(), text(&wanted["login"]["password"]));
        let names: Vec<_> = cipher
            .attachments
            .iter()
            .map(|file| file.file_name.as_str())
            .collect();
        let files = wanted["attachments"].as_array().into_iter().flatten();
        assert_eq!(
            names,
            files
                .map(|file| text(&file["fileName"]))
                .collect::<Vec<_>>()
        );
    }
    let folders: Vec<_> = plain("folders")
        .iter()
        .map(|folder| folder["name"].clone())
        .collect();
    assert_eq!(
        json!(
            vault
                .folders
                .iter()
                .map(|folder| &folder.name)
                .collect::<Vec<_>>()
        ),
        json!(folders)
    );
    for wanted in plain("sends") {
        let send = vault
            .sends
            .iter()
            .find(|send| send.name == text(&wanted["name"]))
            .unwrap();
        let SendContent::Text { text: content, .. } = &send.content else {
            panic!("a text")
        };
        assert_eq!(content.expose(), text(&wanted["text"]["text"]));
    }
    assert_eq!(
        vault.organizations.len(),
        vector["account"]["organizationKeys"]
            .as_object()
            .map_or(0, |keys| keys.len())
    );
}

/// Signs in to every account of the vectors, reads all of it, and writes.
#[test]
#[ignore = "needs a checkout of sdk-internal"]
fn accounts_of_the_official_sdk() {
    let mut count = 0;
    for vector in vectors("users") {
        let name = text(&vector["name"]).to_owned();
        println!("{name}");
        let user = vector_user(&vector);
        let (id, email) = (user.id, text(&vector["account"]["email"]).to_owned());
        let user_key =
            SymmetricKey::from_base64(text(&vector["rawCryptographicState"]["userKey"])).unwrap();
        let connector = vector["unlockMethods"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|method| {
                method["keyConnector"]["master_key"]
                    .as_str()
                    .map(str::to_owned)
            });
        let has_connector = connector.is_some();
        let (server_key, mut public, kdf) = (
            user_key.clone(),
            None,
            vector_kdf(&vector["account"]["kdf"]),
        );
        let mut user = user;
        let mock = Mock::start(move |call, port| match call.what.as_str() {
            "POST /identity/accounts/prelogin/password" => Some(ok(json!({ "kdfSettings": kdf }))),
            "POST /identity/connect/token" => {
                if connector.is_some() {
                    user.answer["UserDecryptionOptions"]["KeyConnectorOption"] =
                        json!({ "KeyConnectorUrl": format!("http://127.0.0.1:{port}/connector") });
                }
                Some(user.token())
            }
            "GET /connector/user-keys" => Some(ok(json!({ "key": connector }))),
            "POST /api/ciphers" => {
                let mut item = call.json();
                item["id"] = json!(Uuid::new_v4());
                for date in ["creationDate", "revisionDate"] {
                    item[date] = json!("2030-01-01T00:00:00Z");
                }
                user.sync["ciphers"]
                    .as_array_mut()
                    .unwrap()
                    .push(item.clone());
                Some(ok(item))
            }
            _ => approve(call, &server_key, &mut public).or_else(|| user.common(call)),
        });
        let engine = mock.engine("one");
        let password = vector["account"]["password"].as_str();
        match password {
            Some(password) => assert_eq!(done(mock.login(&engine, &email, password)), id),
            None if has_connector => assert_eq!(done(mock.sso(&engine, &email)), id),
            None => {
                assert!(matches!(
                    mock.sso(&engine, &email),
                    Ok(LoginStep::Decryption(_))
                ));
                let mut events = engine.events();
                wait(engine.request_decryption(false)).unwrap();
                assert_eq!(done(outcome(&mut events)), id);
            }
        }
        assert_eq!(*engine.user_key(id).unwrap(), *user_key.encode());
        assert_eq!(
            engine.fingerprint().as_deref(),
            vector["rawCryptographicState"]["fingerprint"].as_str()
        );
        compare_with_vector(&engine.vault().unwrap(), &vector);

        // A new item in the form this account uses, read back by a sync.
        let mut item = Cipher::new(CipherData::Login(Login {
            username: "written".into(),
            password: "by-fastwarden".into(),
            ..Default::default()
        }));
        item.name = "Written".into();
        let saved = wait(engine.save_cipher(item)).unwrap();
        let sent = mock.last("POST /api/ciphers").json();
        let sealed = vector["account"]["securityVersion"].as_u64().unwrap_or(0) >= 2;
        assert_eq!(
            sent["data"].is_string(),
            sealed,
            "{name}: sealed as one blob"
        );
        assert_eq!(sent["login"].is_object(), !sealed);
        assert!(
            !String::from_utf8_lossy(&mock.last("POST /api/ciphers").body)
                .contains("by-fastwarden")
        );
        wait(engine.sync()).unwrap();
        assert_eq!(
            engine.vault().unwrap().cipher(saved.id.unwrap()),
            Some(&saved)
        );

        if let Some(password) = password {
            unlocks(&engine, id, password).unwrap();
            assert_eq!(
                engine.vault().unwrap().ciphers.len(),
                1 + vector["vault"]["ciphers"].as_array().unwrap().len()
            );
            // A PIN opens it again, with either kind of user key.
            wait(engine.set_pin(Some("4321".into()))).unwrap();
            wait(engine.lock(id)).unwrap();
            wait(engine.unlock_with_pin(id, "4321".into())).unwrap();
            assert_eq!(*engine.user_key(id).unwrap(), *user_key.encode());
        }
        count += 1;
    }
    assert!(count >= 10);
}

/// Files from before 2018 are encrypted with the user key itself. Sharing one
/// has to encrypt it again.
#[test]
#[ignore = "needs a checkout of sdk-internal"]
fn an_old_attachment_is_encrypted_again() {
    let vector = vectors("users")
        .into_iter()
        .find(|v| v["name"] == "v1-pbkdf2-password")
        .unwrap();
    let entry = vector["vault"]["ciphers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["decrypted"]["name"] == "Attachment v0")
        .unwrap()
        .clone();
    let old_file = text(&entry["encrypted"]["attachments"][0]["id"]).to_owned();
    let contents = entry["keys"]["attachments"][&old_file]["contents"].clone();
    let expected = decode_base64(text(&contents["decrypted"])).unwrap();
    let organization = text(&json!(
        vector["account"]["organizationKeys"]
            .as_object()
            .unwrap()
            .keys()
            .next()
            .unwrap()
    ))
    .to_owned();
    let mut item = entry["encrypted"].clone();
    let cipher: Uuid = text(&item["id"]).parse().unwrap();
    let mut user = vector_user(&vector);
    let id = user.id;
    let kdf = vector_kdf(&vector["account"]["kdf"]);
    let mut stored: HashMap<String, Vec<u8>> = HashMap::from([(
        old_file.clone(),
        decode_base64(text(&contents["encrypted"])).unwrap(),
    )]);
    let base = format!("/api/ciphers/{cipher}");
    let mock = Mock::start(move |call, port| {
        let (method, path) = call.what.split_once(' ').unwrap();
        if let Some(file) = path.strip_prefix("/files/") {
            return stored.get(file).map(|bytes| Reply(200, bytes.clone()));
        }
        let rest = path.strip_prefix(&base);
        Some(match (method, rest) {
            ("GET", Some("")) => ok(item.clone()),
            ("POST", Some("/attachment/v2")) => {
                let body = call.json();
                item["attachments"].as_array_mut().unwrap().push(json!({
                    "id": "new-file", "fileName": body["fileName"], "key": body["key"],
                    "size": body["fileSize"].to_string(),
                }));
                ok(json!({ "attachmentId": "new-file", "fileUploadType": 0, "url": "" }))
            }
            ("POST", Some("/attachment/new-file")) => {
                stored.insert("new-file".into(), form_file(&call.body));
                Reply(200, Vec::new())
            }
            ("GET", Some(rest)) if rest.starts_with("/attachment/") => {
                let file = &rest["/attachment/".len()..];
                ok(json!({ "id": file, "url": format!("http://127.0.0.1:{port}/files/{file}") }))
            }
            ("DELETE", Some(rest)) if rest.starts_with("/attachment/") => {
                let file = &rest["/attachment/".len()..];
                stored.remove(file);
                item["attachments"]
                    .as_array_mut()
                    .unwrap()
                    .retain(|entry| entry["id"] != file);
                Reply(200, Vec::new())
            }
            ("PUT", Some("/share")) => {
                let body = call.json();
                let shared = &body["cipher"];
                for name in ["name", "login", "organizationId", "key", "notes"] {
                    item[name] = shared[name].clone();
                }
                let file = &shared["attachments2"]["new-file"];
                item["attachments"][0]["key"] = file["key"].clone();
                item["attachments"][0]["fileName"] = file["fileName"].clone();
                ok(item.clone())
            }
            ("POST", None) if path == "/identity/accounts/prelogin/password" => {
                ok(json!({ "kdfSettings": kdf }))
            }
            ("POST", None) if path == "/identity/connect/token" => user.token(),
            _ => {
                user.sync["ciphers"] = json!([item]);
                return user.common(call);
            }
        })
    });
    let engine = mock.engine("one");
    let password = text(&vector["account"]["password"]);
    assert_eq!(
        done(mock.login(&engine, text(&vector["account"]["email"]), password)),
        id
    );
    let before = mock.folder.join("before.txt");
    wait(engine.save_attachment(cipher, old_file.clone(), before.clone(), |_| {})).unwrap();
    assert_eq!(std::fs::read(&before).unwrap(), expected);

    let organization: Uuid = organization.parse().unwrap();
    wait(engine.share(vec![cipher], organization, Vec::new())).unwrap();
    let vault = engine.vault().unwrap();
    let shared = vault.cipher(cipher).unwrap();
    assert_eq!(
        (shared.organization_id, shared.broken),
        (Some(organization), false)
    );
    assert_eq!(
        (
            shared.attachments.len(),
            shared.attachments[0].file_name.as_str()
        ),
        (1, "secret.txt")
    );
    assert_eq!(
        mock.all(&format!(
            "DELETE /api/ciphers/{cipher}/attachment/{old_file}"
        ))
        .len(),
        1
    );
    let after = mock.folder.join("after.txt");
    wait(engine.save_attachment(cipher, "new-file".into(), after.clone(), |_| {})).unwrap();
    assert_eq!(std::fs::read(&after).unwrap(), expected);
}

/// The content of the last part of a multipart form.
fn form_file(body: &[u8]) -> Vec<u8> {
    let find = |needle: &[u8], from: usize| {
        body[from..]
            .windows(needle.len())
            .position(|part| part == needle)
            .unwrap()
            + from
    };
    let end_of_first_line = find(b"\r\n", 0);
    let boundary = [b"\r\n", &body[..end_of_first_line]].concat();
    let start = find(b"\r\n\r\n", 0) + 4;
    body[start..find(&boundary, start)].to_vec()
}

/// Sends the first five characters of the hash of "password", and asks for
/// the icon of a well-known site. Nothing else leaves the computer.
#[test]
#[ignore = "asks real services on the internet"]
fn breaches_and_icons() {
    let mock = Mock::start(|_, _| None);
    let engine = mock.engine("one");
    assert!(wait(engine.breach_count("password".into())).unwrap() > 1_000_000);
    assert_eq!(
        wait(engine.breach_count(Uuid::new_v4().to_string().into())).unwrap(),
        0
    );
    let icon = wait(engine.icon("https://github.com/login".into()));
    assert!(!matches!(icon, WebsiteIcon::None), "{icon:?}");
}

// ------------------------------------------------------------- the keyring

/// `dbus-run-session` puts its bus below the temporary folder. The bus of a
/// real session is refused, because the user's keyring is behind it.
fn private_bus() {
    let bus = std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap_or_default();
    assert!(
        std::env::var_os("FASTWARDEN_TEST_KEYRING").is_some() && bus.starts_with("unix:path=/tmp/"),
        "run this inside dbus-run-session with a keyring of its own, and set FASTWARDEN_TEST_KEYRING"
    );
}

#[test]
#[ignore = "needs a private session bus with a keyring"]
fn the_keyring_holds_the_keys() {
    private_bus();
    let user = User::new();
    let id = user.id;
    let mut user = user;
    user.answer["UserDecryptionOptions"]["TrustedDeviceOption"] = json!({});
    let mock = Mock::start(move |call, _| {
        if call.what.ends_with("/keys") && call.what.starts_with("PUT /api/devices/") {
            let body = call.json();
            user.answer["UserDecryptionOptions"]["TrustedDeviceOption"] = json!({
                "EncryptedPrivateKey": body["encryptedPrivateKey"],
                "EncryptedUserKey": body["encryptedUserKey"],
            });
            return Some(Reply(200, Vec::new()));
        }
        match call.what.as_str() {
            "POST /identity/connect/token" => Some(user.token()),
            "POST /api/accounts/keys" => {
                user.set_private(call.json()["encryptedPrivateKey"].as_str().unwrap());
                Some(Reply(200, Vec::new()))
            }
            _ => user.common(call),
        }
    });
    let open = || Engine::open(mock.paths("one")).unwrap();
    let file = mock.paths("one").data.join(format!("{id}.json"));
    let stored = || std::fs::read_to_string(&file).unwrap();

    // A new user: the keys are made here and the device is trusted.
    let engine = open();
    assert_eq!(done(mock.sso(&engine, EMAIL)), id);
    let key = engine.user_key(id).unwrap();
    assert!(
        !stored().contains("\"refresh\""),
        "the token is in the keyring, not in the file"
    );

    // System unlock.
    // Nobody can type a password first, so the entry is the key.
    wait(engine.set_system_unlock(true)).unwrap();
    assert_eq!(system_unlock_entry(id).unwrap(), *key);
    engine.update_lock_settings(|settings| settings.password_on_restart = false);
    wait(engine.lock(id)).unwrap();
    assert_eq!(engine.active().unwrap().state, LockState::Locked);
    wait(engine.unlock_with_system(id)).unwrap();
    assert_eq!(*engine.user_key(id).unwrap(), *key);

    // After a restart it is locked, and the keyring opens it and has the token.
    drop(engine);
    let engine = open();
    assert_eq!(engine.active().unwrap().state, LockState::Locked);
    wait(engine.unlock_with_system(id)).unwrap();
    wait(engine.sync()).unwrap();
    assert_eq!(
        mock.last("POST /identity/connect/token").form()["refresh_token"],
        "refresh"
    );

    // "Never" stays open over a restart, and stops doing so.
    engine.update_lock_settings(|settings| settings.timeout = Timeout::Never);
    until("the key in the keyring", || {
        stored().contains("\"stays_unlocked\":true")
    });
    drop(engine);
    let engine = open();
    until("the account opens itself", || {
        engine.active().unwrap().state == LockState::Unlocked
    });
    engine.update_lock_settings(|settings| settings.timeout = Timeout::Minutes(15));
    until("the key is gone", || {
        !stored().contains("\"stays_unlocked\":true")
    });
    wait(engine.set_system_unlock(false)).unwrap();

    // The device key survives signing out, so nobody has to approve.
    wait(engine.sign_out(id)).unwrap();
    assert_eq!(done(mock.sso(&engine, EMAIL)), id);
    assert_eq!(*engine.user_key(id).unwrap(), *key);
    // Removing the account takes it away.
    wait(engine.remove_account(id)).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert!(matches!(
        mock.sso(&engine, EMAIL),
        Ok(LoginStep::Decryption(_))
    ));
}

#[test]
#[ignore = "needs a private session bus with a keyring"]
fn the_keyring_remembers_the_device() {
    private_bus();
    remembers_the_device(|mock| Engine::open(mock.paths("one")).unwrap(), false);
}

/// What any program of the user can read.
fn system_unlock_entry(id: AccountId) -> Option<Vec<u8>> {
    wait(async move {
        let keyring = oo7::Keyring::host().await.unwrap();
        let id = id.to_string();
        let attributes = [("account", id.as_str()), ("entry", "system-unlock")];
        let items = keyring.search_items(&attributes).await.unwrap();
        assert!(items.len() <= 1);
        // It can be deleted between the search and this.
        let secret = items.first()?.secret().await.ok()?;
        Some(secret.as_bytes().to_vec())
    })
}

#[test]
#[ignore = "needs a private session bus with a keyring"]
fn the_keyring_alone_does_not_open_the_vault() {
    private_bus();
    let key = SymmetricKey::generate();
    let user = User::with_password(PASSWORD, &key, &PrivateKey::generate().unwrap());
    let id = user.id;
    let mock = Mock::start(move |call, _| match call.what.as_str() {
        "POST /identity/connect/token" => Some(user.token()),
        _ => user.common(call),
    });
    let open = || Engine::open(mock.paths("one")).unwrap();
    let raw = key.encode().to_vec();
    let offered = |engine: &Engine| engine.active().unwrap().methods.system;
    let opens = |engine: &Engine| {
        wait(engine.lock(id)).unwrap();
        wait(engine.unlock_with_system(id)).unwrap();
        assert_eq!(*engine.user_key(id).unwrap(), raw);
    };

    let engine = open();
    assert_eq!(done(mock.login(&engine, EMAIL, PASSWORD)), id);
    wait(engine.set_system_unlock(true)).unwrap();
    let first = system_unlock_entry(id).unwrap();
    assert_ne!(first, raw);
    opens(&engine);

    // The other half was in memory, so a restart takes the password again.
    drop(engine);
    let engine = open();
    assert!(!offered(&engine));
    assert!(wait(engine.unlock_with_system(id)).is_err());
    wait(engine.unlock_with_password(id, PASSWORD.into())).unwrap();
    until("system unlock is back", || offered(&engine));
    let second = system_unlock_entry(id).unwrap();
    assert!(second != first && second != raw);
    opens(&engine);

    // Without the password at each start, the keyring needs the key itself.
    engine.update_lock_settings(|settings| settings.password_on_restart = false);
    until("the key is in the keyring", || offered(&engine));
    assert_eq!(system_unlock_entry(id).unwrap(), raw);
    drop(engine);
    let engine = open();
    wait(engine.unlock_with_system(id)).unwrap();
    assert_eq!(*engine.user_key(id).unwrap(), raw);

    // And back: the key leaves the keyring.
    engine.update_lock_settings(|settings| settings.password_on_restart = true);
    until("the key left the keyring", || offered(&engine));
    assert_ne!(system_unlock_entry(id).unwrap(), raw);
    opens(&engine);

    // Signing in over it starts without system unlock.
    assert_eq!(done(mock.login(&engine, EMAIL, PASSWORD)), id);
    until("the old entry is gone", || {
        system_unlock_entry(id).is_none()
    });
    assert!(!offered(&engine));

    wait(engine.set_system_unlock(true)).unwrap();
    wait(engine.set_system_unlock(false)).unwrap();
    assert!(system_unlock_entry(id).is_none());
    wait(engine.remove_account(id)).unwrap();
}

#[test]
fn all_accounts_lock_the_same_way() {
    let mock = Mock::start(|_, _| None);
    let paths = mock.paths("one");
    std::fs::create_dir_all(&paths.data).unwrap();
    let file = |id: Uuid| paths.data.join(format!("{id}.json"));
    let read = |id| -> Value { serde_json::from_slice(&std::fs::read(file(id)).unwrap()).unwrap() };
    let (loose, strict) = (Uuid::from_u128(1), Uuid::from_u128(2));

    // As they were when each account had its own.
    for (id, timeout, password_on_restart) in [
        (loose, json!("Never"), false),
        (strict, json!({ "Minutes": 5 }), true),
    ] {
        let account = json!({
            "id": id, "email": "a@example.org", "pin_envelope": "on disk",
            "settings": { "timeout": timeout, "password_on_restart": password_on_restart },
        });
        std::fs::write(file(id), account.to_string()).unwrap();
    }
    let index =
        json!({ "device": Uuid::from_u128(3), "accounts": [loose, strict], "active": loose });
    std::fs::write(paths.data.join("accounts.json"), index.to_string()).unwrap();

    let engine = Engine::open_without_keyring(paths.clone()).unwrap();
    let shared = engine.lock_settings();
    assert_eq!(shared.timeout, Timeout::Minutes(5));
    assert!(shared.password_on_restart);

    engine.update_lock_settings(|settings| settings.timeout = Timeout::OnSleep);
    for id in [loose, strict] {
        let settings = &read(id)["settings"];
        assert_eq!(settings["timeout"], "OnSleep");
        assert_eq!(settings["password_on_restart"], true);
        // The password has to come first now, so no PIN may open it from the disk.
        assert_eq!(read(id)["pin_envelope"], Value::Null);
    }
    drop(engine);
    let engine = Engine::open_without_keyring(paths.clone()).unwrap();
    assert_eq!(engine.lock_settings().timeout, Timeout::OnSleep);
}

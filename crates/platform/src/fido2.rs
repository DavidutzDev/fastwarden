//! Two-factor login with a USB security key.
//!
//! The key signs for an origin, which has to be the web vault of the server, just
//! as if the user logged in there.

use std::{sync::mpsc as std_mpsc, thread, time::Duration};

use authenticator::{
    GetAssertionResult, Pin, StatusPinUv, StatusUpdate,
    authenticatorservice::{AuthenticatorService, SignArgs},
    ctap2::server::{
        AuthenticationExtensionsClientInputs, PublicKeyCredentialDescriptor, Transport,
        UserVerificationRequirement,
    },
    errors::{AuthenticatorError, PinError},
    statecallback::StateCallback,
};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_TIMEOUT: Duration = Duration::from_secs(300);

/// What to tell the user in the meantime.
#[derive(Debug)]
pub enum KeyEvent {
    /// The key blinks and waits for a touch.
    Touch,
    /// Several keys are plugged in. The user touches the one to use.
    SelectKey,
    /// The key wants its PIN.
    Pin {
        /// The last one was wrong.
        wrong: bool,
        attempts_left: Option<u8>,
        /// Dropping it gives up.
        reply: oneshot::Sender<Zeroizing<String>>,
    },
    /// The fingerprint did not match.
    WrongFingerprint { attempts_left: Option<u8> },
}

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("the server sent a challenge that makes no sense: {0}")]
    BadChallenge(String),
    /// The server names a site that is not its own, which a browser refuses too.
    #[error("the challenge is for {0}, which does not belong to this server")]
    WrongSite(String),
    #[error("cancelled")]
    Cancelled,
    #[error("the security key is locked after too many wrong PINs")]
    PinBlocked,
    #[error("the security key has no PIN, and the server asks for one")]
    PinNotSet,
    #[error("the security key failed: {0}")]
    Key(String),
}

impl From<AuthenticatorError> for KeyError {
    fn from(error: AuthenticatorError) -> Self {
        match error {
            AuthenticatorError::CancelledByUser => Self::Cancelled,
            AuthenticatorError::PinError(PinError::PinBlocked | PinError::PinAuthBlocked) => {
                Self::PinBlocked
            }
            AuthenticatorError::PinError(PinError::PinNotSet) => Self::PinNotSet,
            other => Self::Key(other.to_string()),
        }
    }
}

/// The options as the server sends them.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Challenge {
    challenge: String,
    rp_id: String,
    #[serde(default)]
    allow_credentials: Vec<Credential>,
    #[serde(default)]
    user_verification: Option<String>,
    /// In milliseconds.
    #[serde(default)]
    timeout: Option<u64>,
    #[serde(default)]
    extensions: Option<Extensions>,
}

#[derive(Debug, Deserialize)]
struct Credential {
    id: String,
}

#[derive(Debug, Deserialize)]
struct Extensions {
    #[serde(default)]
    appid: Option<String>,
}

struct Question {
    args: SignArgs,
    client_data: String,
    timeout: Duration,
}

/// Both alphabets, with or without padding.
fn decode(text: &str) -> Result<Vec<u8>, KeyError> {
    let text: String = text
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    BASE64_URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|error| KeyError::BadChallenge(error.to_string()))
}

/// `origin` such as `https://vault.example.com`, without a path.
fn origin(web_vault: &str) -> Option<(&str, &str)> {
    let scheme = web_vault.find("://")? + 3;
    let end = web_vault[scheme..]
        .find(['/', '?', '#'])
        .map_or(web_vault.len(), |end| scheme + end);
    let authority = &web_vault[scheme..end];
    let host = match authority.rfind(':') {
        Some(colon) if !authority.ends_with(']') => &authority[..colon],
        _ => authority,
    };
    let secure = web_vault.starts_with("https://") || host == "localhost";
    (secure && !host.is_empty() && !authority.contains('@')).then_some((&web_vault[..end], host))
}

fn parse(challenge: &str, web_vault: &str) -> Result<Question, KeyError> {
    let challenge: Challenge = serde_json::from_str(challenge)
        .map_err(|error| KeyError::BadChallenge(error.to_string()))?;
    let (origin, host) = origin(web_vault).ok_or_else(|| {
        KeyError::BadChallenge("the web vault address is not a secure web address".into())
    })?;
    let belongs = |site: &str| {
        host == site
            || (site.contains('.')
                && host
                    .strip_suffix(site)
                    .is_some_and(|rest| rest.ends_with('.')))
    };
    if !belongs(&challenge.rp_id) {
        return Err(KeyError::WrongSite(challenge.rp_id));
    }
    // Keys from the time before WebAuthn are registered under an address instead.
    let app_id = challenge
        .extensions
        .and_then(|extensions| extensions.appid)
        .filter(|app_id| !app_id.is_empty());
    if let Some(app_id) = &app_id
        && !self::origin(app_id).is_some_and(|(_, app)| app == challenge.rp_id || belongs(app))
    {
        return Err(KeyError::WrongSite(app_id.clone()));
    }

    let bytes = decode(&challenge.challenge)?;
    let client_data = json!({
        "type": "webauthn.get",
        "challenge": BASE64_URL_SAFE_NO_PAD.encode(bytes),
        "origin": origin,
        "crossOrigin": false,
    })
    .to_string();
    let allow_list = challenge.allow_credentials.iter().map(|credential| {
        Ok(PublicKeyCredentialDescriptor {
            id: decode(&credential.id)?,
            transports: vec![Transport::USB],
        })
    });
    let allow_list = allow_list.collect::<Result<Vec<_>, KeyError>>()?;
    if allow_list.is_empty() {
        return Err(KeyError::BadChallenge("it lists no security keys".into()));
    }
    let args = SignArgs {
        client_data_hash: Sha256::digest(client_data.as_bytes()).into(),
        origin: origin.to_owned(),
        relying_party_id: challenge.rp_id,
        allow_list,
        user_verification_req: match challenge.user_verification.as_deref() {
            Some("required") => UserVerificationRequirement::Required,
            Some("discouraged") => UserVerificationRequirement::Discouraged,
            _ => UserVerificationRequirement::Preferred,
        },
        user_presence_req: true,
        extensions: AuthenticationExtensionsClientInputs {
            app_id,
            ..Default::default()
        },
        pin: None,
        use_ctap1_fallback: false,
    };
    let timeout = challenge
        .timeout
        .map_or(DEFAULT_TIMEOUT, Duration::from_millis);
    Ok(Question {
        args,
        client_data,
        timeout: timeout.clamp(Duration::from_secs(10), MAX_TIMEOUT),
    })
}

/// The token in the form of Bitwarden's own web page, which spells `clientDataJson`
/// in its own way.
fn token(
    client_data: &str,
    credential: &[u8],
    app_id: Option<bool>,
    data: &[u8],
    signature: &[u8],
) -> String {
    let encode = |bytes: &[u8]| BASE64_URL_SAFE_NO_PAD.encode(bytes);
    let extensions = app_id.map_or_else(|| json!({}), |used| json!({ "appid": used }));
    json!({
        "id": encode(credential),
        "rawId": encode(credential),
        "type": "public-key",
        "extensions": extensions,
        "response": {
            "authenticatorData": encode(data),
            "clientDataJson": encode(client_data.as_bytes()),
            "signature": encode(signature),
        },
    })
    .to_string()
}

/// Lets a plugged in key answer the WebAuthn challenge of a server, given as JSON,
/// and returns the two-factor token as JSON. `web_vault` is the address of the
/// server's web vault. Dropping the future stops the key.
pub async fn sign(
    challenge: &str,
    web_vault: &str,
    events: mpsc::UnboundedSender<KeyEvent>,
) -> Result<String, KeyError> {
    let Question {
        args,
        client_data,
        timeout,
    } = parse(challenge, web_vault)?;
    // The key may leave out which credential it used if there was only one.
    let only = (args.allow_list.len() == 1).then(|| args.allow_list[0].id.clone());

    let mut service = AuthenticatorService::new()?;
    service.add_u2f_usb_hid_platform_transports();
    let mut service = CancelOnDrop(service);
    let (status, updates) = std_mpsc::channel();
    // Ends when the key is done and drops its side.
    thread::Builder::new()
        .name("fastwarden-fido2".into())
        .spawn(move || forward(&updates, &events))
        .map_err(|error| KeyError::Key(error.to_string()))?;
    let (sender, result) = oneshot::channel();
    let done = StateCallback::new(Box::new(move |result| {
        let _ = sender.send(result);
    }));
    let millis = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
    service.0.sign(millis, args, status, done)?;
    let GetAssertionResult {
        assertion,
        extensions,
        ..
    } = result.await.map_err(|_| KeyError::Cancelled)??;
    let credential = assertion
        .credentials
        .map(|credential| credential.id)
        .or(only);
    let credential = credential
        .ok_or_else(|| KeyError::Key("it did not say which credential it used".into()))?;
    Ok(token(
        &client_data,
        &credential,
        extensions.app_id,
        &assertion.auth_data.to_vec(),
        &assertion.signature,
    ))
}

struct CancelOnDrop(AuthenticatorService);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        // Fails when nothing runs any more.
        let _ = self.0.cancel();
    }
}

fn forward(updates: &std_mpsc::Receiver<StatusUpdate>, events: &mpsc::UnboundedSender<KeyEvent>) {
    let ask = |wrong, attempts_left, pin: &std_mpsc::Sender<Pin>| {
        let (reply, answer) = oneshot::channel();
        let _ = events.send(KeyEvent::Pin {
            wrong,
            attempts_left,
            reply,
        });
        // Without an answer the sender is dropped, and the key gives up.
        if let Ok(answer) = answer.blocking_recv() {
            let _ = pin.send(Pin::new(&answer));
        }
    };
    while let Ok(update) = updates.recv() {
        let event = match update {
            StatusUpdate::PresenceRequired => KeyEvent::Touch,
            StatusUpdate::SelectDeviceNotice => KeyEvent::SelectKey,
            StatusUpdate::PinUvError(StatusPinUv::PinRequired(pin)) => {
                ask(false, None, &pin);
                continue;
            }
            StatusUpdate::PinUvError(StatusPinUv::InvalidPin(pin, attempts_left)) => {
                ask(true, attempts_left, &pin);
                continue;
            }
            StatusUpdate::PinUvError(StatusPinUv::InvalidUv(attempts_left)) => {
                KeyEvent::WrongFingerprint { attempts_left }
            }
            // The other PIN problems end the request, which then returns them.
            _ => continue,
        };
        let _ = events.send(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHALLENGE: &str = r#"{"challenge":"-_8BAg==","timeout":60000,"rpId":"example.com",
        "allowCredentials":[{"type":"public-key","id":"AQID"}],"userVerification":"discouraged",
        "extensions":{"appid":"https://vault.example.com/app-id.json"},"status":"ok","errorMessage":""}"#;

    #[test]
    fn reads_a_challenge() {
        let question = parse(CHALLENGE, "https://vault.example.com/#/login").unwrap();
        assert_eq!(question.args.relying_party_id, "example.com");
        assert_eq!(question.args.allow_list[0].id, [1, 2, 3]);
        assert_eq!(
            question.args.user_verification_req,
            UserVerificationRequirement::Discouraged
        );
        assert_eq!(
            question.args.extensions.app_id.as_deref(),
            Some("https://vault.example.com/app-id.json")
        );
        let client_data: serde_json::Value = serde_json::from_str(&question.client_data).unwrap();
        assert_eq!(client_data["challenge"], "-_8BAg");
        assert_eq!(client_data["origin"], "https://vault.example.com");
        assert_eq!(client_data["type"], "webauthn.get");
    }

    #[test]
    fn refuses_other_sites() {
        for vault in [
            "https://evil.com",
            "https://notexample.com",
            "http://example.com",
            "https://example.com@evil.com",
        ] {
            assert!(parse(CHALLENGE, vault).is_err(), "{vault}");
        }
        let suffix = CHALLENGE.replace("\"example.com\"", "\"com\"");
        assert!(matches!(
            parse(&suffix, "https://vault.example.com"),
            Err(KeyError::WrongSite(_))
        ));
        let app_id = CHALLENGE.replace("vault.example.com", "evil.com");
        assert!(matches!(
            parse(&app_id, "https://vault.example.com"),
            Err(KeyError::WrongSite(_))
        ));
        assert!(parse("{}", "https://example.com").is_err());
        assert!(parse(CHALLENGE, "http://localhost:8000").is_err());
        let local = CHALLENGE
            .replace("vault.example.com", "localhost")
            .replace("example.com", "localhost");
        assert_eq!(
            parse(&local, "http://localhost:8000/x")
                .unwrap()
                .args
                .origin,
            "http://localhost:8000"
        );
    }

    #[test]
    fn writes_a_token() {
        let token: serde_json::Value =
            serde_json::from_str(&token("{}", &[1, 2, 3], None, &[255, 254], &[0])).unwrap();
        let expected = json!({
            "id": "AQID", "rawId": "AQID", "type": "public-key", "extensions": {},
            "response": { "authenticatorData": "__4", "clientDataJson": "e30", "signature": "AA" },
        });
        assert_eq!(token, expected);
    }
}

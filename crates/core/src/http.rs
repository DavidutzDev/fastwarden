//! Requests to the server, and the tokens that go with them.

use std::{
    sync::OnceLock,
    time::{Duration, Instant},
};

use fastwarden_model::Secret;
use futures_util::future::BoxFuture;
use reqwest::{Method, RequestBuilder, Response, StatusCode};
use serde_json::Value;
use tokio::sync::Mutex;

use crate::{
    Error, Result,
    json::{Json, camel},
    urls::Urls,
};

/// Linux desktop, in the server's list of device types. It decides the icon
/// and name other devices show, and a login request is only answered for the
/// device type that made it.
pub const DEVICE_TYPE: &str = "8";

/// The server compares this with the oldest official client that understands
/// a feature. Without it, or with an old one, sync leaves SSH keys out and an
/// account with the newer keys cannot sign in. Fastwarden reads the formats of
/// this official version, so it names that one.
pub const CLIENT_VERSION: &str = "2026.11.1";

pub enum Use {
    /// Requests that carry the password hash or a token.
    Server,
    /// The same without the limit on silence.
    Uploads,
    Web,
}

pub fn client(what: Use) -> Result<reqwest::Client> {
    let mut headers = reqwest::header::HeaderMap::new();
    let mut add = |name: &'static str, value: &'static str| {
        headers.insert(name, reqwest::header::HeaderValue::from_static(value));
    };
    add("device-type", DEVICE_TYPE);
    // The server knows a fixed list of client names and refuses or limits others.
    add("bitwarden-client-name", "desktop");
    add("bitwarden-client-version", CLIENT_VERSION);
    add("accept", "application/json");
    let builder = reqwest::Client::builder()
        .default_headers(headers)
        .user_agent(concat!("Fastwarden/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(15));
    // Following one would hand the password hash to whatever address it names.
    let stay = reqwest::redirect::Policy::none();
    let silence = Duration::from_secs(60);
    match what {
        Use::Server => builder.redirect(stay).read_timeout(silence),
        Use::Uploads => builder.redirect(stay),
        Use::Web => builder.read_timeout(silence),
    }
    .build()
    .map_err(network)
}

/// Without the address: queries and paths can carry codes and ids.
pub fn network(error: reqwest::Error) -> Error {
    let error = error.without_url();
    // The outer text is only "error sending request".
    let mut cause: &dyn std::error::Error = &error;
    while let Some(next) = cause.source() {
        cause = next;
    }
    Error::Network(cause.to_string())
}

/// Parsed JSON can take 16 times its length in memory, so these are far below
/// what the computer has. The large one is for a whole vault, which needs 1 to
/// 2 KiB for an item.
pub const MAX_ANSWER: usize = 16 * 1024 * 1024;
const MAX_VAULT: usize = 128 * 1024 * 1024;

/// The whole body, or an error as soon as it is longer than `most`.
pub async fn body(mut response: Response, most: usize) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(network)? {
        if body.len() + chunk.len() > most {
            return Err(Error::Network("the answer is too long".into()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Reads an answer. Nothing in the body is `Value::Null`.
pub async fn read(response: Response) -> Result<Value> {
    read_up_to(response, MAX_ANSWER).await
}

pub fn refuse_redirect(response: &Response) -> Result<()> {
    if !response.status().is_redirection() {
        return Ok(());
    }
    let target = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|target| response.url().join(target.to_str().ok()?).ok())
        // Without the path and query, which can carry codes.
        .map(|target| target.origin().ascii_serialization());
    Err(Error::Redirected(target.unwrap_or_else(|| "?".into())))
}

async fn read_up_to(response: Response, most: usize) -> Result<Value> {
    let status = response.status();
    refuse_redirect(&response)?;
    let bytes = body(response, most).await?;
    let body = match serde_json::from_slice(&bytes) {
        Ok(value) => camel(value),
        Err(_) if bytes.is_empty() => Value::Null,
        // Old servers answer with bare text to some requests.
        Err(_) => Value::String(String::from_utf8_lossy(&bytes).into_owned()),
    };
    match status.is_success() {
        true => Ok(body),
        false => Err(refusal(status, &body)),
    }
}

pub fn refusal(status: StatusCode, body: &Value) -> Error {
    let message = message(body).unwrap_or_default();
    if message.contains("client copy of this cipher is out of date") {
        return Error::Conflict;
    }
    let lower = message.to_lowercase();
    if lower.contains("premium") && (lower.contains("require") || lower.contains("must have")) {
        return Error::PremiumRequired;
    }
    Error::Server {
        status: status.as_u16(),
        message,
    }
}

/// The general message is often "The model state is invalid", so the first
/// particular one comes before it.
fn message(body: &Value) -> Option<String> {
    let model = body.part("errorModel").unwrap_or(body);
    let particular = |value: &Value| {
        value
            .get("validationErrors")?
            .as_object()?
            .values()
            .find_map(|errors| {
                let text = errors.as_array()?.first()?.as_str()?;
                (!text.is_empty()).then(|| text.to_owned())
            })
    };
    particular(model)
        .or_else(|| particular(body))
        .or_else(|| model.text("message").map(str::to_owned))
        .or_else(|| body.text("message").map(str::to_owned))
        .or_else(|| body.text("error_description").map(str::to_owned))
}

/// What the session needs from the account it belongs to.
pub trait TokenKeeper: Send + Sync {
    fn load(&self) -> BoxFuture<'static, Result<Option<Secret>>>;
    /// The server gave a new refresh token.
    fn store(&self, refresh: Secret) -> BoxFuture<'static, ()>;
    /// The server ended the session.
    fn ended(&self);
}

#[derive(Default)]
struct Tokens {
    access: Option<(Secret, Instant)>,
    refresh: Option<Secret>,
}

/// A signed-in connection to one server.
pub struct Session {
    pub http: reqwest::Client,
    pub urls: Urls,
    /// Held while refreshing, so that many requests cause one refresh.
    tokens: Mutex<Tokens>,
    keeper: OnceLock<Box<dyn TokenKeeper>>,
}

impl Session {
    pub fn new(http: reqwest::Client, urls: Urls) -> Self {
        Self {
            http,
            urls,
            tokens: Mutex::default(),
            keeper: OnceLock::new(),
        }
    }

    pub fn keep_with(&self, keeper: impl TokenKeeper + 'static) {
        let _ = self.keeper.set(Box::new(keeper));
    }

    /// Takes the tokens of a successful answer of the token endpoint.
    pub async fn accept(&self, answer: &Value) -> Result<()> {
        let mut tokens = self.tokens.lock().await;
        self.accept_into(&mut tokens, answer).await
    }

    async fn accept_into(&self, tokens: &mut Tokens, answer: &Value) -> Result<()> {
        let access = answer
            .text("access_token")
            .ok_or_else(|| Error::Invalid("the server sent no access token".into()))?;
        let seconds = answer.number("expires_in").unwrap_or(3600).clamp(60, 86400) as u64;
        // A minute early, for clocks and slow requests.
        let until = Instant::now() + Duration::from_secs(seconds.saturating_sub(60).max(30));
        tokens.access = Some((access.into(), until));
        if let Some(refresh) = answer.text("refresh_token") {
            let new = tokens.refresh.as_deref() != Some(refresh);
            tokens.refresh = Some(refresh.into());
            if let (true, Some(keeper)) = (new, self.keeper.get()) {
                keeper.store(refresh.into()).await;
            }
        }
        Ok(())
    }

    pub async fn refresh_token(&self) -> Option<Secret> {
        self.tokens.lock().await.refresh.clone()
    }

    /// `stale` is a token the server just refused.
    pub async fn token(&self, stale: Option<&Secret>) -> Result<Secret> {
        let mut tokens = self.tokens.lock().await;
        if let Some((access, until)) = &tokens.access
            && *until > Instant::now()
            && stale != Some(access)
        {
            return Ok(access.clone());
        }
        if tokens.refresh.is_none()
            && let Some(keeper) = self.keeper.get()
        {
            tokens.refresh = keeper.load().await?;
        }
        let Some(refresh) = tokens.refresh.clone() else {
            return Err(Error::SignedOut);
        };
        let answer = self
            .http
            .post(format!("{}/connect/token", self.urls.identity))
            .form(&[
                ("grant_type", "refresh_token"),
                ("client_id", "desktop"),
                ("refresh_token", refresh.expose()),
            ])
            .send()
            .await
            .map_err(network)?;
        let status = answer.status();
        match read(answer).await {
            Ok(answer) => self.accept_into(&mut tokens, &answer).await?,
            // Only these mean the token is dead. A proxy's 502 does not.
            Err(Error::Server { .. })
                if matches!(status, StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED) =>
            {
                *tokens = Tokens::default();
                if let Some(keeper) = self.keeper.get() {
                    keeper.ended();
                }
                return Err(Error::SignedOut);
            }
            Err(error) => return Err(error),
        }
        tokens
            .access
            .as_ref()
            .map(|(access, _)| access.clone())
            .ok_or(Error::SignedOut)
    }

    /// Sends with the access token, and once more with a new one when the
    /// server refuses it.
    pub async fn send(&self, make: impl Fn() -> RequestBuilder) -> Result<Response> {
        let token = self.token(None).await?;
        let response = make()
            .bearer_auth(token.expose())
            .send()
            .await
            .map_err(network)?;
        if response.status() != StatusCode::UNAUTHORIZED {
            return Ok(response);
        }
        let token = self.token(Some(&token)).await?;
        make()
            .bearer_auth(token.expose())
            .send()
            .await
            .map_err(network)
    }

    /// A request to the API with JSON on both sides.
    pub async fn call(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value> {
        let url = format!("{}{path}", self.urls.api);
        let response = self
            .send(|| {
                let request = self.http.request(method.clone(), &url);
                match body {
                    Some(body) => request.json(body),
                    None => request,
                }
            })
            .await?;
        read(response).await
    }

    /// Everything the account can see.
    pub async fn vault(&self) -> Result<Value> {
        let url = format!("{}/sync?excludeDomains=true", self.urls.api);
        let response = self.send(|| self.http.get(&url)).await?;
        read_up_to(response, MAX_VAULT).await
    }

    pub async fn get(&self, path: &str) -> Result<Value> {
        self.call(Method::GET, path, None).await
    }

    pub async fn post(&self, path: &str, body: &Value) -> Result<Value> {
        self.call(Method::POST, path, Some(body)).await
    }

    pub async fn put(&self, path: &str, body: &Value) -> Result<Value> {
        self.call(Method::PUT, path, Some(body)).await
    }

    pub async fn delete(&self, path: &str, body: Option<&Value>) -> Result<Value> {
        self.call(Method::DELETE, path, body).await
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn refusals_speak_in_the_servers_words() {
        let text = |body: Value| refusal(StatusCode::BAD_REQUEST, &camel(body)).to_string();
        assert_eq!(text(json!({"ErrorModel": {"Message": "No."}})), "No.");
        assert_eq!(
            text(
                json!({"message": "The model state is invalid.", "validationErrors": {"Name": ["Too long."]}})
            ),
            "Too long."
        );
        assert_eq!(text(json!("<html>")), "the server answered with status 400");
        let stale = json!({"message": "The client copy of this cipher is out of date. Resync the client and try again."});
        assert!(matches!(
            refusal(StatusCode::BAD_REQUEST, &stale),
            Error::Conflict
        ));
    }

    /// Without a length in the header, as a hostile server would do it.
    #[tokio::test]
    async fn a_long_answer_is_cut_off() {
        use std::io::{Read, Write};
        for (most, fits) in [(1000, true), (999, false)] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.read(&mut [0; 4096]);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n");
                let _ = stream.write_all(&[b'a'; 1000]);
            });
            let answer = client(Use::Server).unwrap().get(url).send().await.unwrap();
            assert_eq!(body(answer, most).await.is_ok(), fits);
        }
    }
}

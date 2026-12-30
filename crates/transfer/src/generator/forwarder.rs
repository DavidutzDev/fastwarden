use fastwarden_model::Secret;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

const MASKED_EMAIL: &str = "https://www.fastmail.com/dev/maskedemail";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ForwarderService {
    #[default]
    AddyIo,
    DuckDuckGo,
    Fastmail,
    FirefoxRelay,
    ForwardEmail,
    SimpleLogin,
}

impl ForwarderService {
    pub const ALL: [Self; 6] = [
        Self::AddyIo,
        Self::DuckDuckGo,
        Self::Fastmail,
        Self::FirefoxRelay,
        Self::ForwardEmail,
        Self::SimpleLogin,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::AddyIo => "addy.io",
            Self::DuckDuckGo => "DuckDuckGo",
            Self::Fastmail => "Fastmail",
            Self::FirefoxRelay => "Firefox Relay",
            Self::ForwardEmail => "Forward Email",
            Self::SimpleLogin => "SimpleLogin",
        }
    }

    pub fn needs_domain(self) -> bool {
        matches!(self, Self::AddyIo | Self::ForwardEmail)
    }

    /// The hosted service, for the two that people also run themselves.
    pub fn default_server(self) -> Option<&'static str> {
        match self {
            Self::AddyIo => Some("https://app.addy.io"),
            Self::SimpleLogin => Some("https://app.simplelogin.io"),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ForwarderOptions {
    pub service: ForwarderService,
    pub token: Secret,
    /// The domain of the new address, where the service needs one.
    pub domain: String,
    /// Empty for the hosted service.
    pub server: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub url: String,
    /// Some of these authenticate the user.
    pub headers: Vec<(&'static str, Secret)>,
    /// JSON.
    pub body: Option<String>,
}

/// What follows from a response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Send this too, and pass its response to [`Forwarder::response`].
    Send(HttpRequest),
    /// The new address.
    Done(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ForwarderError {
    #[error("enter the API token")]
    MissingToken,
    #[error("enter a domain")]
    MissingDomain,
    #[error("the server address is not valid")]
    InvalidServer,
    #[error("the service rejected the API token")]
    Rejected,
    #[error("the service answered with an error: {0}")]
    Service(String),
    #[error("the service sent an answer that could not be read")]
    Unreadable,
}

/// One conversation with a service that makes a new forwarding address.
///
/// Send [`request`](Self::request), hand the answer to
/// [`response`](Self::response), and repeat while it says [`Step::Send`].
#[derive(Clone, Debug)]
pub struct Forwarder {
    options: ForwarderOptions,
    server: String,
    website: Option<String>,
    /// Fastmail wants the account's id before it takes the actual request.
    asked_account: bool,
}

impl Forwarder {
    /// `website` is the host the address is for. Services show it in their
    /// lists.
    pub fn new(options: &ForwarderOptions, website: Option<&str>) -> Result<Self, ForwarderError> {
        if options.token.trim().is_empty() {
            return Err(ForwarderError::MissingToken);
        }
        if options.service.needs_domain() && options.domain.trim().is_empty() {
            return Err(ForwarderError::MissingDomain);
        }
        let server = match options.service.default_server() {
            Some(_) if !options.server.trim().is_empty() => {
                let server = options.server.trim().trim_end_matches('/');
                url::Url::parse(server)
                    .ok()
                    .filter(|url| matches!(url.scheme(), "http" | "https") && url.has_host())
                    .ok_or(ForwarderError::InvalidServer)?;
                server.to_owned()
            }
            Some(default) => default.to_owned(),
            None => String::new(),
        };
        let website = website
            .filter(|site| !site.trim().is_empty())
            .map(str::to_owned);
        Ok(Self {
            options: options.clone(),
            server,
            website,
            asked_account: false,
        })
    }

    /// The first request to send.
    pub fn request(&self) -> HttpRequest {
        let server = &self.server;
        let note = match &self.website {
            Some(site) => format!("{site}, made with Fastwarden"),
            None => "Made with Fastwarden".to_owned(),
        };
        match self.options.service {
            ForwarderService::AddyIo => self.post(
                format!("{server}/api/v1/aliases"),
                json!({ "domain": self.options.domain.trim(), "description": note }),
            ),
            ForwarderService::DuckDuckGo => {
                let url = "https://quack.duckduckgo.com/api/email/addresses".to_owned();
                HttpRequest {
                    body: None,
                    ..self.post(url, Value::Null)
                }
            }
            ForwarderService::Fastmail => HttpRequest {
                method: HttpMethod::Get,
                body: None,
                ..self.post(
                    "https://api.fastmail.com/.well-known/jmap".to_owned(),
                    Value::Null,
                )
            },
            ForwarderService::FirefoxRelay => {
                let mut body = json!({ "enabled": true, "description": note });
                if let Some(site) = &self.website {
                    body["generated_for"] = json!(site);
                }
                self.post(
                    "https://relay.firefox.com/api/v1/relayaddresses/".to_owned(),
                    body,
                )
            }
            ForwarderService::ForwardEmail => {
                let domain = encoded(self.options.domain.trim());
                self.post(
                    format!("https://api.forwardemail.net/v1/domains/{domain}/aliases"),
                    json!({ "description": note, "labels": self.website }),
                )
            }
            ForwarderService::SimpleLogin => {
                let site = self.website.as_deref().map(encoded);
                let query = site.map_or_else(String::new, |site| format!("?hostname={site}"));
                self.post(
                    format!("{server}/api/alias/random/new{query}"),
                    json!({ "note": note }),
                )
            }
        }
    }

    fn post(&self, url: String, body: Value) -> HttpRequest {
        let token = self.options.token.trim();
        let mut headers = vec![
            ("Accept", Secret::from("application/json")),
            ("Content-Type", Secret::from("application/json")),
        ];
        headers.push(match self.options.service {
            ForwarderService::SimpleLogin => ("Authentication", Secret::from(token)),
            ForwarderService::FirefoxRelay => ("Authorization", format!("Token {token}").into()),
            ForwarderService::ForwardEmail => {
                use base64::Engine;
                let pair = base64::engine::general_purpose::STANDARD.encode(format!("{token}:"));
                ("Authorization", format!("Basic {pair}").into())
            }
            _ => ("Authorization", format!("Bearer {token}").into()),
        });
        if self.options.service == ForwarderService::AddyIo {
            // Without it, addy.io redirects to its login page.
            headers.push(("X-Requested-With", Secret::from("XMLHttpRequest")));
        }
        HttpRequest {
            method: HttpMethod::Post,
            url,
            headers,
            body: Some(body.to_string()),
        }
    }

    /// Reads the answer to the last request.
    pub fn response(&mut self, status: u16, body: &[u8]) -> Result<Step, ForwarderError> {
        if matches!(status, 401 | 403) {
            return Err(ForwarderError::Rejected);
        }
        let answer: Value = serde_json::from_slice(body).unwrap_or_default();
        if !(200..300).contains(&status) {
            let message = ["message", "error", "detail"]
                .iter()
                .find_map(|key| answer[key].as_str())
                .map_or_else(|| format!("status {status}"), shortened);
            return Err(ForwarderError::Service(message));
        }
        if self.options.service == ForwarderService::Fastmail && !self.asked_account {
            self.asked_account = true;
            let account =
                answer["primaryAccounts"][MASKED_EMAIL]
                    .as_str()
                    .ok_or(ForwarderError::Service(
                        "the token does not allow masked email".into(),
                    ))?;
            return Ok(Step::Send(self.fastmail_create(account)));
        }
        let address = match self.options.service {
            ForwarderService::AddyIo => answer["data"]["email"].as_str().map(str::to_owned),
            ForwarderService::DuckDuckGo => answer["address"]
                .as_str()
                .map(|name| format!("{name}@duck.com")),
            ForwarderService::Fastmail => return fastmail_created(&answer),
            ForwarderService::FirefoxRelay => answer["full_address"].as_str().map(str::to_owned),
            ForwarderService::ForwardEmail => answer["name"].as_str().map(|name| {
                let domain = answer["domain"]["name"]
                    .as_str()
                    .unwrap_or(self.options.domain.trim());
                format!("{name}@{domain}")
            }),
            ForwarderService::SimpleLogin => answer["alias"].as_str().map(str::to_owned),
        };
        address
            .filter(|address| looks_like_address(address))
            .map(Step::Done)
            .ok_or(ForwarderError::Unreadable)
    }

    fn fastmail_create(&self, account: &str) -> HttpRequest {
        self.post(
            "https://api.fastmail.com/jmap/api/".to_owned(),
            json!({
                "using": ["urn:ietf:params:jmap:core", MASKED_EMAIL],
                "methodCalls": [["MaskedEmail/set", {
                    "accountId": account,
                    "create": { "new": {
                        "state": "enabled",
                        "description": "",
                        "forDomain": self.website.as_deref().unwrap_or_default(),
                    }},
                }, "0"]],
            }),
        )
    }
}

fn fastmail_created(answer: &Value) -> Result<Step, ForwarderError> {
    let result = &answer["methodResponses"][0][1];
    if let Some(address) = result["created"]["new"]["email"].as_str()
        && looks_like_address(address)
    {
        return Ok(Step::Done(address.to_owned()));
    }
    let message = result["notCreated"]["new"]["description"]
        .as_str()
        .or_else(|| result["description"].as_str());
    Err(message.map_or(ForwarderError::Unreadable, |text| {
        ForwarderError::Service(shortened(text))
    }))
}

fn looks_like_address(text: &str) -> bool {
    text.len() <= 320
        && text
            .split_once('@')
            .is_some_and(|(user, domain)| !user.is_empty() && !domain.is_empty())
        && !text.contains(|c: char| c.is_whitespace() || c.is_control())
}

/// The interface shows this, and the service wrote it.
fn shortened(message: &str) -> String {
    message
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect()
}

fn encoded(text: &str) -> String {
    utf8_percent_encode(text, NON_ALPHANUMERIC).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start(service: ForwarderService) -> Forwarder {
        let options = ForwarderOptions {
            service,
            token: "tok".into(),
            domain: "example.com".into(),
            server: String::new(),
        };
        Forwarder::new(&options, Some("shop.example")).unwrap()
    }

    fn header<'a>(request: &'a HttpRequest, name: &str) -> &'a str {
        request
            .headers
            .iter()
            .find(|(header, _)| *header == name)
            .unwrap()
            .1
            .expose()
    }

    #[test]
    fn single_request_services() {
        use ForwarderService::*;
        let cases = [
            (
                AddyIo,
                "https://app.addy.io/api/v1/aliases",
                r#"{"data":{"email":"a@b.c"}}"#,
            ),
            (
                DuckDuckGo,
                "https://quack.duckduckgo.com/api/email/addresses",
                r#"{"address":"a"}"#,
            ),
            (
                FirefoxRelay,
                "https://relay.firefox.com/api/v1/relayaddresses/",
                r#"{"full_address":"a@b.c"}"#,
            ),
            (
                ForwardEmail,
                "https://api.forwardemail.net/v1/domains/example%2Ecom/aliases",
                r#"{"name":"a","domain":{"name":"b.c"}}"#,
            ),
            (
                SimpleLogin,
                "https://app.simplelogin.io/api/alias/random/new?hostname=shop%2Eexample",
                r#"{"alias":"a@b.c"}"#,
            ),
        ];
        for (service, url, answer) in cases {
            let mut forwarder = start(service);
            assert_eq!(forwarder.request().url, url);
            let expected = if service == DuckDuckGo {
                "a@duck.com"
            } else {
                "a@b.c"
            };
            let step = forwarder.response(201, answer.as_bytes());
            assert_eq!(step, Ok(Step::Done(expected.into())), "{service:?}");
            assert_eq!(
                forwarder.response(200, b"<html>"),
                Err(ForwarderError::Unreadable)
            );
            assert_eq!(forwarder.response(401, b""), Err(ForwarderError::Rejected));
        }
    }

    #[test]
    fn authentication() {
        use ForwarderService::*;
        assert_eq!(
            header(&start(AddyIo).request(), "Authorization"),
            "Bearer tok"
        );
        assert_eq!(
            header(&start(FirefoxRelay).request(), "Authorization"),
            "Token tok"
        );
        assert_eq!(
            header(&start(ForwardEmail).request(), "Authorization"),
            "Basic dG9rOg=="
        );
        assert_eq!(
            header(&start(SimpleLogin).request(), "Authentication"),
            "tok"
        );
        assert!(!format!("{:?}", start(AddyIo).request()).contains("tok\""));
    }

    #[test]
    fn fastmail_takes_two_steps() {
        let mut forwarder = start(ForwarderService::Fastmail);
        assert_eq!(forwarder.request().method, HttpMethod::Get);
        let session = json!({ "primaryAccounts": { MASKED_EMAIL: "u1" } }).to_string();
        let Ok(Step::Send(create)) = forwarder.response(200, session.as_bytes()) else {
            panic!()
        };
        let body: Value = serde_json::from_str(&create.body.unwrap()).unwrap();
        assert_eq!(body["methodCalls"][0][1]["accountId"], "u1");
        assert_eq!(
            body["methodCalls"][0][1]["create"]["new"]["forDomain"],
            "shop.example"
        );
        let made = json!({ "methodResponses": [["MaskedEmail/set",
            { "created": { "new": { "email": "a@fastmail.com" } } }, "0"]] });
        assert_eq!(
            forwarder.response(200, made.to_string().as_bytes()),
            Ok(Step::Done("a@fastmail.com".into()))
        );
        let refused = json!({ "methodResponses": [["MaskedEmail/set",
            { "notCreated": { "new": { "description": "limit" } } }, "0"]] });
        assert_eq!(
            forwarder.response(200, refused.to_string().as_bytes()),
            Err(ForwarderError::Service("limit".into()))
        );
    }

    #[test]
    fn checks_the_options() {
        let mut options = ForwarderOptions {
            token: "t".into(),
            ..Default::default()
        };
        let check = |options: &ForwarderOptions| Forwarder::new(options, None).err();
        assert_eq!(check(&options), Some(ForwarderError::MissingDomain));
        options.domain = "d.example".into();
        options.server = "file:///etc".into();
        assert_eq!(check(&options), Some(ForwarderError::InvalidServer));
        options.server = "https://addy.home/".into();
        let url = Forwarder::new(&options, None).unwrap().request().url;
        assert_eq!(url, "https://addy.home/api/v1/aliases");
        options.token = Secret::default();
        assert_eq!(check(&options), Some(ForwarderError::MissingToken));
    }
}

use url::Url;

use crate::{Error, Result, Server};

/// Where each service of a server answers. No trailing slashes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Urls {
    pub api: String,
    pub identity: String,
    pub icons: String,
    pub web_vault: String,
    pub notifications: String,
    /// The start of a Send link, up to the access id.
    pub send: String,
}

impl Urls {
    pub fn new(server: &Server) -> Result<Self> {
        let cloud = |domain: &str, icons: &str, send: String| Self {
            api: format!("https://api.{domain}"),
            identity: format!("https://identity.{domain}"),
            icons: format!("https://icons.{icons}"),
            web_vault: format!("https://vault.{domain}"),
            notifications: format!("https://notifications.{domain}"),
            send,
        };
        let own = match server {
            Server::UnitedStates => {
                return Ok(cloud(
                    "bitwarden.com",
                    "bitwarden.net",
                    "https://send.bitwarden.com/#".into(),
                ));
            }
            Server::Europe => {
                return Ok(cloud(
                    "bitwarden.eu",
                    "bitwarden.eu",
                    "https://vault.bitwarden.eu/#/send/".into(),
                ));
            }
            Server::SelfHosted(own) => own,
        };
        let base = match own.base.trim() {
            "" => None,
            base => Some(clean(base)?),
        };
        let part = |own: &Option<String>, path: &str| match own.as_deref().map(str::trim) {
            Some(own) if !own.is_empty() => clean(own),
            _ => base
                .as_ref()
                .map(|base| format!("{base}{path}"))
                .ok_or_else(|| Error::Invalid("the server has no address".into())),
        };
        let web_vault = part(&own.web_vault, "")?;
        Ok(Self {
            api: part(&own.api, "/api")?,
            identity: part(&own.identity, "/identity")?,
            icons: part(&own.icons, "/icons")?,
            notifications: part(&own.notifications, "/notifications")?,
            send: format!("{web_vault}/#/send/"),
            web_vault,
        })
    }

    /// The host a person knows the server by.
    pub fn name(&self) -> String {
        Url::parse(&self.web_vault)
            .ok()
            .and_then(|url| {
                let host = url.host_str()?.to_owned();
                Some(match url.port() {
                    Some(port) => format!("{host}:{port}"),
                    None => host,
                })
            })
            .unwrap_or_else(|| self.web_vault.clone())
    }

    /// The live notifications speak WebSocket.
    pub fn hub(&self) -> String {
        match self.notifications.split_once("://") {
            Some(("http", rest)) => format!("ws://{rest}"),
            Some((_, rest)) => format!("wss://{rest}"),
            None => self.notifications.clone(),
        }
    }
}

/// Whether both are the same installation, however the address was typed.
pub fn same_server(one: &Server, other: &Server) -> bool {
    match (Urls::new(one), Urls::new(other)) {
        (Ok(one), Ok(other)) => (one.api, one.identity) == (other.api, other.identity),
        _ => one == other,
    }
}

fn clean(address: &str) -> Result<String> {
    let address = match address.contains("://") {
        true => address.to_owned(),
        false => format!("https://{address}"),
    };
    let address = address.trim_end_matches('/').to_owned();
    let url =
        Url::parse(&address).map_err(|_| Error::Invalid(format!("{address} is not an address")))?;
    let plain = matches!(url.scheme(), "http" | "https")
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none();
    match plain {
        // As parsed, so that one server has one spelling.
        true => Ok(url.as_str().trim_end_matches('/').to_owned()),
        false => Err(Error::Invalid(format!("{address} is not a server address"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SelfHosted;

    #[test]
    fn one_address_is_enough() {
        let own = |base: &str| {
            Urls::new(&Server::SelfHosted(SelfHosted {
                base: base.into(),
                ..Default::default()
            }))
        };
        let urls = own("vault.example.org/").unwrap();
        assert_eq!(urls.api, "https://vault.example.org/api");
        assert_eq!(urls.send, "https://vault.example.org/#/send/");
        assert_eq!(urls.name(), "vault.example.org");
        assert_eq!(own("HTTPS://Vault.Example.org:443/").unwrap(), urls);
        let urls = own("http://localhost:8080/sub").unwrap();
        assert_eq!(urls.hub(), "ws://localhost:8080/sub/notifications");
        assert_eq!(urls.name(), "localhost:8080");
        for bad in [
            "",
            "ftp://a.b",
            "https://u:p@a.b",
            "https://a.b/?x",
            "http://",
        ] {
            assert!(own(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn one_service_elsewhere() {
        let own = SelfHosted {
            base: "https://a.b".into(),
            api: Some("https://c.d/".into()),
            ..Default::default()
        };
        let urls = Urls::new(&Server::SelfHosted(own)).unwrap();
        assert_eq!(
            (urls.api.as_str(), urls.identity.as_str()),
            ("https://c.d", "https://a.b/identity")
        );
    }
}

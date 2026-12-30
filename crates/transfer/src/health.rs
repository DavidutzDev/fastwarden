//! Reports about the user's logins.

use std::collections::HashMap;

use fastwarden_model::{Cipher, Login};
use serde::Deserialize;

use crate::{
    strength::{Strength, strength, words_about},
    uri,
};

/// Every list holds positions in the slice that was checked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Health {
    /// Logins that share a password, largest group first.
    pub reused: Vec<Vec<usize>>,
    /// Logins with a score of 2 or less, weakest first.
    pub weak: Vec<(usize, Strength)>,
    /// Logins with an address that starts with `http://` and is not local.
    pub unsecured: Vec<usize>,
    pub incomplete: Vec<(usize, Missing)>,
    /// How many logins were checked.
    pub checked: usize,
}

/// What a login lacks to be useful.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Missing {
    pub username: bool,
    /// And there is no passkey instead.
    pub password: bool,
    pub address: bool,
}

/// Checks every login that is not in the trash and whose password the user may
/// see. Rating 5,000 passwords takes a while, so call it off the interface
/// thread.
pub fn check(ciphers: &[Cipher]) -> Health {
    let logins: Vec<(usize, &Cipher, &Login)> = ciphers
        .iter()
        .enumerate()
        .filter(|(_, cipher)| !cipher.is_deleted() && !cipher.broken && cipher.access.view_password)
        .filter_map(|(index, cipher)| Some((index, cipher, cipher.login()?)))
        .collect();

    let mut by_password: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut unsecured = Vec::new();
    let mut incomplete = Vec::new();
    for (index, _, login) in &logins {
        if !login.password.is_empty() {
            by_password
                .entry(login.password.expose())
                .or_default()
                .push(*index);
        }
        if login.uris.iter().any(|uri| is_unsecured(&uri.uri)) {
            unsecured.push(*index);
        }
        let missing = Missing {
            username: login.username.trim().is_empty() && login.passkeys.is_empty(),
            password: login.password.is_empty() && login.passkeys.is_empty(),
            address: login.uris.iter().all(|uri| uri.uri.trim().is_empty()),
        };
        if missing != Missing::default() {
            incomplete.push((*index, missing));
        }
    }
    let mut reused: Vec<_> = by_password
        .into_values()
        .filter(|group| group.len() > 1)
        .collect();
    reused.sort_by_key(|group| (std::cmp::Reverse(group.len()), group[0]));

    Health {
        reused,
        weak: weak(&logins),
        unsecured,
        incomplete,
        checked: logins.len(),
    }
}

fn weak(logins: &[(usize, &Cipher, &Login)]) -> Vec<(usize, Strength)> {
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let share = logins.len().div_ceil(threads).max(1);
    let mut weak: Vec<(usize, Strength)> = std::thread::scope(|scope| {
        let parts: Vec<_> = logins
            .chunks(share)
            .map(|part| scope.spawn(|| part.iter().filter_map(rate).collect::<Vec<_>>()))
            .collect();
        parts
            .into_iter()
            .flat_map(|part| part.join().unwrap_or_default())
            .collect()
    });
    weak.sort_by_key(|(index, strength)| (*strength, *index));
    weak
}

fn rate((index, cipher, login): &(usize, &Cipher, &Login)) -> Option<(usize, Strength)> {
    if login.password.is_empty() {
        return None;
    }
    let mut about = words_about(&login.username);
    about.extend(words_about(&cipher.name));
    let strength = strength(&login.password, &about);
    strength.is_weak().then_some((*index, strength))
}

/// Websites that offer codes from an authenticator, by the domain their owner
/// registered. The list is the one of <https://2fa.directory>.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TwoStepDirectory {
    /// With the page that explains how to turn it on.
    sites: HashMap<String, Option<String>>,
}

/// Where [`TwoStepDirectory::parse`] gets its input. The request says nothing
/// about the user.
pub const TWO_STEP_DIRECTORY_URL: &str = "https://api.2fa.directory/v3/totp.json";

impl TwoStepDirectory {
    /// Reads the answer of [`TWO_STEP_DIRECTORY_URL`]. Leaves out entries it
    /// does not understand. `None` when nothing is left.
    pub fn parse(json: &[u8]) -> Option<Self> {
        #[derive(Deserialize)]
        struct Site {
            domain: String,
            #[serde(default, rename = "additional-domains")]
            more: Vec<String>,
            documentation: Option<String>,
        }
        let entries: Vec<serde_json::Value> = serde_json::from_slice(json).ok()?;
        let mut sites = HashMap::new();
        for entry in entries {
            let Ok((_, site)) = serde_json::from_value::<(String, Site)>(entry) else {
                continue;
            };
            // The link gets opened, so it must be a web page.
            let page = site
                .documentation
                .filter(|page| page.starts_with("https://"));
            for name in std::iter::once(site.domain).chain(site.more) {
                sites.insert(name.to_ascii_lowercase(), page.clone());
            }
        }
        (!sites.is_empty()).then_some(Self { sites })
    }

    fn find(&self, address: &str) -> Option<&Option<String>> {
        // An entry may be a part of a site, such as `aws.amazon.com`.
        uri::host(address)
            .and_then(|host| self.sites.get(host.trim_start_matches("www.")))
            .or_else(|| self.sites.get(&uri::domain(address)?))
    }

    /// Logins whose website offers codes while the login has none, with the
    /// page that explains it. A passkey is a second step of its own.
    pub fn missing(&self, ciphers: &[Cipher]) -> Vec<(usize, Option<String>)> {
        ciphers
            .iter()
            .enumerate()
            .filter(|(_, cipher)| !cipher.is_deleted() && !cipher.broken)
            // Without the right to see the password the code is hidden too.
            .filter(|(_, cipher)| cipher.access.view_password)
            .filter_map(|(at, cipher)| {
                let login = cipher.login()?;
                if !login.totp.is_empty() || !login.passkeys.is_empty() {
                    return None;
                }
                let page = login.uris.iter().find_map(|uri| self.find(&uri.uri))?;
                Some((at, page.clone()))
            })
            .collect()
    }
}

/// Local devices rarely offer anything but `http`.
fn is_unsecured(address: &str) -> bool {
    let address = address.trim();
    let plain = address
        .get(..7)
        .is_some_and(|start| start.eq_ignore_ascii_case("http://"));
    plain
        && uri::host(address).is_some_and(|host| {
            let local_name = host == "localhost"
                || [".localhost", ".local", ".lan", ".internal", ".home.arpa"]
                    .iter()
                    .any(|end| host.ends_with(end));
            let bare = host.trim_start_matches('[').trim_end_matches(']');
            let local_address = match bare.parse() {
                Ok(std::net::IpAddr::V4(ip)) => {
                    ip.is_private() || ip.is_loopback() || ip.is_link_local()
                }
                Ok(std::net::IpAddr::V6(ip)) => {
                    ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local()
                }
                Err(_) => !host.contains('.'),
            };
            !(local_name || local_address)
        })
}

#[cfg(test)]
mod tests {
    use fastwarden_model::{CipherData, LoginUri};

    use super::*;

    fn login(username: &str, password: &str, uri: &str) -> Cipher {
        Cipher::new(CipherData::Login(Login {
            username: username.into(),
            password: password.into(),
            uris: vec![LoginUri {
                uri: uri.into(),
                match_rule: None,
            }],
            ..Default::default()
        }))
    }

    #[test]
    fn finds_every_problem() {
        let strong = "kQ7#vw2LpzR9!xT4mB";
        let mut deleted = login("a", "hunter2", "http://x.example");
        deleted.deleted_at = fastwarden_model::OffsetDateTime::from_unix_timestamp(0).ok();
        let mut hidden = login("a", "hunter2", "http://x.example");
        hidden.access.view_password = false;
        let ciphers = [
            login("a", strong, "https://a.example"),
            login("b", "hunter2", "http://b.example"),
            login("c", "hunter2", "http://192.168.0.1"),
            login("", strong, ""),
            login("", "", "https://d.example"),
            Cipher::new(CipherData::SecureNote),
            deleted,
            hidden,
        ];
        let health = check(&ciphers);
        assert_eq!(health.checked, 5);
        assert_eq!(health.reused, [vec![0, 3], vec![1, 2]]);
        assert_eq!(
            health
                .weak
                .iter()
                .map(|(index, _)| *index)
                .collect::<Vec<_>>(),
            [1, 2]
        );
        assert_eq!(health.unsecured, [1]);
        assert_eq!(
            health.incomplete,
            [
                (
                    3,
                    Missing {
                        username: true,
                        password: false,
                        address: true
                    }
                ),
                (
                    4,
                    Missing {
                        username: true,
                        password: true,
                        address: false
                    }
                ),
            ]
        );
    }

    #[test]
    fn finds_logins_without_a_second_step() {
        let directory = TwoStepDirectory::parse(
            br#"[["A", {"domain": "a.example", "tfa": ["totp"], "documentation": "https://a.example/help"}],
                 ["B", {"domain": "b.example", "additional-domains": ["c.example"], "documentation": "file:///x"}],
                 ["Part", {"domain": "part.d.example"}],
                 ["Broken", 7]]"#,
        )
        .unwrap();
        let mut done = login("x", "y", "https://a.example");
        if let CipherData::Login(login) = &mut done.data {
            login.totp = "JBSWY3DPEHPK3PXP".into();
        }
        let ciphers = [
            login("x", "y", "https://www.login.a.example/in"),
            done,
            login("x", "y", "https://c.example"),
            login("x", "y", "https://d.example"),
            login("x", "y", "https://part.d.example"),
        ];
        assert_eq!(
            directory.missing(&ciphers),
            [
                (0, Some("https://a.example/help".into())),
                (2, None),
                (4, None)
            ]
        );
        assert_eq!(TwoStepDirectory::parse(b"<html>"), None);
        assert_eq!(TwoStepDirectory::parse(b"[]"), None);
    }

    #[test]
    fn the_own_name_is_weak() {
        let ciphers = [login(
            "zwiebelferdinand@example.com",
            "zwiebelferdinand",
            "https://a.b",
        )];
        assert_eq!(check(&ciphers).weak[0].1, Strength::VeryWeak);
    }
}

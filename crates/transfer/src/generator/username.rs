use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{capitalized, words};
use crate::{random, uri};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum UsernameKind {
    #[default]
    Word,
    /// `me+tag@example.com`
    PlusAddress,
    /// `tag@example.com`, for a domain that delivers every address.
    CatchAll,
    /// `me@tag.example.com`, for a domain that delivers every subdomain.
    Subdomain,
}

/// What makes an address different from the next one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum UsernameTag {
    #[default]
    Random,
    Website,
}

/// Every kind keeps its own values, so switching between them loses nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UsernameOptions {
    pub kind: UsernameKind,
    pub capitalize: bool,
    /// Adds four digits to the word.
    pub number: bool,
    /// For plus and subdomain addresses.
    pub email: String,
    /// For catch-all addresses.
    pub domain: String,
    pub tag: UsernameTag,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum UsernameError {
    #[error("enter an email address")]
    InvalidEmail,
    #[error("enter a domain")]
    InvalidDomain,
}

/// `website` is the page or host the name is for. Without one, the website tag
/// falls back to a random one.
pub fn username(options: &UsernameOptions, website: Option<&str>) -> Result<String, UsernameError> {
    let tag = || match options.tag {
        UsernameTag::Website => website
            .and_then(uri::host)
            .map_or_else(random_tag, |host| host.replace(':', ".")),
        UsernameTag::Random => random_tag(),
    };
    match options.kind {
        UsernameKind::Word => {
            let word = random::choose(words());
            let mut name = if options.capitalize {
                capitalized(word)
            } else {
                word.to_owned()
            };
            if options.number {
                name.push_str(&format!("{:04}", random::below(10_000)));
            }
            Ok(name)
        }
        UsernameKind::PlusAddress => {
            let (user, domain) = split_email(&options.email)?;
            Ok(format!("{user}+{}@{domain}", tag()))
        }
        UsernameKind::Subdomain => {
            let (user, domain) = split_email(&options.email)?;
            Ok(format!("{user}@{}.{domain}", tag()))
        }
        UsernameKind::CatchAll => {
            let domain = options.domain.trim().trim_start_matches('@');
            if domain.is_empty() || domain.contains(|c: char| c == '@' || c.is_whitespace()) {
                return Err(UsernameError::InvalidDomain);
            }
            Ok(format!("{}@{domain}", tag()))
        }
    }
}

fn split_email(email: &str) -> Result<(&str, &str), UsernameError> {
    email
        .trim()
        .rsplit_once('@')
        .filter(|(user, domain)| !user.is_empty() && !domain.is_empty())
        .ok_or(UsernameError::InvalidEmail)
}

fn random_tag() -> String {
    (0..8)
        .map(|_| char::from(random::choose(b"abcdefghijklmnopqrstuvwxyz0123456789")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(kind: UsernameKind, tag: UsernameTag) -> UsernameOptions {
        UsernameOptions {
            kind,
            tag,
            email: "me@example.com".into(),
            domain: "example.org".into(),
            ..Default::default()
        }
    }

    #[test]
    fn words_with_digits() {
        let options = UsernameOptions {
            capitalize: true,
            number: true,
            ..Default::default()
        };
        let name = username(&options, None).unwrap();
        assert!(name.starts_with(char::is_uppercase));
        assert!(name[name.len() - 4..].chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn addresses() {
        let site = Some("https://shop.example.net:8443/login");
        let make = |kind, tag| username(&with(kind, tag), site).unwrap();
        use {UsernameKind::*, UsernameTag::*};
        assert_eq!(
            make(PlusAddress, Website),
            "me+shop.example.net@example.com"
        );
        assert_eq!(make(CatchAll, Website), "shop.example.net@example.org");
        assert_eq!(make(Subdomain, Website), "me@shop.example.net.example.com");
        let random = make(PlusAddress, Random);
        assert_eq!(random.len(), "me+12345678@example.com".len());
        assert_ne!(random, make(PlusAddress, Random));
        assert_eq!(
            username(&with(CatchAll, Website), None).unwrap().len(),
            8 + 12
        );
    }

    #[test]
    fn missing_parts_are_errors() {
        let mut options = with(UsernameKind::PlusAddress, UsernameTag::Random);
        options.email = "nobody".into();
        assert_eq!(username(&options, None), Err(UsernameError::InvalidEmail));
        options.kind = UsernameKind::CatchAll;
        options.domain = " ".into();
        assert_eq!(username(&options, None), Err(UsernameError::InvalidDomain));
    }
}

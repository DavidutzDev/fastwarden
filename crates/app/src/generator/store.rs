//! What the generator remembers, encrypted with the account: the options, the
//! last hundred results, and the tokens of forwarding services.

use std::collections::HashMap;

use fastwarden_core::{
    GeneratorPolicy,
    model::{OffsetDateTime, Secret},
};
use fastwarden_transfer::generator::{
    ForwarderService, PassphraseLimits, PassphraseOptions, PasswordLimits, PasswordOptions,
    UsernameOptions,
};
use serde::{Deserialize, Serialize};

use crate::backend::Backend;

const OPTIONS: &str = "generator-options";
const HISTORY: &str = "generator-history";
const KEPT: usize = 100;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    #[default]
    Password,
    Passphrase,
    Username,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Place {
    pub domain: String,
    pub server: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Options {
    pub kind: Kind,
    /// What a password field gets: the last of the two that was used.
    pub prefer_passphrase: bool,
    pub password: PasswordOptions,
    pub passphrase: PassphraseOptions,
    pub username: UsernameOptions,
    /// The user name is an alias made by a service, not one of `username`.
    pub forwarded: bool,
    pub service: ForwarderService,
    pub places: HashMap<ForwarderService, Place>,
}

impl Options {
    pub fn load(backend: &Backend) -> Self {
        backend
            .private_value(OPTIONS)
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn store(&self, backend: &Backend) {
        if let Ok(text) = serde_json::to_string(self) {
            backend.set_private_value(OPTIONS, Some(text.into()));
        }
    }

    pub fn place(&self) -> Place {
        self.places.get(&self.service).cloned().unwrap_or_default()
    }
}

/// An organization's rules, in the generator's terms.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Limits {
    pub password: PasswordLimits,
    pub passphrase: PassphraseLimits,
    /// The only kind of password allowed.
    pub forced: Option<Kind>,
}

impl Limits {
    pub fn new(policy: Option<&GeneratorPolicy>) -> Self {
        let Some(policy) = policy else {
            return Self::default();
        };
        Self {
            password: PasswordLimits {
                min_length: policy.min_length,
                lowercase: policy.lower,
                uppercase: policy.upper,
                numbers: policy.numbers,
                special: policy.special,
                min_numbers: policy.min_numbers,
                min_special: policy.min_special,
            },
            passphrase: PassphraseLimits {
                min_words: policy.min_words,
                capitalize: policy.capitalize,
                number: policy.include_number,
            },
            forced: match policy.kind.as_deref() {
                Some("password") => Some(Kind::Password),
                Some("passphrase") => Some(Kind::Passphrase),
                _ => None,
            },
        }
    }

    pub fn exist(&self) -> bool {
        *self != Self::default()
    }

    /// `options` as far as the rules allow them.
    pub fn apply(&self, options: &mut Options) {
        options.password = options.password.limited(&self.password);
        options.passphrase = options.passphrase.limited(&self.passphrase);
        if let Some(forced) = self.forced
            && options.kind != Kind::Username
        {
            options.kind = forced;
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub value: Secret,
    pub kind: Kind,
    #[serde(with = "time::serde::timestamp")]
    pub made_at: OffsetDateTime,
}

pub fn history(backend: &Backend) -> Vec<Entry> {
    backend
        .private_value(HISTORY)
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// Puts `value` first. Returns the new history.
pub fn remember(backend: &Backend, value: Secret, kind: Kind) -> Vec<Entry> {
    let mut entries = history(backend);
    if value.is_empty() || entries.first().is_some_and(|entry| entry.value == value) {
        return entries;
    }
    entries.insert(
        0,
        Entry {
            value,
            kind,
            made_at: OffsetDateTime::now_utc(),
        },
    );
    entries.truncate(KEPT);
    if let Ok(text) = serde_json::to_string(&entries) {
        backend.set_private_value(HISTORY, Some(text.into()));
    }
    entries
}

pub fn forget(backend: &Backend) {
    backend.set_private_value(HISTORY, None);
}

fn token_name(service: ForwarderService) -> String {
    format!("forwarder-{service:?}")
}

pub fn token(backend: &Backend, service: ForwarderService) -> Option<Secret> {
    backend.private_value(&token_name(service))
}

pub fn set_token(backend: &Backend, service: ForwarderService, token: Option<Secret>) {
    backend.set_private_value(&token_name(service), token);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_policy_corrects_the_options() {
        let policy = GeneratorPolicy {
            kind: Some("passphrase".into()),
            min_length: 20,
            special: true,
            min_numbers: 3,
            min_words: 8,
            capitalize: true,
            ..Default::default()
        };
        let limits = Limits::new(Some(&policy));
        assert!(limits.exist() && !Limits::new(None).exist());
        let mut options = Options::default();
        limits.apply(&mut options);
        assert_eq!(options.kind, Kind::Passphrase);
        assert_eq!(
            (options.password.length, options.password.min_numbers),
            (20, 3)
        );
        assert!(options.password.special);
        assert_eq!(options.passphrase.words, 8);
        assert!(options.passphrase.capitalize);
        options.kind = Kind::Username;
        limits.apply(&mut options);
        assert_eq!(options.kind, Kind::Username);
    }

    #[test]
    fn options_from_an_older_version_still_load() {
        let mut options = Options::default();
        options
            .places
            .insert(ForwarderService::AddyIo, Place::default());
        let text = serde_json::to_string(&options).unwrap();
        assert_eq!(serde_json::from_str::<Options>(&text).unwrap(), options);
        let old: Options = serde_json::from_str(r#"{"password":{"length":30}}"#).unwrap();
        assert_eq!(old.password.length, 30);
        assert!(old.password.lowercase);
    }

    #[cfg(feature = "demo")]
    #[test]
    fn the_history_keeps_a_hundred_and_no_repeats() {
        use crate::demo::{Demo, Scene};
        let backend = Backend::Demo(Demo::new(Scene::Vault, 0));
        for number in 0..120 {
            remember(&backend, format!("value {number}").into(), Kind::Password);
        }
        let entries = remember(&backend, "value 119".into(), Kind::Password);
        assert_eq!(entries.len(), KEPT);
        assert_eq!(entries[0].value.expose(), "value 119");
        assert_eq!(history(&backend), entries);
        forget(&backend);
        assert!(history(&backend).is_empty());
    }
}

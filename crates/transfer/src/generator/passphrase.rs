use fastwarden_model::Secret;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{capitalized, words};
use crate::random;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PassphraseOptions {
    pub words: u32,
    pub separator: String,
    pub capitalize: bool,
    /// Puts a digit at the end of one of the words.
    pub number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: 6,
            separator: "-".to_owned(),
            capitalize: false,
            number: false,
        }
    }
}

/// What an organization demands. The default demands nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PassphraseLimits {
    pub min_words: u32,
    pub capitalize: bool,
    pub number: bool,
}

impl PassphraseOptions {
    pub const MIN_WORDS: u32 = 3;
    pub const MAX_WORDS: u32 = 20;

    /// The nearest options that are possible and meet the limits.
    pub fn limited(&self, limits: &PassphraseLimits) -> Self {
        Self {
            words: self
                .words
                .max(limits.min_words)
                .clamp(Self::MIN_WORDS, Self::MAX_WORDS),
            separator: self.separator.clone(),
            capitalize: self.capitalize || limits.capitalize,
            number: self.number || limits.number,
        }
    }
}

/// Random words from the EFF's long list, 12.9 bits each. Impossible options
/// are corrected as by [`PassphraseOptions::limited`].
pub fn passphrase(options: &PassphraseOptions) -> Secret {
    let options = options.limited(&PassphraseLimits::default());
    let mut chosen: Zeroizing<Vec<String>> = Zeroizing::new(
        (0..options.words)
            .map(|_| {
                let word = random::choose(words());
                if options.capitalize {
                    capitalized(word)
                } else {
                    word.to_owned()
                }
            })
            .collect(),
    );
    if options.number {
        let index = random::below(chosen.len());
        chosen[index].push(random::choose(&[
            '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
        ]));
    }
    Secret::new(chosen.join(&options.separator))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_the_options() {
        let options = PassphraseOptions {
            words: 5,
            separator: "_".into(),
            capitalize: true,
            number: true,
        };
        for _ in 0..200 {
            let phrase = passphrase(&options);
            let parts: Vec<&str> = phrase.split('_').collect();
            assert_eq!(parts.len(), 5);
            assert!(
                parts
                    .iter()
                    .all(|word| word.starts_with(char::is_uppercase))
            );
            assert_eq!(phrase.chars().filter(char::is_ascii_digit).count(), 1);
            assert_eq!(
                parts
                    .iter()
                    .filter(|word| word.ends_with(char::is_numeric))
                    .count(),
                1
            );
            for word in parts {
                let word = word.trim_end_matches(char::is_numeric).to_lowercase();
                assert!(words().contains(&word.as_str()));
            }
        }
    }

    #[test]
    fn limits() {
        let limits = PassphraseLimits {
            min_words: 8,
            capitalize: true,
            number: false,
        };
        let limited = PassphraseOptions::default().limited(&limits);
        assert_eq!(
            (limited.words, limited.capitalize, limited.number),
            (8, true, false)
        );
        let phrase = passphrase(&PassphraseOptions {
            words: 0,
            ..Default::default()
        });
        assert_eq!(phrase.split('-').count(), 3);
    }
}

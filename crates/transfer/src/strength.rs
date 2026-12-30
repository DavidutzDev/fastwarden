//! How hard a password is to guess.

use serde::{Deserialize, Serialize};

/// Longer input only costs time: the score is already at its maximum.
const MAX_CHARS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Strength {
    VeryWeak = 0,
    Weak = 1,
    Fair = 2,
    Good = 3,
    Strong = 4,
}

impl Strength {
    /// 0 to 4, as the official clients count.
    pub fn score(self) -> u8 {
        self as u8
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::VeryWeak => "Very weak",
            Self::Weak => "Weak",
            Self::Fair => "Fair",
            Self::Good => "Good",
            Self::Strong => "Strong",
        }
    }

    /// What the report lists as weak: a score of 2 or less.
    pub fn is_weak(self) -> bool {
        self <= Self::Fair
    }
}

/// Rates a password with zxcvbn. `user_inputs` are words an attacker would try
/// first, see [`words_about`].
pub fn strength(password: &str, user_inputs: &[&str]) -> Strength {
    let end = password
        .char_indices()
        .nth(MAX_CHARS)
        .map_or(password.len(), |(index, _)| index);
    match zxcvbn::zxcvbn(&password[..end], user_inputs).score() {
        zxcvbn::Score::Zero => Strength::VeryWeak,
        zxcvbn::Score::One => Strength::Weak,
        zxcvbn::Score::Two => Strength::Fair,
        zxcvbn::Score::Three => Strength::Good,
        _ => Strength::Strong,
    }
}

/// Splits an email address, a name or a site into the words that must not
/// make a password look strong.
pub fn words_about(text: &str) -> Vec<&str> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|word| word.chars().count() > 2)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores() {
        assert_eq!(strength("", &[]), Strength::VeryWeak);
        assert_eq!(strength("password", &[]), Strength::VeryWeak);
        assert_eq!(
            strength("correct horse battery staple", &[]),
            Strength::Strong
        );
        assert!(strength("password", &[]).is_weak());
        assert_eq!(Strength::Strong.score(), 4);
    }

    #[test]
    fn own_words_do_not_count() {
        let about = words_about("ferdinand.zwiebel@example.com");
        assert_eq!(about, ["ferdinand", "zwiebel", "example", "com"]);
        assert!(strength("zwiebelferdinand", &about) < strength("zwiebelferdinand", &[]));
    }

    #[test]
    fn a_huge_password_is_cheap() {
        let huge = "é".repeat(1_000_000);
        let start = std::time::Instant::now();
        strength(&huge, &[]);
        assert!(start.elapsed().as_secs() < 5);
    }
}

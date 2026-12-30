use fastwarden_model::Secret;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::random;

const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const NUMBERS: &str = "0123456789";
const SPECIAL: &str = "!@#$%^&*";
const AMBIGUOUS: &str = "IOl01";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswordOptions {
    pub length: u32,
    pub lowercase: bool,
    pub uppercase: bool,
    pub numbers: bool,
    pub special: bool,
    pub min_numbers: u32,
    pub min_special: u32,
    /// Leaves out `I`, `O`, `l`, `0` and `1`.
    pub avoid_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 14,
            lowercase: true,
            uppercase: true,
            numbers: true,
            special: false,
            min_numbers: 1,
            min_special: 1,
            avoid_ambiguous: false,
        }
    }
}

/// What an organization demands. The default demands nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswordLimits {
    pub min_length: u32,
    pub lowercase: bool,
    pub uppercase: bool,
    pub numbers: bool,
    pub special: bool,
    pub min_numbers: u32,
    pub min_special: u32,
}

impl PasswordOptions {
    pub const MIN_LENGTH: u32 = 5;
    pub const MAX_LENGTH: u32 = 128;
    pub const MAX_MINIMUM: u32 = 9;

    /// The nearest options that are possible and meet the limits.
    pub fn limited(&self, limits: &PasswordLimits) -> Self {
        let mut options = self.clone();
        options.lowercase |= limits.lowercase;
        options.uppercase |= limits.uppercase;
        options.numbers |= limits.numbers || limits.min_numbers > 0;
        options.special |= limits.special || limits.min_special > 0;
        if !(options.lowercase || options.uppercase || options.numbers || options.special) {
            options.lowercase = true;
        }
        options.min_numbers = options
            .min_numbers
            .max(limits.min_numbers)
            .clamp(0, Self::MAX_MINIMUM);
        options.min_special = options
            .min_special
            .max(limits.min_special)
            .clamp(0, Self::MAX_MINIMUM);
        let needed: u32 = options.sets().iter().map(|(_, minimum)| *minimum).sum();
        options.length = options
            .length
            .clamp(Self::MIN_LENGTH, Self::MAX_LENGTH)
            .max(limits.min_length.min(Self::MAX_LENGTH))
            .max(needed);
        options
    }

    /// Each enabled set with how many of it the password must hold.
    fn sets(&self) -> Vec<(Vec<char>, u32)> {
        [
            (self.lowercase, LOWERCASE, 1),
            (self.uppercase, UPPERCASE, 1),
            (self.numbers, NUMBERS, self.min_numbers.max(1)),
            (self.special, SPECIAL, self.min_special.max(1)),
        ]
        .into_iter()
        .filter(|(enabled, ..)| *enabled)
        .map(|(_, letters, minimum)| {
            let allowed = |c: &char| !(self.avoid_ambiguous && AMBIGUOUS.contains(*c));
            (letters.chars().filter(allowed).collect(), minimum)
        })
        .collect()
    }
}

/// A random password. Impossible options are corrected as by
/// [`PasswordOptions::limited`].
pub fn password(options: &PasswordOptions) -> Secret {
    let options = options.limited(&PasswordLimits::default());
    let sets = options.sets();
    let mut letters = Zeroizing::new(Vec::with_capacity(options.length as usize));
    for (set, minimum) in &sets {
        letters.extend((0..*minimum).map(|_| random::choose(set)));
    }
    let all: Vec<char> = sets.iter().flat_map(|(set, _)| set).copied().collect();
    while letters.len() < options.length as usize {
        letters.push(random::choose(&all));
    }
    random::shuffle(&mut letters);
    // Allocated once, so no unwiped copy stays behind from growing.
    let mut text = String::with_capacity(letters.len());
    text.extend(letters.iter());
    Secret::new(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn count(password: &str, set: &str) -> usize {
        password.chars().filter(|c| set.contains(*c)).count()
    }

    #[test]
    fn meets_the_minimums() {
        let options = PasswordOptions {
            length: 12,
            special: true,
            min_numbers: 4,
            min_special: 3,
            avoid_ambiguous: true,
            ..Default::default()
        };
        for _ in 0..500 {
            let password = password(&options);
            assert_eq!(password.len(), 12);
            assert!(count(&password, NUMBERS) >= 4);
            assert!(count(&password, SPECIAL) >= 3);
            assert!(count(&password, LOWERCASE) >= 1);
            assert!(count(&password, UPPERCASE) >= 1);
            assert_eq!(count(&password, AMBIGUOUS), 0);
        }
    }

    #[test]
    fn uses_only_the_enabled_sets() {
        let options = PasswordOptions {
            length: 100,
            lowercase: false,
            uppercase: false,
            ..Default::default()
        };
        assert_eq!(count(&password(&options), NUMBERS), 100);
    }

    #[test]
    fn corrects_impossible_options() {
        let none = PasswordOptions {
            length: 0,
            lowercase: false,
            uppercase: false,
            numbers: false,
            ..Default::default()
        };
        assert_eq!(count(&password(&none), LOWERCASE), 5);
        let crowded = PasswordOptions {
            length: 5,
            special: true,
            min_numbers: 40,
            min_special: 9,
            ..Default::default()
        };
        assert_eq!(password(&crowded).len(), 20);
        let endless = PasswordOptions {
            length: u32::MAX,
            ..Default::default()
        };
        assert_eq!(password(&endless).len(), 128);
    }

    #[test]
    fn an_organization_can_only_tighten() {
        let limits = PasswordLimits {
            min_length: 20,
            min_special: 2,
            ..Default::default()
        };
        let limited = PasswordOptions::default().limited(&limits);
        assert_eq!(
            (limited.length, limited.special, limited.min_special),
            (20, true, 2)
        );
        let long = PasswordOptions {
            length: 40,
            ..Default::default()
        };
        assert_eq!(long.limited(&limits).length, 40);
    }

    #[test]
    fn old_settings_still_load() {
        let options: PasswordOptions = serde_json::from_str(r#"{"length":30}"#).unwrap();
        assert_eq!(
            options,
            PasswordOptions {
                length: 30,
                ..Default::default()
            }
        );
    }
}

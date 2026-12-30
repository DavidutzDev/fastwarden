//! Passwords, passphrases, usernames and forwarded addresses.
//!
//! The option types store as they are. An organization's limits are plain
//! parameters: `options.limited(&limits)` returns the nearest options it
//! allows, which is also what the interface should show.

mod forwarder;
mod passphrase;
mod password;
mod username;

pub use forwarder::{
    Forwarder, ForwarderError, ForwarderOptions, ForwarderService, HttpMethod, HttpRequest, Step,
};
pub use passphrase::{PassphraseLimits, PassphraseOptions, passphrase};
pub use password::{PasswordLimits, PasswordOptions, password};
pub use username::{UsernameError, UsernameKind, UsernameOptions, UsernameTag, username};

fn words() -> &'static [&'static str] {
    // The EFF's long list by Joseph Bonneau, CC BY 3.0 US, without its four
    // hyphenated words: they would blur where one word ends.
    static WORDS: std::sync::LazyLock<Vec<&str>> = std::sync::LazyLock::new(|| {
        include_str!("eff_large_wordlist.txt")
            .lines()
            .filter(|word| !word.contains('-'))
            .collect()
    });
    &WORDS
}

fn capitalized(word: &str) -> String {
    let mut letters = word.chars();
    letters.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(letters).collect()
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_word_list_is_complete() {
        let words = super::words();
        assert_eq!(words.len(), 7776 - 4);
        assert_eq!(words[0], "abacus");
        assert_eq!(words[words.len() - 1], "zoom");
    }
}

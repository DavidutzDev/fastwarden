use std::sync::LazyLock;

use sha2::{Digest, Sha256};

use crate::{PublicKey, Result, primitives::hkdf_expand};

/// The large word list for dice by the Electronic Frontier Foundation, under
/// CC BY 4.0: <https://www.eff.org/dice>. Taken from rbw (MIT).
static WORDS: LazyLock<Vec<&str>> =
    LazyLock::new(|| include_str!("eff_large_wordlist.txt").lines().collect());

/// What two people compare to be sure that nobody swapped a public key on the
/// way: five words, or hex groups for a post-quantum key. `owner` is the user
/// id of an account, or the email of a login request.
pub fn fingerprint(owner: &str, key: &PublicKey) -> Result<String> {
    if let Some(print) = key.composite_thumbprint() {
        let groups: Vec<String> = print[..16]
            .chunks(2)
            .map(|pair| format!("{:02X}{:02X}", pair[0], pair[1]))
            .collect();
        return Ok(groups.join(" "));
    }
    let hash: [u8; 32] = Sha256::digest(key.encode()?).into();
    let mut number = *hkdf_expand::<32>(&hash, owner.as_bytes());
    let words: Vec<&str> = (0..5)
        .map(|_| WORDS[divide(&mut number, WORDS.len())])
        .collect();
    Ok(words.join("-"))
}

/// Divides a big-endian number in place and returns the remainder.
fn divide(number: &mut [u8], by: usize) -> usize {
    number.iter_mut().fold(0, |rest, digit| {
        let value = rest * 256 + usize::from(*digit);
        *digit = (value / by) as u8;
        value % by
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn division_matches_integers() {
        let mut bytes = 0x1234_5678_9abc_def0_u64.to_be_bytes();
        assert_eq!(
            divide(&mut bytes, 7776) as u64,
            0x1234_5678_9abc_def0 % 7776
        );
        assert_eq!(u64::from_be_bytes(bytes), 0x1234_5678_9abc_def0 / 7776);
    }

    #[test]
    fn the_word_list_is_complete() {
        assert_eq!(
            (WORDS.len(), WORDS[0], WORDS[7775]),
            (7776, "abacus", "zoom")
        );
    }
}

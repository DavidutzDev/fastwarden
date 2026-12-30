//! One-time codes (RFC 6238 and Steam Guard).

use hmac::{Hmac, KeyInit, Mac};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum TotpError {
    #[error("the authenticator key is empty")]
    Empty,
    #[error("the authenticator key is not valid base32")]
    InvalidSecret,
    #[error("the otpauth link is not valid")]
    InvalidUri,
    #[error("only time-based codes are supported")]
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
    /// SHA-1 with five characters from Steam's alphabet.
    Steam,
}

/// A parsed authenticator key.
#[derive(Clone)]
pub struct Totp {
    secret: Zeroizing<Vec<u8>>,
    pub algorithm: Algorithm,
    pub digits: u32,
    /// Seconds a code is valid.
    pub period: u32,
    pub issuer: Option<String>,
    pub account: Option<String>,
}

const STEAM_ALPHABET: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";
const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

impl Totp {
    /// Reads what the vault stores: a base32 secret, an `otpauth://totp/` link
    /// or `steam://` and a secret.
    pub fn parse(key: &str) -> Result<Self, TotpError> {
        let key = key.trim();
        if key.is_empty() {
            return Err(TotpError::Empty);
        }
        if has_prefix(key, "otpauth://") {
            return Self::from_uri(key);
        }
        if has_prefix(key, "steam://") {
            let mut totp = Self::plain(&key["steam://".len()..])?;
            totp.algorithm = Algorithm::Steam;
            totp.digits = 5;
            return Ok(totp);
        }
        Self::plain(key)
    }

    fn plain(secret: &str) -> Result<Self, TotpError> {
        Ok(Self {
            secret: decode_base32(secret)?,
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
            issuer: None,
            account: None,
        })
    }

    fn from_uri(uri: &str) -> Result<Self, TotpError> {
        let url = url::Url::parse(uri).map_err(|_| TotpError::InvalidUri)?;
        if !url
            .host_str()
            .is_some_and(|host| host.eq_ignore_ascii_case("totp"))
        {
            return Err(TotpError::Unsupported);
        }
        let mut secret = Zeroizing::new(String::new());
        let (mut algorithm, mut digits, mut period) = (Algorithm::Sha1, 6, 30);
        let mut issuer = None;
        for (name, value) in url.query_pairs() {
            match name.to_ascii_lowercase().as_str() {
                "secret" => *secret = value.into_owned(),
                "algorithm" => {
                    algorithm = match value.to_ascii_uppercase().replace('-', "").as_str() {
                        "SHA256" | "HMACSHA256" => Algorithm::Sha256,
                        "SHA512" | "HMACSHA512" => Algorithm::Sha512,
                        "STEAM" => Algorithm::Steam,
                        _ => Algorithm::Sha1,
                    }
                }
                "digits" => digits = value.parse::<u32>().unwrap_or(6).clamp(1, 10),
                "period" => period = value.parse::<u32>().unwrap_or(30).max(1),
                "issuer" if !value.is_empty() => issuer = Some(value.into_owned()),
                _ => {}
            }
        }
        if secret.is_empty() {
            return Err(TotpError::Empty);
        }
        if algorithm == Algorithm::Steam {
            digits = 5;
        }
        let label = percent_decode_str(url.path().trim_start_matches('/')).decode_utf8_lossy();
        let (label_issuer, account) = match label.split_once(':') {
            Some((issuer, account)) => (issuer.trim(), account.trim()),
            None => ("", label.trim()),
        };
        Ok(Self {
            secret: decode_base32(&secret)?,
            algorithm,
            digits,
            period,
            issuer: issuer.or_else(|| non_empty(label_issuer)),
            account: non_empty(account),
        })
    }

    /// The code at a moment, in seconds since 1970.
    pub fn code_at(&self, unix_time: u64) -> String {
        let counter = (unix_time / u64::from(self.period)).to_be_bytes();
        let hash = match self.algorithm {
            Algorithm::Sha1 | Algorithm::Steam => mac::<Hmac<sha1::Sha1>>(&self.secret, &counter),
            Algorithm::Sha256 => mac::<Hmac<sha2::Sha256>>(&self.secret, &counter),
            Algorithm::Sha512 => mac::<Hmac<sha2::Sha512>>(&self.secret, &counter),
        };
        // RFC 4226, 5.3: the low half byte at the end says where to read.
        let start = usize::from(hash[hash.len() - 1] & 0x0f);
        let word: [u8; 4] = hash[start..start + 4].try_into().expect("four bytes");
        let mut number = u32::from_be_bytes(word) & 0x7fff_ffff;

        if self.algorithm == Algorithm::Steam {
            let base = STEAM_ALPHABET.len() as u32;
            return (0..self.digits)
                .map(|_| {
                    let letter = STEAM_ALPHABET[(number % base) as usize];
                    number /= base;
                    char::from(letter)
                })
                .collect();
        }
        let code = u64::from(number) % 10u64.pow(self.digits);
        format!("{code:0width$}", width = self.digits as usize)
    }

    /// Seconds until the code changes, from `period` down to 1.
    pub fn seconds_left(&self, unix_time: u64) -> u32 {
        self.period - (unix_time % u64::from(self.period)) as u32
    }

    /// The `otpauth://` or `steam://` form, for a QR code or another program.
    pub fn to_uri(&self) -> Zeroizing<String> {
        let secret = encode_base32(&self.secret);
        let algorithm = match self.algorithm {
            Algorithm::Steam => return Zeroizing::new(format!("steam://{}", *secret)),
            Algorithm::Sha1 => "SHA1",
            Algorithm::Sha256 => "SHA256",
            Algorithm::Sha512 => "SHA512",
        };
        let encode = |text: &str| utf8_percent_encode(text, NON_ALPHANUMERIC).to_string();
        let account = encode(self.account.as_deref().unwrap_or_default());
        let (label, issuer) = match &self.issuer {
            Some(issuer) => {
                let issuer = encode(issuer);
                (format!("{issuer}:{account}"), format!("&issuer={issuer}"))
            }
            None => (account, String::new()),
        };
        Zeroizing::new(format!(
            "otpauth://totp/{label}?secret={}{issuer}&algorithm={algorithm}&digits={}&period={}",
            *secret, self.digits, self.period
        ))
    }
}

impl std::fmt::Debug for Totp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Totp")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .finish_non_exhaustive()
    }
}

/// `123 456`, easier to read out.
pub fn grouped(code: &str) -> String {
    let half = code.len().div_ceil(2);
    if code.len() < 6 || !code.is_ascii() {
        return code.to_owned();
    }
    format!("{} {}", &code[..half], &code[half..])
}

fn mac<M: Mac + KeyInit>(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC takes keys of any length");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

fn has_prefix(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

fn non_empty(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.to_owned())
}

/// Accepts what people paste: lower case, spaces, dashes, padding.
fn decode_base32(text: &str) -> Result<Zeroizing<Vec<u8>>, TotpError> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() * 5 / 8 + 1));
    let (mut buffer, mut bits) = (0u32, 0);
    for c in text.bytes() {
        if c.is_ascii_whitespace() || matches!(c, b'-' | b'=') {
            continue;
        }
        let value = BASE32
            .iter()
            .position(|letter| *letter == c.to_ascii_uppercase())
            .ok_or(TotpError::InvalidSecret)?;
        buffer = buffer << 5 | value as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    if bytes.is_empty() {
        return Err(TotpError::Empty);
    }
    Ok(bytes)
}

pub(crate) fn encode_base32(bytes: &[u8]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(bytes.len() * 8 / 5 + 1));
    let (mut buffer, mut bits) = (0u32, 0);
    for byte in bytes {
        buffer = buffer << 8 | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(char::from(BASE32[(buffer >> bits) as usize & 31]));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        text.push(char::from(BASE32[(buffer << (5 - bits)) as usize & 31]));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238, appendix B.
    #[test]
    fn rfc_6238_vectors() {
        let keys: [(&str, &[u8]); 3] = [
            ("SHA1", b"12345678901234567890"),
            ("SHA256", b"12345678901234567890123456789012"),
            (
                "SHA512",
                b"1234567890123456789012345678901234567890123456789012345678901234",
            ),
        ];
        let vectors: [(u64, [&str; 3]); 6] = [
            (59, ["94287082", "46119246", "90693936"]),
            (1_111_111_109, ["07081804", "68084774", "25091201"]),
            (1_111_111_111, ["14050471", "67062674", "99943326"]),
            (1_234_567_890, ["89005924", "91819424", "93441116"]),
            (2_000_000_000, ["69279037", "90698825", "38618901"]),
            (20_000_000_000, ["65353130", "77737706", "47863826"]),
        ];
        for (index, (name, key)) in keys.iter().enumerate() {
            let secret = encode_base32(key);
            let uri = format!(
                "otpauth://totp/x?secret={}&algorithm={name}&digits=8",
                *secret
            );
            let totp = Totp::parse(&uri).unwrap();
            for (time, codes) in &vectors {
                assert_eq!(totp.code_at(*time), codes[index], "{name} at {time}");
            }
        }
    }

    /// RFC 4648, section 10.
    #[test]
    fn rfc_4648_base32() {
        for (plain, coded) in [
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
        ] {
            assert_eq!(*encode_base32(plain.as_bytes()), coded);
            assert_eq!(*decode_base32(coded).unwrap(), plain.as_bytes());
        }
    }

    #[test]
    fn accepts_pasted_secrets() {
        let clean = Totp::parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        let messy = Totp::parse("  gezd gnbv-gy3t qojq gezd gnbv gy3t qojq== ").unwrap();
        assert_eq!(clean.code_at(59), "287082");
        assert_eq!(messy.code_at(59), "287082");
    }

    #[test]
    fn steam_codes_use_its_alphabet() {
        let totp = Totp::parse("steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        // From RFC 4226, appendix D: the truncated hash for counter 1 is
        // 0x41397eea, 1094287082. In base 26, lowest digit first: 0, 11, 22, 5, 5.
        let digits = [
            1_094_287_082u32 % 26,
            1_094_287_082 / 26 % 26,
            1_094_287_082 / 676 % 26,
        ];
        let code = totp.code_at(59);
        assert_eq!(code.len(), 5);
        for (index, digit) in digits.iter().enumerate() {
            assert_eq!(code.as_bytes()[index], STEAM_ALPHABET[*digit as usize]);
        }
    }

    #[test]
    fn reads_labels_and_counts_down() {
        let totp = Totp::parse(
            "otpauth://totp/Example%20Co:alice%40example.com?secret=MZXW6YTB&period=60&issuer=Example%20Co",
        )
        .unwrap();
        assert_eq!(totp.issuer.as_deref(), Some("Example Co"));
        assert_eq!(totp.account.as_deref(), Some("alice@example.com"));
        assert_eq!(totp.seconds_left(0), 60);
        assert_eq!(totp.seconds_left(119), 1);
        let again = Totp::parse(&totp.to_uri()).unwrap();
        assert_eq!(again.code_at(1_234), totp.code_at(1_234));
        assert_eq!(again.issuer, totp.issuer);
        assert_eq!(again.account, totp.account);
    }

    #[test]
    fn bad_keys_are_errors() {
        assert_eq!(Totp::parse("").unwrap_err(), TotpError::Empty);
        assert_eq!(Totp::parse("===").unwrap_err(), TotpError::Empty);
        assert_eq!(Totp::parse("no1").unwrap_err(), TotpError::InvalidSecret);
        assert_eq!(
            Totp::parse("otpauth://hotp/x?secret=MZXW6").unwrap_err(),
            TotpError::Unsupported
        );
        assert_eq!(
            Totp::parse("otpauth://totp/x").unwrap_err(),
            TotpError::Empty
        );
        let odd = Totp::parse("otpauth://totp/x?secret=MZXW6&digits=99&period=0").unwrap();
        assert_eq!((odd.digits, odd.period), (10, 1));
        odd.code_at(u64::MAX);
    }

    #[test]
    fn groups_digits() {
        assert_eq!(grouped("123456"), "123 456");
        assert_eq!(grouped("1234567"), "1234 567");
        assert_eq!(grouped("2BCDF"), "2BCDF");
    }
}

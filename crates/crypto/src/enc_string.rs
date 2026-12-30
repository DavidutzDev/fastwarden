use std::{fmt, str::FromStr};

use crate::{Error, Result, decode_base64, encode_base64};

/// Encrypted text or bytes, in the server's notation: a type number, a dot,
/// and base64 parts separated by `|`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum EncString {
    /// 0: AES-256-CBC without a MAC. Only keys without a MAC key open it.
    AesCbc { iv: [u8; 16], data: Vec<u8> },
    /// 2: AES-256-CBC with HMAC-SHA256.
    AesCbcHmac {
        iv: [u8; 16],
        mac: [u8; 32],
        data: Vec<u8>,
    },
    /// 3 to 6: RSA-OAEP with SHA-256 or SHA-1. Types 5 and 6 carry a MAC that
    /// no client ever checked with a key it had, so it is dropped.
    Rsa { sha256: bool, data: Vec<u8> },
    /// 7: a COSE_Encrypt0 message.
    Cose(Vec<u8>),
}

impl FromStr for EncString {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        let (kind, rest) = text.split_once('.').unwrap_or_else(|| {
            // The oldest items have no number. Three parts mean a type that
            // is long gone.
            (
                if text.matches('|').count() == 2 {
                    "1"
                } else {
                    "0"
                },
                text,
            )
        });
        let parts = rest
            .split('|')
            .map(decode_base64)
            .collect::<Result<Vec<_>>>()?;
        let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        match (kind, parts.as_slice()) {
            ("0", [iv, data]) => Ok(Self::AesCbc {
                iv: fixed(iv)?,
                data: blocks(data)?,
            }),
            ("2", [iv, data, mac]) => Ok(Self::AesCbcHmac {
                iv: fixed(iv)?,
                mac: fixed(mac)?,
                data: blocks(data)?,
            }),
            ("3" | "5", [data, ..]) => Ok(Self::Rsa {
                sha256: true,
                data: data.to_vec(),
            }),
            ("4" | "6", [data, ..]) => Ok(Self::Rsa {
                sha256: false,
                data: data.to_vec(),
            }),
            ("7", [data]) => Ok(Self::Cose(data.to_vec())),
            ("0" | "2" | "3" | "4" | "5" | "6" | "7", _) => Err(Error::Malformed),
            _ => Err(Error::Unsupported),
        }
    }
}

impl EncString {
    /// The form files have: the number as one byte, then the parts.
    pub fn to_buffer(&self) -> Vec<u8> {
        match self {
            Self::AesCbc { iv, data } => [&[0], iv.as_slice(), data].concat(),
            Self::AesCbcHmac { iv, mac, data } => [&[2], iv.as_slice(), mac, data].concat(),
            Self::Rsa { sha256, data } => {
                [&[if *sha256 { 3 } else { 4 }], data.as_slice()].concat()
            }
            Self::Cose(data) => [&[7], data.as_slice()].concat(),
        }
    }

    pub fn from_buffer(buffer: &[u8]) -> Result<Self> {
        let (kind, rest) = buffer.split_first().ok_or(Error::Malformed)?;
        match kind {
            0 => {
                let (iv, data) = rest.split_first_chunk().ok_or(Error::Malformed)?;
                Ok(Self::AesCbc {
                    iv: *iv,
                    data: blocks(data)?,
                })
            }
            2 => {
                let (iv, rest) = rest.split_first_chunk().ok_or(Error::Malformed)?;
                let (mac, data) = rest.split_first_chunk().ok_or(Error::Malformed)?;
                Ok(Self::AesCbcHmac {
                    iv: *iv,
                    mac: *mac,
                    data: blocks(data)?,
                })
            }
            7 => Ok(Self::Cose(rest.to_vec())),
            _ => Err(Error::Unsupported),
        }
    }
}

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| Error::Malformed)
}

fn blocks(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(16) {
        return Err(Error::Malformed);
    }
    Ok(bytes.to_vec())
}

impl fmt::Display for EncString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let base64 = |bytes: &[u8]| encode_base64(bytes);
        match self {
            Self::AesCbc { iv, data } => write!(f, "0.{}|{}", base64(iv), base64(data)),
            Self::AesCbcHmac { iv, mac, data } => {
                write!(f, "2.{}|{}|{}", base64(iv), base64(data), base64(mac))
            }
            Self::Rsa { sha256, data } => {
                write!(f, "{}.{}", if *sha256 { 3 } else { 4 }, base64(data))
            }
            Self::Cose(data) => write!(f, "7.{}", base64(data)),
        }
    }
}

impl fmt::Debug for EncString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EncString(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_and_buffer_round_trip() {
        let iv = encode_base64([1; 16]);
        let data = encode_base64([2; 32]);
        let mac = encode_base64([3; 32]);
        for text in [
            format!("0.{iv}|{data}"),
            format!("2.{iv}|{data}|{mac}"),
            format!("3.{data}"),
            format!("4.{data}"),
            format!("7.{data}"),
        ] {
            let parsed: EncString = text.parse().unwrap();
            assert_eq!(parsed.to_string(), text);
            if !text.starts_with(['3', '4']) {
                assert_eq!(EncString::from_buffer(&parsed.to_buffer()).unwrap(), parsed);
            }
        }
        assert_eq!(
            format!("{iv}|{data}")
                .parse::<EncString>()
                .unwrap()
                .to_buffer()[0],
            0
        );
        assert!(matches!(
            format!("6.{data}|{mac}").parse(),
            Ok(EncString::Rsa { sha256: false, .. })
        ));
    }

    #[test]
    fn malformed_text_is_an_error() {
        let iv = encode_base64([1; 16]);
        for text in [
            "",
            ".",
            "2.",
            "2.||",
            "2.a|b|c",
            "2.AAAA|AAAA|AAAA",
            "9.AAAA",
            "1.AAAA|AAAA|AAAA",
            "2.!|!|!",
            "\u{e9}.x",
            &format!("0.{iv}|"),
            &format!("0.{iv}|AAAA"),
        ] {
            assert!(text.parse::<EncString>().is_err(), "{text}");
        }
        for buffer in [&[][..], &[2], &[2; 40], &[0; 17], &[9; 80]] {
            assert!(EncString::from_buffer(buffer).is_err());
        }
    }
}

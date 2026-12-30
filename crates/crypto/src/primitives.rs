use aes::Aes256;
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Payload},
};
use base64::{
    Engine,
    alphabet::STANDARD,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use chacha20poly1305::XChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use xaes_256_gcm::Xaes256Gcm;
use zeroize::Zeroizing;

use crate::{Error, Result};

pub(crate) type HmacSha256 = Hmac<Sha256>;
pub(crate) type Key32 = Zeroizing<[u8; 32]>;

/// Other clients have written base64 with and without padding.
const BASE64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

pub fn encode_base64(bytes: impl AsRef<[u8]>) -> String {
    BASE64.encode(bytes)
}

pub fn decode_base64(text: &str) -> Result<Vec<u8>> {
    BASE64.decode(text).map_err(|_| Error::Malformed)
}

/// Bytes from the operating system.
pub fn random<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut bytes = Zeroizing::new([0; N]);
    // Without randomness no key is safe, so there is nothing to continue with.
    getrandom::fill(bytes.as_mut_slice()).expect("the operating system has no randomness");
    bytes
}

pub(crate) fn array<const N: usize>(bytes: &[u8]) -> Result<Zeroizing<[u8; N]>> {
    let mut out = Zeroizing::new([0; N]);
    if bytes.len() != N {
        return Err(Error::InvalidKey);
    }
    out.copy_from_slice(bytes);
    Ok(out)
}

pub(crate) fn hkdf_expand<const N: usize>(key: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0; N]);
    Hkdf::<Sha256>::from_prk(key)
        .expect("32 bytes are enough for SHA-256")
        .expand(info, out.as_mut_slice())
        .expect("the output is far below the limit of 8160 bytes");
    out
}

pub(crate) fn hmac(key: &[u8]) -> HmacSha256 {
    <HmacSha256 as hmac::KeyInit>::new_from_slice(key).expect("HMAC takes keys of any length")
}

pub(crate) fn cbc_encrypt(key: &[u8; 32], iv: &[u8; 16], plain: &[u8]) -> Vec<u8> {
    cbc::Encryptor::<Aes256>::new(key.into(), iv.into()).encrypt_padded_vec::<Pkcs7>(plain)
}

/// The caller has checked the MAC, or the key has none.
pub(crate) fn cbc_decrypt(
    key: &[u8; 32],
    iv: &[u8; 16],
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    cbc::Decryptor::<Aes256>::new(key.into(), iv.into())
        .decrypt_padded_vec::<Pkcs7>(data)
        .map(Zeroizing::new)
        .map_err(|_| Error::Mac)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AeadKind {
    Aes256Gcm,
    XAes256Gcm,
    XChaCha20Poly1305,
    /// AES-CBC with HMAC-SHA256 over the lengths too, so that it can
    /// authenticate the COSE headers. Takes a 64-byte key.
    Aes256CbcHmac,
}

impl AeadKind {
    pub fn key_len(self) -> usize {
        if self == Self::Aes256CbcHmac { 64 } else { 32 }
    }

    pub fn encrypt(self, key: &[u8], plain: &[u8], aad: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let payload = Payload { msg: plain, aad };
        let done = match self {
            Self::Aes256Gcm => {
                let nonce = random::<12>();
                let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::InvalidKey)?;
                (nonce.to_vec(), cipher.encrypt((&*nonce).into(), payload))
            }
            Self::XAes256Gcm => {
                let nonce = random::<24>();
                let cipher = Xaes256Gcm::new_from_slice(key).map_err(|_| Error::InvalidKey)?;
                (nonce.to_vec(), cipher.encrypt((&*nonce).into(), payload))
            }
            Self::XChaCha20Poly1305 => {
                let nonce = random::<24>();
                let cipher =
                    XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::InvalidKey)?;
                (nonce.to_vec(), cipher.encrypt((&*nonce).into(), payload))
            }
            Self::Aes256CbcHmac => {
                let key = array::<64>(key)?;
                let (enc, mac) = split_key(&key);
                let iv = random::<16>();
                let mut sealed = cbc_encrypt(&enc, &iv, plain);
                let tag = cbc_hmac_tag(&mac, &iv, &sealed, aad)
                    .finalize()
                    .into_bytes();
                sealed.extend_from_slice(&tag);
                (iv.to_vec(), Ok(sealed))
            }
        };
        Ok((done.0, done.1.map_err(|_| Error::Malformed)?))
    }

    pub fn decrypt(self, key: &[u8], nonce: &[u8], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let payload = Payload { msg: sealed, aad };
        let plain = match self {
            Self::Aes256Gcm => Aes256Gcm::new_from_slice(key)
                .map_err(|_| Error::InvalidKey)?
                .decrypt(&nonce.try_into().map_err(|_| Error::Malformed)?, payload),
            Self::XAes256Gcm => Xaes256Gcm::new_from_slice(key)
                .map_err(|_| Error::InvalidKey)?
                .decrypt(&nonce.try_into().map_err(|_| Error::Malformed)?, payload),
            Self::XChaCha20Poly1305 => XChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| Error::InvalidKey)?
                .decrypt(&nonce.try_into().map_err(|_| Error::Malformed)?, payload),
            Self::Aes256CbcHmac => {
                let key = array::<64>(key)?;
                let (enc, mac) = split_key(&key);
                let iv: [u8; 16] = nonce.try_into().map_err(|_| Error::Malformed)?;
                let (data, tag) = sealed.split_last_chunk::<32>().ok_or(Error::Malformed)?;
                cbc_hmac_tag(&mac, &iv, data, aad)
                    .verify_slice(tag)
                    .map_err(|_| Error::Mac)?;
                return cbc_decrypt(&enc, &iv, data).map(|mut plain| std::mem::take(&mut *plain));
            }
        };
        plain.map_err(|_| Error::Mac)
    }
}

fn split_key(key: &[u8; 64]) -> (Key32, Key32) {
    let (enc, mac) = key.split_at(32);
    (
        array(enc).expect("half of 64"),
        array(mac).expect("half of 64"),
    )
}

fn cbc_hmac_tag(key: &[u8; 32], iv: &[u8; 16], data: &[u8], aad: &[u8]) -> HmacSha256 {
    let mut mac = hmac(key);
    mac.update(b"bitwarden.aes256-cbc-hmac-sha256-aead.v1");
    mac.update(iv);
    mac.update(&(data.len() as u64).to_be_bytes());
    mac.update(data);
    mac.update(&(aad.len() as u64).to_be_bytes());
    mac.update(aad);
    mac
}

/// Fills up to at least `min_len` bytes. The last byte is the number of bytes
/// added, as in PKCS#7, so at least one is always added.
pub(crate) fn pad(bytes: &mut Vec<u8>, min_len: usize) {
    let count = min_len.saturating_sub(bytes.len()).clamp(1, 255);
    bytes.resize(bytes.len() + count, count as u8);
}

pub(crate) fn unpad(bytes: &[u8]) -> Result<&[u8]> {
    let count = usize::from(*bytes.last().ok_or(Error::Malformed)?);
    let kept = bytes.len().checked_sub(count).ok_or(Error::Malformed)?;
    if count == 0 || bytes[kept..].iter().any(|byte| usize::from(*byte) != count) {
        return Err(Error::Malformed);
    }
    Ok(&bytes[..kept])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_round_trips() {
        for len in 0..80 {
            let mut bytes = vec![7; len];
            pad(&mut bytes, 65);
            assert!(bytes.len() >= 65 && bytes.len() > len);
            assert_eq!(unpad(&bytes).unwrap(), vec![7; len]);
        }
        assert!(unpad(&[]).is_err());
        assert!(unpad(&[0]).is_err());
        assert!(unpad(&[9, 9]).is_err());
    }

    /// NIST SP 800-38A, F.2.5, first block.
    #[test]
    fn cbc_matches_nist() {
        let hex = |text: &str| -> Vec<u8> {
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                .collect()
        };
        let key: [u8; 32] = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
            .try_into()
            .unwrap();
        let iv: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let sealed = cbc_encrypt(&key, &iv, &hex("6bc1bee22e409f96e93d7e117393172a"));
        assert_eq!(sealed[..16], hex("f58c4c04d6e5f1ba779eabfb5f7bfbd6"));
    }

    #[test]
    fn every_aead_detects_changes() {
        for kind in [
            AeadKind::Aes256Gcm,
            AeadKind::XAes256Gcm,
            AeadKind::XChaCha20Poly1305,
            AeadKind::Aes256CbcHmac,
        ] {
            let key = random::<64>();
            let key = &key[..kind.key_len()];
            let (nonce, mut sealed) = kind.encrypt(key, b"text", b"head").unwrap();
            assert_eq!(
                kind.decrypt(key, &nonce, &sealed, b"head")
                    .unwrap()
                    .as_slice(),
                b"text"
            );
            assert_eq!(kind.decrypt(key, &nonce, &sealed, b"tail"), Err(Error::Mac));
            assert!(kind.decrypt(key, &nonce[1..], &sealed, b"head").is_err());
            sealed[0] ^= 1;
            assert_eq!(kind.decrypt(key, &nonce, &sealed, b"head"), Err(Error::Mac));
        }
    }
}

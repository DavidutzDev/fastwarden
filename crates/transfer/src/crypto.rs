//! The encryption of password-protected exports: a key from a password, and
//! strings sealed with AES-256-CBC and HMAC-SHA256.

use aes::Aes256;
use base64::{Engine, prelude::BASE64_STANDARD};
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::random;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kdf {
    Pbkdf2 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_mib: u32,
        parallelism: u32,
    },
}

impl Default for Kdf {
    /// What the official clients use for new accounts.
    fn default() -> Self {
        Self::Pbkdf2 {
            iterations: 600_000,
        }
    }
}

impl Kdf {
    /// A file must not make us work for hours or take all memory.
    pub(crate) fn is_reasonable(self) -> bool {
        match self {
            Self::Pbkdf2 { iterations } => (5_000..=10_000_000).contains(&iterations),
            Self::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => {
                (2..=100).contains(&iterations)
                    && (16..=1024).contains(&memory_mib)
                    && (1..=64).contains(&parallelism)
            }
        }
    }
}

pub(crate) struct FileKey {
    encryption: Zeroizing<[u8; 32]>,
    mac: Zeroizing<[u8; 32]>,
}

impl FileKey {
    /// The salt is used as text, exactly as it stands in the file. `None` when
    /// the parameters are out of range.
    pub(crate) fn derive(password: &str, salt: &str, kdf: Kdf) -> Option<Self> {
        if !kdf.is_reasonable() {
            return None;
        }
        let mut master = Zeroizing::new([0; 32]);
        match kdf {
            Kdf::Pbkdf2 { iterations } => pbkdf2::pbkdf2_hmac::<Sha256>(
                password.as_bytes(),
                salt.as_bytes(),
                iterations,
                &mut *master,
            ),
            Kdf::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => {
                let params =
                    argon2::Params::new(memory_mib * 1024, iterations, parallelism, Some(32))
                        .ok()?;
                argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                    .hash_password_into(
                        password.as_bytes(),
                        &Sha256::digest(salt.as_bytes()),
                        &mut *master,
                    )
                    .ok()?;
            }
        }
        let hkdf = Hkdf::<Sha256>::from_prk(&*master).ok()?;
        let mut key = Self {
            encryption: Zeroizing::default(),
            mac: Zeroizing::default(),
        };
        hkdf.expand(b"enc", &mut *key.encryption).ok()?;
        hkdf.expand(b"mac", &mut *key.mac).ok()?;
        Some(key)
    }

    /// `2.<iv>|<ciphertext>|<mac>`.
    pub(crate) fn seal(&self, text: &str) -> String {
        let mut iv = [0; 16];
        random::fill(&mut iv);
        let sealed = cbc::Encryptor::<Aes256>::new((&*self.encryption).into(), (&iv).into())
            .encrypt_padded_vec::<Pkcs7>(text.as_bytes());
        let mac = self.mac(&iv, &sealed).finalize().into_bytes();
        let encode = |bytes: &[u8]| BASE64_STANDARD.encode(bytes);
        format!("2.{}|{}|{}", encode(&iv), encode(&sealed), encode(&mac))
    }

    /// `None` for a wrong key as well as for damaged text.
    pub(crate) fn open(&self, sealed: &str) -> Option<Zeroizing<String>> {
        let mut parts = sealed.trim().strip_prefix("2.")?.split('|');
        let mut next = || BASE64_STANDARD.decode(parts.next()?).ok();
        let (iv, sealed, mac) = (next()?, next()?, next()?);
        let iv: [u8; 16] = iv.try_into().ok()?;
        self.mac(&iv, &sealed).verify_slice(&mac).ok()?;
        let text = cbc::Decryptor::<Aes256>::new((&*self.encryption).into(), (&iv).into())
            .decrypt_padded_vec::<Pkcs7>(&sealed)
            .ok()?;
        String::from_utf8(text).ok().map(Zeroizing::new)
    }

    fn mac(&self, iv: &[u8], sealed: &[u8]) -> Hmac<Sha256> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&*self.mac)
            .expect("HMAC takes keys of any length");
        mac.update(iv);
        mac.update(sealed);
        mac
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KDFS: [Kdf; 2] = [
        Kdf::Pbkdf2 { iterations: 5_000 },
        Kdf::Argon2id {
            iterations: 2,
            memory_mib: 16,
            parallelism: 1,
        },
    ];

    #[test]
    fn opens_what_it_sealed_and_nothing_else() {
        for kdf in KDFS {
            let key = FileKey::derive("password", "c2FsdA==", kdf).unwrap();
            let sealed = key.seal("héllo");
            assert_eq!(key.open(&sealed).unwrap().as_str(), "héllo");
            assert_ne!(sealed, key.seal("héllo"));
            assert!(
                FileKey::derive("Password", "c2FsdA==", kdf)
                    .unwrap()
                    .open(&sealed)
                    .is_none()
            );
            let mut bent = sealed.clone().into_bytes();
            bent[4] = if bent[4] == b'A' { b'B' } else { b'A' };
            assert!(key.open(std::str::from_utf8(&bent).unwrap()).is_none());
            for text in ["", "2.", "2.a|b", "2.||", "7.AAAA"] {
                assert!(key.open(text).is_none());
            }
        }
    }

    #[test]
    fn refuses_extreme_parameters() {
        for kdf in [
            Kdf::Pbkdf2 { iterations: 1 },
            Kdf::Pbkdf2 {
                iterations: u32::MAX,
            },
            Kdf::Argon2id {
                iterations: 3,
                memory_mib: u32::MAX,
                parallelism: 4,
            },
        ] {
            assert!(FileKey::derive("a", "b", kdf).is_none());
        }
    }
}

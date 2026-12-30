use argon2::{Algorithm, Argon2, Params, Version};
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    EncString, Error, Result, SymmetricKey, encode_base64,
    primitives::{Key32, hkdf_expand},
};

/// How the master password becomes a key.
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
    fn default() -> Self {
        Self::Pbkdf2 {
            iterations: 600_000,
        }
    }
}

impl Kdf {
    /// Checks what a server says before the master password is used with it. A
    /// hostile server could ask for one iteration and guess the password from
    /// the hash. The lower limits are the ones official clients accept, so
    /// that old accounts still open. The upper limits keep a server from
    /// using up the memory.
    pub fn check_from_server(&self) -> Result<()> {
        self.within(5_000..=10_000_000, 2..=100, 16..=4096, 1..=64)
    }

    /// Checks a choice for a new or changed password.
    pub fn check_new(&self) -> Result<()> {
        self.within(600_000..=2_000_000, 2..=10, 16..=1024, 1..=16)
    }

    /// Weaker than anything that can be chosen today.
    pub fn is_outdated(&self) -> bool {
        self.within(
            600_000..=u32::MAX,
            2..=u32::MAX,
            16..=u32::MAX,
            1..=u32::MAX,
        )
        .is_err()
    }

    fn within(
        &self,
        pbkdf2: std::ops::RangeInclusive<u32>,
        rounds: std::ops::RangeInclusive<u32>,
        memory: std::ops::RangeInclusive<u32>,
        lanes: std::ops::RangeInclusive<u32>,
    ) -> Result<()> {
        let fine = match self {
            Self::Pbkdf2 { iterations } => pbkdf2.contains(iterations),
            Self::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => {
                rounds.contains(iterations)
                    && memory.contains(memory_mib)
                    && lanes.contains(parallelism)
            }
        };
        if fine {
            Ok(())
        } else {
            Err(Error::KdfOutOfRange)
        }
    }

    /// Argon2 needs a salt of at least 8 bytes, and an email can be shorter,
    /// so the format hashes the salt first.
    fn derive(&self, secret: &[u8], salt: &[u8]) -> Result<Key32> {
        match *self {
            Self::Pbkdf2 { iterations } => {
                let mut key = Zeroizing::new([0; 32]);
                pbkdf2_hmac::<Sha256>(secret, salt, iterations, key.as_mut_slice());
                Ok(key)
            }
            Self::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => {
                let memory = memory_mib.checked_mul(1024).ok_or(Error::KdfOutOfRange)?;
                argon2id(
                    secret,
                    &Sha256::digest(salt),
                    iterations,
                    memory,
                    parallelism,
                )
            }
        }
    }
}

pub(crate) fn argon2id(
    secret: &[u8],
    salt: &[u8],
    iterations: u32,
    memory_kib: u32,
    parallelism: u32,
) -> Result<Key32> {
    let params = Params::new(memory_kib, iterations, parallelism, Some(32))
        .map_err(|_| Error::KdfOutOfRange)?;
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(secret, salt, key.as_mut_slice())
        .map_err(|_| Error::KdfOutOfRange)?;
    Ok(key)
}

/// What a master password hash is for. The local one never leaves the
/// computer: the server's could otherwise be checked against stored files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashPurpose {
    Server = 1,
    Local = 2,
}

/// Derived from the master password. Slow to make, so make it off the
/// interface's thread.
#[derive(Clone)]
pub struct MasterKey(Key32);

impl MasterKey {
    /// `salt` is the account's email unless the server names another one.
    pub fn derive(password: &str, salt: &str, kdf: &Kdf) -> Result<Self> {
        kdf.check_from_server()?;
        let salt = salt.trim().to_lowercase();
        kdf.derive(password.as_bytes(), salt.as_bytes()).map(Self)
    }

    /// Key Connector keeps the 32 bytes themselves.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        crate::primitives::array(bytes).map(Self)
    }

    pub fn random() -> Self {
        Self(crate::random())
    }

    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(encode_base64(self.0.as_slice()))
    }

    /// Proves that the password is known, without giving it away.
    pub fn password_hash(&self, password: &str, purpose: HashPurpose) -> Zeroizing<String> {
        let mut hash = Zeroizing::new([0u8; 32]);
        pbkdf2_hmac::<Sha256>(
            self.0.as_slice(),
            password.as_bytes(),
            purpose as u32,
            hash.as_mut_slice(),
        );
        Zeroizing::new(encode_base64(hash.as_slice()))
    }

    fn stretched(&self) -> SymmetricKey {
        SymmetricKey::cbc_hmac(hkdf_expand(&self.0, b"enc"), hkdf_expand(&self.0, b"mac"))
    }

    pub fn wrap_user_key(&self, user_key: &SymmetricKey) -> Result<EncString> {
        self.stretched().wrap(user_key)
    }

    /// Accounts from before 2017 wrap the user key without a MAC, with the
    /// master key as it is.
    pub fn unwrap_user_key(&self, wrapped: &EncString) -> Result<SymmetricKey> {
        match wrapped {
            EncString::AesCbc { .. } => SymmetricKey::cbc(self.0.clone()).unwrap_key(wrapped),
            _ => self.stretched().unwrap_key(wrapped),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Section 11 gives 64 bytes for these inputs. PBKDF2 makes them in blocks
    /// of 32, so the first ones are the same.
    #[test]
    fn pbkdf2_matches_rfc_7914() {
        let key = Kdf::Pbkdf2 { iterations: 1 }
            .derive(b"passwd", b"salt")
            .unwrap();
        assert_eq!(key[..8], [0x55, 0xac, 0x04, 0x6e, 0x56, 0xe3, 0x08, 0x9f]);
    }

    /// The reference implementation's own test, `echo -n password | argon2
    /// somesalt -id -t 2 -m 16 -p 1`.
    #[test]
    fn argon2id_matches_the_reference() {
        let key = argon2id(b"password", b"somesalt", 2, 65536, 1).unwrap();
        assert_eq!(key[..8], [0x09, 0x31, 0x61, 0x15, 0xd5, 0xcf, 0x24, 0xed]);
    }

    #[test]
    fn weak_settings_are_refused() {
        for kdf in [
            Kdf::Pbkdf2 { iterations: 1 },
            Kdf::Pbkdf2 { iterations: 4_999 },
            Kdf::Argon2id {
                iterations: 1,
                memory_mib: 64,
                parallelism: 4,
            },
            Kdf::Argon2id {
                iterations: 3,
                memory_mib: 15,
                parallelism: 4,
            },
            Kdf::Argon2id {
                iterations: 3,
                memory_mib: 64,
                parallelism: 0,
            },
            Kdf::Argon2id {
                iterations: 3,
                memory_mib: u32::MAX,
                parallelism: 1,
            },
        ] {
            assert!(
                MasterKey::derive("password", "a@b.c", &kdf).is_err(),
                "{kdf:?}"
            );
        }
    }

    #[test]
    fn user_key_survives_wrapping() {
        let kdf = Kdf::Pbkdf2 { iterations: 5_000 };
        let master = MasterKey::derive("password", " User@Example.org ", &kdf).unwrap();
        let same = MasterKey::derive("password", "user@example.org", &kdf).unwrap();
        for key in [SymmetricKey::generate(), SymmetricKey::generate_v2()] {
            let wrapped = master.wrap_user_key(&key).unwrap();
            assert!(same.unwrap_user_key(&wrapped).unwrap() == key);
            let other = MasterKey::derive("Password", "user@example.org", &kdf).unwrap();
            assert_eq!(other.unwrap_user_key(&wrapped).err(), Some(Error::Mac));
        }
        assert_ne!(
            *master.password_hash("password", HashPurpose::Server),
            *master.password_hash("password", HashPurpose::Local)
        );
    }
}

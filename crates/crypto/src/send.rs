use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::Mac;
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    EncString, Error, Result, SymmetricKey, encode_base64,
    primitives::{hkdf_expand, hmac},
    random,
};

/// The secret in a Send's link. The server never sees it: it is the part
/// after `#`, and it is stored wrapped with the user key.
#[derive(Clone)]
pub struct SendKey(Zeroizing<Vec<u8>>);

impl SendKey {
    pub fn generate() -> Self {
        Self(Zeroizing::new(random::<16>().to_vec()))
    }

    pub fn unwrap_with(user_key: &SymmetricKey, wrapped: &EncString) -> Result<Self> {
        let secret = user_key.decrypt(wrapped)?;
        if secret.len() < 16 {
            Err(Error::InvalidKey)
        } else {
            Ok(Self(secret))
        }
    }

    pub fn wrap_with(&self, user_key: &SymmetricKey) -> Result<EncString> {
        user_key.encrypt(&self.0)
    }

    /// The key the Send's fields and file are encrypted with.
    pub fn content_key(&self) -> SymmetricKey {
        let mut mac = hmac(b"bitwarden-send");
        mac.update(&self.0);
        let seed = Zeroizing::new(mac.finalize().into_bytes().into());
        let key = hkdf_expand::<64>(&seed, b"send");
        SymmetricKey::from_bytes(key.as_slice()).expect("64 bytes are a key")
    }

    /// What the server stores and compares when the Send has a password.
    pub fn password_hash(&self, password: &str) -> Zeroizing<String> {
        let mut hash = Zeroizing::new([0u8; 32]);
        pbkdf2_hmac::<Sha256>(password.as_bytes(), &self.0, 100_000, hash.as_mut_slice());
        Zeroizing::new(encode_base64(hash.as_slice()))
    }

    /// `base` ends where the access id starts, such as
    /// `https://vault.example.org/#/send/`.
    pub fn link(&self, base: &str, access_id: &str) -> Zeroizing<String> {
        let key = Zeroizing::new(URL_SAFE_NO_PAD.encode(&*self.0));
        Zeroizing::new(format!("{base}{access_id}/{}", *key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_and_link_survive_wrapping() {
        let user_key = SymmetricKey::generate_v2();
        let key = SendKey::generate();
        let same = SendKey::unwrap_with(&user_key, &key.wrap_with(&user_key).unwrap()).unwrap();
        assert!(key.content_key() == same.content_key());
        assert_eq!(
            key.link("https://x/#/send/", "a"),
            same.link("https://x/#/send/", "a")
        );
        assert_eq!(
            key.link("https://x/#/send/", "a").len(),
            "https://x/#/send/a/".len() + 22
        );
    }
}

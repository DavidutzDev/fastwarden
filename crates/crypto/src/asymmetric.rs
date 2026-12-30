use std::fmt;

use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use sha1::Sha1;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    EncString, Error, Result, SymmetricKey,
    cose::Content,
    decode_base64, encode_base64,
    kem::{CompositePrivate, CompositePublic},
};

/// Why a key is shared. The newer format names it, so that a key shared for
/// one purpose is not accepted for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedKeyPurpose {
    Organization = 1,
    EmergencyAccess = 2,
    AccountRecovery = 3,
    Passkey = 4,
    TrustedDevice = 5,
    Provider = 6,
    AuthRequest = 7,
}

/// Others encrypt keys for an account, a device or an organization with it.
#[derive(Clone)]
pub struct PublicKey(Public);

#[derive(Clone)]
enum Public {
    Rsa(rsa::PublicKey),
    Composite(Box<CompositePublic>),
}

#[derive(Clone)]
pub struct PrivateKey(Private);

#[derive(Clone)]
enum Private {
    Rsa(Box<rsa::PrivateKey>),
    Composite(Box<CompositePrivate>),
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey(***)")
    }
}

/// A DER sequence, which RSA keys start with. A COSE key starts with a map.
const DER: u8 = 0x30;

impl PublicKey {
    pub fn decode(encoded: &[u8]) -> Result<Self> {
        if encoded.first() == Some(&DER) {
            let key =
                rsa::PublicKey::from_public_key_der(encoded).map_err(|_| Error::InvalidKey)?;
            Ok(Self(Public::Rsa(key)))
        } else {
            CompositePublic::from_cose(encoded).map(|key| Self(Public::Composite(Box::new(key))))
        }
    }

    pub fn from_base64(text: &str) -> Result<Self> {
        Self::decode(&decode_base64(text)?)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        match &self.0 {
            Public::Rsa(key) => key
                .to_public_key_der()
                .map(|der| der.into_vec())
                .map_err(|_| Error::InvalidKey),
            Public::Composite(key) => key.encode(),
        }
    }

    pub fn to_base64(&self) -> Result<String> {
        self.encode().map(encode_base64)
    }

    pub(crate) fn composite_thumbprint(&self) -> Option<[u8; 32]> {
        match &self.0 {
            Public::Rsa(_) => None,
            Public::Composite(key) => Some(key.thumbprint()),
        }
    }

    pub(crate) fn is_composite(&self) -> bool {
        matches!(self.0, Public::Composite(_))
    }

    /// The text form the server stores.
    pub fn share(&self, key: &SymmetricKey, purpose: SharedKeyPurpose) -> Result<String> {
        match &self.0 {
            Public::Rsa(public) => {
                let data = public
                    .oaep_encrypt::<Sha1>(&key.encode())
                    .map_err(|_| Error::InvalidKey)?;
                Ok(EncString::Rsa {
                    sha256: false,
                    data,
                }
                .to_string())
            }
            Public::Composite(public) => public.seal(key, purpose).map(encode_base64),
        }
    }
}

impl PrivateKey {
    /// RSA with 2048 bits, which every client reads. Takes a moment.
    pub fn generate() -> Result<Self> {
        rsa::PrivateKey::new(&mut getrandom::SysRng, 2048)
            .map(|key| Self(Private::Rsa(Box::new(key))))
            .map_err(|_| Error::InvalidKey)
    }

    /// The post-quantum kind.
    pub fn generate_composite() -> Result<Self> {
        CompositePrivate::generate().map(|key| Self(Private::Composite(Box::new(key))))
    }

    pub fn decode(encoded: &[u8]) -> Result<Self> {
        if encoded.first() == Some(&DER) {
            let key = rsa::PrivateKey::from_pkcs8_der(encoded).map_err(|_| Error::InvalidKey)?;
            Ok(Self(Private::Rsa(Box::new(key))))
        } else {
            CompositePrivate::from_cose(encoded).map(|key| Self(Private::Composite(Box::new(key))))
        }
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        match &self.0 {
            Private::Rsa(key) => key
                .to_pkcs8_der()
                .map(|der| der.to_bytes())
                .map_err(|_| Error::InvalidKey),
            Private::Composite(key) => Ok(key.encode()),
        }
    }

    pub fn wrap_with(&self, key: &SymmetricKey) -> Result<EncString> {
        let content = match &self.0 {
            Private::Rsa(_) => Content::Pkcs8,
            Private::Composite(_) => Content::CoseKey,
        };
        key.encrypt_as(&self.encode()?, content)
    }

    pub fn unwrap_with(key: &SymmetricKey, wrapped: &EncString) -> Result<Self> {
        Self::decode(&key.decrypt(wrapped)?)
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(match &self.0 {
            Private::Rsa(key) => Public::Rsa(key.as_public_key().clone()),
            Private::Composite(key) => Public::Composite(Box::new(key.public.clone())),
        })
    }

    pub fn open(&self, shared: &str, purpose: SharedKeyPurpose) -> Result<SymmetricKey> {
        match &self.0 {
            Private::Rsa(key) => {
                let EncString::Rsa { sha256, data } = shared.parse()? else {
                    return Err(Error::Unsupported);
                };
                let plain = if sha256 {
                    key.oaep_decrypt::<Sha256>(&data)
                } else {
                    key.oaep_decrypt::<Sha1>(&data)
                };
                SymmetricKey::from_bytes(&Zeroizing::new(plain.map_err(|_| Error::Mac)?))
            }
            Private::Composite(key) => key.open(&decode_base64(shared)?, purpose),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_kinds_share_every_key() {
        for private in [
            PrivateKey::generate().unwrap(),
            PrivateKey::generate_composite().unwrap(),
        ] {
            let public =
                PublicKey::from_base64(&private.public_key().to_base64().unwrap()).unwrap();
            let purpose = SharedKeyPurpose::Organization;
            for key in [SymmetricKey::generate(), SymmetricKey::generate_v2()] {
                let shared = public.share(&key, purpose).unwrap();
                assert!(private.open(&shared, purpose).unwrap() == key);
                let private =
                    PrivateKey::unwrap_with(&key, &private.wrap_with(&key).unwrap()).unwrap();
                assert!(private.open(&shared, purpose).unwrap() == key);
            }
            let key = SymmetricKey::generate();
            let shared = public.share(&key, purpose).unwrap();
            assert!(
                PrivateKey::generate()
                    .unwrap()
                    .open(&shared, purpose)
                    .is_err()
            );
            assert!(
                PrivateKey::generate_composite()
                    .unwrap()
                    .open(&shared, purpose)
                    .is_err()
            );
            if public.is_composite() {
                assert!(private.open(&shared, SharedKeyPurpose::Provider).is_err());
            }
        }
    }
}

use std::fmt;

use ciborium::Value;
use coset::{CborSerializable, CoseKeyBuilder, HeaderBuilder, KeyOperation, iana};
use hmac::Mac;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    EncString, Error, Result,
    cose::{self, Content},
    decode_base64, encode_base64,
    primitives::{AeadKind, Key32, array, cbc_decrypt, cbc_encrypt, hmac, pad, random, unpad},
};

/// Keys longer than this are COSE keys. The encodings are told apart by
/// length alone, so a COSE key is padded to exceed it.
const LONGEST_PLAIN_KEY: usize = 64;

/// Names a key without revealing it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId(pub(crate) [u8; 16]);

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({self})")
    }
}

/// A user, organization, item or file key.
#[derive(Clone)]
pub struct SymmetricKey(Kind);

#[derive(Clone)]
enum Kind {
    /// Only found in accounts from before 2017.
    Cbc(Key32),
    CbcHmac(Zeroizing<[u8; 64]>),
    Cose(CoseKey),
}

/// `encoded` is kept as it came, so that wrapping the key again changes
/// nothing about it.
#[derive(Clone)]
struct CoseKey {
    id: [u8; 16],
    kind: AeadKind,
    key: Zeroizing<Vec<u8>>,
    can_encrypt: bool,
    encoded: Zeroizing<Vec<u8>>,
}

impl PartialEq for SymmetricKey {
    fn eq(&self, other: &Self) -> bool {
        self.encode().ct_eq(&other.encode()).into()
    }
}

impl Eq for SymmetricKey {}

impl fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SymmetricKey(***)")
    }
}

impl SymmetricKey {
    /// A 64-byte key for AES-CBC with HMAC, the kind every client reads.
    pub fn generate() -> Self {
        Self(Kind::CbcHmac(random()))
    }

    /// The kind of user key V2 accounts have.
    pub fn generate_v2() -> Self {
        Self::generate_cose(
            AeadKind::XAes256Gcm,
            &[
                iana::KeyOperation::Encrypt,
                iana::KeyOperation::Decrypt,
                iana::KeyOperation::WrapKey,
                iana::KeyOperation::UnwrapKey,
            ],
        )
    }

    pub(crate) fn generate_cose(kind: AeadKind, operations: &[iana::KeyOperation]) -> Self {
        let key = random::<32>();
        let mut cose =
            CoseKeyBuilder::new_symmetric_key(key.to_vec()).key_id(random::<16>().to_vec());
        for operation in operations {
            cose = cose.add_key_op(*operation);
        }
        let mut cose = cose.build();
        cose.alg = Some(kind.to_algorithm());
        let encoded = Zeroizing::new(cose.to_vec().expect("a new key can be encoded"));
        Self::from_cose(&encoded).expect("a new key can be read")
    }

    pub(crate) fn cbc(key: Key32) -> Self {
        Self(Kind::Cbc(key))
    }

    pub(crate) fn cbc_hmac(enc: Key32, mac: Key32) -> Self {
        let mut key = Zeroizing::new([0; 64]);
        key[..32].copy_from_slice(enc.as_slice());
        key[32..].copy_from_slice(mac.as_slice());
        Self(Kind::CbcHmac(key))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        match bytes.len() {
            32 => Ok(Self(Kind::Cbc(array(bytes)?))),
            64 => Ok(Self(Kind::CbcHmac(array(bytes)?))),
            len if len > LONGEST_PLAIN_KEY => {
                Self::from_cose(unpad(bytes).map_err(|_| Error::InvalidKey)?)
            }
            _ => Err(Error::InvalidKey),
        }
    }

    pub fn from_base64(text: &str) -> Result<Self> {
        Self::from_bytes(&Zeroizing::new(decode_base64(text)?))
    }

    pub(crate) fn from_cose(encoded: &[u8]) -> Result<Self> {
        let cose = cose::parse_key(encoded, iana::KeyType::Symmetric)?;
        let kind = AeadKind::from_algorithm(cose.alg.as_ref().ok_or(Error::InvalidKey)?)?;
        let key =
            Zeroizing::new(cose::key_param(&cose, iana::SymmetricKeyParameter::K as i64)?.to_vec());
        if key.len() != kind.key_len() {
            return Err(Error::InvalidKey);
        }
        let id = cose::key_id(&cose.key_id)?;
        if kind == AeadKind::Aes256CbcHmac {
            // The same key as its 64 bytes, in another wrapping.
            let key = Self(Kind::CbcHmac(array(&key)?));
            return if key.id() == Some(KeyId(id)) {
                Ok(key)
            } else {
                Err(Error::InvalidKey)
            };
        }
        let can_encrypt = cose
            .key_ops
            .contains(&KeyOperation::Assigned(iana::KeyOperation::Encrypt));
        Ok(Self(Kind::Cose(CoseKey {
            id,
            kind,
            key,
            can_encrypt,
            encoded: Zeroizing::new(encoded.to_vec()),
        })))
    }

    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        match &self.0 {
            Kind::Cbc(key) => Zeroizing::new(key.to_vec()),
            Kind::CbcHmac(key) => Zeroizing::new(key.to_vec()),
            Kind::Cose(key) => {
                // Room for the padding, so that no copy is left behind.
                let mut bytes = Zeroizing::new(Vec::with_capacity(key.encoded.len() + 65));
                bytes.extend_from_slice(&key.encoded);
                pad(&mut bytes, LONGEST_PLAIN_KEY + 1);
                bytes
            }
        }
    }

    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(encode_base64(&*self.encode()))
    }

    /// The bytes and their type, as they go into a COSE message.
    pub(crate) fn to_content(&self) -> (Zeroizing<Vec<u8>>, Content) {
        match &self.0 {
            Kind::Cose(key) => (key.encoded.clone(), Content::CoseKey),
            _ => (self.encode(), Content::PlainKey),
        }
    }

    /// As a COSE key, which the newest shared keys always hold.
    pub(crate) fn to_cose_key(&self) -> Result<Zeroizing<Vec<u8>>> {
        match &self.0 {
            Kind::Cbc(_) => Err(Error::Unsupported),
            Kind::Cose(key) => Ok(key.encoded.clone()),
            Kind::CbcHmac(key) => {
                let id = self.id().ok_or(Error::Unsupported)?;
                let mut cose = CoseKeyBuilder::new_symmetric_key(key.to_vec())
                    .key_id(id.0.to_vec())
                    .add_key_op(iana::KeyOperation::Encrypt)
                    .add_key_op(iana::KeyOperation::Decrypt)
                    .add_key_op(iana::KeyOperation::WrapKey)
                    .add_key_op(iana::KeyOperation::UnwrapKey)
                    .build();
                cose.alg = Some(AeadKind::Aes256CbcHmac.to_algorithm());
                cose.to_vec()
                    .map(Zeroizing::new)
                    .map_err(|_| Error::InvalidKey)
            }
        }
    }

    pub(crate) fn from_content(bytes: &[u8], content: Content) -> Result<Self> {
        match content {
            Content::CoseKey => Self::from_cose(bytes),
            Content::PlainKey if bytes.len() <= LONGEST_PLAIN_KEY => Self::from_bytes(bytes),
            _ => Err(Error::InvalidKey),
        }
    }

    /// Whether this is a V2 user key.
    pub fn is_v2(&self) -> bool {
        matches!(self.0, Kind::Cose(_))
    }

    /// Keys without a name of their own are named after their content.
    pub fn id(&self) -> Option<KeyId> {
        match &self.0 {
            Kind::Cbc(_) => None,
            Kind::CbcHmac(key) => {
                let print = cose::thumbprint(vec![
                    (1, iana::EnumI64::to_i64(&iana::KeyType::Symmetric).into()),
                    (-1, Value::Bytes(key.to_vec())),
                ]);
                Some(KeyId(*print.first_chunk().expect("16 of 32 bytes")))
            }
            Kind::Cose(key) => Some(KeyId(key.id)),
        }
    }

    pub(crate) fn aead(&self) -> Result<(AeadKind, &[u8])> {
        match &self.0 {
            Kind::Cbc(_) => Err(Error::Unsupported),
            Kind::CbcHmac(key) => Ok((AeadKind::Aes256CbcHmac, key.as_slice())),
            Kind::Cose(key) => Ok((key.kind, &key.key)),
        }
    }

    pub fn encrypt(&self, bytes: &[u8]) -> Result<EncString> {
        self.encrypt_as(bytes, Content::Bytes)
    }

    pub fn encrypt_text(&self, text: &str) -> Result<EncString> {
        self.encrypt_as(text.as_bytes(), Content::Text)
    }

    pub(crate) fn encrypt_as(&self, bytes: &[u8], content: Content) -> Result<EncString> {
        match &self.0 {
            // Data without a MAC can be changed unnoticed. Nothing new is
            // written that way.
            Kind::Cbc(_) => Err(Error::Unsupported),
            Kind::CbcHmac(key) => {
                let (enc, mac_key) = halves(key);
                let iv = random::<16>();
                let data = cbc_encrypt(&enc, &iv, bytes);
                let mut mac = hmac(mac_key.as_slice());
                mac.update(iv.as_slice());
                mac.update(&data);
                Ok(EncString::AesCbcHmac {
                    iv: *iv,
                    mac: mac.finalize().into_bytes().into(),
                    data,
                })
            }
            Kind::Cose(key) => {
                if !key.can_encrypt {
                    return Err(Error::Unsupported);
                }
                let mut header = HeaderBuilder::new().key_id(key.id.to_vec()).build();
                header.content_type = Some(content.to_header());
                let mut plain = Zeroizing::new(Vec::with_capacity(bytes.len() + 33));
                plain.extend_from_slice(bytes);
                if content == Content::Text {
                    pad(&mut plain, 32 * (1 + bytes.len() / 32));
                }
                cose::seal(key.kind, &key.key, header, &plain).map(EncString::Cose)
            }
        }
    }

    pub fn decrypt(&self, sealed: &EncString) -> Result<Zeroizing<Vec<u8>>> {
        self.decrypt_with_content(sealed).map(|(plain, _)| plain)
    }

    pub fn decrypt_text(&self, sealed: &EncString) -> Result<Zeroizing<String>> {
        let plain = self.decrypt(sealed)?;
        std::str::from_utf8(&plain)
            .map(|text| Zeroizing::new(text.to_owned()))
            .map_err(|_| Error::NotText)
    }

    fn decrypt_with_content(
        &self,
        sealed: &EncString,
    ) -> Result<(Zeroizing<Vec<u8>>, Option<Content>)> {
        match (&self.0, sealed) {
            (Kind::Cbc(key), EncString::AesCbc { iv, data }) => {
                Ok((cbc_decrypt(key, iv, data)?, None))
            }
            (Kind::CbcHmac(key), EncString::AesCbcHmac { iv, mac, data }) => {
                let (enc, mac_key) = halves(key);
                let mut check = hmac(mac_key.as_slice());
                check.update(iv);
                check.update(data);
                check.verify_slice(mac).map_err(|_| Error::Mac)?;
                Ok((cbc_decrypt(&enc, iv, data)?, None))
            }
            (Kind::Cose(key), EncString::Cose(message)) => {
                let message = cose::parse(message)?;
                let header = &message.protected.header;
                if header.key_id != key.id {
                    return Err(Error::WrongKey);
                }
                let content = Content::from_header(header)?;
                let plain = cose::open(key.kind, &key.key, &message)?;
                if content == Content::Text {
                    return Ok((Zeroizing::new(unpad(&plain)?.to_vec()), Some(content)));
                }
                Ok((plain, Some(content)))
            }
            // A key with a MAC key never opens data without one: whoever can
            // change the stored data could otherwise strip the MAC.
            _ => Err(Error::WrongKey),
        }
    }

    pub fn wrap(&self, key: &Self) -> Result<EncString> {
        if self.is_v2() {
            let (bytes, content) = key.to_content();
            self.encrypt_as(&bytes, content)
        } else {
            self.encrypt(&key.encode())
        }
    }

    pub fn unwrap_key(&self, wrapped: &EncString) -> Result<Self> {
        let (bytes, content) = self.decrypt_with_content(wrapped)?;
        match content {
            Some(content) => Self::from_content(&bytes, content),
            None => Self::from_bytes(&bytes),
        }
    }
}

pub(crate) fn halves(key: &[u8; 64]) -> (Key32, Key32) {
    (
        array(&key[..32]).expect("half of 64"),
        array(&key[32..]).expect("half of 64"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> [SymmetricKey; 3] {
        let chacha = SymmetricKey::generate_cose(
            AeadKind::XChaCha20Poly1305,
            &[iana::KeyOperation::Encrypt, iana::KeyOperation::Decrypt],
        );
        [
            SymmetricKey::generate(),
            SymmetricKey::generate_v2(),
            chacha,
        ]
    }

    #[test]
    fn text_and_keys_round_trip_through_every_key() {
        for key in keys() {
            for text in [
                "",
                "a",
                "p\u{e4}ssw\u{f6}rd",
                &"x".repeat(32),
                &"y".repeat(1000),
            ] {
                let sealed = key.encrypt_text(text).unwrap().to_string().parse().unwrap();
                assert_eq!(*key.decrypt_text(&sealed).unwrap(), text);
            }
            for inner in keys() {
                assert!(key.unwrap_key(&key.wrap(&inner).unwrap()).unwrap() == inner);
                assert!(SymmetricKey::from_base64(&inner.to_base64()).unwrap() == inner);
            }
        }
    }

    #[test]
    fn another_key_opens_nothing() {
        let sealed: Vec<_> = keys()
            .iter()
            .map(|key| key.encrypt_text("x").unwrap())
            .collect();
        for (key, sealed) in keys().iter().zip(&sealed) {
            assert!(key.decrypt(sealed).is_err());
        }
    }

    #[test]
    fn a_missing_mac_is_refused() {
        let key = SymmetricKey::generate();
        let EncString::AesCbcHmac { iv, data, .. } = key.encrypt_text("x").unwrap() else {
            panic!("the wrong type");
        };
        assert_eq!(
            key.decrypt(&EncString::AesCbc { iv, data }),
            Err(Error::WrongKey)
        );
    }

    #[test]
    fn malformed_keys_are_errors() {
        for bytes in [&[][..], &[1; 31], &[1; 63], &[1; 65], &[0xa0; 70]] {
            assert!(SymmetricKey::from_bytes(bytes).is_err());
        }
        assert_eq!(
            format!("{:?}", SymmetricKey::generate()),
            "SymmetricKey(***)"
        );
    }
}

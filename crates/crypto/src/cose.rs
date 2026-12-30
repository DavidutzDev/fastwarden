//! The COSE structures (RFC 9052) of V2 accounts. The negative numbers below
//! -65536 are Bitwarden's own, from the range reserved for private use.

use ciborium::Value;
use coset::{
    Algorithm, CborSerializable, ContentType, CoseEncrypt0, CoseEncrypt0Builder, CoseKey, Header,
    HeaderBuilder, KeyType, Label, RegisteredLabelWithPrivate,
    iana::{self, CoapContentFormat, EnumI64},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, Result, primitives::AeadKind};

pub const XCHACHA20_POLY1305: i64 = -70000;
pub const XAES_256_GCM: i64 = -70010;
pub const AES_256_CBC_HMAC: i64 = -70011;
pub const ARGON2ID: i64 = -71000;
pub const ARGON2_SALT: i64 = -71001;
pub const ARGON2_ITERATIONS: i64 = -71002;
pub const ARGON2_MEMORY_KIB: i64 = -71003;
pub const ARGON2_PARALLELISM: i64 = -71004;
pub const CONTAINED_KEY_ID: i64 = -71005;
pub const PBKDF2_SHA256: i64 = -71010;
pub const PBKDF2_ITERATIONS: i64 = -71011;
pub const PBKDF2_SALT: i64 = -71012;
pub const MLKEM1024_P384: i64 = -72000;
pub const KEM_CIPHERTEXT: i64 = -72001;
pub const SIGNING_NAMESPACE: i64 = -80000;
pub const CONTENT_NAMESPACE: i64 = -80001;
pub const OBJECT_NAMESPACE: i64 = -80002;

const TEXT: &str = "application/x.bitwarden.utf8-padded";
const PADDED_CBOR: &str = "application/x.bitwarden.cbor-padded";
const PLAIN_KEY: &str = "application/x.bitwarden.legacy-key";
const SPKI: &str = "application/x.bitwarden.spki-public-key";

/// What a message holds. It is authenticated with the message, so a key can
/// not be passed off as a text or the reverse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Content {
    /// UTF-8 text, padded so that its exact length does not show.
    Text,
    Bytes,
    /// A 32 or 64-byte key as it is.
    PlainKey,
    CoseKey,
    Pkcs8,
    Spki,
    PaddedCbor,
    Cbor,
}

impl Content {
    pub fn to_header(self) -> ContentType {
        let coap = ContentType::Assigned;
        match self {
            Self::Text => ContentType::Text(TEXT.into()),
            Self::PlainKey => ContentType::Text(PLAIN_KEY.into()),
            Self::Spki => ContentType::Text(SPKI.into()),
            Self::PaddedCbor => ContentType::Text(PADDED_CBOR.into()),
            Self::Bytes => coap(CoapContentFormat::OctetStream),
            Self::CoseKey => coap(CoapContentFormat::CoseKey),
            Self::Pkcs8 => coap(CoapContentFormat::Pkcs8),
            Self::Cbor => coap(CoapContentFormat::Cbor),
        }
    }

    pub fn from_header(header: &Header) -> Result<Self> {
        match header.content_type.as_ref().ok_or(Error::Malformed)? {
            ContentType::Text(name) => match name.as_str() {
                TEXT => Ok(Self::Text),
                PLAIN_KEY => Ok(Self::PlainKey),
                SPKI => Ok(Self::Spki),
                PADDED_CBOR => Ok(Self::PaddedCbor),
                _ => Err(Error::Unsupported),
            },
            ContentType::Assigned(format) => match format {
                CoapContentFormat::OctetStream => Ok(Self::Bytes),
                CoapContentFormat::CoseKey => Ok(Self::CoseKey),
                CoapContentFormat::Pkcs8 => Ok(Self::Pkcs8),
                CoapContentFormat::Cbor => Ok(Self::Cbor),
                _ => Err(Error::Unsupported),
            },
        }
    }
}

impl AeadKind {
    pub fn to_algorithm(self) -> Algorithm {
        match self {
            Self::Aes256Gcm => Algorithm::Assigned(iana::Algorithm::A256GCM),
            Self::XAes256Gcm => Algorithm::PrivateUse(XAES_256_GCM),
            Self::XChaCha20Poly1305 => Algorithm::PrivateUse(XCHACHA20_POLY1305),
            Self::Aes256CbcHmac => Algorithm::PrivateUse(AES_256_CBC_HMAC),
        }
    }

    pub fn from_algorithm(algorithm: &Algorithm) -> Result<Self> {
        match algorithm {
            RegisteredLabelWithPrivate::Assigned(iana::Algorithm::A256GCM) => Ok(Self::Aes256Gcm),
            RegisteredLabelWithPrivate::PrivateUse(XAES_256_GCM) => Ok(Self::XAes256Gcm),
            RegisteredLabelWithPrivate::PrivateUse(XCHACHA20_POLY1305) => {
                Ok(Self::XChaCha20Poly1305)
            }
            RegisteredLabelWithPrivate::PrivateUse(AES_256_CBC_HMAC) => Ok(Self::Aes256CbcHmac),
            _ => Err(Error::Unsupported),
        }
    }
}

pub fn value(header: &Header, label: i64) -> Option<&Value> {
    header
        .rest
        .iter()
        .find(|(found, _)| *found == Label::Int(label))
        .map(|(_, value)| value)
}

pub fn integer(header: &Header, label: i64) -> Result<i64> {
    let number = value(header, label)
        .and_then(Value::as_integer)
        .ok_or(Error::Malformed)?;
    i64::try_from(number).map_err(|_| Error::Malformed)
}

pub fn bytes(header: &Header, label: i64) -> Result<&[u8]> {
    value(header, label)
        .and_then(Value::as_bytes)
        .map(Vec::as_slice)
        .ok_or(Error::Malformed)
}

/// A namespace keeps a message made for one use from being accepted in
/// another place that uses the same key.
pub fn check_namespaces(header: &Header, object: i64, content: i64) -> Result<()> {
    if integer(header, OBJECT_NAMESPACE)? != object
        || integer(header, CONTENT_NAMESPACE)? != content
    {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// A COSE_Encrypt0 message: one key, no recipients.
pub fn seal(kind: AeadKind, key: &[u8], mut protected: Header, plain: &[u8]) -> Result<Vec<u8>> {
    protected.alg = Some(kind.to_algorithm());
    let mut nonce = Vec::new();
    let message = CoseEncrypt0Builder::new()
        .protected(protected)
        .try_create_ciphertext(plain, &[], |plain, aad| {
            let (iv, sealed) = kind.encrypt(key, plain, aad)?;
            nonce = iv;
            Ok::<_, Error>(sealed)
        })?
        .unprotected(HeaderBuilder::new().iv(nonce).build())
        .build();
    message.to_vec().map_err(|_| Error::Malformed)
}

pub fn parse(message: &[u8]) -> Result<CoseEncrypt0> {
    CoseEncrypt0::from_slice(message).map_err(|_| Error::Malformed)
}

pub fn open(kind: AeadKind, key: &[u8], message: &CoseEncrypt0) -> Result<Zeroizing<Vec<u8>>> {
    let algorithm = message
        .protected
        .header
        .alg
        .as_ref()
        .ok_or(Error::Malformed)?;
    if AeadKind::from_algorithm(algorithm)? != kind {
        return Err(Error::WrongKey);
    }
    message
        .decrypt_ciphertext(
            &[],
            || Error::Malformed,
            |sealed, aad| kind.decrypt(key, &message.unprotected.iv, sealed, aad),
        )
        .map(Zeroizing::new)
}

pub fn key_param(key: &CoseKey, label: i64) -> Result<&[u8]> {
    key.params
        .iter()
        .find(|(found, _)| *found == Label::Int(label))
        .and_then(|(_, value)| value.as_bytes())
        .map(Vec::as_slice)
        .ok_or(Error::InvalidKey)
}

pub fn parse_key(encoded: &[u8], kind: iana::KeyType) -> Result<CoseKey> {
    let key = CoseKey::from_slice(encoded).map_err(|_| Error::InvalidKey)?;
    if key.kty != KeyType::Assigned(kind) {
        Err(Error::InvalidKey)
    } else {
        Ok(key)
    }
}

pub fn key_id(id: &[u8]) -> Result<[u8; 16]> {
    id.try_into().map_err(|_| Error::InvalidKey)
}

/// The key's thumbprint (RFC 9679): the hash of the parameters that define it.
/// `params` must be in the order deterministic CBOR wants.
pub fn thumbprint(params: Vec<(i64, Value)>) -> [u8; 32] {
    let map = Value::Map(
        params
            .into_iter()
            .map(|(label, value)| (label.into(), value))
            .collect(),
    );
    let mut encoded = Zeroizing::new(Vec::new());
    ciborium::into_writer(&map, &mut *encoded).expect("a vector takes any CBOR");
    Sha256::digest(&*encoded).into()
}

/// The thumbprint of a composite or signature public key (RFC 9964).
pub fn akp_thumbprint(algorithm: i64, public: &[u8]) -> [u8; 32] {
    thumbprint(vec![
        (1, iana::KeyType::AKP.to_i64().into()),
        (3, algorithm.into()),
        (-1, Value::Bytes(public.to_vec())),
    ])
}

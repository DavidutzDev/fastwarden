//! The post-quantum key pair of new accounts: ML-KEM-1024 combined with ECDH
//! on P-384, so that both would have to be broken
//! (draft-ietf-lamps-pq-composite-kem, id-MLKEM1024-ECDH-P384-SHA3-256).

use ciborium::Value;
use coset::{
    Algorithm, CborSerializable, CoseEncrypt, CoseEncryptBuilder, CoseKeyBuilder,
    CoseRecipientBuilder, Header, HeaderBuilder, KeyOperation, TaggedCborSerializable, iana,
};
use ml_kem::{
    Decapsulate, Encapsulate, KeyExport,
    ml_kem_1024::{DecapsulationKey, EncapsulationKey},
};
use sha3::{Digest, Sha3_256};
use tiny_keccak::{Hasher, Kmac};
use zeroize::Zeroizing;

use crate::{
    Error, Result, SharedKeyPurpose, SymmetricKey,
    cose::{self, Content, KEM_CIPHERTEXT, MLKEM1024_P384},
    primitives::{AeadKind, Key32, random},
};

const PUBLIC_PQ: usize = 1568;
const CIPHERTEXT_PQ: usize = 1568;
/// An uncompressed point: a marker byte and two 48-byte coordinates.
const POINT: usize = 97;
const SEED: usize = 64;
const PUB: i64 = -1;
const PRIV: i64 = -2;
/// The object namespace of shared keys.
const SHARED_KEY: i64 = 7;

#[derive(Clone)]
pub struct CompositePublic {
    pub id: [u8; 16],
    pq: Box<EncapsulationKey>,
    classic: p384::PublicKey,
}

#[derive(Clone)]
pub struct CompositePrivate {
    pub public: CompositePublic,
    pq: Box<DecapsulationKey>,
    classic: p384::SecretKey,
    encoded: Zeroizing<Vec<u8>>,
}

impl CompositePublic {
    fn from_raw(id: [u8; 16], raw: &[u8]) -> Result<Self> {
        if raw.len() != PUBLIC_PQ + POINT {
            return Err(Error::InvalidKey);
        }
        let (pq, classic) = raw.split_at(PUBLIC_PQ);
        let pq = pq.try_into().map_err(|_| Error::InvalidKey)?;
        Ok(Self {
            id,
            pq: Box::new(EncapsulationKey::new(&pq).map_err(|_| Error::InvalidKey)?),
            classic: p384::PublicKey::from_sec1_bytes(classic).map_err(|_| Error::InvalidKey)?,
        })
    }

    fn raw(&self) -> Vec<u8> {
        [self.pq.to_bytes().as_slice(), &point(&self.classic)].concat()
    }

    pub fn from_cose(encoded: &[u8]) -> Result<Self> {
        let key = cose::parse_key(encoded, iana::KeyType::AKP)?;
        check_algorithm(&key)?;
        if cose::key_param(&key, PRIV).is_ok() {
            return Err(Error::InvalidKey);
        }
        Self::from_raw(cose::key_id(&key.key_id)?, cose::key_param(&key, PUB)?)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut key = CoseKeyBuilder::new()
            .key_type(iana::KeyType::AKP)
            .key_id(self.id.to_vec())
            .param(PUB, Value::Bytes(self.raw()))
            .build();
        key.alg = Some(Algorithm::PrivateUse(MLKEM1024_P384));
        key.to_vec().map_err(|_| Error::InvalidKey)
    }

    pub fn thumbprint(&self) -> [u8; 32] {
        cose::akp_thumbprint(MLKEM1024_P384, &self.raw())
    }

    /// A key shared with the owner: a tagged COSE_Encrypt message whose key
    /// comes out of the key agreement.
    pub fn seal(&self, shared: &SymmetricKey, purpose: SharedKeyPurpose) -> Result<Vec<u8>> {
        let (pq_ciphertext, pq_secret) = self.pq.encapsulate();
        let ephemeral = p384::SecretKey::from_slice(random_scalar()?.as_slice())
            .map_err(|_| Error::InvalidKey)?;
        let classic_ciphertext = point(&ephemeral.public_key());
        let classic_secret = ephemeral.diffie_hellman(&self.classic);
        let secret = combine(
            &pq_secret,
            classic_secret.raw_secret_bytes(),
            &classic_ciphertext,
            &point(&self.classic),
        );
        let recipient = HeaderBuilder::new()
            .algorithm_label(Algorithm::PrivateUse(MLKEM1024_P384))
            .key_id(self.id.to_vec())
            .build();
        let key = content_key(
            &secret,
            &recipient.clone().to_vec().map_err(|_| Error::Malformed)?,
        );
        let ciphertext = [pq_ciphertext.as_slice(), &classic_ciphertext].concat();
        let recipient = CoseRecipientBuilder::new()
            .protected(recipient)
            .unprotected(
                HeaderBuilder::new()
                    .value(KEM_CIPHERTEXT, Value::Bytes(ciphertext))
                    .build(),
            )
            .build();

        let id = shared.id().ok_or(Error::Unsupported)?;
        let mut header = HeaderBuilder::new()
            .algorithm(iana::Algorithm::A256GCM)
            .value(cose::CONTAINED_KEY_ID, Value::Bytes(id.0.to_vec()))
            .value(cose::OBJECT_NAMESPACE, SHARED_KEY.into())
            .value(cose::CONTENT_NAMESPACE, (purpose as i64).into())
            .build();
        header.content_type = Some(Content::CoseKey.to_header());
        let mut nonce = Vec::new();
        CoseEncryptBuilder::new()
            .protected(header)
            .try_create_ciphertext(&shared.to_cose_key()?, &[], |plain, aad| {
                let (iv, sealed) = AeadKind::Aes256Gcm.encrypt(key.as_slice(), plain, aad)?;
                nonce = iv;
                Ok::<_, Error>(sealed)
            })?
            .unprotected(HeaderBuilder::new().iv(nonce).build())
            .add_recipient(recipient)
            .build()
            .to_tagged_vec()
            .map_err(|_| Error::Malformed)
    }
}

impl CompositePrivate {
    pub fn generate() -> Result<Self> {
        let seed = random::<SEED>();
        let pq = DecapsulationKey::from_seed((*seed).into());
        let classic = p384::SecretKey::from_slice(random_scalar()?.as_slice())
            .map_err(|_| Error::InvalidKey)?;
        let der = classic.to_sec1_der().map_err(|_| Error::InvalidKey)?;
        let private = [seed.as_slice(), &der].concat();
        let public = [
            pq.encapsulation_key().to_bytes().as_slice(),
            &point(&classic.public_key()),
        ]
        .concat();
        let mut key = CoseKeyBuilder::new()
            .key_type(iana::KeyType::AKP)
            .key_id(random::<16>().to_vec())
            .add_key_op(iana::KeyOperation::DeriveKey)
            .param(PUB, Value::Bytes(public))
            .param(PRIV, Value::Bytes(private))
            .build();
        key.alg = Some(Algorithm::PrivateUse(MLKEM1024_P384));
        Self::from_cose(&Zeroizing::new(
            key.to_vec().map_err(|_| Error::InvalidKey)?,
        ))
    }

    pub fn from_cose(encoded: &[u8]) -> Result<Self> {
        let key = cose::parse_key(encoded, iana::KeyType::AKP)?;
        check_algorithm(&key)?;
        if !key
            .key_ops
            .contains(&KeyOperation::Assigned(iana::KeyOperation::DeriveKey))
        {
            return Err(Error::InvalidKey);
        }
        let (seed, classic) = cose::key_param(&key, PRIV)?
            .split_first_chunk::<SEED>()
            .ok_or(Error::InvalidKey)?;
        let pq = DecapsulationKey::from_seed((*seed).into());
        let classic = p384::SecretKey::from_sec1_der(classic).map_err(|_| Error::InvalidKey)?;
        let public = CompositePublic {
            id: cose::key_id(&key.key_id)?,
            pq: Box::new(pq.encapsulation_key().clone()),
            classic: classic.public_key(),
        };
        if public.raw() != cose::key_param(&key, PUB)? {
            return Err(Error::InvalidKey);
        }
        Ok(Self {
            public,
            pq: Box::new(pq),
            classic,
            encoded: Zeroizing::new(encoded.to_vec()),
        })
    }

    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        self.encoded.clone()
    }

    pub fn open(&self, message: &[u8], purpose: SharedKeyPurpose) -> Result<SymmetricKey> {
        let message = CoseEncrypt::from_tagged_slice(message).map_err(|_| Error::Malformed)?;
        let header = &message.protected.header;
        cose::check_namespaces(header, SHARED_KEY, purpose as i64)?;
        if header.alg != Some(AeadKind::Aes256Gcm.to_algorithm()) {
            return Err(Error::Unsupported);
        }
        let [recipient] = message.recipients.as_slice() else {
            return Err(Error::Malformed);
        };
        let protected: &Header = &recipient.protected.header;
        if protected.alg != Some(Algorithm::PrivateUse(MLKEM1024_P384)) {
            return Err(Error::Unsupported);
        }
        if protected.key_id != self.public.id {
            return Err(Error::WrongKey);
        }
        let ciphertext = cose::bytes(&recipient.unprotected, KEM_CIPHERTEXT)?;
        if ciphertext.len() != CIPHERTEXT_PQ + POINT {
            return Err(Error::Malformed);
        }
        let (pq, classic) = ciphertext.split_at(CIPHERTEXT_PQ);
        let pq_secret = self
            .pq
            .decapsulate(&pq.try_into().map_err(|_| Error::Malformed)?);
        let other = p384::PublicKey::from_sec1_bytes(classic).map_err(|_| Error::Malformed)?;
        let secret = combine(
            &pq_secret,
            self.classic.diffie_hellman(&other).raw_secret_bytes(),
            classic,
            &point(&self.public.classic),
        );
        let context = recipient
            .protected
            .original_data
            .as_deref()
            .ok_or(Error::Malformed)?;
        let key = content_key(&secret, context);
        let plain = message
            .decrypt_ciphertext(
                &[],
                || Error::Malformed,
                |sealed, aad| {
                    AeadKind::Aes256Gcm.decrypt(
                        key.as_slice(),
                        &message.unprotected.iv,
                        sealed,
                        aad,
                    )
                },
            )
            .map(Zeroizing::new)?;
        let shared = SymmetricKey::from_content(&plain, Content::from_header(header)?)?;
        let named = cose::bytes(header, cose::CONTAINED_KEY_ID)?;
        match shared.id() {
            Some(id) if id.0 == named => Ok(shared),
            _ => Err(Error::Malformed),
        }
    }
}

fn check_algorithm(key: &coset::CoseKey) -> Result<()> {
    if key.alg == Some(Algorithm::PrivateUse(MLKEM1024_P384)) {
        Ok(())
    } else {
        Err(Error::Unsupported)
    }
}

fn point(key: &p384::PublicKey) -> Vec<u8> {
    use p384::elliptic_curve::sec1::ToSec1Point;
    key.to_sec1_point(false).as_bytes().to_vec()
}

/// A secret scalar must be below the order of the curve. Nearly every 48-byte
/// number is, so this ends at once.
fn random_scalar() -> Result<Zeroizing<[u8; 48]>> {
    (0..16)
        .map(|_| random::<48>())
        .find(|bytes| p384::SecretKey::from_slice(bytes.as_slice()).is_ok())
        .ok_or(Error::InvalidKey)
}

fn combine(pq: &[u8], classic: &[u8], ciphertext: &[u8], public: &[u8]) -> Key32 {
    let mut hash = Sha3_256::new();
    for part in [pq, classic, ciphertext, public, b"MLKEM1024-P384"] {
        hash.update(part);
    }
    Zeroizing::new(hash.finalize().into())
}

/// Binds the key to the algorithm and the recipient (RFC 9053, section 5.2,
/// as draft-ietf-cose-pqc-kem shortens it).
fn content_key(secret: &Key32, recipient: &[u8]) -> Key32 {
    let context = Value::Array(vec![
        (iana::Algorithm::A256GCM as i64).into(),
        Value::Array(vec![256.into(), Value::Bytes(recipient.to_vec())]),
    ]);
    let mut encoded = Vec::new();
    ciborium::into_writer(&context, &mut encoded).expect("a vector takes any CBOR");
    let mut key = Zeroizing::new([0; 32]);
    let mut kmac = Kmac::v256(secret.as_slice(), b"");
    kmac.update(&encoded);
    kmac.finalize(key.as_mut_slice());
    key
}

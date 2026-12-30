//! Signatures of V2 accounts. The account signs its own public key and its
//! security state, so that a server cannot swap either.

use std::fmt;

use ciborium::Value;
use coset::{
    Algorithm, CborSerializable, CoseKeyBuilder, CoseSign1, CoseSign1Builder, HeaderBuilder, iana,
};
use ml_dsa::{
    MlDsa44, Signature,
    signature::{Signer, Verifier},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

use crate::{
    EncString, Error, PublicKey, Result, SymmetricKey,
    cose::{self, Content, SIGNING_NAMESPACE},
    decode_base64, encode_base64,
    primitives::random,
};

const PUB: i64 = -1;
const PRIV: i64 = -2;
const PUBLIC_KEY: i64 = 1;
const SECURITY_STATE: i64 = 2;

/// ML-DSA-44, the only algorithm V2 accounts use.
#[derive(Clone)]
pub struct SigningKey {
    id: [u8; 16],
    key: Box<ml_dsa::SigningKey<MlDsa44>>,
}

#[derive(Clone)]
pub struct VerifyingKey {
    id: [u8; 16],
    key: Box<ml_dsa::VerifyingKey<MlDsa44>>,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningKey(***)")
    }
}

impl SigningKey {
    pub fn generate() -> Self {
        Self::from_seed(*random::<16>(), &random())
    }

    fn from_seed(id: [u8; 16], seed: &Zeroizing<[u8; 32]>) -> Self {
        Self {
            id,
            key: Box::new(ml_dsa::SigningKey::from_seed(&(**seed).into())),
        }
    }

    pub fn unwrap_with(key: &SymmetricKey, wrapped: &EncString) -> Result<Self> {
        let encoded = key.decrypt(wrapped)?;
        let cose = cose::parse_key(&encoded, iana::KeyType::AKP)?;
        check_algorithm(&cose)?;
        let seed = crate::primitives::array(cose::key_param(&cose, PRIV)?)?;
        Ok(Self::from_seed(cose::key_id(&cose.key_id)?, &seed))
    }

    pub fn wrap_with(&self, key: &SymmetricKey) -> Result<EncString> {
        let mut cose = self.verifying_key().to_cose();
        cose.key_ops = [coset::KeyOperation::Assigned(iana::KeyOperation::Sign)]
            .into_iter()
            .collect();
        cose.params.push((
            coset::Label::Int(PRIV),
            Value::Bytes(self.key.to_seed().to_vec()),
        ));
        let encoded = Zeroizing::new(cose.to_vec().map_err(|_| Error::InvalidKey)?);
        key.encrypt_as(&encoded, Content::CoseKey)
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey {
            id: self.id,
            key: Box::new(self.key.expanded_key().verifying_key()),
        }
    }

    fn sign(&self, payload: &impl Serialize, namespace: i64) -> Result<String> {
        let mut encoded = Vec::new();
        ciborium::into_writer(payload, &mut encoded).map_err(|_| Error::Malformed)?;
        let mut header = HeaderBuilder::new()
            .algorithm(iana::Algorithm::ML_DSA_44)
            .key_id(self.id.to_vec())
            .value(SIGNING_NAMESPACE, namespace.into())
            .build();
        header.content_type = Some(Content::Cbor.to_header());
        CoseSign1Builder::new()
            .protected(header)
            .payload(encoded)
            .create_signature(&[], |data| {
                let signature: Signature<MlDsa44> = self.key.sign(data);
                signature.encode().to_vec()
            })
            .build()
            .to_vec()
            .map(encode_base64)
            .map_err(|_| Error::Malformed)
    }
}

impl VerifyingKey {
    pub fn from_base64(text: &str) -> Result<Self> {
        let cose = cose::parse_key(&decode_base64(text)?, iana::KeyType::AKP)?;
        check_algorithm(&cose)?;
        let key = cose::key_param(&cose, PUB)?
            .try_into()
            .map_err(|_| Error::InvalidKey)?;
        Ok(Self {
            id: cose::key_id(&cose.key_id)?,
            key: Box::new(ml_dsa::VerifyingKey::decode(&key)),
        })
    }

    pub fn to_base64(&self) -> Result<String> {
        self.to_cose()
            .to_vec()
            .map(encode_base64)
            .map_err(|_| Error::InvalidKey)
    }

    fn to_cose(&self) -> coset::CoseKey {
        let mut key = CoseKeyBuilder::new()
            .key_type(iana::KeyType::AKP)
            .key_id(self.id.to_vec())
            .add_key_op(iana::KeyOperation::Verify)
            .param(PUB, Value::Bytes(self.key.encode().to_vec()))
            .build();
        key.alg = Some(Algorithm::Assigned(iana::Algorithm::ML_DSA_44));
        key
    }

    fn verify<T: DeserializeOwned>(&self, signed: &str, namespace: i64) -> Result<T> {
        let message =
            CoseSign1::from_slice(&decode_base64(signed)?).map_err(|_| Error::Malformed)?;
        let header = &message.protected.header;
        if header.alg != Some(Algorithm::Assigned(iana::Algorithm::ML_DSA_44))
            || cose::integer(header, SIGNING_NAMESPACE)? != namespace
            || Content::from_header(header)? != Content::Cbor
        {
            return Err(Error::Signature);
        }
        message.verify_signature(&[], |signature, data| {
            let signature =
                Signature::<MlDsa44>::try_from(signature).map_err(|_| Error::Signature)?;
            self.key
                .verify(data, &signature)
                .map_err(|_| Error::Signature)
        })?;
        let payload = message.payload.as_deref().ok_or(Error::Malformed)?;
        ciborium::from_reader(payload).map_err(|_| Error::Malformed)
    }
}

fn check_algorithm(key: &coset::CoseKey) -> Result<()> {
    if key.alg == Some(Algorithm::Assigned(iana::Algorithm::ML_DSA_44)) {
        Ok(())
    } else {
        Err(Error::Unsupported)
    }
}

/// The rules an account's data must follow at least. It only ever goes up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SecurityState {
    pub version: u64,
}

impl SecurityState {
    pub fn verify(signed: &str, key: &VerifyingKey) -> Result<Self> {
        key.verify(signed, SECURITY_STATE)
    }

    pub fn sign(&self, key: &SigningKey) -> Result<String> {
        key.sign(self, SECURITY_STATE)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignedKey {
    algorithm: u8,
    content_format: u8,
    public_key: Value,
}

pub fn sign_public_key(public: &PublicKey, key: &SigningKey) -> Result<String> {
    let kind = u8::from(public.is_composite());
    let message = SignedKey {
        algorithm: kind,
        content_format: kind,
        public_key: Value::Bytes(public.encode()?),
    };
    key.sign(&message, PUBLIC_KEY)
}

pub fn verify_public_key(signed: &str, key: &VerifyingKey) -> Result<PublicKey> {
    let message: SignedKey = key.verify(signed, PUBLIC_KEY)?;
    let public = PublicKey::decode(message.public_key.as_bytes().ok_or(Error::Malformed)?)?;
    let kind = u8::from(public.is_composite());
    if (message.algorithm, message.content_format) != (kind, kind) {
        return Err(Error::Malformed);
    }
    Ok(public)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_bind_the_key_and_the_purpose() {
        let user_key = SymmetricKey::generate_v2();
        let key = SigningKey::generate();
        let key = SigningKey::unwrap_with(&user_key, &key.wrap_with(&user_key).unwrap()).unwrap();
        let public = VerifyingKey::from_base64(&key.verifying_key().to_base64().unwrap()).unwrap();
        let signed = SecurityState { version: 2 }.sign(&key).unwrap();
        assert_eq!(SecurityState::verify(&signed, &public).unwrap().version, 2);
        assert!(verify_public_key(&signed, &public).is_err());
        let other = SigningKey::generate().verifying_key();
        assert_eq!(
            SecurityState::verify(&signed, &other),
            Err(Error::Signature)
        );
    }
}

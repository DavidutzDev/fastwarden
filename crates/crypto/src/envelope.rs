use ciborium::Value;
use coset::{
    Algorithm, CborSerializable, CoseEncrypt, CoseEncryptBuilder, CoseRecipientBuilder,
    HeaderBuilder, iana,
};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    EncString, Error, Result, SymmetricKey,
    cose::{self, Content},
    decode_base64, encode_base64,
    kdf::argon2id,
    primitives::{AeadKind, Key32, pad, random, unpad},
};

const PASSWORD_ENVELOPE: i64 = 1;
const PIN_UNLOCK: i64 = 1;
const DATA_ENVELOPE: i64 = 2;
const VAULT_ITEM: i64 = 1;

/// The user key, sealed with a PIN. A PIN is short, so each guess must cost
/// something: Argon2id with 64 MiB.
#[derive(Clone)]
pub struct PinEnvelope(Vec<u8>);

impl PinEnvelope {
    pub fn seal(key: &SymmetricKey, pin: &str) -> Result<Self> {
        const ITERATIONS: u32 = 3;
        const MEMORY_KIB: u32 = 64 * 1024;
        const PARALLELISM: u32 = 4;
        let salt = random::<16>();
        let envelope_key = argon2id(
            pin.as_bytes(),
            salt.as_slice(),
            ITERATIONS,
            MEMORY_KIB,
            PARALLELISM,
        )?;

        let (plain, content) = key.to_content();
        let mut header = HeaderBuilder::new().algorithm(iana::Algorithm::A256GCM);
        if let Some(id) = key.id() {
            header = header.value(cose::CONTAINED_KEY_ID, Value::Bytes(id.0.to_vec()));
        }
        let mut header = header
            .value(cose::OBJECT_NAMESPACE, PASSWORD_ENVELOPE.into())
            .value(cose::CONTENT_NAMESPACE, PIN_UNLOCK.into())
            .build();
        header.content_type = Some(content.to_header());

        let recipient = CoseRecipientBuilder::new()
            .protected(
                HeaderBuilder::new()
                    .algorithm_label(Algorithm::PrivateUse(cose::ARGON2ID))
                    .build(),
            )
            .unprotected(
                HeaderBuilder::new()
                    .algorithm_label(Algorithm::PrivateUse(cose::ARGON2ID))
                    .value(cose::ARGON2_ITERATIONS, ITERATIONS.into())
                    .value(cose::ARGON2_MEMORY_KIB, MEMORY_KIB.into())
                    .value(cose::ARGON2_PARALLELISM, PARALLELISM.into())
                    .value(cose::ARGON2_SALT, Value::Bytes(salt.to_vec()))
                    .build(),
            )
            .build();
        let mut nonce = Vec::new();
        CoseEncryptBuilder::new()
            .protected(header)
            .try_create_ciphertext(&plain, &[], |plain, aad| {
                let (iv, sealed) =
                    AeadKind::Aes256Gcm.encrypt(envelope_key.as_slice(), plain, aad)?;
                nonce = iv;
                Ok::<_, Error>(sealed)
            })?
            .unprotected(HeaderBuilder::new().iv(nonce).build())
            .add_recipient(recipient)
            .build()
            .to_vec()
            .map(Self)
            .map_err(|_| Error::Malformed)
    }

    /// `Error::Mac` means the PIN is wrong.
    pub fn open(&self, pin: &str) -> Result<SymmetricKey> {
        let message = CoseEncrypt::from_slice(&self.0).map_err(|_| Error::Malformed)?;
        let header = &message.protected.header;
        cose::check_namespaces(header, PASSWORD_ENVELOPE, PIN_UNLOCK)?;
        let [recipient] = message.recipients.as_slice() else {
            return Err(Error::Malformed);
        };
        let settings = &recipient.unprotected;
        let number = |label| {
            cose::integer(settings, label)
                .and_then(|number| u32::try_from(number).map_err(|_| Error::Malformed))
        };
        let envelope_key: Key32 = match recipient.protected.header.alg {
            Some(Algorithm::PrivateUse(cose::ARGON2ID)) => {
                let memory = number(cose::ARGON2_MEMORY_KIB)?;
                if memory > 4 * 1024 * 1024 || number(cose::ARGON2_ITERATIONS)? > 100 {
                    return Err(Error::KdfOutOfRange);
                }
                argon2id(
                    pin.as_bytes(),
                    cose::bytes(settings, cose::ARGON2_SALT)?,
                    number(cose::ARGON2_ITERATIONS)?,
                    memory,
                    number(cose::ARGON2_PARALLELISM)?,
                )?
            }
            Some(Algorithm::PrivateUse(cose::PBKDF2_SHA256)) => {
                let mut key = Zeroizing::new([0; 32]);
                pbkdf2_hmac::<Sha256>(
                    pin.as_bytes(),
                    cose::bytes(settings, cose::PBKDF2_SALT)?,
                    number(cose::PBKDF2_ITERATIONS)?,
                    key.as_mut_slice(),
                );
                key
            }
            _ => return Err(Error::Unsupported),
        };
        // The first envelopes did not name their cipher.
        let kind = match &header.alg {
            Some(algorithm) => AeadKind::from_algorithm(algorithm)?,
            None => AeadKind::XChaCha20Poly1305,
        };
        let plain = message
            .decrypt_ciphertext(
                &[],
                || Error::Malformed,
                |sealed, aad| {
                    kind.decrypt(
                        envelope_key.as_slice(),
                        &message.unprotected.iv,
                        sealed,
                        aad,
                    )
                },
            )
            .map(Zeroizing::new)?;
        SymmetricKey::from_content(&plain, Content::from_header(header)?)
    }

    pub fn to_base64(&self) -> String {
        encode_base64(&self.0)
    }

    pub fn from_base64(text: &str) -> Result<Self> {
        decode_base64(text).map(Self)
    }
}

/// An item whose whole content is one encrypted blob, as V2 accounts store
/// it. The blob has a key of its own, wrapped with the item's key.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct ItemEnvelope {
    format_version: u32,
    wrapped_cek: String,
    envelope: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Versioned {
    version: String,
    content: serde_json::Value,
}

impl ItemEnvelope {
    pub fn seal(content: &serde_json::Value, item_key: &SymmetricKey) -> Result<Self> {
        let content_key =
            SymmetricKey::generate_cose(AeadKind::Aes256Gcm, &[iana::KeyOperation::Decrypt]);
        let versioned = Versioned {
            version: "1".into(),
            content: content.clone(),
        };
        let mut plain = Zeroizing::new(Vec::new());
        ciborium::into_writer(&versioned, &mut *plain).map_err(|_| Error::Malformed)?;
        pad(&mut plain, 64);
        let (kind, key) = content_key.aead()?;
        let id = content_key.id().ok_or(Error::InvalidKey)?;
        let mut header = HeaderBuilder::new()
            .key_id(id.0.to_vec())
            .value(cose::OBJECT_NAMESPACE, DATA_ENVELOPE.into())
            .value(cose::CONTENT_NAMESPACE, VAULT_ITEM.into())
            .build();
        header.content_type = Some(Content::PaddedCbor.to_header());
        Ok(Self {
            format_version: 1,
            wrapped_cek: item_key.wrap(&content_key)?.to_string(),
            envelope: encode_base64(cose::seal(kind, key, header, &plain)?),
        })
    }

    pub fn open(&self, item_key: &SymmetricKey) -> Result<serde_json::Value> {
        if self.format_version != 1 {
            return Err(Error::Unsupported);
        }
        let wrapped: EncString = self.wrapped_cek.parse()?;
        let content_key = item_key.unwrap_key(&wrapped)?;
        let (kind, key) = content_key.aead()?;
        let message = cose::parse(&decode_base64(&self.envelope)?)?;
        let header = &message.protected.header;
        cose::check_namespaces(header, DATA_ENVELOPE, VAULT_ITEM)?;
        if content_key.id().is_none_or(|id| header.key_id != id.0) {
            return Err(Error::WrongKey);
        }
        if Content::from_header(header)? != Content::PaddedCbor {
            return Err(Error::Malformed);
        }
        let plain = cose::open(kind, key, &message)?;
        let versioned: Versioned =
            ciborium::from_reader(unpad(&plain)?).map_err(|_| Error::Malformed)?;
        // A later version may mean something else by the same names.
        if versioned.version != "1" {
            return Err(Error::Unsupported);
        }
        Ok(versioned.content)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("three plain fields")
    }

    pub fn from_json(text: &str) -> Result<Self> {
        serde_json::from_str(text).map_err(|_| Error::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_pin_opens_the_envelope() {
        for key in [SymmetricKey::generate(), SymmetricKey::generate_v2()] {
            let text = PinEnvelope::seal(&key, "1234").unwrap().to_base64();
            let envelope = PinEnvelope::from_base64(&text).unwrap();
            assert!(envelope.open("1234").unwrap() == key);
            assert_eq!(envelope.open("1235").err(), Some(Error::Mac));
        }
    }

    #[test]
    fn items_round_trip() {
        let content = serde_json::json!({
            "name": "x",
            "typeData": { "type": "login", "uris": [{ "uri": null, "match": 1 }], "future": -5 },
        });
        for key in [SymmetricKey::generate(), SymmetricKey::generate_v2()] {
            let sealed = ItemEnvelope::seal(&content, &key).unwrap().to_json();
            let sealed = ItemEnvelope::from_json(&sealed).unwrap();
            assert_eq!(sealed.open(&key).unwrap(), content);
            assert!(sealed.open(&SymmetricKey::generate()).is_err());
        }
    }
}

//! Key derivation, encrypted strings, key wrapping, signatures and files, in
//! the formats Bitwarden-compatible servers store. No I/O except the readers
//! and writers handed in.
//!
//! Two generations of accounts exist. The first uses 64-byte AES-CBC-HMAC keys
//! and RSA. The second ("V2") uses COSE keys, signs its public key and its
//! security state, and may keep an item's content in one encrypted blob.

mod asymmetric;
mod cose;
mod enc_string;
mod envelope;
mod error;
mod file;
mod fingerprint;
mod kdf;
mod kem;
mod primitives;
mod send;
mod signing;
mod symmetric;

pub use asymmetric::{PrivateKey, PublicKey, SharedKeyPurpose};
pub use enc_string::EncString;
pub use envelope::{ItemEnvelope, PinEnvelope};
pub use error::{Error, Result};
pub use file::{FileDecryptor, FileEncryptor, encrypted_len};
pub use fingerprint::fingerprint;
pub use kdf::{HashPurpose, Kdf, MasterKey};
pub use primitives::{decode_base64, encode_base64, random};
pub use send::SendKey;
pub use signing::{SecurityState, SigningKey, VerifyingKey, sign_public_key, verify_public_key};
pub use symmetric::{KeyId, SymmetricKey};

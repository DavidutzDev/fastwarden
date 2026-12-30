//! Making SSH keys, and reading the ones people have.

use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use fastwarden_model::{Secret, SshKey};
use md5::{Digest, Md5};
use pkcs8::DecodePrivateKey;
use ssh_key::{
    Algorithm, EcdsaCurve, HashAlg, Kdf, LineEnding, PrivateKey,
    private::{EcdsaKeypair, Ed25519Keypair, KeypairData, RsaKeypair},
    rand_core::UnwrapErr,
};
use thiserror::Error;
use zeroize::Zeroizing;

/// A 16384-bit key takes 13 KB.
const MAX_INPUT: usize = 64 * 1024;
/// `ssh-keygen` uses 24. A file may demand hours.
const MAX_BCRYPT_ROUNDS: u32 = 5_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SshKeyKind {
    #[default]
    Ed25519,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
}

impl SshKeyKind {
    pub const ALL: [Self; 7] = [
        Self::Ed25519,
        Self::Rsa2048,
        Self::Rsa3072,
        Self::Rsa4096,
        Self::EcdsaP256,
        Self::EcdsaP384,
        Self::EcdsaP521,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "Ed25519",
            Self::Rsa2048 => "RSA 2048",
            Self::Rsa3072 => "RSA 3072",
            Self::Rsa4096 => "RSA 4096",
            Self::EcdsaP256 => "ECDSA P-256",
            Self::EcdsaP384 => "ECDSA P-384",
            Self::EcdsaP521 => "ECDSA P-521",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum SshKeyError {
    #[error("the key is protected by a passphrase")]
    PassphraseNeeded,
    #[error("the passphrase is wrong")]
    WrongPassphrase,
    #[error("this type of key is not supported")]
    Unsupported,
    #[error("this is not a private key, or the key is damaged")]
    Invalid,
}

/// Makes a key. RSA takes up to a few seconds, so call it off the interface
/// thread.
pub fn generate(kind: SshKeyKind) -> SshKey {
    let mut random = UnwrapErr(getrandom::SysRng);
    let rsa = |random: &mut _, bits| RsaKeypair::random(random, bits).map(KeypairData::from);
    let ecdsa = |random: &mut _, curve| EcdsaKeypair::random(random, curve).map(KeypairData::from);
    let key = match kind {
        SshKeyKind::Ed25519 => Ok(Ed25519Keypair::random(&mut random).into()),
        SshKeyKind::Rsa2048 => rsa(&mut random, 2048),
        SshKeyKind::Rsa3072 => rsa(&mut random, 3072),
        SshKeyKind::Rsa4096 => rsa(&mut random, 4096),
        SshKeyKind::EcdsaP256 => ecdsa(&mut random, EcdsaCurve::NistP256),
        SshKeyKind::EcdsaP384 => ecdsa(&mut random, EcdsaCurve::NistP384),
        SshKeyKind::EcdsaP521 => ecdsa(&mut random, EcdsaCurve::NistP521),
    };
    key.map_err(|_| SshKeyError::Invalid)
        .and_then(to_model)
        .expect("a fresh key of a supported kind is valid")
}

/// Reads an OpenSSH, PKCS#1, PKCS#8, SEC1 or PuTTY private key. The result is
/// always an OpenSSH key without a passphrase: the vault protects it.
pub fn import(text: &str, passphrase: Option<&str>) -> Result<SshKey, SshKeyError> {
    let text = text.trim_start_matches('\u{feff}').trim();
    if text.len() > MAX_INPUT {
        return Err(SshKeyError::Invalid);
    }
    let passphrase = passphrase.filter(|passphrase| !passphrase.is_empty());
    if text.starts_with("PuTTY-User-Key-File-") {
        return import_putty(text, passphrase);
    }
    let pem = Pem::parse(text).ok_or(SshKeyError::Invalid)?;
    match pem.label {
        "OPENSSH PRIVATE KEY" => import_openssh(&pem.body, passphrase),
        "PRIVATE KEY" => import_pkcs8(&pem.body),
        "ENCRYPTED PRIVATE KEY" => {
            let passphrase = passphrase.ok_or(SshKeyError::PassphraseNeeded)?;
            let sealed = pkcs8::EncryptedPrivateKeyInfoRef::try_from(pem.body.as_slice())
                .map_err(|_| SshKeyError::Invalid)?;
            let open = sealed
                .decrypt(passphrase)
                .map_err(|_| SshKeyError::WrongPassphrase)?;
            import_pkcs8(open.as_bytes())
        }
        "RSA PRIVATE KEY" => {
            let der = pem.open(passphrase)?;
            rsa::pkcs1::DecodeRsaPrivateKey::from_pkcs1_der(&der)
                .map_err(|_| pem.unreadable())
                .and_then(from_rsa)
        }
        "EC PRIVATE KEY" => {
            let der = pem.open(passphrase)?;
            from_ec(
                p256::SecretKey::from_sec1_der(&der).ok(),
                p384::SecretKey::from_sec1_der(&der).ok(),
                p521::SecretKey::from_sec1_der(&der).ok(),
            )
            .map_err(|_| pem.unreadable())
        }
        "DSA PRIVATE KEY" => Err(SshKeyError::Unsupported),
        _ => Err(SshKeyError::Invalid),
    }
}

fn import_openssh(bytes: &[u8], passphrase: Option<&str>) -> Result<SshKey, SshKeyError> {
    let key = PrivateKey::from_bytes(bytes).map_err(|error| match error {
        ssh_key::Error::AlgorithmUnknown | ssh_key::Error::AlgorithmUnsupported { .. } => {
            SshKeyError::Unsupported
        }
        _ => SshKeyError::Invalid,
    })?;
    if !key.is_encrypted() {
        return to_model(key.key_data().clone());
    }
    if let Kdf::Bcrypt { rounds, .. } = key.kdf()
        && *rounds > MAX_BCRYPT_ROUNDS
    {
        return Err(SshKeyError::Unsupported);
    }
    let passphrase = passphrase.ok_or(SshKeyError::PassphraseNeeded)?;
    let open = key
        .decrypt(passphrase)
        .map_err(|_| SshKeyError::WrongPassphrase)?;
    to_model(open.key_data().clone())
}

fn import_putty(text: &str, passphrase: Option<&str>) -> Result<SshKey, SshKeyError> {
    let encrypted = text
        .lines()
        .find_map(|line| line.strip_prefix("Encryption:"))
        .is_some_and(|cipher| cipher.trim() != "none");
    if encrypted && passphrase.is_none() {
        return Err(SshKeyError::PassphraseNeeded);
    }
    let passphrase = passphrase.filter(|_| encrypted).map(str::to_owned);
    let key = PrivateKey::from_ppk(text, passphrase).map_err(|error| match error {
        ssh_key::Error::AlgorithmUnknown | ssh_key::Error::AlgorithmUnsupported { .. } => {
            SshKeyError::Unsupported
        }
        _ if encrypted => SshKeyError::WrongPassphrase,
        _ => SshKeyError::Invalid,
    })?;
    to_model(key.key_data().clone())
}

fn import_pkcs8(der: &[u8]) -> Result<SshKey, SshKeyError> {
    let info = pkcs8::PrivateKeyInfoRef::try_from(der).map_err(|_| SshKeyError::Invalid)?;
    match info.algorithm.oid.to_string().as_str() {
        "1.2.840.113549.1.1.1" => rsa::PrivateKey::from_pkcs8_der(der)
            .map_err(|_| SshKeyError::Invalid)
            .and_then(from_rsa),
        "1.2.840.10045.2.1" => from_ec(
            p256::SecretKey::from_pkcs8_der(der).ok(),
            p384::SecretKey::from_pkcs8_der(der).ok(),
            p521::SecretKey::from_pkcs8_der(der).ok(),
        ),
        "1.3.101.112" => {
            // RFC 8410: the seed is an OCTET STRING inside the OCTET STRING.
            let seed = info.private_key.as_bytes();
            let seed: &[u8; 32] = seed
                .strip_prefix(&[0x04, 0x20])
                .and_then(|seed| seed.try_into().ok())
                .ok_or(SshKeyError::Invalid)?;
            to_model(Ed25519Keypair::from_seed(seed).into())
        }
        _ => Err(SshKeyError::Unsupported),
    }
}

fn from_rsa(key: rsa::PrivateKey) -> Result<SshKey, SshKeyError> {
    to_model(
        RsaKeypair::try_from(key)
            .map_err(|_| SshKeyError::Invalid)?
            .into(),
    )
}

/// At most one of these is a key: the encoding names its curve.
fn from_ec(
    p256: Option<p256::SecretKey>,
    p384: Option<p384::SecretKey>,
    p521: Option<p521::SecretKey>,
) -> Result<SshKey, SshKeyError> {
    let pair = if let Some(key) = p256 {
        EcdsaKeypair::NistP256 {
            public: key.public_key().into(),
            private: key.into(),
        }
    } else if let Some(key) = p384 {
        EcdsaKeypair::NistP384 {
            public: key.public_key().into(),
            private: key.into(),
        }
    } else if let Some(key) = p521 {
        EcdsaKeypair::NistP521 {
            public: key.public_key().into(),
            private: key.into(),
        }
    } else {
        return Err(SshKeyError::Unsupported);
    };
    to_model(pair.into())
}

fn to_model(key: KeypairData) -> Result<SshKey, SshKeyError> {
    let key = PrivateKey::new(key, "").map_err(|_| SshKeyError::Invalid)?;
    let supported = matches!(
        key.algorithm(),
        Algorithm::Ed25519 | Algorithm::Rsa { .. } | Algorithm::Ecdsa { .. }
    );
    if !supported {
        return Err(SshKeyError::Unsupported);
    }
    let text = key
        .to_openssh(LineEnding::LF)
        .map_err(|_| SshKeyError::Invalid)?;
    Ok(SshKey {
        private_key: Secret::from(text.as_str()),
        public_key: key
            .public_key()
            .to_openssh()
            .map_err(|_| SshKeyError::Invalid)?
            .trim()
            .into(),
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
    })
}

/// A PEM block, read leniently: some programs put the whole body on one line,
/// or lose the line breaks altogether.
struct Pem<'a> {
    label: &'a str,
    /// `DEK-Info`, from the encryption OpenSSL used before PKCS#8.
    cipher: Option<&'a str>,
    body: Zeroizing<Vec<u8>>,
}

impl<'a> Pem<'a> {
    fn parse(text: &'a str) -> Option<Self> {
        let (_, rest) = text.split_once("-----BEGIN ")?;
        let (label, rest) = rest.split_once("-----")?;
        let (mut content, _) = rest.split_once("-----END ")?;
        let mut cipher = None;
        // Headers end at the last line with a colon; base64 has none.
        while let Some((line, after)) = content.trim_start().split_once('\n')
            && let Some((name, value)) = line.split_once(':')
        {
            if name.trim() == "DEK-Info" {
                cipher = Some(value.trim());
            }
            content = after;
        }
        let mut base64: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(content.len()));
        base64.extend(content.bytes().filter(|byte| !byte.is_ascii_whitespace()));
        let body = base64::Engine::decode(&base64::prelude::BASE64_STANDARD, &*base64).ok()?;
        Some(Self {
            label,
            cipher,
            body: Zeroizing::new(body),
        })
    }

    /// The DER inside, decrypted when `DEK-Info` says it has to be.
    fn open(&self, passphrase: Option<&str>) -> Result<Zeroizing<Vec<u8>>, SshKeyError> {
        let Some(info) = self.cipher else {
            return Ok(self.body.clone());
        };
        let passphrase = passphrase.ok_or(SshKeyError::PassphraseNeeded)?.as_bytes();
        let (name, iv) = info.split_once(',').ok_or(SshKeyError::Invalid)?;
        let iv = unhex(iv.trim()).ok_or(SshKeyError::Invalid)?;
        let salt = iv.get(..8).ok_or(SshKeyError::Invalid)?;
        let decrypted = match name.trim() {
            "AES-128-CBC" => {
                decrypt::<cbc::Decryptor<aes::Aes128>>(&self.body, passphrase, salt, &iv, 16)
            }
            "AES-192-CBC" => {
                decrypt::<cbc::Decryptor<aes::Aes192>>(&self.body, passphrase, salt, &iv, 24)
            }
            "AES-256-CBC" => {
                decrypt::<cbc::Decryptor<aes::Aes256>>(&self.body, passphrase, salt, &iv, 32)
            }
            "DES-EDE3-CBC" => {
                decrypt::<cbc::Decryptor<des::TdesEde3>>(&self.body, passphrase, salt, &iv, 24)
            }
            _ => return Err(SshKeyError::Unsupported),
        };
        decrypted.ok_or(SshKeyError::WrongPassphrase)
    }

    /// Why a body made no sense. This encryption has no check, so a wrong
    /// passphrase can pass as noise.
    fn unreadable(&self) -> SshKeyError {
        if self.cipher.is_some() {
            SshKeyError::WrongPassphrase
        } else {
            SshKeyError::Invalid
        }
    }
}

fn decrypt<C: KeyIvInit + BlockModeDecrypt>(
    body: &[u8],
    passphrase: &[u8],
    salt: &[u8],
    iv: &[u8],
    key_length: usize,
) -> Option<Zeroizing<Vec<u8>>> {
    // OpenSSL's EVP_BytesToKey: MD5 over the previous block, passphrase, salt.
    let mut key = Zeroizing::new(Vec::with_capacity(key_length + 16));
    while key.len() < key_length {
        let previous = key.len().saturating_sub(16);
        let block = Md5::new()
            .chain_update(&key[previous..])
            .chain_update(passphrase)
            .chain_update(salt);
        key.extend_from_slice(&block.finalize());
    }
    let cipher = C::new_from_slices(&key[..key_length], iv).ok()?;
    cipher
        .decrypt_padded_vec::<Pkcs7>(body)
        .ok()
        .map(Zeroizing::new)
}

pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok())
        .collect()
}

//! Reading passwords from the profile folder of a browser.
//!
//! The caller finds the files and, for Chromium, the secret in the keyring.
//! Here is only what is in them.

use std::collections::HashMap;

use aes::{Aes128, Aes256};
use base64::{Engine, prelude::BASE64_STANDARD};
use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, KeyInit, Mac};
use rusqlite::{Connection, OptionalExtension};
use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha384};
use zeroize::Zeroizing;

use super::{
    ImportError, Imported,
    item::{Item, Sink},
    text::{Json, Lenient},
};
use crate::dates;

type Bytes = Zeroizing<Vec<u8>>;

const MAX_DATABASE: usize = 512 * 1024 * 1024;

/// Reads the passwords of Chrome, Chromium, Brave, Edge, Vivaldi or Opera.
///
/// `databases` are the contents of `Login Data` and, where it exists, `Login
/// Data For Account` from the profile folder. `keyring_secret` is what the
/// browser stored in the keyring, under a name like "Chrome Safe Storage".
/// Passwords that need it and cannot be read become a warning.
pub fn chromium(
    databases: &[&[u8]],
    keyring_secret: Option<&[u8]>,
) -> Result<Imported, ImportError> {
    let keys = ChromiumKeys {
        // The password the browser uses where no keyring exists. An empty one
        // comes from versions with a bug in reading the keyring.
        fixed: [chromium_key(b"peanuts"), chromium_key(b"")],
        keyring: keyring_secret.map(chromium_key),
    };
    let mut sink = Sink {
        one_group: true,
        ..Default::default()
    };
    let mut unreadable = 0;
    for database in databases {
        let database = open(database)?;
        if !has_table(&database, "logins") {
            return Err(ImportError::WrongFormat);
        }
        let mut notes: HashMap<i64, String> = HashMap::new();
        if has_table(&database, "password_notes") {
            let query = "SELECT parent_id, CAST(value AS BLOB) FROM password_notes";
            let mut query = database.prepare(query).map_err(damaged)?;
            let rows = query.query_map([], |row| Ok((row.get(0)?, row.get::<_, Vec<u8>>(1)?)));
            for (login, note) in rows.map_err(damaged)?.flatten() {
                match keys.open(&note) {
                    Some(note) => _ = notes.insert(login, note.to_string()),
                    None => unreadable += 1,
                }
            }
        }
        let query = "SELECT id, origin_url, signon_realm, username_value, \
                     CAST(password_value AS BLOB), date_created \
                     FROM logins WHERE blacklisted_by_user = 0 ORDER BY id";
        let mut query = database.prepare(query).map_err(damaged)?;
        let rows = query.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Vec<u8>>(4)?,
                row.get::<_, i64>(5)?,
            ))
        });
        for row in rows.map_err(damaged)? {
            let Ok((id, address, realm, username, password, created)) = row else {
                unreadable += 1;
                continue;
            };
            let password = keys.open(&password).unwrap_or_else(|| {
                unreadable += 1;
                Zeroizing::default()
            });
            let mut item = Item::login("");
            // Passwords of Android apps have only the realm.
            item.uri(if address.is_empty() { &realm } else { &address })
                .username(&username)
                .password(&password)
                .notes(notes.get(&id).map_or("", String::as_str));
            // Microseconds since 1601.
            let created = created / 1_000_000 - 11_644_473_600;
            item.cipher.created_at = (created > 0).then(|| dates::from_unix(created)).flatten();
            sink.add(item, "")?;
        }
    }
    if unreadable > 0 {
        sink.warn(format!(
            "{unreadable} passwords or notes could not be decrypted. The keyring may be locked, or \
             the browser may use another one."
        ));
    }
    Ok(sink.done())
}

type ChromiumKey = Zeroizing<[u8; 16]>;

struct ChromiumKeys {
    fixed: [ChromiumKey; 2],
    keyring: Option<ChromiumKey>,
}

fn chromium_key(secret: &[u8]) -> ChromiumKey {
    let mut key = ChromiumKey::default();
    pbkdf2::pbkdf2_hmac::<Sha1>(secret, b"saltysalt", 1, &mut *key);
    key
}

impl ChromiumKeys {
    fn open(&self, sealed: &[u8]) -> Option<Zeroizing<String>> {
        let decrypt = |key: &ChromiumKey, sealed: &[u8]| {
            let cipher = cbc::Decryptor::<Aes128>::new((&**key).into(), (&[b' '; 16]).into());
            text(Zeroizing::new(
                cipher.decrypt_padded_vec::<Pkcs7>(sealed).ok()?,
            ))
        };
        if let Some(sealed) = sealed.strip_prefix(b"v10") {
            self.fixed.iter().find_map(|key| decrypt(key, sealed))
        } else if let Some(sealed) = sealed.strip_prefix(b"v11") {
            self.keyring
                .iter()
                .chain(&self.fixed[1..])
                .find_map(|key| decrypt(key, sealed))
        } else {
            // From before 2011, or started with `--password-store=basic` then.
            text(Zeroizing::new(sealed.to_vec()))
        }
    }
}

fn text(bytes: Bytes) -> Option<Zeroizing<String>> {
    std::str::from_utf8(&bytes)
        .ok()
        .map(|text| Zeroizing::new(text.to_owned()))
}

/// Reads the passwords of Firefox and browsers made from it.
///
/// `logins` is the content of `logins.json` and `keys` that of `key4.db`, both
/// from the profile folder. Fails with [`ImportError::PasswordNeeded`] when the
/// user protected them with a primary password.
pub fn firefox(
    logins: &[u8],
    keys: &[u8],
    primary_password: Option<&str>,
) -> Result<Imported, ImportError> {
    let json = Json::decode(logins)?;
    if !json.at("logins").is_array() {
        return Err(ImportError::WrongFormat);
    }
    let password = primary_password.unwrap_or("");
    let keys = firefox_keys(keys, password).map_err(|error| match error {
        ImportError::WrongPassword if password.is_empty() => ImportError::PasswordNeeded,
        error => error,
    })?;
    let mut sink = Sink {
        one_group: true,
        ..Default::default()
    };
    let mut unreadable = 0;
    for login in json.list("logins") {
        let address = login.text("hostname");
        // The keys of the sync account.
        if address.starts_with("chrome://FirefoxAccounts") {
            continue;
        }
        let mut open = |name: &str| {
            let sealed = BASE64_STANDARD.decode(&*login.text(name)).ok();
            sealed
                .and_then(|sealed| text(open_login(&sealed, &keys)?))
                .unwrap_or_else(|| {
                    unreadable += 1;
                    Zeroizing::default()
                })
        };
        let mut item = Item::login("");
        item.uri(&address)
            .username(&open("encryptedUsername"))
            .password(&open("encryptedPassword"));
        item.field("Realm", &login.text("httpRealm"));
        item.cipher.created_at = login.moment("timeCreated");
        item.cipher.revised_at = login.moment("timePasswordChanged");
        sink.add(item, "")?;
    }
    if unreadable > 0 {
        sink.warn(format!(
            "{unreadable} user names or passwords could not be decrypted."
        ));
    }
    Ok(sink.done())
}

/// The keys in `key4.db` by their id.
fn firefox_keys(database: &[u8], password: &str) -> Result<HashMap<Vec<u8>, Bytes>, ImportError> {
    let database = open(database)?;
    if !has_table(&database, "metaData") || !has_table(&database, "nssPrivate") {
        return Err(ImportError::WrongFormat);
    }
    let (salt, check): (Vec<u8>, Vec<u8>) = database
        .query_row(
            "SELECT item1, item2 FROM metaData WHERE id = 'password'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(damaged)?
        .ok_or(ImportError::Damaged)?;
    let password = Zeroizing::new([&salt, password.as_bytes()].concat());
    // The length of the salt tells the hash: new versions of NSS use 48
    // bytes with a primary password, 20 without one.
    let password: Bytes = Zeroizing::new(match salt.len() {
        48 => Sha384::digest(&*password).to_vec(),
        _ => Sha1::digest(&*password).to_vec(),
    });
    // A known text tells whether the password is right.
    let check = der::open(&check, &password)?.ok_or(ImportError::WrongPassword)?;
    if !check.starts_with(b"password-check") {
        return Err(ImportError::WrongPassword);
    }
    let mut query = database
        .prepare("SELECT a102, a11 FROM nssPrivate LIMIT 1000")
        .map_err(damaged)?;
    let rows = query
        .query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .map_err(damaged)?;
    let mut keys = HashMap::new();
    for (id, sealed) in rows.flatten() {
        // Certificates have private keys here too, of no interest.
        if let Ok(Some(key)) = der::open(&sealed, &password) {
            keys.insert(id, key);
        }
    }
    Ok(keys)
}

/// `{ key id, { algorithm, iv }, ciphertext }`.
fn open_login(sealed: &[u8], keys: &HashMap<Vec<u8>, Bytes>) -> Option<Bytes> {
    let (outer, _) = der::next(sealed, der::SEQUENCE)?;
    let (id, rest) = der::next(outer, der::OCTETS)?;
    let (algorithm, rest) = der::next(rest, der::SEQUENCE)?;
    let (content, _) = der::next(rest, der::OCTETS)?;
    let (name, parameters) = der::next(algorithm, der::OID)?;
    let (iv, _) = der::next(parameters, der::OCTETS)?;
    let key = keys.get(id)?;
    match name {
        der::DES3 => decrypt::<cbc::Decryptor<des::TdesEde3>>(key.get(..24)?, iv, content),
        der::AES256 => decrypt::<cbc::Decryptor<Aes256>>(key.get(..32)?, iv, content),
        _ => None,
    }
}

fn decrypt<C: KeyIvInit + BlockModeDecrypt>(key: &[u8], iv: &[u8], sealed: &[u8]) -> Option<Bytes> {
    let cipher = C::new_from_slices(key, iv).ok()?;
    cipher
        .decrypt_padded_vec::<Pkcs7>(sealed)
        .ok()
        .map(Zeroizing::new)
}

/// The little ASN.1 that NSS stores.
mod der {
    use super::{Aes256, Bytes, Digest, Hmac, ImportError, KeyInit, Mac, Sha1, Sha256, decrypt};
    use zeroize::Zeroizing;

    pub(super) const SEQUENCE: u8 = 0x30;
    pub(super) const OCTETS: u8 = 0x04;
    pub(super) const OID: u8 = 0x06;
    const INTEGER: u8 = 0x02;

    /// 1.2.840.113549.3.7
    pub(super) const DES3: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07];
    /// 2.16.840.1.101.3.4.1.42
    pub(super) const AES256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
    /// 1.2.840.113549.1.5.13
    const PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
    /// 1.2.840.113549.1.12.5.1.3, SHA-1 and Triple DES. Until 2019.
    const OLD: &[u8] = &[
        0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x05, 0x01, 0x03,
    ];

    /// The content of the value at the start, which must have this tag, and
    /// what follows it.
    pub(super) fn next(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        let (&found, rest) = bytes.split_first()?;
        let (&length, rest) = rest.split_first()?;
        let (length, rest) = if length < 0x80 {
            (usize::from(length), rest)
        } else {
            let (bytes, rest) = rest.split_at_checked(usize::from(length & 0x7f))?;
            if bytes.len() > 4 {
                return None;
            }
            (
                bytes
                    .iter()
                    .fold(0, |sum, byte| sum << 8 | usize::from(*byte)),
                rest,
            )
        };
        if found == tag {
            rest.split_at_checked(length)
        } else {
            None
        }
    }

    fn number(bytes: &[u8]) -> Option<u32> {
        let bytes = if bytes.len() == 5 {
            bytes.strip_prefix(&[0])?
        } else {
            bytes
        };
        let fits = bytes.len() <= 4;
        fits.then(|| {
            bytes
                .iter()
                .fold(0, |sum, byte| sum << 8 | u32::from(*byte))
        })
    }

    /// Decrypts `{ { algorithm, parameters }, ciphertext }`. `None` when the
    /// password is wrong.
    pub(super) fn open(sealed: &[u8], password: &[u8]) -> Result<Option<Bytes>, ImportError> {
        parse(sealed, password).ok_or(ImportError::Damaged)
    }

    fn parse(sealed: &[u8], password: &[u8]) -> Option<Option<Bytes>> {
        let (outer, _) = next(sealed, SEQUENCE)?;
        let (algorithm, rest) = next(outer, SEQUENCE)?;
        let (content, _) = next(rest, OCTETS)?;
        let (name, parameters) = next(algorithm, OID)?;
        let (parameters, _) = next(parameters, SEQUENCE)?;
        match name {
            PBES2 => {
                let (derivation, rest) = next(parameters, SEQUENCE)?;
                let (encryption, _) = next(rest, SEQUENCE)?;
                let (_, derivation) = next(derivation, OID)?;
                let (derivation, _) = next(derivation, SEQUENCE)?;
                let (salt, rest) = next(derivation, OCTETS)?;
                let iterations = number(next(rest, INTEGER)?.0)?;
                let (cipher, iv) = next(encryption, OID)?;
                if cipher != AES256 || !(1..=10_000_000).contains(&iterations) {
                    return None;
                }
                let mut key = Zeroizing::new([0; 32]);
                pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut *key);
                // NSS uses the 14 bytes of the value with the 2 bytes of tag
                // and length before them.
                let iv = if iv.len() == 16 {
                    iv
                } else {
                    next(iv, OCTETS)?.0
                };
                Some(decrypt::<cbc::Decryptor<Aes256>>(&*key, iv, content))
            }
            OLD => {
                let (salt, _) = next(parameters, OCTETS)?;
                let mut padded = salt.to_vec();
                padded.resize(salt.len().max(20), 0);
                let base = Sha1::digest([password, salt].concat());
                let mac = |parts: &[&[u8]]| {
                    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(&base)
                        .expect("HMAC takes keys of any length");
                    parts.iter().for_each(|part| mac.update(part));
                    mac.finalize().into_bytes()
                };
                let first = mac(&[&padded, salt]);
                let second = mac(&[&mac(&[&padded]), salt]);
                let key = Zeroizing::new([first, second].concat());
                Some(decrypt::<cbc::Decryptor<des::TdesEde3>>(
                    &key[..24],
                    &key[32..],
                    content,
                ))
            }
            _ => None,
        }
    }
}

/// Opens a database that is in memory. It never touches the disk.
fn open(bytes: &[u8]) -> Result<Connection, ImportError> {
    if bytes.len() > MAX_DATABASE {
        return Err(ImportError::TooLarge);
    }
    if bytes.len() < 100 || !bytes.starts_with(b"SQLite format 3\0") {
        return Err(ImportError::WrongFormat);
    }
    let mut bytes = bytes.to_vec();
    // A database in write-ahead mode wants to open a second file, which has no
    // meaning in memory. The two bytes select the mode for reading and
    // writing.
    bytes[18] = 1;
    bytes[19] = 1;
    let mut connection = Connection::open_in_memory().map_err(damaged)?;
    // Functions in the schema of the file must not run.
    connection
        .pragma_update(None, "trusted_schema", false)
        .map_err(damaged)?;
    connection
        .deserialize_read_exact("main", bytes.as_slice(), bytes.len(), true)
        .map_err(damaged)?;
    Ok(connection)
}

/// Whether a real table has this name. A view could hold a query that never
/// ends.
fn has_table(database: &Connection, name: &str) -> bool {
    let query = "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1 \
                 AND sql NOT LIKE '%VIRTUAL%' AND sql NOT LIKE '%GENERATED%'";
    database
        .query_row(query, [name], |row| row.get::<_, i64>(0))
        .is_ok_and(|count| count == 1)
}

fn damaged(_: rusqlite::Error) -> ImportError {
    ImportError::Damaged
}

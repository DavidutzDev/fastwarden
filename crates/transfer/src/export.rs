//! Files of the user's items, in the forms the official clients read and
//! write.
//!
//! Everything here is built in memory except the ZIP archive, whose
//! attachments may be larger than that.

use std::{
    collections::{HashMap, HashSet},
    io::{self, Read, Seek, Write},
};

use base64::{Engine, prelude::BASE64_STANDARD};
use fastwarden_model::{
    Attachment, Cipher, CipherData, Collection, FieldValue, Folder, OffsetDateTime, Uuid,
};
use serde_json::{Map, Value, json};
use thiserror::Error;
use zeroize::Zeroizing;
use zip::{ZipWriter, result::ZipError, write::SimpleFileOptions};

pub use crate::crypto::Kdf;
use crate::{bitwarden_json, crypto::FileKey, dates, random};

/// Whose items to export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// The user's own items, with their folders.
    Individual,
    /// An organization's items, with their collections. `managed_only` leaves
    /// out what is in no collection that the user manages.
    Organization { id: Uuid, managed_only: bool },
}

/// The vault to export from. Items in the trash never go into a file.
#[derive(Clone, Copy, Debug)]
pub struct Source<'a> {
    pub ciphers: &'a [Cipher],
    pub folders: &'a [Folder],
    pub collections: &'a [Collection],
}

/// The content of a file. Wiped from memory when dropped.
#[derive(Debug, PartialEq, Eq)]
pub struct Exported {
    pub content: Zeroizing<Vec<u8>>,
    /// How many items the file has.
    pub items: usize,
    /// How many are missing because they could not be decrypted, or because
    /// the format has no place for them. The user has to know.
    pub skipped: usize,
}

#[derive(Debug, Error)]
pub enum ExportError {
    #[error("the password is empty")]
    EmptyPassword,
    #[error("the key derivation settings are out of range")]
    KdfOutOfRange,
    #[error("the archive could not be written: {0}")]
    Io(#[from] io::Error),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    Json,
    Csv,
    EncryptedJson,
    Zip,
}

/// The name the official clients would suggest.
pub fn file_name(kind: FileKind, scope: Scope, now: OffsetDateTime) -> String {
    let (encrypted, extension) = match kind {
        FileKind::Json => ("", "json"),
        FileKind::Csv => ("", "csv"),
        FileKind::EncryptedJson => ("encrypted_", "json"),
        FileKind::Zip => ("", "zip"),
    };
    let organization = if scope == Scope::Individual {
        ""
    } else {
        "org_"
    };
    format!(
        "bitwarden_{encrypted}{organization}export_{:04}{:02}{:02}{:02}{:02}{:02}.{extension}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

/// Plain JSON, the most complete format.
pub fn json(source: Source, scope: Scope) -> Exported {
    let mut head = Map::new();
    head.insert("encrypted".into(), Value::Bool(false));
    document(source, scope, head, &mut str::to_owned)
}

/// JSON encrypted with a password. Any account can import it.
///
/// Takes as long as the key derivation, so call it off the interface thread.
pub fn password_protected_json(
    source: Source,
    scope: Scope,
    password: &str,
    kdf: Kdf,
) -> Result<Exported, ExportError> {
    if password.is_empty() {
        return Err(ExportError::EmptyPassword);
    }
    let mut salt = [0; 16];
    random::fill(&mut salt);
    let salt = BASE64_STANDARD.encode(salt);
    let key = FileKey::derive(password, &salt, kdf).ok_or(ExportError::KdfOutOfRange)?;
    let plain = json(source, scope);
    let text = std::str::from_utf8(&plain.content).expect("JSON is UTF-8");
    let mut head = json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": salt,
    });
    match kdf {
        Kdf::Pbkdf2 { iterations } => {
            head["kdfType"] = json!(0);
            head["kdfIterations"] = json!(iterations);
        }
        Kdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => {
            head["kdfType"] = json!(1);
            head["kdfIterations"] = json!(iterations);
            head["kdfMemory"] = json!(memory_mib);
            head["kdfParallelism"] = json!(parallelism);
        }
    }
    head["encKeyValidation_DO_NOT_EDIT"] =
        json!(key.seal(&Uuid::from_bytes(uuid_bytes()).to_string()));
    head["data"] = json!(key.seal(text));
    Ok(Exported {
        content: pretty(&head),
        ..plain
    })
}

/// JSON whose texts are encrypted one by one with the key of the account, or
/// of the organization. Only that account can import it, and only until its
/// key changes.
///
/// `encrypt` returns an encrypted string in the server's notation.
pub fn account_encrypted_json(
    source: Source,
    scope: Scope,
    encrypt: &mut dyn FnMut(&str) -> String,
) -> Exported {
    let mut head = Map::new();
    head.insert("encrypted".into(), Value::Bool(true));
    head.insert(
        "encKeyValidation_DO_NOT_EDIT".into(),
        Value::String(encrypt(&Uuid::from_bytes(uuid_bytes()).to_string())),
    );
    document(source, scope, head, encrypt)
}

/// A table of the logins and notes. Other kinds of items count as skipped, and
/// passkeys, attachments and the password history are lost without notice.
pub fn csv(source: Source, scope: Scope) -> Exported {
    let (ciphers, mut skipped) = select(source, scope);
    let folders: HashMap<Uuid, &str> = source
        .folders
        .iter()
        .map(|folder| (folder.id, folder.name.as_str()))
        .collect();
    let collections: HashMap<Uuid, &str> = collections(source, scope)
        .map(|collection| (collection.id, collection.name.as_str()))
        .collect();

    // Sized up front: a buffer that grows leaves copies of passwords behind.
    let size = ciphers.iter().map(|cipher| csv_size(cipher)).sum::<usize>() * 2 + 4096;
    let mut content = Zeroizing::new(Vec::with_capacity(size));
    let mut table = csv::WriterBuilder::new()
        .terminator(csv::Terminator::CRLF)
        .from_writer(&mut *content);
    let common = [
        "type",
        "name",
        "notes",
        "fields",
        "reprompt",
        "archivedDate",
        "login_uri",
        "login_username",
        "login_password",
        "login_totp",
    ];
    let first: &[&str] = if scope == Scope::Individual {
        &["folder", "favorite"]
    } else {
        &["collections"]
    };
    let in_memory = "writing to memory cannot fail";
    table
        .write_record(first.iter().chain(&common))
        .expect(in_memory);
    let mut items = 0;
    for cipher in ciphers {
        let empty = fastwarden_model::Login::default();
        let (kind, login) = match &cipher.data {
            CipherData::Login(login) => ("login", login),
            CipherData::SecureNote => ("note", &empty),
            _ => {
                skipped += 1;
                continue;
            }
        };
        items += 1;
        if scope == Scope::Individual {
            let folder = cipher.folder_id.and_then(|id| folders.get(&id)).copied();
            table
                .write_field(folder.unwrap_or_default())
                .expect(in_memory);
            table
                .write_field(if cipher.favorite { "1" } else { "" })
                .expect(in_memory);
        } else {
            let names: Vec<&str> = cipher
                .collection_ids
                .iter()
                .filter_map(|id| collections.get(id))
                .copied()
                .collect();
            table.write_field(names.join(",")).expect(in_memory);
        }
        let fields = Zeroizing::new(
            cipher
                .fields
                .iter()
                .map(|field| {
                    let value = match &field.value {
                        FieldValue::Text(text) => text,
                        FieldValue::Hidden(text) => text.expose(),
                        FieldValue::Boolean(true) => "true",
                        FieldValue::Boolean(false) => "false",
                        FieldValue::Linked(_) => "",
                    };
                    format!("{}: {value}", field.name)
                })
                .collect::<Vec<_>>()
                .join("\n"),
        );
        let uris: Vec<&str> = login.uris.iter().map(|uri| uri.uri.as_str()).collect();
        table
            .write_record([
                kind,
                &cipher.name,
                &cipher.notes,
                &fields,
                if cipher.reprompt { "1" } else { "0" },
                &cipher.archived_at.map(dates::to_json).unwrap_or_default(),
                &uris.join(","),
                &login.username,
                &login.password,
                &login.totp,
            ])
            .expect(in_memory);
    }
    table.flush().expect(in_memory);
    drop(table);
    Exported {
        content,
        items,
        skipped,
    }
}

/// What went into an archive.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZipReport {
    pub items: usize,
    /// As in [`Exported::skipped`].
    pub skipped: usize,
    pub attachments: usize,
    /// Item name and file name of each attachment that `open` did not deliver.
    pub missing: Vec<(String, String)>,
}

/// An archive with the plain JSON as `data.json` and the attachments below
/// `attachments/<item name>/`. Only for the user's own items, as in the
/// official clients.
///
/// `open` returns a reader of the decrypted attachment, or an error when it
/// cannot be downloaded or decrypted. The export then continues without it.
/// When reading breaks off in the middle, the export fails: a file that looks
/// complete but is not would be worse.
pub fn zip<R: Read>(
    source: Source,
    target: impl Write + Seek,
    mut open: impl FnMut(&Cipher, &Attachment) -> io::Result<R>,
) -> Result<ZipReport, ExportError> {
    let plain = json(source, Scope::Individual);
    let mut report = ZipReport {
        items: plain.items,
        skipped: plain.skipped,
        ..ZipReport::default()
    };
    let mut archive = ZipWriter::new(target);
    let options = SimpleFileOptions::default().unix_permissions(0o600);
    archive
        .start_file("data.json", options)
        .map_err(zip_error)?;
    archive.write_all(&plain.content)?;
    archive
        .add_directory("attachments/", SimpleFileOptions::default())
        .map_err(zip_error)?;

    let mut directories = HashSet::new();
    for cipher in select(source, Scope::Individual).0 {
        if cipher.attachments.is_empty() {
            continue;
        }
        let directory = unique(&safe_name(&cipher.name), &mut directories);
        let mut files = HashSet::new();
        for attachment in &cipher.attachments {
            let Ok(mut content) = open(cipher, attachment) else {
                report
                    .missing
                    .push((cipher.name.clone(), attachment.file_name.clone()));
                continue;
            };
            let name = unique(&safe_name(&attachment.file_name), &mut files);
            let large = attachment.size > u64::from(u32::MAX);
            archive
                .start_file(
                    format!("attachments/{directory}/{name}"),
                    options.large_file(large),
                )
                .map_err(zip_error)?;
            io::copy(&mut content, &mut archive)?;
            report.attachments += 1;
        }
    }
    archive.finish().map_err(zip_error)?.flush()?;
    Ok(report)
}

fn zip_error(error: ZipError) -> ExportError {
    ExportError::Io(match error {
        ZipError::Io(error) => error,
        other => io::Error::other(other),
    })
}

/// A name that is one path component on every system.
fn safe_name(name: &str) -> String {
    let mut safe = String::new();
    for c in name.chars() {
        let c = if c.is_control() || r#"/\><:"|?*"#.contains(c) {
            '_'
        } else {
            c
        };
        if c != '_' || !safe.ends_with('_') {
            safe.push(c);
        }
    }
    // `.` and `..` have a meaning, and Windows drops dots at the end.
    let safe = safe.trim().trim_end_matches('.');
    // Most file systems stop at 255 bytes; leave room for a number.
    let end = safe.floor_char_boundary(200);
    if safe.is_empty() {
        "_".to_owned()
    } else {
        safe[..end].to_owned()
    }
}

/// Adds a number, before the extension, when the name is taken. Ignores case,
/// as Windows and macOS do.
fn unique(name: &str, taken: &mut HashSet<String>) -> String {
    let (stem, extension) = match name.rfind('.') {
        Some(at) if at > 0 => name.split_at(at),
        _ => (name, ""),
    };
    let mut candidate = name.to_owned();
    let mut number = 1;
    while !taken.insert(candidate.to_lowercase()) {
        candidate = format!("{stem}_{number}{extension}");
        number += 1;
    }
    candidate
}

fn collections(source: Source<'_>, scope: Scope) -> impl Iterator<Item = &Collection> {
    source
        .collections
        .iter()
        .filter(move |collection| match scope {
            Scope::Individual => false,
            Scope::Organization { id, managed_only } => {
                collection.organization_id == id && (collection.manage || !managed_only)
            }
        })
}

/// The items in scope, and how many of them are unreadable.
fn select(source: Source<'_>, scope: Scope) -> (Vec<&Cipher>, usize) {
    let visible: HashSet<Uuid> = collections(source, scope)
        .map(|collection| collection.id)
        .collect();
    let (good, broken): (Vec<&Cipher>, Vec<&Cipher>) = source
        .ciphers
        .iter()
        .filter(|cipher| !cipher.is_deleted())
        .filter(|cipher| match scope {
            Scope::Individual => cipher.organization_id.is_none(),
            Scope::Organization { id, managed_only } => {
                cipher.organization_id == Some(id)
                    && (!managed_only
                        || cipher.collection_ids.iter().any(|id| visible.contains(id)))
            }
        })
        .partition(|cipher| !cipher.broken);
    (good, broken.len())
}

fn document(
    source: Source,
    scope: Scope,
    mut head: Map<String, Value>,
    text: &mut dyn FnMut(&str) -> String,
) -> Exported {
    let (ciphers, skipped) = select(source, scope);
    let (key, groups) = match scope {
        Scope::Individual => (
            "folders",
            source
                .folders
                .iter()
                .map(|folder| json!({ "id": folder.id, "name": text(&folder.name) }))
                .collect(),
        ),
        Scope::Organization { .. } => (
            "collections",
            collections(source, scope)
                .map(|collection| {
                    json!({
                        "id": collection.id,
                        "organizationId": collection.organization_id,
                        "name": text(&collection.name),
                        "externalId": null,
                    })
                })
                .collect(),
        ),
    };
    head.insert(key.into(), Value::Array(groups));
    let items: Vec<Value> = ciphers
        .iter()
        .map(|cipher| {
            let mut item = bitwarden_json::to_json(cipher, text);
            // Folders are personal, collections are the organization's.
            match scope {
                Scope::Individual => item["collectionIds"] = Value::Null,
                Scope::Organization { .. } => item["folderId"] = Value::Null,
            }
            item
        })
        .collect();
    let count = items.len();
    head.insert("items".into(), Value::Array(items));
    let head = Value::Object(head);
    let content = pretty(&head);
    wipe(head);
    Exported {
        content,
        items: count,
        skipped,
    }
}

/// Indented like the official files. The size is counted first, so that the
/// buffer does not grow and leave copies of its content behind.
fn pretty(value: &Value) -> Zeroizing<Vec<u8>> {
    struct Count(usize);
    impl Write for Count {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer_pretty(&mut count, value).expect("counting cannot fail");
    let mut content = Zeroizing::new(Vec::with_capacity(count.0));
    serde_json::to_writer_pretty(&mut *content, value).expect("writing to memory cannot fail");
    content
}

fn wipe(value: Value) {
    match value {
        Value::String(text) => drop(Zeroizing::new(text)),
        Value::Array(values) => values.into_iter().for_each(wipe),
        Value::Object(map) => map.into_iter().for_each(|(_, value)| wipe(value)),
        _ => {}
    }
}

fn csv_size(cipher: &Cipher) -> usize {
    let fields: usize = cipher
        .fields
        .iter()
        .map(|field| {
            field.name.len()
                + match &field.value {
                    FieldValue::Text(text) => text.len(),
                    FieldValue::Hidden(text) => text.len(),
                    _ => 8,
                }
                + 8
        })
        .sum();
    let login = cipher.login().map_or(0, |login| {
        login.username.len()
            + login.password.len()
            + login.totp.len()
            + login
                .uris
                .iter()
                .map(|uri| uri.uri.len() + 1)
                .sum::<usize>()
    });
    cipher.name.len() + cipher.notes.len() + fields + login + 512
}

/// A random version 4 UUID, which only has to be different every time.
fn uuid_bytes() -> [u8; 16] {
    let mut bytes = [0; 16];
    random::fill(&mut bytes);
    uuid::Builder::from_random_bytes(bytes)
        .into_uuid()
        .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_safe_in_archives() {
        assert_eq!(safe_name("a/b\\c"), "a_b_c");
        assert_eq!(safe_name("../../etc"), ".._.._etc");
        assert_eq!(safe_name(".."), "_");
        assert_eq!(safe_name(""), "_");
        assert_eq!(safe_name("a<>:b\n"), "a_b_");
        assert!(safe_name(&"é".repeat(400)).len() <= 200);
        let mut taken = HashSet::new();
        assert_eq!(unique("a.txt", &mut taken), "a.txt");
        assert_eq!(unique("A.txt", &mut taken), "A_1.txt");
        assert_eq!(unique("a.txt", &mut taken), "a_2.txt");
        assert_eq!(unique(".env", &mut taken), ".env");
        assert_eq!(unique(".env", &mut taken), ".env_1");
    }

    #[test]
    fn suggests_the_official_names() {
        let now = dates::parse("2026-01-02T03:04:05Z").unwrap();
        let organization = Scope::Organization {
            id: Uuid::nil(),
            managed_only: false,
        };
        for (kind, scope, name) in [
            (
                FileKind::Json,
                Scope::Individual,
                "bitwarden_export_20260102030405.json",
            ),
            (
                FileKind::Csv,
                organization,
                "bitwarden_org_export_20260102030405.csv",
            ),
            (
                FileKind::EncryptedJson,
                organization,
                "bitwarden_encrypted_org_export_20260102030405.json",
            ),
            (
                FileKind::Zip,
                Scope::Individual,
                "bitwarden_export_20260102030405.zip",
            ),
        ] {
            assert_eq!(file_name(kind, scope, now), name);
        }
    }
}

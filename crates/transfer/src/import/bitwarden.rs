//! Bitwarden's own exports, which any compatible client writes.

use std::collections::HashMap;

use fastwarden_model::Secret;
use serde_json::Value;

use super::{
    ImportError, Options,
    item::{Item, Sink},
    simple::is_yes,
    text::{Archive, Json, Lenient, Table, decode, is_zip, rows_with},
};
use crate::{
    bitwarden_json,
    crypto::{FileKey, Kdf},
    dates,
};

pub(super) fn json(
    bytes: &[u8],
    options: &mut Options,
    sink: &mut Sink,
) -> Result<(), ImportError> {
    if is_zip(bytes) {
        let mut archive = Archive::open(bytes)?;
        let attachments = archive
            .names()
            .filter(|name| name.starts_with("attachments/") && !name.ends_with('/'))
            .count();
        let data = archive
            .read(|name| name == "data.json")?
            .ok_or(ImportError::WrongFormat)?;
        if attachments > 0 {
            sink.warn(format!(
                "The archive has {attachments} attachments. Attachments are not imported, add \
                 them by hand."
            ));
        }
        return document(&Json::decode(&data)?, options, sink);
    }
    document(&Json::decode(bytes)?, options, sink)
}

fn document(json: &Json, options: &mut Options, sink: &mut Sink) -> Result<(), ImportError> {
    if json.flag("passwordProtected") {
        let text = open(json, options.password)?;
        let json = Json::parse(&text)?;
        return items(&json, None, sink);
    }
    if !json.at("items").is_array() {
        return Err(ImportError::WrongFormat);
    }
    if !json.flag("encrypted") {
        return items(json, None, sink);
    }
    let decrypt = options
        .decrypt
        .as_deref_mut()
        .ok_or(ImportError::OtherAccount)?;
    let validation = json.text("encKeyValidation_DO_NOT_EDIT");
    if decrypt(&validation, None).is_none() {
        return Err(ImportError::OtherAccount);
    }
    items(json, Some(decrypt), sink)
}

fn open(json: &Value, password: Option<&str>) -> Result<Secret, ImportError> {
    let password = password
        .filter(|password| !password.is_empty())
        .ok_or(ImportError::PasswordNeeded)?;
    let number = |key: &str| {
        json.at(key)
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(ImportError::Damaged)
    };
    let kdf = match number("kdfType")? {
        0 => Kdf::Pbkdf2 {
            iterations: number("kdfIterations")?,
        },
        1 => Kdf::Argon2id {
            iterations: number("kdfIterations")?,
            memory_mib: number("kdfMemory")?,
            parallelism: number("kdfParallelism")?,
        },
        _ => return Err(ImportError::Unsupported),
    };
    let key = FileKey::derive(password, &json.text("salt"), kdf).ok_or(ImportError::Unsupported)?;
    key.open(&json.text("encKeyValidation_DO_NOT_EDIT"))
        .ok_or(ImportError::WrongPassword)?;
    let text = key.open(&json.text("data")).ok_or(ImportError::Damaged)?;
    Ok(Secret::from(text.as_str()))
}

fn items(
    json: &Value,
    mut decrypt: Option<&mut super::Decrypt>,
    sink: &mut Sink,
) -> Result<(), ImportError> {
    if !json.at("items").is_array() {
        return Err(ImportError::WrongFormat);
    }
    let mut groups: HashMap<String, usize> = HashMap::new();
    for group in json.list("folders").iter().chain(json.list("collections")) {
        let name = group.text("name");
        let name = match &mut decrypt {
            Some(decrypt) => decrypt(&name, None).map(|name| name.expose().to_owned()),
            None => Some(name.into_owned()),
        };
        let Some(name) = name else {
            sink.warn("The name of a folder could not be decrypted.");
            continue;
        };
        // Empty folders are kept too.
        let position = sink.exact_group(&name);
        groups.insert(group.text("id").into_owned(), position);
    }
    for (index, item) in json.list("items").iter().enumerate() {
        let number = index + 1;
        let key = item.at("key").as_str();
        let read = bitwarden_json::from_json(item, &mut |text| match &mut decrypt {
            Some(decrypt) => decrypt(text, key),
            None => Some(Secret::from(text)),
        });
        let Some((mut cipher, failures)) = read else {
            sink.warn(format!(
                "Item {number} is of an unknown type and was left out."
            ));
            continue;
        };
        if failures > 0 {
            sink.warn(format!(
                "{failures} values of item {number} could not be decrypted."
            ));
        }
        // The ids belong to the vault the file came from.
        cipher.id = None;
        cipher.organization_id = None;
        cipher.folder_id = None;
        cipher.collection_ids = Vec::new();
        cipher.deleted_at = None;
        let mut linked: Vec<usize> = Vec::new();
        if let Some(group) = groups.get(&*item.text("folderId")) {
            linked.push(*group);
        }
        for id in item.list("collectionIds") {
            if let Some(group) = groups.get(&*id.as_text()) {
                linked.push(*group);
            }
        }
        sink.link(Item::exact(cipher), linked)?;
    }
    Ok(())
}

pub(super) fn csv(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Result<(), ImportError> {
    let table = Table::parse_text(&decode(bytes)?)?;
    if !table.has("login_password|password") || !table.has("name") {
        return Err(ImportError::WrongFormat);
    }
    for row in &table.rows {
        let name = table.get(row, "name");
        let mut item = match table.get(row, "type").to_ascii_lowercase().as_str() {
            "note" => Item::note(name),
            "" | "login" => Item::exact(Item::login(name).cipher),
            other => {
                sink.warn(format!(
                    "Row {} is a {other:?} and was left out.",
                    row.number
                ));
                continue;
            }
        };
        // Several addresses stand in one cell, as a row of their own.
        for row in rows_with(table.get(row, "login_uri|uri"), b',', false)? {
            for index in 0..row.len() {
                item.uri(row.at(index));
            }
        }
        item.username(table.get(row, "login_username|username"))
            .password(table.get(row, "login_password|password"))
            .totp(table.get(row, "login_totp|totp"))
            .notes(table.get(row, "notes"));
        for line in table.get(row, "fields").lines() {
            match line
                .rsplit_once(": ")
                .or_else(|| Some((line.strip_suffix(':')?, "")))
            {
                Some((name, value)) if value.trim().is_empty() => item.empty_field(name),
                Some((name, value)) => item.field(name, value),
                None => item.field("", line),
            }
        }
        item.cipher.favorite = is_yes(table.get(row, "favorite"));
        item.cipher.reprompt = is_yes(table.get(row, "reprompt"));
        item.cipher.archived_at = dates::parse(table.get(row, "archivedDate"));
        let collections = rows_with(table.get(row, "collections"), b',', false)?;
        let mut groups = vec![table.get(row, "folder")];
        for row in &collections {
            groups.extend((0..row.len()).map(|index| row.at(index)));
        }
        sink.add_to(item, &groups)?;
    }
    Ok(())
}

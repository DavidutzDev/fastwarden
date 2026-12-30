//! Keeper: JSON with typed fields, or rows with six fixed columns followed by
//! names and values in turn.

use fastwarden_model::CipherData;
use serde_json::{Map, Value};

use super::{
    ImportError, Options,
    item::{Item, Sink, day},
    simple::keep,
    slots::Names,
    text::{Json, Lenient, decode, rows},
};
use crate::dates;

pub(super) fn either(
    bytes: &[u8],
    options: &mut Options,
    sink: &mut Sink,
) -> Result<(), ImportError> {
    let start = decode(&bytes[..bytes.len().min(64)])?;
    if start.trim_start().starts_with(['{', '[']) {
        json(bytes, options, sink)
    } else {
        csv(bytes, options, sink)
    }
}

pub(super) fn csv(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Result<(), ImportError> {
    let mut found = false;
    for row in rows(&decode(bytes)?)? {
        if row.len() < 6 {
            sink.warn(format!(
                "Row {} is incomplete and was left out.",
                row.number
            ));
            continue;
        }
        // Files made since 2023 may start with a header.
        if row.number == 1 && row.at(1).eq_ignore_ascii_case("title") {
            found = true;
            continue;
        }
        found = true;
        let pairs: Vec<(&str, &str)> = (7..row.len())
            .step_by(2)
            .map(|at| (row.at(at), row.at(at + 1)))
            .collect();
        let has = |name: &str| pairs.iter().any(|(label, _)| *label == name);
        let title = row.at(1);
        let (mut item, names): (Item, Names) = if has("Passport Number") {
            (
                Item::passport(title),
                &[
                    ("Passport Number", "number"),
                    ("Name", "name"),
                    ("Date of Birth", "born"),
                    ("Date", "expires"),
                    ("Date Issued", "issued"),
                ],
            )
        } else if has("Driver's License Number") {
            (
                Item::license(title),
                &[
                    ("Driver's License Number", "number"),
                    ("Name", "name"),
                    ("Date of Birth", "born"),
                    ("Date", "expires"),
                ],
            )
        } else {
            (Item::login(title), &[])
        };
        item.username(row.at(2))
            .password(row.at(3))
            .uri(row.at(4))
            .notes(row.at(5));
        let mut account = None;
        for (label, value) in &pairs {
            match *label {
                "TFC:Keeper" => _ = item.totp(value),
                "Bank Account" => {
                    let mut parts = value.split(" | ");
                    let mut bank = Item::bank(title);
                    for slot in ["account type", "number", "routing"] {
                        bank.set(slot, parts.next().unwrap_or(""));
                    }
                    account = Some(bank);
                }
                label => {
                    let slot = names.iter().find(|(name, _)| *name == label);
                    let slot = slot.map_or("", |(_, slot)| slot);
                    // Only documents have dates that must be converted.
                    let value = if slot.is_empty() {
                        (*value).to_owned()
                    } else {
                        day(value)
                    };
                    item.put(slot, label, &value);
                }
            }
        }
        let folder = row.at(0);
        if let Some(mut account) = account {
            for (label, value) in pairs.iter().filter(|(label, _)| *label == "Name") {
                account.put("name", label, value);
            }
            // The login to the bank becomes an item of its own.
            if is_bare(&item) {
                absorb(&mut account, item, "Name");
                sink.add_to(account, &[folder, row.at(6)])?;
                continue;
            }
            sink.add_to(account, &[folder, row.at(6)])?;
        }
        sink.add_to(item, &[folder, row.at(6)])?;
    }
    if found {
        Ok(())
    } else {
        Err(ImportError::WrongFormat)
    }
}

pub(super) fn json(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Result<(), ImportError> {
    let json = Json::decode(bytes)?;
    if !json.at("records").is_array() {
        return Err(ImportError::WrongFormat);
    }
    for folder in json.list("shared_folders") {
        sink.group(&folder.text("path"));
    }
    for entry in json.list("records") {
        record(entry, sink)?;
    }
    Ok(())
}

fn record(entry: &Value, sink: &mut Sink) -> Result<(), ImportError> {
    let title = entry.text("title");
    let folders: Vec<String> = entry
        .list("folders")
        .iter()
        .map(|folder| {
            let parts = [folder.text("shared_folder"), folder.text("folder")];
            let parts: Vec<&str> = parts
                .iter()
                .map(|part| part.trim())
                .filter(|part| !part.is_empty())
                .collect();
            parts.join("/")
        })
        .collect();
    let folders: Vec<&str> = folders.iter().map(String::as_str).collect();
    let nothing = Map::new();
    let fields = entry.at("custom_fields").as_object().unwrap_or(&nothing);
    let kind = entry.text("$type");
    let password = entry.text("password");

    let mut item = match &*kind {
        "bankCard" => Item::card(&title),
        "driverLicense" => Item::license(&title),
        "passport" => Item::passport(&title),
        "ssnCard" => Item::identity(&title),
        "sshKeys" => {
            let key = fields.iter().find(|(key, _)| parse_key(key).0 == "keyPair");
            let key = key
                .map(|(_, pair)| pair.text("privateKey"))
                .unwrap_or_default();
            match crate::ssh_keys::import(&key, Some(&password)) {
                Ok(key) => Item::new(&title, CipherData::SshKey(key)),
                Err(_) => {
                    let mut item = Item::note(&title);
                    item.hidden("Private key", &key);
                    item
                }
            }
        }
        _ => Item::login(&title),
    };
    let label = if &*kind == "sshKeys" {
        "Passphrase"
    } else {
        "Password"
    };
    item.put("username", "Username", &entry.text("login"));
    item.put_hidden("password", label, &password);
    item.put("uri", "URL", &entry.text("login_url"));
    item.notes(&entry.text("notes"));
    item.cipher.revised_at = entry.moment("last_modified");

    let mut account = None;
    for (key, value) in fields {
        let (kind, name) = parse_key(key);
        // A field may hold a list of values.
        let single = std::slice::from_ref(value);
        for value in value.as_array().map_or(single, Vec::as_slice) {
            if kind == "bankAccount" {
                let mut bank = Item::bank(&title);
                bank.set("account type", &value.text("accountType"));
                bank.set("number", &value.text("accountNumber"));
                bank.set("routing", &value.text("routingNumber"));
                account = Some(bank);
            } else {
                field(&mut item, kind, name, value);
            }
        }
    }
    if let Some(mut account) = account {
        let name = fields.iter().find(|(key, _)| parse_key(key).0 == "name");
        account.set(
            "name",
            &name.map(|(_, name)| joined(name)).unwrap_or_default(),
        );
        if is_bare(&item) {
            absorb(&mut account, item, "name");
            return sink.add_to(account, &folders);
        }
        sink.add_to(account, &folders)?;
    }
    sink.add_to(item, &folders)
}

fn is_bare(item: &Item) -> bool {
    item.cipher
        .login()
        .is_some_and(|login| *login == Default::default())
}

/// Moves what a record without a login has besides the account. The name is in
/// the account already.
fn absorb(account: &mut Item, rest: Item, name: &str) {
    let is_name = |field: &fastwarden_model::CustomField| {
        field
            .name
            .strip_prefix(name)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
    };
    account.notes(&rest.cipher.notes);
    account.cipher.fields.extend(
        rest.cipher
            .fields
            .into_iter()
            .filter(|field| !is_name(field)),
    );
    account.cipher.revised_at = rest.cipher.revised_at;
}

/// `$type:name:1` as type and name. Fields the user named have no type.
fn parse_key(key: &str) -> (&str, &str) {
    let numbered = |key: &str| key.chars().all(|c| c.is_ascii_digit()) && !key.is_empty();
    let key = match key.rsplit_once(':') {
        Some((rest, number)) if numbered(number) => rest.trim_end_matches(':'),
        _ => key,
    };
    match key.strip_prefix('$') {
        Some(key) => key.split_once(':').unwrap_or((key, "")),
        None => ("", key),
    }
}

fn field(item: &mut Item, kind: &str, name: &str, value: &Value) {
    let text = value.as_text();
    let label = if name.is_empty() { kind } else { name };
    let time = || {
        let time = value.as_i64().and_then(dates::from_unix);
        time.map_or_else(
            || text.clone().into_owned(),
            |time| dates::iso_day(time.date()),
        )
    };
    match (kind, name) {
        ("oneTimeCode", _) => _ = item.totp(&text),
        ("url", _) => _ = item.uri(&text),
        ("text", "cardholderName") => item.put("name", "Cardholder", &text),
        ("paymentCard", _) => {
            item.put_hidden("number", "Card number", &value.text("cardNumber"));
            item.put_hidden("code", "Security code", &value.text("cardSecurityCode"));
            item.put(
                "expiry",
                "Expiration date",
                &value.text("cardExpirationDate"),
            );
        }
        ("pinCode", _) => item.hidden("PIN", &text),
        ("accountNumber", "identityNumber") => item.put_hidden("ssn", "Number", &text),
        ("accountNumber", "dlNumber" | "passportNumber") => {
            item.put_hidden("number", "Number", &text);
        }
        ("name", _) if value.is_object() => {
            for (key, slot) in [("first", "first"), ("middle", "middle"), ("last", "last")] {
                // A passport has all given names in one place.
                if key == "middle"
                    && let CipherData::Passport(passport) = &mut item.cipher.data
                {
                    let names = [&passport.given_name, &*value.text(key)]
                        .map(str::trim)
                        .join(" ");
                    passport.given_name = names.trim().to_owned();
                    continue;
                }
                item.put(slot, &format!("{label} {key}"), &value.text(key));
            }
        }
        ("birthDate", _) => item.put("born", "Date of birth", &time()),
        ("expirationDate", _) => item.put("expires", "Expiration date", &time()),
        ("date", "dateIssued") => item.put("issued", "Date issued", &time()),
        ("date", _) => item.field(label, &time()),
        // The part that is not in the key itself.
        ("keyPair", _) => item.field("Public key", &value.text("publicKey")),
        ("host" | "pamHostname", _) if value.is_object() => {
            item.field("Hostname", &value.text("hostName"));
            item.field("Port", &value.text("port"));
        }
        ("securityQuestion", _) if value.is_object() => {
            item.hidden(&value.text("question"), &value.text("answer"));
        }
        ("secret" | "password" | "licenseNumber" | "accountNumber", _) => {
            item.hidden(label, &text);
        }
        _ if value.is_object() => item.field(label, &joined(value)),
        _ => keep(item, label, &text),
    }
}

fn joined(value: &Value) -> String {
    let parts = value
        .as_object()
        .into_iter()
        .flat_map(|parts| parts.values());
    let parts: Vec<_> = parts
        .map(Lenient::as_text)
        .filter(|part| !part.is_empty())
        .collect();
    parts.join(" ")
}

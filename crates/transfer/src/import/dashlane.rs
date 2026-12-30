//! Dashlane: five tables for five kinds of data, or one JSON file.

use serde_json::Value;

use super::{
    ImportError, Options,
    item::{Item, Sink},
    simple::{keep, keep_rest},
    slots::Names,
    text::{Archive, Json, Lenient, Row, Table, is_zip},
};

pub(super) fn csv(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Result<(), ImportError> {
    if !is_zip(bytes) {
        return table(&Table::parse(bytes)?, sink);
    }
    let mut archive = Archive::open(bytes)?;
    let names: Vec<String> = archive
        .names()
        .filter(|name| name.to_lowercase().ends_with(".csv"))
        // The archive has five.
        .take(20)
        .map(str::to_owned)
        .collect();
    let mut found = false;
    for name in names {
        let Some(content) = archive.read(|entry| entry == name)? else {
            continue;
        };
        // A table without rows is an empty file.
        if content.trim_ascii().is_empty() {
            continue;
        }
        match table(&Table::parse(&content)?, sink) {
            Ok(()) => found = true,
            Err(ImportError::WrongFormat) => sink.warn(format!("{name} is not known.")),
            Err(error) => return Err(error),
        }
    }
    if found {
        Ok(())
    } else {
        Err(ImportError::WrongFormat)
    }
}

fn table(table: &Table, sink: &mut Sink) -> Result<(), ImportError> {
    if table.has("username") && table.has("password") {
        credentials(table, sink)
    } else if table.has("type") && table.has("account_name") {
        payments(table, sink)
    } else if table.has("type") && table.has("number") {
        documents(table, sink)
    } else if table.has("type") && table.has("title") {
        personal(table, sink)
    } else if table.has("title") && table.has("note") {
        for row in &table.rows {
            let mut item = Item::note(table.get(row, "title"));
            item.notes(table.get(row, "note"));
            keep_rest(&mut item, table, row, "");
            sink.add(item, table.get(row, "category"))?;
        }
        Ok(())
    } else {
        Err(ImportError::WrongFormat)
    }
}

fn credentials(table: &Table, sink: &mut Sink) -> Result<(), ImportError> {
    for row in &table.rows {
        let mut item = Item::login(table.get(row, "title"));
        item.uri(table.get(row, "url"))
            .username(table.get(row, "username"))
            .password(table.get(row, "password"))
            .totp(table.get(row, "otpUrl|otpSecret"))
            .notes(table.get(row, "note"));
        let folder = table.get(row, "category").to_owned();
        keep_rest(&mut item, table, row, "");
        sink.add(item, &folder)?;
    }
    Ok(())
}

fn payments(table: &Table, sink: &mut Sink) -> Result<(), ImportError> {
    for row in &table.rows {
        let account = table.get(row, "account_name");
        let given = table.get(row, "name");
        let name = if given.is_empty() { account } else { given };
        let item = match table.get(row, "type") {
            "bank" => {
                let mut item = Item::bank(name);
                item.set("name", table.get(row, "account_holder"));
                item.set("bank", table.get(row, "issuing_bank"));
                item.set("number", table.get(row, "account_number"));
                item.set("routing", table.get(row, "routing_number"));
                item
            }
            kind => {
                if !matches!(kind, "credit_card" | "payment_card") {
                    sink.warn(format!(
                        "Row {} is of the unknown type {kind:?}.",
                        row.number
                    ));
                }
                let mut item = Item::card(name);
                item.set("name", account);
                item.set("number", table.get(row, "cc_number"));
                item.set("code", table.get(row, "code"));
                item.set("exp month", table.get(row, "expiration_month"));
                item.set("exp year", table.get(row, "expiration_year"));
                item
            }
        };
        finish(item, table, row, sink)?;
    }
    Ok(())
}

fn documents(table: &Table, sink: &mut Sink) -> Result<(), ImportError> {
    for row in &table.rows {
        let holder = table.get(row, "name");
        let (kind, number) = (table.get(row, "type"), table.get(row, "number"));
        let name = |label: &str| format!("{holder} {label}");
        let mut item = match kind {
            "passport" | "license" => {
                let mut item = if kind == "passport" {
                    Item::passport(&name("passport"))
                } else {
                    Item::license(&name("driver's license"))
                };
                item.set("number", number);
                item.set("issued", table.get(row, "issue_date"));
                item.set("expires", table.get(row, "expiration_date"));
                item.set("country", table.get(row, "place_of_issue"));
                if kind == "license" {
                    item.set("state", table.get(row, "state"));
                }
                item
            }
            "social_security" => {
                let mut item = Item::identity(&name("social security"));
                item.set("ssn", number);
                item
            }
            _ => {
                let label = match kind {
                    "card" => "ID card",
                    "tax_number" => "tax number",
                    other => other,
                };
                let mut item = Item::identity(&name(label));
                // Not a license, and the item has no better place.
                item.hidden("Number", number);
                item
            }
        };
        item.set("name", holder);
        finish(item, table, row, sink)?;
    }
    Ok(())
}

const PERSON: Names = &[
    ("title", "title"),
    ("first_name", "first"),
    ("middle_name", "middle"),
    ("last_name", "last"),
    ("login", "username"),
    ("email", "email"),
    ("phone_number", "phone"),
    ("address", "address1"),
    ("city", "city"),
    ("state", "state"),
    ("zip", "zip"),
    ("country", "country"),
];

/// One row per value: a name, an email address, a phone number. When there is
/// one name, all the rows are about that person and make one identity.
fn personal(table: &Table, sink: &mut Sink) -> Result<(), ImportError> {
    let is_name = |row: &&Row| table.get(row, "type") == "name";
    let one_person = table.rows.iter().filter(is_name).count() == 1;
    let mut person = Item::identity("");
    for row in &table.rows {
        let mut item = if one_person {
            std::mem::replace(&mut person, Item::note(""))
        } else {
            Item::identity("")
        };
        // A second address or phone number has no place left. Its item name
        // tells what it is.
        let label = table.get(row, "item_name");
        for (column, slot) in PERSON {
            let value = table.get(row, column);
            if !item.set(slot, value) {
                let label = if label.is_empty() { column } else { label };
                item.field(label, value);
            }
        }
        let name = [
            table.get(row, "first_name"),
            table.get(row, "middle_name"),
            table.get(row, "last_name"),
        ];
        let name = name
            .map(str::trim)
            .into_iter()
            .filter(|part| !part.is_empty());
        let name = name.collect::<Vec<_>>().join(" ");
        if item.cipher.name.is_empty() {
            item.cipher.name = if one_person {
                name
            } else if name.is_empty() {
                label.into()
            } else {
                name
            };
        }
        for (column, value) in table.rest(row) {
            keep(&mut item, column, value);
        }
        if one_person {
            person = item
        } else {
            sink.add(item, "")?
        }
    }
    if one_person {
        sink.add(person, "")
    } else {
        Ok(())
    }
}

fn finish(mut item: Item, table: &Table, row: &Row, sink: &mut Sink) -> Result<(), ImportError> {
    keep_rest(&mut item, table, row, "");
    sink.add(item, "")
}

pub(super) fn json(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Result<(), ImportError> {
    let json = Json::decode(bytes)?;
    let kinds = json.as_object().ok_or(ImportError::WrongFormat)?;
    if !kinds.values().any(Value::is_array) {
        return Err(ImportError::WrongFormat);
    }
    for (kind, entries) in kinds {
        for entry in entries.items() {
            let Some(values) = entry.as_object() else {
                sink.warn(format!("An entry in {kind} has no content."));
                continue;
            };
            let (mut item, names): (Item, Names) = match kind.as_str() {
                "AUTHENTIFIANT" => (
                    Item::login(&entry.text("title")),
                    &[
                        ("title", ""),
                        ("login", "username"),
                        ("secondaryLogin", "username"),
                        ("email", "username"),
                        ("password", "password"),
                        ("domain", "uri"),
                        ("otpSecret", "totp"),
                        ("note", "notes"),
                    ],
                ),
                "ADDRESS" => (
                    Item::identity(&entry.text("addressName")),
                    &[
                        ("addressName", ""),
                        ("addressFull", "address1"),
                        ("city", "city"),
                        ("state", "state"),
                        ("zipcode", "zip"),
                        ("country", "country"),
                    ],
                ),
                "IDENTITY" => (
                    Item::identity(&entry.text("fullName")),
                    &[("fullName", "name"), ("pseudo", "username")],
                ),
                "PAYMENTMEANS_CREDITCARD" => (
                    Item::card(&entry.text("bank")),
                    &[
                        ("bank", ""),
                        ("cardNumber", "number"),
                        ("owner", "name"),
                        ("securityCode", "code"),
                        ("expireMonth", "exp month"),
                        ("expireYear", "exp year"),
                    ],
                ),
                "BANKSTATEMENT" => (
                    Item::note(&entry.text("BankAccountName")),
                    &[("BankAccountName", "")],
                ),
                "IDCARD" => (Item::note(&entry.text("Fullname")), &[("Fullname", "")]),
                _ => (Item::note(&entry.text("title")), &[("title", "")]),
            };
            for (key, slot) in names {
                let value = entry.text(key);
                if !slot.is_empty() {
                    item.put(slot, if *key == "email" { "Email" } else { key }, &value);
                }
            }
            for (key, value) in values {
                if !names.iter().any(|(known, _)| known == key) {
                    keep(&mut item, key, &value.as_text());
                }
            }
            if item.cipher.name.is_empty() && item.cipher.login().is_none() {
                item.cipher.name = match kind.as_str() {
                    "PAYMENTMEANS_CREDITCARD" => "Card".into(),
                    _ => format!("Dashlane {}", kind.to_lowercase()),
                };
            }
            sink.add(item, "")?;
        }
    }
    Ok(())
}

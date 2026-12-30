//! NordPass: every kind of item in one table.

use super::{
    ImportError, Options,
    item::{Item, Sink},
    simple::keep_rest,
    slots::Names,
    text::{Json, Lenient, Table},
};

const CARD: Names = &[
    ("cardholdername", "name"),
    ("cardnumber", "number"),
    ("cvc", "code"),
    ("expirydate", "expiry"),
];

const PERSON: Names = &[
    ("full_name", "name"),
    ("phone_number", "phone"),
    ("email", "email"),
    ("address1", "address1"),
    ("address2", "address2"),
    ("city", "city"),
    ("state", "state"),
    ("zipcode", "zip"),
    ("country", "country"),
];

pub(super) fn csv(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Result<(), ImportError> {
    let table = Table::parse(bytes)?;
    if !table.has("name") || !table.has("cardnumber") {
        return Err(ImportError::WrongFormat);
    }
    for row in &table.rows {
        let name = table.get(row, "name");
        let filled = |column: &str| !table.get(row, column).is_empty();
        let kind = match table.get(row, "type") {
            // Folders have rows of their own.
            "folder" => {
                sink.group(name);
                continue;
            }
            // Older files do not say what a row is.
            "" if filled("cardnumber") => "credit_card",
            "" if filled("full_name") => "identity",
            "" if filled("url") || filled("username") || filled("password") => "password",
            "" if filled("note") => "note",
            "" => {
                sink.group(name);
                continue;
            }
            kind => kind,
        };
        let (mut item, names): (Item, Names) = match kind {
            "credit_card" => (Item::card(name), CARD),
            "identity" => (Item::identity(name), PERSON),
            "note" => (Item::note(name), &[]),
            "password" => (Item::login(name), &[]),
            // Documents and what else may come. Every column is kept.
            _ => (Item::note(name), &[]),
        };
        item.uri(table.get(row, "url"))
            .username(table.get(row, "username"))
            .password(table.get(row, "password"))
            .notes(table.get(row, "note"));
        for (column, slot) in names {
            item.put(slot, column, table.get(row, column));
        }
        if let Ok(urls) = list(table.get(row, "additional_urls")) {
            for url in urls.items() {
                item.uri(&url.as_text());
            }
        }
        match list(table.get(row, "custom_fields")) {
            Ok(fields) => {
                for field in fields.items() {
                    let (label, value) = (field.text("label"), field.text("value"));
                    if field.text("type") == "hidden" {
                        item.hidden(&label, &value);
                    } else {
                        item.field(&label, &value);
                    }
                }
            }
            Err(_) => sink.warn(format!(
                "The custom fields in row {} are damaged and were left out.",
                row.number
            )),
        }
        let folder = table.get(row, "folder");
        keep_rest(&mut item, &table, row, "");
        sink.add(item, folder)?;
    }
    Ok(())
}

fn list(text: &str) -> Result<Json, ImportError> {
    Json::parse(if text.trim().is_empty() { "[]" } else { text })
}

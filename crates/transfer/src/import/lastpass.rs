//! LastPass, and Passbolt, which writes the same table.
//!
//! LastPass keeps cards, addresses and documents as notes whose lines are
//! `Name:Value`. The first line says what it is.

use super::{
    ImportError, Options,
    item::{Item, Sink},
    simple::{is_yes, keep_rest},
    slots::{Names, slot_of},
    text::{Row, Table, decode},
};
use crate::dates;

const CARD: Names = &[
    ("number", "number"),
    ("name on card", "name"),
    ("security code", "code"),
    ("expiration date", "expiry"),
    ("type", "brand"),
];

const ADDRESS: Names = &[
    ("title", "title"),
    ("first name", "first"),
    ("last name", "last"),
    ("middle name", "middle"),
    ("company", "company"),
    ("address 1", "address1"),
    ("address 2", "address2"),
    ("address 3", "address3"),
    ("city / town", "city"),
    ("state", "state"),
    ("zip / postal code", "zip"),
    ("country", "country"),
    ("email address", "email"),
    ("username", "username"),
];

const BANK: Names = &[
    ("bank name", "bank"),
    ("account type", "account type"),
    ("routing number", "routing"),
    ("account number", "number"),
    ("swift code", "swift"),
    ("iban number", "iban"),
    ("pin", "pin"),
    ("branch phone", "phone"),
];

const PASSPORT: Names = &[
    ("type", "type"),
    ("name", "name"),
    ("country", "country"),
    ("number", "number"),
    ("sex", "sex"),
    ("nationality", "nationality"),
    ("issuing authority", "authority"),
    ("date of birth", "born"),
    ("issued date", "issued"),
    ("expiration date", "expires"),
];

const LICENSE: Names = &[
    ("number", "number"),
    ("expiration date", "expires"),
    ("license class", "class"),
    ("name", "name"),
    ("state", "state"),
    ("country", "country"),
    ("date of birth", "born"),
];

const FORM: Names = &[
    ("title", "title"),
    ("firstname", "first"),
    ("middlename", "middle"),
    ("lastname", "last"),
    ("username", "username"),
    ("company", "company"),
    ("ssn", "ssn"),
    ("address1", "address1"),
    ("address2", "address2"),
    ("address3", "address3"),
    ("city", "city"),
    ("state", "state"),
    ("zip", "zip"),
    ("country", "country"),
    ("email", "email"),
    ("phone", "phone"),
];

pub(super) fn read(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Result<(), ImportError> {
    let text = decode(bytes)?;
    // Some browsers show the table as a page, which people then save.
    let page = text
        .split_once("<pre>")
        .and_then(|(_, rest)| rest.split_once("</pre>"));
    let table = match page {
        Some((table, _)) => Table::parse_text(&unescape(table))?,
        None => Table::parse_text(&text)?,
    };
    let forms = table.has("profilename") && table.has("profilelanguage");
    if !forms && !(table.has("url") && table.has("extra|name")) {
        return Err(ImportError::WrongFormat);
    }
    for row in &table.rows {
        if forms {
            form(&table, row, sink)?;
            continue;
        }
        let name = table.get(row, "name");
        let extra = table.get(row, "extra");
        let uri = table.get(row, "url");
        let mut item = if uri == "http://sn" {
            note(name, extra)
        } else {
            let mut item = Item::login(name);
            item.uri(uri)
                .username(table.get(row, "username"))
                .password(table.get(row, "password"))
                .totp(table.get(row, "totp"))
                .notes(extra);
            item
        };
        item.cipher.favorite = is_yes(table.get(row, "fav"));
        let group = table.get(row, "grouping");
        let group: String = group.chars().filter(|c| !c.is_control()).collect();
        keep_rest(&mut item, &table, row, "");
        sink.add(item, if group == "(none)" { "" } else { &group })?;
    }
    Ok(())
}

fn unescape(text: &str) -> zeroize::Zeroizing<String> {
    let text = text
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"");
    zeroize::Zeroizing::new(text.replace("&#39;", "'").replace("&amp;", "&"))
}

fn note(name: &str, text: &str) -> Item {
    let mut lines = text.lines();
    let kind = lines
        .next()
        .and_then(|line| line.strip_prefix("NoteType:"))
        .map(str::trim);
    let (mut item, names) = match kind {
        Some("Credit Card") => (Item::card(name), CARD),
        Some("Address") => (Item::identity(name), ADDRESS),
        Some("Bank Account") => (Item::bank(name), BANK),
        Some("Passport") => (Item::passport(name), PASSPORT),
        Some("Driver's License") => (Item::license(name), LICENSE),
        Some("SSH Key") => return ssh_key(name, text),
        _ => {
            let mut item = Item::note(name);
            item.notes(text);
            return item;
        }
    };
    while let Some(line) = lines.next() {
        let (label, value) = line.split_once(':').unwrap_or(("", line));
        if label == "Notes" {
            // Everything after it is the note, whatever it looks like.
            let rest: Vec<&str> = std::iter::once(value).chain(lines.by_ref()).collect();
            item.notes(&rest.join("\n"));
        } else if label == "Language" {
        } else {
            item.put(slot_of(names, label), label, &date(value));
        }
    }
    item
}

/// `June,20,2020` as `2020-06-20` and `June,2025` as `6/2025`. Fields without
/// a date contain only the commas.
fn date(value: &str) -> String {
    let parts: Vec<&str> = value.split(',').map(str::trim).collect();
    let converted = match parts.as_slice() {
        [""] | ["", ""] | ["", "", ""] => Some(String::new()),
        [month, year] => dates::month_from_name(month)
            .filter(|_| year.len() == 4 && year.parse::<u16>().is_ok())
            .map(|month| format!("{month}/{year}")),
        [month, day, year] => dates::month_from_name(month)
            .and_then(|month| dates::day(year, &month.to_string(), day))
            .map(dates::iso_day),
        _ => None,
    };
    converted.unwrap_or_else(|| value.to_owned())
}

/// The keys in this kind of note span lines.
fn ssh_key(name: &str, text: &str) -> Item {
    let start = text
        .find("Private Key:")
        .map(|at| at + "Private Key:".len());
    let end = text
        .rfind("PRIVATE KEY-----")
        .map(|at| at + "PRIVATE KEY-----".len());
    let key = match (start, end) {
        (Some(start), Some(end)) if start < end => &text[start..end],
        _ => "",
    };
    let value = |label: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(label))
            .unwrap_or_default()
            .trim()
    };
    let Ok(parsed) = crate::ssh_keys::import(key, Some(value("Passphrase:"))) else {
        let mut item = Item::note(name);
        item.notes(text);
        return item;
    };
    let mut item = Item::new(name, fastwarden_model::CipherData::SshKey(parsed));
    item.hidden("Passphrase", value("Passphrase:"));
    item.field("Hostname", value("Hostname:"));
    item.field("Date", &date(value("Date:")));
    if let Some((_, notes)) = text.split_once("\nNotes:") {
        item.notes(notes);
    }
    item
}

/// A profile for filling forms: an identity, a card, or both.
fn form(table: &Table, row: &Row, sink: &mut Sink) -> Result<(), ImportError> {
    let name = table.get(row, "profilename");
    table.get(row, "profilelanguage");
    let mut card = Item::card(name);
    card.set("number", table.get(row, "ccnum"));
    card.set("name", table.get(row, "ccname"));
    card.set("code", table.get(row, "cccsc"));
    card.set("expiry", table.get(row, "ccexp"));
    let is_card = card.card_mut().is_some_and(|card| !card.number.is_empty());

    let mut person = Item::identity(name);
    for (column, slot) in FORM {
        person.set(slot, table.get(row, column));
    }
    let is_person = person
        .identity_mut()
        .is_some_and(|identity| *identity != Default::default());
    let notes = table.get(row, "notes");
    if is_person || !is_card {
        person.notes(notes);
        keep_rest(&mut person, table, row, "");
        sink.add(person, "")?;
    } else {
        card.notes(notes);
        keep_rest(&mut card, table, row, "");
    }
    if is_card { sink.add(card, "") } else { Ok(()) }
}

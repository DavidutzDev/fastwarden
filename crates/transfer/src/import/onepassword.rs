//! 1Password: the 1PUX archive of version 8, the 1PIF file and the tables of
//! versions 6 and 7.

use fastwarden_model::{CipherData, OffsetDateTime};
use serde_json::Value;

use super::{
    ImportError, Options,
    item::{Item, Sink, expiry},
    slots::{Names, slot_of},
    text::{Archive, Json, Lenient, Row, Table, decode, is_zip, rows_with},
};
use crate::dates;

// The ids of fields are the same in both formats.

const LOGIN: Names = &[
    ("username", "username"),
    ("password", "password"),
    ("credential", "password"),
    ("hostname", "uri"),
    ("url", "uri"),
    ("website", "uri"),
];

const CARD: Names = &[
    ("ccnum", "number"),
    ("cvv", "code"),
    ("cardholder", "name"),
    ("expiry", "expiry"),
];

const BANK: Names = &[
    ("bankname", "bank"),
    ("owner", "name"),
    ("accounttype", "account type"),
    ("routingno", "routing"),
    ("accountno", "number"),
    ("swift", "swift"),
    ("iban", "iban"),
    ("telephonepin", "pin"),
    ("branchphone", "phone"),
];

const PERSON: Names = &[
    ("firstname", "first"),
    ("initial", "middle"),
    ("lastname", "last"),
    ("defphone", "phone"),
    ("company", "company"),
    ("email", "email"),
    ("username", "username"),
    // Memberships, rewards and outdoor licenses.
    ("name", "name"),
    ("member_name", "name"),
    ("org_name", "company"),
    ("company_name", "company"),
    ("phone", "phone"),
    ("country", "country"),
    ("state", "state"),
];

const SOCIAL_SECURITY: Names = &[("name", "name"), ("number", "ssn")];

const LICENSE: Names = &[
    ("fullname", "name"),
    ("country", "country"),
    ("state", "state"),
    ("number", "number"),
    ("birthdate", "born"),
    ("class", "class"),
    ("expiry_date", "expires"),
];

const PASSPORT: Names = &[
    ("fullname", "name"),
    ("issuing_country", "country"),
    ("number", "number"),
    ("sex", "sex"),
    ("nationality", "nationality"),
    ("issuing_authority", "authority"),
    ("birthdate", "born"),
    ("birthplace", "birth place"),
    ("issue_date", "issued"),
    ("expiry_date", "expires"),
    ("type", "type"),
];

pub(super) fn pux(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Result<(), ImportError> {
    let json = if is_zip(bytes) {
        let mut archive = Archive::open(bytes)?;
        let files = archive
            .names()
            .filter(|name| name.starts_with("files/") && !name.ends_with('/'))
            .count();
        if files > 0 {
            sink.warn(format!(
                "The archive has {files} files and documents. They are not imported, add them by \
                 hand."
            ));
        }
        let data = archive
            .read(|name| name == "export.data")?
            .ok_or(ImportError::WrongFormat)?;
        Json::decode(&data)?
    } else {
        Json::decode(bytes)?
    };
    if !json.at("accounts").is_array() {
        return Err(ImportError::WrongFormat);
    }
    let vaults = json
        .list("accounts")
        .iter()
        .flat_map(|account| account.list("vaults"));
    for item in vaults.flat_map(|vault| vault.list("items")) {
        // Older versions wrap each item once more.
        let item = item.get("item").unwrap_or(item);
        if !item.is_object() {
            sink.warn("An entry without content was left out.");
            continue;
        }
        pux_item(item, sink)?;
    }
    Ok(())
}

fn pux_item(json: &Value, sink: &mut Sink) -> Result<(), ImportError> {
    let (overview, details) = (json.at("overview"), json.at("details"));
    let name = overview.text("title");
    let category = json.text("categoryUuid");
    let (mut item, names): (Item, Names) = match &*category {
        "002" => (Item::card(&name), CARD),
        "003" | "006" | "100" | "111" | "113" => (Item::note(&name), &[]),
        "101" => (Item::bank(&name), BANK),
        "103" => (Item::license(&name), LICENSE),
        "106" => (Item::passport(&name), PASSPORT),
        "108" => (Item::identity(&name), SOCIAL_SECURITY),
        "004" | "104" | "105" | "107" => (Item::identity(&name), PERSON),
        _ => (Item::login(&name), LOGIN),
    };
    let sections = || {
        details.list("sections").iter().flat_map(|section| {
            let title = section.text("title");
            section
                .list("fields")
                .iter()
                .map(move |field| (title.clone(), field))
        })
    };
    if category == "114" {
        let key = sections().find_map(|(_, field)| {
            let key = field.at("value").at("sshKey");
            let metadata = key.at("metadata").text("privateKey");
            Some(if metadata.is_empty() {
                key.text("privateKey")
            } else {
                metadata
            })
            .filter(|key| !key.is_empty())
        });
        item = Item::ssh_key(&name, &key.unwrap_or_default());
        if !matches!(item.cipher.data, CipherData::SshKey(_)) {
            sink.warn(format!(
                "The SSH key {name:?} is of an unsupported type, it is a note now."
            ));
        }
    }

    for url in overview.list("urls") {
        item.uri(&url.text("url"));
    }
    item.uri(&overview.text("url"));
    for field in details.list("loginFields") {
        let value = field.text("value");
        match (&*field.text("designation"), &*field.text("fieldType")) {
            // An item of another kind can have a login too.
            ("username", _) => item.username(&value),
            ("password", _) => item.password(&value),
            (_, "P") => {
                item.hidden(&field.text("name"), &value);
                &mut item
            }
            (_, "C") => {
                item.flag(&field.text("name"), !value.is_empty());
                &mut item
            }
            // The text on buttons.
            (_, "I" | "B" | "S") => &mut item,
            _ => {
                item.field(&field.text("name"), &value);
                &mut item
            }
        };
    }
    item.password(&details.text("password"));
    history(&mut item, details);
    for (title, field) in sections() {
        let label = field.text("title");
        let label = if label.is_empty() { &title } else { &label };
        if field.flag("guarded") && field.at("value").at("concealed").is_string() {
            // Shown only after the password was entered again.
            item.cipher.reprompt = true;
        }
        let Some((kind, value)) = field
            .at("value")
            .as_object()
            .and_then(|value| value.iter().next())
        else {
            continue;
        };
        pux_field(&mut item, names, &field.text("id"), label, kind, value);
    }
    item.notes(&details.text("notesPlain"));
    if &*category == "006" {
        sink.warn(format!(
            "The file of the document {name:?} is not imported."
        ));
    }

    item.cipher.favorite = json.flag("favIndex");
    item.cipher.created_at = json.moment("createdAt");
    item.cipher.revised_at = json.moment("updatedAt");
    if json.text("state") == "archived" {
        // The file does not say when.
        item.cipher.archived_at = item.cipher.revised_at.or(Some(OffsetDateTime::UNIX_EPOCH));
    }
    let tags: Vec<_> = overview.list("tags").iter().map(Lenient::as_text).collect();
    let tags: Vec<&str> = tags.iter().map(|tag| &**tag).collect();
    sink.add_to(item, &tags)
}

fn pux_field(item: &mut Item, names: Names, id: &str, label: &str, kind: &str, value: &Value) {
    let slot = slot_of(names, id);
    // Items made by hand have random ids, but their titles tell.
    let slot = if slot.is_empty() && item.cipher.login().is_some() {
        slot_of(names, label)
    } else {
        slot
    };
    let text = value.as_text();
    match kind {
        "totp" => {
            item.totp(&text);
        }
        "concealed" if id.starts_with("TOTP_") => {
            item.totp(&text);
        }
        "concealed" => {
            // The current password is repeated in the history.
            let old = item
                .cipher
                .password_history
                .iter()
                .any(|old| old.password.expose() == text);
            if !(old && label == "password") {
                item.put_hidden(slot, label, &text);
            }
        }
        "creditCardNumber" => item.put_hidden(slot, label, &text),
        // Known from the number.
        "creditCardType" => {}
        "date" => {
            if let Some(date) = value.as_i64().and_then(dates::from_unix) {
                item.put(slot, label, &dates::iso_day(date.date()));
            }
        }
        "monthYear" => match (slot, expiry(&text)) {
            (_, None) => {}
            ("expires" | "issued" | "born", Some((month, year))) => {
                let date = dates::month_end(&year, &month)
                    .map(dates::iso_day)
                    .unwrap_or_default();
                item.put(slot, label, &date);
            }
            (_, Some((month, year))) => item.put(slot, label, &format!("{month}/{year}")),
        },
        "email" => {
            let address = if value.is_object() {
                value.text("email_address")
            } else {
                text
            };
            item.put(
                if slot.is_empty() { "email" } else { slot },
                label,
                &address,
            );
            item.field("Provider", &value.text("provider"));
        }
        "address" => address(item, label, value),
        "sshKey" | "file" | "reference" => {}
        _ => item.put(slot, label, &text),
    }
}

/// Into the identity's address when that is empty, else as one field.
fn address(item: &mut Item, label: &str, value: &Value) {
    let country = value.text("country").to_uppercase();
    let parts = [
        ("address1", value.text("street")),
        ("city", value.text("city")),
        ("state", value.text("state")),
        ("zip", value.text("zip")),
        ("country", country.into()),
    ];
    let free = item
        .identity_mut()
        .is_some_and(|identity| identity.address1.is_empty());
    if free {
        for (slot, value) in &parts {
            item.put(slot, slot, value);
        }
    } else {
        let parts: Vec<&str> = parts
            .iter()
            .map(|(_, part)| part.trim())
            .filter(|part| !part.is_empty())
            .collect();
        item.field(label, &parts.join(", "));
    }
}

fn history(item: &mut Item, details: &Value) {
    for entry in details.list("passwordHistory") {
        item.history(&entry.text("value"), entry.moment("time"));
    }
}

/// One JSON object per line, with separator lines between.
pub(super) fn pif(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Result<(), ImportError> {
    let text = decode(bytes)?;
    let mut found = false;
    for (index, line) in text.lines().enumerate() {
        if !line.starts_with('{') {
            continue;
        }
        let Ok(json) = Json::parse(line) else {
            sink.warn(format!("Line {} is damaged and was left out.", index + 1));
            continue;
        };
        found = true;
        if !json.flag("trashed") && json.text("typeName") != "system.folder.Regular" {
            pif_item(&json, sink)?;
        }
    }
    if found {
        Ok(())
    } else {
        Err(ImportError::WrongFormat)
    }
}

fn pif_item(json: &Value, sink: &mut Sink) -> Result<(), ImportError> {
    // The Windows version names things differently.
    let windows = !json.text("hmac").is_empty();
    let details = json.at(if windows { "details" } else { "secureContents" });
    let overview = if windows { json.at("overview") } else { json };
    let name = overview.text("title");
    let any = |keys: [&str; 2]| keys.iter().any(|key| !details.text(key).is_empty());
    let (mut item, names): (Item, Names) = match &*json.text("typeName") {
        "securenotes.SecureNote" => (Item::note(&name), &[]),
        "wallet.financial.CreditCard" => (Item::card(&name), CARD),
        "identities.Identity" => (Item::identity(&name), PERSON),
        "wallet.government.Passport" => (Item::passport(&name), PASSPORT),
        "wallet.government.DriversLicense" => (Item::license(&name), LICENSE),
        "wallet.financial.BankAccountUS" => (Item::bank(&name), BANK),
        "wallet.government.SsnUS" => (Item::identity(&name), SOCIAL_SECURITY),
        _ if windows && any(["ccnum", "cvv"]) => (Item::card(&name), CARD),
        _ if windows && any(["firstname", "address1"]) => (Item::identity(&name), PERSON),
        _ => (Item::login(&name), LOGIN),
    };
    item.uri(&json.text("location"));
    for url in overview.list("URLs").iter().chain(details.list("URLs")) {
        item.uri(&url.text("u"));
        item.uri(&url.text("url"));
    }
    history(&mut item, details);
    if item.cipher.login().is_some() {
        item.password(&details.text("password"));
    }
    for field in details.list("fields") {
        let label = field.text("name");
        let (designation, value) = (field.text("designation"), field.text("value"));
        match &*designation {
            "username" => _ = item.username(&value),
            "password" => _ = item.password(&value),
            _ if field.text("type") == "P" => item.hidden(&label, &value),
            _ => item.put("", &label, &value),
        }
    }
    for section in details.list("sections") {
        for field in section.list("fields") {
            let (id, label) = (field.text("n"), field.text("t"));
            let label = if label.is_empty() { &id } else { &label };
            let value = field.at("v");
            let slot = slot_of(names, &id);
            let kind = match &*field.text("k") {
                _ if value.is_object() => "address",
                _ if id.starts_with("TOTP_") => "totp",
                "date" => "date",
                "monthYear" => "monthYear",
                "concealed" => "concealed",
                "cctype" => "creditCardType",
                _ if slot == "expires" && value.as_text().len() == 6 => "monthYear",
                _ => "string",
            };
            pux_field(&mut item, names, &id, label, kind, value);
        }
    }
    item.notes(&details.text("notesPlain"));
    item.cipher.favorite = json.at("openContents").flag("faveIndex");
    item.cipher.created_at = json.moment("createdAt");
    item.cipher.revised_at = json.moment("updatedAt");
    let tags = if windows {
        overview
    } else {
        json.at("openContents")
    }
    .list("tags");
    let tags: Vec<_> = tags.iter().map(Lenient::as_text).collect();
    let tags: Vec<&str> = tags.iter().map(|tag| &**tag).collect();
    sink.add_to(item, &tags)
}

pub(super) fn windows_csv(
    bytes: &[u8],
    _: &mut Options,
    sink: &mut Sink,
) -> Result<(), ImportError> {
    table(bytes, true, sink)
}

pub(super) fn mac_csv(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Result<(), ImportError> {
    table(bytes, false, sink)
}

/// Every kind of item in one wide table. Columns are named after the section
/// and the field: `credit card 1: number`.
fn table(bytes: &[u8], windows: bool, sink: &mut Sink) -> Result<(), ImportError> {
    let text = decode(bytes)?;
    let table = Table::from_rows(rows_with(&text, b',', true)?)?;
    if !table.has("title") {
        return Err(ImportError::WrongFormat);
    }
    let holds = |row: &Row, parts: &[&str]| {
        (0..table.width()).any(|index| {
            let header = table.header(index).to_lowercase();
            !row.peek(index).is_empty() && parts.iter().any(|part| header.contains(part))
        })
    };
    for row in &table.rows {
        let name = table.get(row, "title");
        let kind = if windows {
            String::new()
        } else {
            table.get(row, "type").to_lowercase()
        };
        let (mut item, names): (Item, Names) = match kind.as_str() {
            "credit card" => (Item::card(name), TABLE_CARD),
            "identity" => (Item::identity(name), TABLE_PERSON),
            "secure note" => (Item::note(name), &[]),
            "login" => (Item::login(name), &[]),
            _ if holds(
                row,
                &[": first name", ": last name", ": initial", ": email"],
            ) && windows =>
            {
                (Item::identity(name), TABLE_PERSON)
            }
            _ if holds(row, &[": number"]) && holds(row, &[": expiry date"]) => {
                (Item::card(name), TABLE_CARD)
            }
            _ => (Item::login(name), &[]),
        };
        item.username(table.get(row, "username"));
        item.password(table.get(row, "password"));
        for url in table.get(row, "urls|url").split(['\n', ',']) {
            item.uri(url);
        }
        for (header, value) in table.rest(row) {
            let lower = header.to_lowercase();
            let ignored = [
                "ainfo",
                "autosubmit",
                "notesplain",
                "notes",
                "ps",
                "scope",
                "tags",
            ];
            if ignored.contains(&lower.as_str())
                || matches!(
                    lower.as_str(),
                    "uuid" | "created date" | "modified date" | "type"
                )
                || lower.starts_with("section ")
                || lower.starts_with("section:")
            {
                continue;
            }
            if lower == "email"
                && item
                    .cipher
                    .login()
                    .is_some_and(|login| login.username.is_empty())
            {
                item.username(value);
                continue;
            }
            let label = lower.rsplit(": ").next().unwrap_or(&lower);
            let label = label.split(" (").next().unwrap_or(label);
            let slot = slot_of(names, label);
            // `5/1/2027` or `05/2027`, both of which have the month first.
            item.put(slot, header.rsplit(": ").next().unwrap_or(header), value);
        }
        item.notes(table.get(row, "notes|notesPlain"));
        let tags = table.get(row, "tags");
        let tags: Vec<&str> = tags.split(',').collect();
        sink.add_to(item, &tags)?;
    }
    Ok(())
}

const TABLE_CARD: Names = &[
    ("number", "number"),
    ("verification number", "code"),
    ("cardholder name", "name"),
    ("expiry date", "expiry"),
];

const TABLE_PERSON: Names = &[
    ("first name", "first"),
    ("initial", "middle"),
    ("last name", "last"),
    ("username", "username"),
    ("company", "company"),
    ("default phone", "phone"),
    ("email", "email"),
];

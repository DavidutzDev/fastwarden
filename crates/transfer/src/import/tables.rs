//! Tables of smaller programs that need more than a list of columns.

use fastwarden_model::CipherData;

use super::{
    ImportError, Options,
    item::{Item, Sink},
    simple::{is_yes, keep, keep_rest},
    slots::{Names, slot_of},
    text::{Json, Lenient, Table, decode, rows, rows_with},
};

type Outcome = Result<(), ImportError>;

/// What programs without fixed names call the parts of a login.
const LOGIN: Names = &[
    ("username", "username"),
    ("user name", "username"),
    ("user", "username"),
    ("user id", "username"),
    ("userid", "username"),
    ("login", "username"),
    ("login name", "username"),
    ("login id", "username"),
    ("email", "username"),
    ("e-mail", "username"),
    ("email address", "username"),
    ("mail", "username"),
    ("benutzername", "username"),
    ("benutzer name", "username"),
    ("benutzer id", "username"),
    ("password", "password"),
    ("pass", "password"),
    ("pass word", "password"),
    ("passwd", "password"),
    ("passphrase", "password"),
    ("passwort", "password"),
    ("kennwort", "password"),
    ("url", "uri"),
    ("uri", "uri"),
    ("website", "uri"),
    ("web site", "uri"),
    ("site", "uri"),
    ("web", "uri"),
    ("webpage", "uri"),
    ("web address", "uri"),
    ("address", "uri"),
    ("hyper link", "uri"),
    ("hyperlink", "uri"),
    ("link", "uri"),
    ("server", "uri"),
    ("host", "uri"),
    ("hostname", "uri"),
    ("ip", "uri"),
    ("ip address", "uri"),
    ("webseite", "uri"),
    ("adresse", "uri"),
    ("totp", "totp"),
];

/// Puts a named value into a login. A second user name or password stays a
/// field under its own name.
fn put_named(item: &mut Item, label: &str, value: &str) {
    let slot = slot_of(LOGIN, label);
    let taken = item.cipher.login().is_none_or(|login| match slot {
        "username" => !login.username.is_empty(),
        "password" => !login.password.is_empty(),
        "totp" => !login.totp.is_empty(),
        _ => false,
    });
    item.put(if taken { "" } else { slot }, label, value);
}

/// Name, then labels and values in turn, then a note.
pub(super) fn ascendo(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    for row in rows(&decode(bytes)?)? {
        if row.len() < 2 {
            sink.warn(format!(
                "Row {} is incomplete and was left out.",
                row.number
            ));
            continue;
        }
        let last = row.len() - 1;
        let mut item = Item::login(row.at(0));
        for at in (1..last).step_by(2) {
            put_named(
                &mut item,
                row.at(at),
                if at + 1 < last { row.at(at + 1) } else { "" },
            );
        }
        item.notes(row.at(last));
        sink.add(item, "")?;
    }
    Ok(())
}

pub(super) fn encryptr(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let table = Table::parse(bytes)?;
    if !table.has("entry type") {
        return Err(ImportError::WrongFormat);
    }
    for row in &table.rows {
        let name = table.get(row, "label");
        let item = if table.get(row, "entry type") == "Credit Card" {
            let mut item = Item::card(name);
            item.set("name", table.get(row, "name on card"));
            item.set("number", table.get(row, "card number"));
            item.set("code", table.get(row, "cvv"));
            item.set("expiry", table.get(row, "expiry"));
            item
        } else {
            let mut item = Item::login(name);
            item.username(table.get(row, "username"))
                .password(table.get(row, "password"))
                .uri(table.get(row, "site url"));
            item
        };
        let mut item = item;
        item.notes(table.get(row, "notes"))
            .notes(table.get(row, "text"));
        keep_rest(&mut item, &table, row, "");
        sink.add(item, "")?;
    }
    Ok(())
}

/// Name, kind, tag, note, then cells like `Label|number|value`. The number
/// tells how to show the value.
pub(super) fn msecure(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    for row in rows_with(&decode(bytes)?, b',', false)? {
        if row.len() < 3 {
            sink.warn(format!(
                "Row {} is incomplete and was left out.",
                row.number
            ));
            continue;
        }
        let name = row.at(0).split('|').next().unwrap_or("");
        let kind = row.at(1);
        let mut item = match kind {
            "Web Logins" | "Login" => Item::login(name),
            "Credit Card" => Item::card(name),
            _ => {
                let mut item = Item::note(name);
                item.field("Type", kind);
                item
            }
        };
        for at in 3..row.len() {
            let cell = row.at(at);
            let mut parts = cell.splitn(3, '|');
            let parts = (parts.next(), parts.next(), parts.next());
            let (Some(label), Some(_), Some(value)) = parts else {
                // Line breaks are written out.
                item.notes(&cell.replace("\\n", "\n"));
                continue;
            };
            match item.cipher.data {
                CipherData::Login(_) => put_named(&mut item, label, value),
                CipherData::Card(_) => {
                    let slot = match label {
                        "Card Number" => "number",
                        "Expiration Date" => "expiry",
                        "Security Code" => "code",
                        "Name on Card" => "name",
                        _ => "",
                    };
                    item.put(slot, label, value);
                }
                _ => keep(&mut item, label, value),
            }
        }
        let group = row.at(2);
        sink.add(item, if group == "Unassigned" { "" } else { group })?;
    }
    Ok(())
}

/// One file per kind of item, told apart by their columns.
pub(super) fn myki(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let table = Table::parse(bytes)?;
    if !table.has("nickname") {
        return Err(ImportError::WrongFormat);
    }
    const CARD: Names = &[
        ("cardName", "name"),
        ("cardNumber", "number"),
        ("exp_month", "exp month"),
        ("exp_year", "exp year"),
        ("cvv", "code"),
    ];
    const PERSON: Names = &[
        ("title", "title"),
        ("firstName", "first"),
        ("middleName", "middle"),
        ("lastName", "last"),
        ("number", "phone"),
        ("email", "email"),
        ("firstAddressLine", "address1"),
        ("secondAddressLine", "address2"),
        ("city", "city"),
        ("country", "country"),
        ("zipCode", "zip"),
    ];
    for row in &table.rows {
        let name = table.get(row, "nickname");
        let (mut item, names): (Item, Names) = if table.has("url") {
            let names = &[
                ("url", "uri"),
                ("username", "username"),
                ("password", "password"),
                ("twofaSecret", "totp"),
            ];
            (Item::login(name), names)
        } else if table.has("authToken") {
            (Item::login(name), &[("authToken", "totp")])
        } else if table.has("cardNumber") {
            (Item::card(name), CARD)
        } else if table.has("firstName") {
            (Item::identity(name), PERSON)
        } else if table.has("idType") {
            match table.get(row, "idType") {
                "Passport" => (
                    Item::passport(name),
                    &[
                        ("idName", "name"),
                        ("idNumber", "number"),
                        ("idCountry", "country"),
                        ("idIssuanceDate", "issued"),
                        ("idExpirationDate", "expires"),
                    ],
                ),
                "Driver's License" => (
                    Item::license(name),
                    &[
                        ("idName", "name"),
                        ("idNumber", "number"),
                        ("idCountry", "country"),
                        ("idIssuanceDate", "issued"),
                        ("idExpirationDate", "expires"),
                    ],
                ),
                kind => {
                    let slot = if kind == "Social Security" {
                        "ssn"
                    } else {
                        "license"
                    };
                    let mut item = Item::identity(name);
                    item.set(slot, table.get(row, "idNumber"));
                    item.field("Type", kind);
                    (item, &[("idName", "name"), ("idCountry", "country")])
                }
            }
        } else if table.has("content") {
            (Item::note(name), &[("content", "notes")])
        } else {
            return Err(ImportError::WrongFormat);
        };
        for (column, slot) in names {
            item.put(slot, column, table.get(row, column));
        }
        item.notes(table.get(row, "additionalInfo"));
        keep_rest(&mut item, &table, row, "status|tags");
        sink.add(item, table.get(row, "tags"))?;
    }
    Ok(())
}

/// The names of the columns are German or English.
pub(super) fn netwrix(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let mut text = decode(bytes)?;
    // Scripts wrap every row in another pair of quotes.
    if rows_with(&text, b';', false)?
        .first()
        .is_some_and(|row| row.len() == 1)
    {
        let inner = rows_with(&text, b';', false)?;
        let lines: Vec<&str> = inner.iter().map(|row| row.at(0)).collect();
        text = zeroize::Zeroizing::new(lines.join("\n"));
    }
    let table = Table::from_rows(rows_with(&text, b';', false)?)?;
    if !table.has("passwort|password") {
        return Err(ImportError::WrongFormat);
    }
    for row in &table.rows {
        let mut item = Item::login(table.get(row, "beschreibung|description|name|bezeichnung"));
        item.username(table.get(row, "benutzername|username|user name"))
            .password(table.get(row, "passwort|password"))
            .totp(table.get(row, "one-time passwort|one-time password|totp"))
            .notes(table.get(row, "informationen|information|notizen|notes"));
        for index in 0..table.width() {
            let header = table.header(index).to_lowercase();
            let is_address = [
                "internetseite",
                "website",
                "url",
                "webseite",
                "ip",
                "server",
            ];
            if is_address
                .iter()
                .any(|name| header.split(' ').next() == Some(name))
            {
                item.uri(row.at(index));
            }
        }
        let folder = table.get(
            row,
            "organisationseinheit|organisational unit|organizational unit",
        );
        keep_rest(&mut item, &table, row, "datatags");
        sink.add(item, folder)?;
    }
    Ok(())
}

/// Name, tags, and columns the user named.
pub(super) fn padlock(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let table = Table::parse(bytes)?;
    if table.width() < 2 {
        return Err(ImportError::WrongFormat);
    }
    for row in &table.rows {
        let mut item = Item::login(row.at(0));
        let tags = row.at(1);
        for (label, value) in table.rest(row) {
            put_named(&mut item, label, value);
        }
        sink.add_to(item, &tags.split(',').collect::<Vec<_>>())?;
    }
    Ok(())
}

/// Tags and fields are lists of JSON texts inside JSON.
pub(super) fn passpack(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let table = Table::parse(bytes)?;
    if !table.has("entry name") {
        return Err(ImportError::WrongFormat);
    }
    let nested = |text: &str, key: &str| -> Vec<Json> {
        let outer = Json::parse(text).ok();
        let inner = outer.iter().flat_map(|outer| outer.list(key));
        inner
            .filter_map(|inner| Json::parse(&inner.as_text()).ok())
            .collect()
    };
    for row in &table.rows {
        let mut item = Item::login(table.get(row, "entry name"));
        item.username(table.get(row, "user id"))
            .password(table.get(row, "password"))
            .uri(table.get(row, "url"))
            .notes(table.get(row, "notes"))
            .notes(table.get(row, "shared notes"));
        for field in nested(table.get(row, "extra fields"), "extraFields") {
            keep(&mut item, &field.text("name"), &field.text("data"));
        }
        let tags = nested(table.get(row, "tags"), "tags");
        let tags: Vec<_> = tags.iter().map(|tag| tag.text("tag")).collect();
        let tags: Vec<&str> = tags.iter().map(|tag| &**tag).collect();
        keep_rest(&mut item, &table, row, "");
        sink.add_to(item, &tags)?;
    }
    Ok(())
}

/// Positions only: 5 columns from old versions, 9 or more from new ones.
pub(super) fn password_agent(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    for row in rows(&decode(bytes)?)? {
        // name, user name, password, address, notes, group
        let [name, user, password, uri, notes, group] = match row.len() {
            5 => [0, 1, 2, 3, 4, usize::MAX],
            10 if row.at(0) == "0" => [1, 2, 3, 4, 5, 9],
            9.. => [0, 1, 2, 4, 3, 8],
            _ => {
                sink.warn(format!(
                    "Row {} is incomplete and was left out.",
                    row.number
                ));
                continue;
            }
        };
        let mut item = Item::login(row.at(name));
        item.username(row.at(user))
            .password(row.at(password))
            .uri(row.at(uri))
            .notes(row.at(notes));
        let group = if group == usize::MAX {
            ""
        } else {
            row.at(group)
        };
        sink.add(
            item,
            &if group == "(None)" {
                String::new()
            } else {
                group.replace('>', "/")
            },
        )?;
    }
    Ok(())
}

/// Folders are rows like `[Name]`, for the rows that follow.
pub(super) fn password_xp(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let table = Table::parse(bytes)?;
    if !table.has("title|titel") {
        return Err(ImportError::WrongFormat);
    }
    let mut folder = String::new();
    for row in &table.rows {
        let title = table.get(row, "title|titel");
        if title == ">>>" {
            continue;
        }
        if let Some(name) = title
            .strip_prefix('[')
            .and_then(|title| title.strip_suffix(']'))
        {
            folder = name.to_owned();
            continue;
        }
        let mut item = Item::login(title);
        item.username(table.get(row, "user name|username|benutzername|gebruikersnaam"))
            .password(table.get(row, "password|passwort|wachtwoord"))
            .uri(table.get(row, "url"))
            .notes(table.get(row, "description|beschreibung|beschrijving"));
        keep_rest(&mut item, &table, row, "");
        sink.add(item, &folder)?;
    }
    Ok(())
}

pub(super) fn remembear(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let table = Table::parse(bytes)?;
    if !table.has("type") || !table.has("name") {
        return Err(ImportError::WrongFormat);
    }
    for row in &table.rows {
        if is_yes(table.get(row, "trash")) {
            continue;
        }
        let name = table.get(row, "name");
        let mut item = match table.get(row, "type") {
            "LoginItem" => {
                let mut item = Item::login(name);
                item.uri(table.get(row, "website"))
                    .username(table.get(row, "username"))
                    .password(table.get(row, "password"));
                item
            }
            "CreditCardItem" => {
                let mut item = Item::card(name);
                item.set("name", table.get(row, "cardholder"));
                item.set("number", table.get(row, "number"));
                item.set("code", table.get(row, "verification"));
                item.set("exp month", table.get(row, "expiryMonth"));
                item.set("exp year", table.get(row, "expiryYear"));
                item.hidden("PIN", table.get(row, "pin"));
                item.field("Zip code", table.get(row, "zipCode"));
                item
            }
            _ => Item::note(name),
        };
        item.notes(table.get(row, "notes"));
        keep_rest(
            &mut item,
            &table,
            row,
            "id|trash|pinned|createdat|updatedat",
        );
        sink.add(item, "")?;
    }
    Ok(())
}

pub(super) fn roboform(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let table = Table::parse(bytes)?;
    if !table.has("name") || !table.has("pwd|password") {
        return Err(ImportError::WrongFormat);
    }
    let first = (0..table.width()).find(|at| {
        ["rf_fields", "rffieldsv2"].contains(&table.header(*at).to_lowercase().as_str())
    });
    for row in &table.rows {
        let mut item = Item::login(table.get(row, "name"));
        item.uri(table.get(row, "url"))
            .username(table.get(row, "login"))
            .password(table.get(row, "pwd|password"))
            .notes(table.get(row, "note"));
        table.get(row, "matchurl");
        let version2 = table.has("rffieldsv2");
        // The first field has a column, the others follow without a header.
        for at in first.map_or(0..0, |first| first..row.len()) {
            roboform_field(&mut item, row.at(at), version2);
        }
        let folder = table.get(row, "folder");
        keep_rest(&mut item, &table, row, "");
        sink.add(item, folder)?;
    }
    Ok(())
}

fn roboform_field(item: &mut Item, cell: &str, version2: bool) {
    let parts: Vec<&str> = cell.split(if version2 { ',' } else { ':' }).collect();
    let (label, value, hidden) = if version2 {
        // The value is last and may contain the delimiter.
        let Some(value) = cell.splitn(5, ',').nth(4) else {
            return;
        };
        (parts[0], value, parts[3] == "pwd")
    } else {
        match parts.as_slice() {
            // A check box has its state in the second part.
            [label, state, "rck", _] => (*label, *state, false),
            [label, _, value, ..] => (*label, *value, false),
            _ => return,
        }
    };
    let label = if label == "-no-name-" {
        ""
    } else {
        label.trim_end_matches('$')
    };
    if label == "TOTP KEY" {
        item.totp(value);
        return;
    }
    // The user name and the password come again as fields.
    let known = item
        .cipher
        .login()
        .is_some_and(|login| login.username == value || login.password.expose() == value);
    if known {
    } else if hidden {
        item.hidden(label, value);
    } else {
        keep(item, label, value);
    }
}

/// Kind, title, fields without names, note, folder.
pub(super) fn splashid(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    for row in rows(&decode(bytes)?)? {
        if row.len() < 4 {
            sink.warn(format!(
                "Row {} is incomplete and was left out.",
                row.number
            ));
            continue;
        }
        let mut item = Item::login(row.at(1));
        let mut first = 2;
        if matches!(row.at(0), "Web Logins" | "Servers" | "Email Accounts") {
            item.username(row.at(2)).password(row.at(3)).uri(row.at(4));
            first = 5;
        } else {
            item.field("Type", row.at(0));
        }
        let note = row.len() - 2;
        for at in first..note {
            item.notes(row.at(at));
        }
        item.notes(row.at(note));
        sink.add(item, row.at(note + 1))?;
    }
    Ok(())
}

pub(super) fn true_key(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let table = Table::parse(bytes)?;
    if !table.has("kind") {
        return Err(ImportError::WrongFormat);
    }
    for row in &table.rows {
        let name = table.get(row, "name|title");
        let mut item = match table.get(row, "kind") {
            "login" => {
                let mut item = Item::login(name);
                item.username(table.get(row, "login"))
                    .password(table.get(row, "password"))
                    .uri(table.get(row, "url"));
                item
            }
            "cc" => {
                let mut item = Item::card(name);
                item.set("name", table.get(row, "cardholder"));
                item.set("number", table.get(row, "number"));
                item.set(
                    "expiry",
                    table.get(row, "expiryDate").split('T').next().unwrap_or(""),
                );
                item
            }
            _ => Item::note(name),
        };
        item.notes(table.get(row, "memo"))
            .notes(table.get(row, "note"))
            .notes(table.get(row, "document_content"));
        item.cipher.favorite = is_yes(table.get(row, "favorite"));
        // How the app shows the item.
        let ignored = "autologin|protectedwithmasterpassword|subdomainonly|type|tk_export_version|\
                       hexcolor|name";
        keep_rest(&mut item, &table, row, ignored);
        sink.add(item, "")?;
    }
    Ok(())
}

pub(super) fn upm(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    for row in rows(&decode(bytes)?)? {
        if row.len() != 5 {
            sink.warn(format!(
                "Row {} does not have 5 values and was left out.",
                row.number
            ));
            continue;
        }
        let mut item = Item::login(row.at(0));
        item.username(row.at(1))
            .password(row.at(2))
            .uri(row.at(3))
            .notes(row.at(4));
        sink.add(item, "")?;
    }
    Ok(())
}

/// The values of an entry stand in one cell, one `name:value` per line.
pub(super) fn zoho(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let table = Table::parse(bytes)?;
    if !table.has("password name|secret name") {
        return Err(ImportError::WrongFormat);
    }
    for row in &table.rows {
        let mut item = Item::login(table.get(row, "password name|secret name"));
        item.uri(table.get(row, "password url|secret url"))
            .totp(table.get(row, "totp|login_totp"))
            .notes(table.get(row, "notes"));
        for column in ["secretdata", "customdata"] {
            for line in table.get(row, column).lines() {
                match line.split_once(':') {
                    Some(("SecretType", _)) => {}
                    Some((label, value)) => put_named(&mut item, label, value),
                    None => _ = item.notes(line),
                }
            }
        }
        item.cipher.favorite = is_yes(table.get(row, "favorite"));
        let folder = table.get(row, "folder name");
        let ignored = "description|tags|classification|secret type|chamber name|passwordtype";
        for (label, value) in table.rest(row) {
            if label.eq_ignore_ascii_case("description") {
                item.notes(value);
            }
        }
        keep_rest(&mut item, &table, row, ignored);
        sink.add(item, folder)?;
    }
    Ok(())
}

//! JSON files of smaller programs.

use serde_json::Value;

use super::{
    ImportError, Options,
    item::{Item, Sink},
    simple::keep,
    slots::Names,
    text::{Json, Lenient},
};

type Outcome = Result<(), ImportError>;

/// Keeps every value that has no place in the item.
fn keep_others(item: &mut Item, entry: &Value, names: Names, ignored: &[&str]) {
    for (key, value) in entry.as_object().into_iter().flatten() {
        let known = names.iter().any(|(name, _)| name == key) || ignored.contains(&key.as_str());
        if !known {
            keep(item, key, &value.as_text());
        }
    }
}

fn fill(item: &mut Item, entry: &Value, names: Names) {
    for (key, slot) in names {
        item.put(slot, key, &entry.text(key));
    }
}

pub(super) fn avast(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let json = Json::decode(bytes)?;
    if !["logins", "notes", "cards"]
        .iter()
        .any(|key| json.at(key).is_array())
    {
        return Err(ImportError::WrongFormat);
    }
    for entry in json.list("logins") {
        let mut item = Item::login(&entry.text("custName"));
        let names = &[
            ("url", "uri"),
            ("loginName", "username"),
            ("pwd", "password"),
            ("note", "notes"),
        ];
        fill(&mut item, entry, names);
        sink.add(item, "")?;
    }
    for entry in json.list("notes") {
        let mut item = Item::note(&entry.text("label"));
        item.notes(&entry.text("text"));
        sink.add(item, "")?;
    }
    for entry in json.list("cards") {
        let mut item = Item::card(&entry.text("custName"));
        let names = &[
            ("holderName", "name"),
            ("cardNumber", "number"),
            ("cvv", "code"),
            ("note", "notes"),
        ];
        fill(&mut item, entry, names);
        let expiry = entry.at("expirationDate");
        item.set("exp month", &expiry.text("month"));
        item.set("exp year", &expiry.text("year"));
        sink.add(item, "")?;
    }
    Ok(())
}

pub(super) fn fsecure(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let json = Json::decode(bytes)?;
    let entries = json
        .at("data")
        .as_object()
        .ok_or(ImportError::WrongFormat)?;
    for entry in entries.values() {
        let name = entry.text("service");
        // 1 is a login, 2 a card.
        let mut item = if entry.at("type").as_i64() == Some(2) {
            let mut item = Item::card(&name);
            item.set("name", &entry.text("username"));
            item.set("number", &entry.text("creditNumber"));
            item.set("code", &entry.text("creditCvv"));
            item.set("expiry", &entry.text("creditExpiry"));
            item.hidden("PIN", &entry.text("password"));
            item
        } else {
            let mut item = Item::login(&name);
            item.username(&entry.text("username"))
                .password(&entry.text("password"))
                .uri(&entry.text("url"));
            item
        };
        item.notes(&entry.text("notes"));
        item.cipher.favorite = entry.flag("favorite");
        sink.add(item, "")?;
    }
    Ok(())
}

pub(super) fn gnome(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let json = Json::decode(bytes)?;
    let mut others = 0;
    for (keyring, entries) in json.as_object().ok_or(ImportError::WrongFormat)? {
        for entry in entries.items() {
            let address = entry.text("display_name");
            // The rest belongs to programs: Wi-Fi, mail, keys.
            if !address.starts_with("http") {
                others += 1;
                continue;
            }
            let mut item = Item::login("");
            let attributes = entry.at("attributes");
            item.uri(&address)
                .username(&attributes.text("username_value"))
                .password(&entry.text("secret"));
            keep_others(
                &mut item,
                attributes,
                &[("username_value", "")],
                &["xdg:schema", "application"],
            );
            sink.add(item, keyring)?;
        }
    }
    if others > 0 {
        sink.warn(format!("{others} secrets of programs were left out."));
    }
    Ok(())
}

pub(super) fn passman(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let json = Json::decode(bytes)?;
    for entry in json.as_array().ok_or(ImportError::WrongFormat)? {
        let mut item = Item::login(&entry.text("label"));
        item.username(&entry.text("username"));
        let email = entry.text("email");
        if item
            .cipher
            .login()
            .is_some_and(|login| login.username.is_empty())
        {
            item.username(&email);
        } else {
            item.field("Email", &email);
        }
        item.password(&entry.text("password"))
            .uri(&entry.text("url"))
            .totp(&entry.at("otp").text("secret"))
            .notes(&entry.text("description"));
        for field in entry.list("custom_fields") {
            let (label, value) = (field.text("label"), field.text("value"));
            if field.text("field_type") == "password" || field.flag("secret") {
                item.hidden(&label, &value);
            } else {
                item.field(&label, &value);
            }
        }
        let tags: Vec<_> = entry
            .list("tags")
            .iter()
            .map(|tag| tag.text("text"))
            .collect();
        let tags: Vec<&str> = tags.iter().map(|tag| &**tag).collect();
        sink.add_to(item, &tags)?;
    }
    Ok(())
}

pub(super) fn passky(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let json = Json::decode(bytes)?;
    if json.flag("encrypted") {
        return Err(ImportError::Encrypted);
    }
    if !json.at("passwords").is_array() {
        return Err(ImportError::WrongFormat);
    }
    for entry in json.list("passwords") {
        let website = entry.text("website");
        let mut item = Item::login(&website);
        item.uri(&website)
            .username(&entry.text("username"))
            .password(&entry.text("password"))
            .notes(&entry.text("message"));
        sink.add(item, "")?;
    }
    Ok(())
}

pub(super) fn password_boss(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let json = Json::decode(bytes)?;
    // New files are a list of items, old ones have folders beside it.
    if let Some(entries) = json.as_array() {
        for entry in entries {
            boss_item(
                entry,
                entry,
                &entry.text("itemTypeName"),
                &entry.text("folder"),
                sink,
            )?;
        }
        return Ok(());
    }
    if !json.at("items").is_array() {
        return Err(ImportError::WrongFormat);
    }
    for entry in json.list("items") {
        let id = entry.text("folder");
        let folder = json
            .list("folders")
            .iter()
            .find(|folder| folder.text("id") == id);
        let folder = folder.map(|folder| folder.text("name")).unwrap_or_default();
        boss_item(
            entry,
            entry.at("identifiers"),
            &entry.text("type"),
            &folder,
            sink,
        )?;
    }
    Ok(())
}

fn boss_item(entry: &Value, values: &Value, kind: &str, folder: &str, sink: &mut Sink) -> Outcome {
    const LOGIN: Names = &[
        ("url", "uri"),
        ("login_url", "uri"),
        ("username", "username"),
        ("password", "password"),
        ("totp", "totp"),
    ];
    const CARD: Names = &[
        ("nameOnCard", "name"),
        ("cardNumber", "number"),
        ("securityCode", "code"),
        ("security_code", "code"),
    ];
    let name = entry.text("name");
    let card = kind == "CreditCard";
    let (mut item, names) = if card {
        (Item::card(&name), CARD)
    } else {
        (Item::login(&name), LOGIN)
    };
    item.uri(&entry.text("login_url"));
    fill(&mut item, values, names);
    let mut ignored = vec![
        "id",
        "itemType",
        "itemTypeName",
        "logoColor",
        "folder",
        "name",
        "notes",
        "customFields",
        "custom_fields",
        "tags",
        "ignoreItemInSecurityScore",
    ];
    if card {
        ignored.extend(["cardType", "expirationDate", "expires"]);
        for key in ["expirationDate", "expires"] {
            // A whole date, of which the time says nothing.
            item.put(
                "expiry",
                "Expires",
                values.text(key).split('T').next().unwrap_or(""),
            );
        }
    } else if item
        .cipher
        .login()
        .is_some_and(|login| login.username.is_empty())
    {
        item.username(&values.text("email"));
        ignored.push("email");
    }
    for field in values
        .list("customFields")
        .iter()
        .chain(values.list("custom_fields"))
    {
        keep(&mut item, &field.text("name"), &field.text("value"));
    }
    let tags: Vec<_> = values.list("tags").iter().map(Lenient::as_text).collect();
    item.field("Tags", &tags.join(", "));
    keep_others(&mut item, values, names, &ignored);
    let notes = values.text("notes");
    item.notes(&notes.replace("\\r\\n", "\n").replace("\\n", "\n"));
    sink.add(item, folder)
}

pub(super) fn psono(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let json = Json::decode(bytes)?;
    if !json.at("folders").is_array() && !json.at("items").is_array() {
        return Err(ImportError::WrongFormat);
    }
    psono_folder(&json, "", sink)
}

/// The parser of the JSON limits how deep this goes.
fn psono_folder(folder: &Value, path: &str, sink: &mut Sink) -> Outcome {
    for entry in folder.list("items") {
        psono_item(entry, path, sink)?;
    }
    for child in folder.list("folders") {
        let name = child.text("name").replace('/', "-");
        let path = if path.is_empty() {
            name
        } else {
            format!("{path}/{name}")
        };
        psono_folder(child, &path, sink)?;
    }
    Ok(())
}

fn psono_item(entry: &Value, folder: &str, sink: &mut Sink) -> Outcome {
    let kind = entry.text("type");
    // Every key repeats the type: `note_title`.
    let key = |name: &str| format!("{kind}_{name}");
    let get = |name: &str| entry.text(&key(name));
    let title = get("title");
    let name = if title.is_empty() {
        entry.text("name")
    } else {
        title
    };
    let mut known: Vec<String> = ["title", "notes", "auto_submit", "url_filter"]
        .map(key)
        .into();
    let mut item = match &*kind {
        "website_password" | "application_password" | "bookmark" | "totp" => {
            let mut item = Item::login(&name);
            known.extend(["username", "password", "url", "totp_code", "code"].map(key));
            item.username(&get("username"))
                .password(&get("password"))
                .uri(&get("url"));
            let code = if &*kind == "totp" {
                get("code")
            } else {
                get("totp_code")
            };
            let number = |name: &str, default: u64| {
                known.push(key(name));
                entry.at(&key(name)).as_u64().unwrap_or(default)
            };
            let mut number = number;
            let (digits, period) = (number("digits", 6), number("period", 30));
            let algorithm = get("algorithm").to_uppercase();
            let usual = digits == 6 && period == 30 && matches!(algorithm.as_str(), "" | "SHA1");
            if usual || code.is_empty() {
                item.totp(&code);
            } else {
                let algorithm = if algorithm.is_empty() {
                    "SHA1"
                } else {
                    &algorithm
                };
                item.totp(&format!(
                    "otpauth://totp/Psono?secret={code}&algorithm={algorithm}&digits={digits}\
                     &period={period}"
                ));
            }
            known.push(key("algorithm"));
            item
        }
        "environment_variables" => {
            let mut item = Item::note(&name);
            for pair in entry.list(&key("variables")) {
                item.hidden(&pair.text("key"), &pair.text("value"));
            }
            item
        }
        "mail_gpg_own_key" => {
            let mut item = Item::note(&name);
            known.extend(["name", "email", "public", "private"].map(key));
            item.field("Name", &get("name"));
            item.field("Email", &get("email"));
            item.hidden("Private key", &get("private"));
            item.notes(&get("public"));
            item
        }
        _ => Item::note(&name),
    };
    item.notes(&get("notes"));
    let others = ["type", "name", "autosubmit", "urlfilter", "description"];
    let known: Vec<&str> = known.iter().map(String::as_str).chain(others).collect();
    keep_others(&mut item, entry, &[], &known);
    sink.add(item, folder)
}

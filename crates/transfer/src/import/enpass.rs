//! Enpass: JSON with typed fields, or rows of alternating names and values.

use std::collections::HashMap;

use fastwarden_model::OffsetDateTime;
use serde_json::Value;

use super::{
    ImportError, Options,
    item::{Item, Sink},
    slots::{Names, slot_of},
    text::{Json, Lenient, decode, rows},
};

pub(super) fn json(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Result<(), ImportError> {
    let json = Json::decode(bytes)?;
    if !json.at("items").is_array() {
        return Err(ImportError::WrongFormat);
    }
    let folders: HashMap<String, &Value> = json
        .list("folders")
        .iter()
        .map(|folder| (folder.text("uuid").into_owned(), folder))
        .collect();
    let mut skipped = 0;
    let mut attachments = 0;
    for entry in json.list("items") {
        if entry.flag("trashed") {
            skipped += 1;
            continue;
        }
        let template = entry.text("template_type");
        let name = entry.text("title");
        let fields = entry.list("fields");
        let has_password = || {
            fields
                .iter()
                .any(|f| f.text("type") == "password" && !f.text("value").is_empty())
        };
        let mut item = if template.starts_with("creditcard.") {
            Item::card(&name)
        } else if template.starts_with("login.")
            || template.starts_with("password.")
            || (!template.starts_with("identity.") && has_password())
        {
            Item::login(&name)
        } else {
            Item::note(&name)
        };
        for field in fields {
            if !field.flag("deleted") {
                json_field(&mut item, field);
            }
        }
        item.notes(&entry.text("note"));
        item.cipher.favorite = entry.flag("favorite");
        item.cipher.created_at = entry.moment("createdAt");
        item.cipher.revised_at = entry.moment("updated_at");
        if entry.flag("archived") {
            // The file does not say when.
            item.cipher.archived_at = item.cipher.revised_at.or(Some(OffsetDateTime::UNIX_EPOCH));
        }
        attachments += entry.list("attachments").len();
        let paths: Vec<String> = entry
            .list("folders")
            .iter()
            .map(|id| path(&folders, &id.as_text()))
            .collect();
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        sink.add_to(item, &paths)?;
    }
    if skipped > 0 {
        sink.warn(format!("{skipped} items from the trash were left out."));
    }
    if attachments > 0 {
        sink.warn(format!(
            "{attachments} attachments are not imported, add them by hand."
        ));
    }
    Ok(())
}

fn json_field(item: &mut Item, field: &Value) {
    let (kind, value, label) = (field.text("type"), field.text("value"), field.text("label"));
    let slot = match &*kind {
        "section" => return,
        "username" | "email" => "username",
        "password" => "password",
        "totp" => "totp",
        "url" => "uri",
        "ccName" => "name",
        "ccNumber" => "number",
        "ccCvc" => "code",
        "ccExpiry" => "expiry",
        // Known from the number.
        "ccType" => return,
        ".Android#" => {
            // A package, with or without a scheme and a hash before it.
            let package = value
                .rsplit(['@', '/'])
                .find(|part| !part.is_empty())
                .unwrap_or("");
            item.uri(&format!("androidapp://{package}"));
            return;
        }
        _ => "",
    };
    let login = item.cipher.login();
    // Only the first name and password are the login's. The others keep their
    // labels.
    let taken = match slot {
        "username" => login.is_some_and(|login| !login.username.is_empty()),
        "password" => login.is_some_and(|login| !login.password.is_empty()),
        _ => false,
    };
    let slot = if taken { "" } else { slot };
    if field.flag("sensitive") {
        item.put_hidden(slot, &label, &value);
    } else {
        item.put(slot, &label, &value);
    }
}

fn path(folders: &HashMap<String, &Value>, id: &str) -> String {
    let mut names = Vec::new();
    let mut next = id.to_owned();
    while let Some(folder) = folders.get(&next) {
        names.push(folder.text("title").trim().replace('/', "-"));
        next = folder.text("parent_uuid").into_owned();
        // A folder inside itself.
        if names.len() > folders.len() {
            break;
        }
    }
    names.reverse();
    names.join("/")
}

const LOGIN: Names = &[
    ("url", "uri"),
    ("website", "uri"),
    ("username", "username"),
    ("email", "username"),
    ("e-mail", "username"),
    ("password", "password"),
    ("totp", "totp"),
    ("one-time code", "totp"),
];

const CARD: Names = &[
    ("cardholder", "name"),
    ("number", "number"),
    ("cvc", "code"),
    ("expiry date", "expiry"),
];

/// Title, then names and values in turn. An even number of cells means that
/// the last one is a note.
pub(super) fn csv(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Result<(), ImportError> {
    for row in rows(&decode(bytes)?)? {
        if row.number == 1 && row.at(0).eq_ignore_ascii_case("title") {
            continue;
        }
        let end = if row.len() % 2 == 0 {
            row.len() - 1
        } else {
            row.len()
        };
        let pairs: Vec<(&str, &str)> = (1..end)
            .step_by(2)
            .map(|at| (row.at(at), row.at(at + 1)))
            .collect();
        // A star marks a field as sensitive, also when it has the usual name.
        let clean = |label: &str| label.trim().trim_start_matches('*').trim().to_lowercase();
        let has = |name: &str| pairs.iter().any(|(label, _)| clean(label) == name);
        let title = row.at(0);
        let (mut item, names) = if has("cardholder") && has("number") {
            (Item::card(title), CARD)
        } else if LOGIN.iter().any(|(name, _)| has(name)) {
            (Item::login(title), LOGIN)
        } else {
            (Item::note(title), &[] as Names)
        };
        for (label, value) in &pairs {
            let slot = slot_of(names, &clean(label));
            let taken = item.cipher.login().is_some_and(|login| match slot {
                "username" => !login.username.is_empty(),
                "password" => !login.password.is_empty(),
                _ => false,
            });
            let slot = if taken { "" } else { slot };
            let brand = item.card_mut().is_some() && clean(label) == "type";
            if brand {
                continue;
            }
            match label.trim().strip_prefix('*') {
                Some(label) => item.put_hidden(slot, label, value),
                None => item.put(slot, label, value),
            }
        }
        if end < row.len() {
            item.notes(row.at(end));
        }
        sink.add(item, "")?;
    }
    Ok(())
}

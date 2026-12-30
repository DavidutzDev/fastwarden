//! Text and HTML files.

use super::{
    ImportError, Options,
    item::{Item, Sink},
    simple::sounds_secret,
    text::{Json, Lenient, decode, rows_with},
};

type Outcome = Result<(), ImportError>;

/// A page with the entries as JSON in a text area.
pub(super) fn clipperz(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let page = decode(bytes)?;
    let area = page
        .split_once("<textarea")
        .and_then(|(_, rest)| rest.split_once('>'))
        .and_then(|(_, rest)| rest.split_once("</textarea>"))
        .ok_or(ImportError::WrongFormat)?;
    // The JSON does not have quotes as entities in every version.
    let text = zeroize::Zeroizing::new(
        area.0
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&"),
    );
    let json = Json::parse(&text)?;
    for entry in json.as_array().ok_or(ImportError::WrongFormat)? {
        // The tags follow the name: `Bank \u{e009}money`.
        let label = entry.text("label");
        let name = label.split('\u{e009}').next().unwrap_or("");
        let mut item = Item::login(name);
        let fields = entry.at("currentVersion").at("fields");
        for field in fields
            .as_object()
            .into_iter()
            .flat_map(|fields| fields.values())
        {
            let (label, value) = (field.text("label"), field.text("value"));
            let kind = field.text("actionType").to_lowercase();
            let lower = label.to_lowercase();
            let login = item.cipher.login();
            let free = |filled: fn(&fastwarden_model::Login) -> bool| !login.is_some_and(filled);
            if (kind == "url" || lower == "url") && !value.is_empty() {
                item.uri(&value);
            } else if (kind == "password" || lower.contains("password"))
                && free(|login| !login.password.is_empty())
            {
                item.password(&value);
            } else if (matches!(kind.as_str(), "email" | "username" | "user" | "name")
                || matches!(
                    lower.as_str(),
                    "username" | "user name" | "login" | "email" | "e-mail"
                ))
                && free(|login| !login.username.is_empty())
            {
                item.username(&value);
            } else if field.flag("hidden") || kind == "password" || sounds_secret(&label) {
                item.hidden(&label, &value);
            } else {
                item.field(&label, &value);
            }
        }
        item.notes(&entry.at("data").text("notes").replace("\\n", "\n"));
        sink.add(item, "")?;
    }
    Ok(())
}

/// Sections of entries, divided by `---`. An entry has `Name: value` lines,
/// the last of which may continue.
pub(super) fn kaspersky(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let text = decode(bytes)?;
    let mut found = false;
    let mut entry: Vec<(String, String)> = Vec::new();
    let finish = |entry: &mut Vec<(String, String)>, sink: &mut Sink| -> Outcome {
        let mut take = |names: &[&str]| {
            let at = entry
                .iter()
                .position(|(name, _)| names.contains(&name.as_str()));
            at.map(|at| entry.remove(at).1).unwrap_or_default()
        };
        let mut name = take(&["Website name", "Application", "Name"]);
        let account = take(&["Login name"]);
        if !account.is_empty() {
            name = if name.is_empty() {
                account
            } else {
                format!("{name}: {account}")
            };
        }
        let mut item = Item::login(&name);
        item.uri(&take(&["Website URL"]))
            .username(&take(&["Login"]))
            .password(&take(&["Password"]))
            .notes(take(&["Comment"]).trim_end())
            .notes(take(&["Text"]).trim_end());
        for (name, value) in entry.drain(..) {
            item.field(&name, &value);
        }
        sink.add(item, "")
    };
    for line in text.lines() {
        match line.trim() {
            "Websites" | "Applications" | "Notes" if entry.is_empty() => found = true,
            "---" => {
                if !entry.is_empty() {
                    finish(&mut entry, sink)?;
                }
            }
            _ => match (line.split_once(':'), entry.last_mut()) {
                // Only free text has several lines.
                (_, Some((name, value))) if name == "Comment" || name == "Text" => {
                    value.push('\n');
                    value.push_str(line);
                }
                (Some((name, value)), _) => {
                    entry.push((name.trim().to_owned(), value.trim_start().to_owned()));
                }
                (None, Some((_, value))) if !line.trim().is_empty() => {
                    value.push('\n');
                    value.push_str(line);
                }
                _ => {}
            },
        }
    }
    if !entry.is_empty() {
        finish(&mut entry, sink)?;
    }
    if found {
        Ok(())
    } else {
        Err(ImportError::WrongFormat)
    }
}

/// Name, address, user name, password, note, category. Tabs or commas.
pub(super) fn password_wallet(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let text = decode(bytes)?;
    let first = text.lines().next().unwrap_or("");
    let delimiter = if first.contains('\t') { b'\t' } else { b',' };
    for row in rows_with(&text, delimiter, false)? {
        let mut item = Item::login(row.at(0));
        item.uri(row.at(1))
            .username(row.at(2))
            .password(row.at(3))
            // Line breaks in notes.
            .notes(&row.at(4).replace('¬', "\n"));
        for at in 6..row.len() {
            item.notes(row.at(at));
        }
        sink.add(item, row.at(5))?;
    }
    Ok(())
}

//! XML files of smaller programs.

use std::collections::{HashMap, HashSet};

use base64::{Engine, prelude::BASE64_STANDARD};
use roxmltree::Node;

use super::{
    ImportError, Options,
    item::{Item, Sink},
    simple::keep,
    slots::Names,
    text::{Element, decode, xml},
};
use crate::dates;

type Outcome = Result<(), ImportError>;

const MAX_DEPTH: usize = 100;

pub(super) fn delinea(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let text = decode(bytes)?;
    let document = xml(&text)?;
    let root = document.root_element();
    if root.tag_name().name() != "ImportFile" {
        return Err(ImportError::WrongFormat);
    }
    for folder in root
        .child("Folders")
        .into_iter()
        .flat_map(|folders| folders.all("Folder"))
    {
        sink.group(folder.text_of("FolderPath"));
    }
    for secret in root
        .child("Secrets")
        .into_iter()
        .flat_map(|secrets| secrets.all("Secret"))
    {
        let mut item = Item::login(secret.text_of("SecretName"));
        let values = secret
            .child("SecretItems")
            .into_iter()
            .flat_map(|all| all.all("SecretItem"));
        for value in values {
            let (slug, value) = (value.text_of("Slug"), value.text_of("Value"));
            match slug {
                "username" => _ = item.username(value),
                "password" => _ = item.password(value),
                "url" => _ = item.uri(value),
                "notes" => _ = item.notes(value),
                _ => keep(&mut item, slug, value),
            }
        }
        sink.add(item, secret.text_of("FolderPath"))?;
    }
    Ok(())
}

pub(super) fn password_dragon(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let text = decode(bytes)?;
    let document = xml(&text)?;
    let root = document.root_element();
    if root.tag_name().name() != "PasswordManager" {
        return Err(ImportError::WrongFormat);
    }
    for record in root.all("record") {
        // Empty values are written as a word.
        let get = |name: &str| {
            Some(record.text_of(name))
                .filter(|v| *v != "null")
                .unwrap_or("")
        };
        let mut item = Item::login(get("Account-Name"));
        item.username(get("User-Id"))
            .password(get("Password"))
            .uri(get("URL"))
            .notes(get("Notes"));
        for number in 1..=10 {
            let name = format!("Attribute-{number}");
            item.field(&name, get(&name));
        }
        let category = get("Category");
        sink.add(item, if category == "Unfiled" { "" } else { category })?;
    }
    Ok(())
}

pub(super) fn password_safe(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let text = decode(bytes)?;
    let document = xml(&text)?;
    let root = document.root_element();
    if root.tag_name().name() != "passwordsafe" {
        return Err(ImportError::WrongFormat);
    }
    // Stands for a line break in notes.
    let line_break = root.attribute("delimiter").filter(|mark| !mark.is_empty());
    for entry in root.all("entry") {
        let mut item = Item::login(entry.text_of("title"));
        item.username(entry.text_of("username"));
        let email = entry.text_of("email");
        if item
            .cipher
            .login()
            .is_some_and(|login| login.username.is_empty())
        {
            item.username(email);
        } else {
            item.field("Email", email);
        }
        item.password(entry.text_of("password"))
            .uri(entry.text_of("url"))
            .totp(entry.text_of("twofactorkey"));
        let notes = entry.text_of("notes");
        item.notes(&line_break.map_or_else(|| notes.into(), |mark| notes.replace(mark, "\n")));
        let history = entry
            .child("pwhistory")
            .and_then(|history| history.child("history_entries"));
        for old in history
            .into_iter()
            .flat_map(|history| history.all("history_entry"))
        {
            let changed = old.text_of("changedx");
            item.history(old.text_of("oldpassword"), dates::parse(changed));
        }
        // A dot nests groups.
        sink.add(item, &entry.text_of("group").replace('.', "/"))?;
    }
    Ok(())
}

pub(super) fn safe_in_cloud(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let text = decode(bytes)?;
    let document = xml(text.trim_start())?;
    let root = document.root_element();
    if root.tag_name().name() != "database" {
        return Err(ImportError::WrongFormat);
    }
    let labels: HashMap<&str, &str> = root
        .all("label")
        .filter_map(|label| Some((label.attribute("id")?, label.attribute("name")?)))
        .collect();
    let mut files = 0;
    for card in root.all("card") {
        let yes = |name: &str| card.attribute(name) == Some("true");
        if yes("template") || yes("deleted") {
            continue;
        }
        let name = card.attribute("title").unwrap_or("");
        let fields = || card.all("field");
        let fill = |field: &Node| field.attribute("autofill").unwrap_or("").to_owned();
        let mut item = if card.attribute("type") == Some("note") {
            Item::note(name)
        } else if fields().any(|field| fill(&field) == "cc-number" && field.text().is_some()) {
            Item::card(name)
        } else {
            Item::login(name)
        };
        for field in fields() {
            let (label, value) = (
                field.attribute("name").unwrap_or(""),
                field.text().unwrap_or(""),
            );
            if item.card_mut().is_some() {
                let slot = match fill(&field).as_str() {
                    "cc-number" => "number",
                    "cc-name" => "name",
                    "cc-exp" => "expiry",
                    "cc-csc" => "code",
                    _ => "",
                };
                if !slot.is_empty() {
                    item.put(slot, label, value);
                    continue;
                }
            }
            let is_free = |password: bool| {
                item.cipher.login().is_some_and(|login| {
                    if password {
                        login.password.is_empty()
                    } else {
                        login.username.is_empty()
                    }
                })
            };
            match field
                .attribute("type")
                .unwrap_or("")
                .to_lowercase()
                .as_str()
            {
                "login" if is_free(false) => _ = item.username(value),
                "password" if is_free(true) => _ = item.password(value),
                "password" | "secret" | "pin" => item.hidden(label, value),
                "one_time_password" => _ = item.totp(value),
                "website" | "weblogin" => _ = item.uri(value),
                "notes" => _ = item.notes(value),
                _ => item.field(label, value),
            }
        }
        for notes in card.all("notes") {
            item.notes(notes.text().unwrap_or(""));
        }
        files += card.all("file").count() + card.all("image").count();
        item.cipher.favorite = yes("star");
        let groups: Vec<&str> = card
            .all("label_id")
            .filter_map(|id| labels.get(id.text()?).copied())
            .collect();
        sink.add_to(item, &groups)?;
    }
    if files > 0 {
        sink.warn(format!(
            "{files} files and images are not imported, add them by hand."
        ));
    }
    Ok(())
}

pub(super) fn sticky_password(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let text = decode(bytes)?;
    let document = xml(&text)?;
    let database = document
        .root_element()
        .child("Database")
        .ok_or(ImportError::WrongFormat)?;
    let list = |list: &str, entry: &'static str| {
        database
            .child(list)
            .into_iter()
            .flat_map(move |list| list.all(entry))
    };
    let groups: HashMap<&str, Node> = list("Groups", "Group")
        .filter_map(|group| Some((group.attribute("ID")?, group)))
        .collect();
    // Logins and sites are listed apart. The site points to its logins.
    let mut accounts: HashMap<&str, Node> = HashMap::new();
    for account in list("Accounts", "Account") {
        let links = account
            .child("LoginLinks")
            .into_iter()
            .flat_map(|links| links.all("Login"));
        for id in links.filter_map(|link| link.attribute("SourceLoginID")) {
            accounts.entry(id).or_insert(account);
        }
    }
    for login in list("Logins", "Login") {
        let account = login.attribute("ID").and_then(|id| accounts.get(id));
        let get = |name: &str| account.and_then(|node| node.attribute(name)).unwrap_or("");
        let mut item = Item::login(get("Name"));
        let name = login
            .attribute("RealName")
            .filter(|name| !name.trim().is_empty());
        item.username(name.or(login.attribute("Name")).unwrap_or(""))
            .password(login.attribute("Password").unwrap_or(""))
            .uri(get("Link"))
            // Written so by the program.
            .notes(&get("Comments").replace("/n", "\n"));
        let mut path = Vec::new();
        let mut next = groups.get(get("ParentID"));
        while let Some(group) = next {
            path.push(group.attribute("Name").unwrap_or("-"));
            // A group inside itself.
            if path.len() > MAX_DEPTH {
                break;
            }
            next = group.attribute("ParentID").and_then(|id| groups.get(id));
        }
        path.reverse();
        sink.add(item, &path.join("/"))?;
    }
    Ok(())
}

pub(super) fn password_depot(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Outcome {
    let text = decode(bytes)?;
    let document = xml(&text)?;
    let root = document.root_element();
    let header = root.child("header").ok_or(ImportError::WrongFormat)?;
    if header.text_of("encrypted").eq_ignore_ascii_case("true") {
        return Err(ImportError::Encrypted);
    }
    let version = [header.text_of("version"), header.text_of("dataformat")].concat();
    if !version.starts_with("17") {
        return Err(ImportError::Unsupported);
    }
    let favorites = BASE64_STANDARD
        .decode(root.text_of("favorites").trim())
        .unwrap_or_default();
    let favorites = String::from_utf8_lossy(&favorites);
    let favorites: HashSet<&str> = favorites.lines().map(str::trim).collect();
    let passwords = root.child("passwords").ok_or(ImportError::WrongFormat)?;
    for group in passwords.all("group") {
        depot_group(group, "", &favorites, 0, sink)?;
    }
    Ok(())
}

fn depot_group(
    group: Node,
    path: &str,
    favorites: &HashSet<&str>,
    depth: usize,
    sink: &mut Sink,
) -> Outcome {
    if depth > MAX_DEPTH {
        sink.warn(format!("The groups below {path:?} are nested too deeply."));
        return Ok(());
    }
    // The group that holds all others has no fingerprint.
    let real = !matches!(group.attribute("fingerprint"), None | Some("" | "null"));
    let path = if real {
        let name = group.attribute("name").unwrap_or("-").replace('/', "-");
        if path.is_empty() {
            name
        } else {
            format!("{path}/{name}")
        }
    } else {
        path.to_owned()
    };
    for entry in group.all("item") {
        depot_item(entry, &path, favorites, sink)?;
    }
    for child in group.all("group") {
        depot_group(child, &path, favorites, depth + 1, sink)?;
    }
    Ok(())
}

const DEPOT_CARD: Names = &[
    ("IDS_CardHolder", "name"),
    ("IDS_CardNumber", "number"),
    ("IDS_CardExpires", "expiry"),
    ("IDS_CardCode", "code"),
];

const DEPOT_PERSON: Names = &[
    ("IDS_IdentityName", "username"),
    ("IDS_IdentityEmail", "email"),
    ("IDS_IdentityFirstName", "first"),
    ("IDS_IdentityLastName", "last"),
    ("IDS_IdentityCompany", "company"),
    ("IDS_IdentityAddress1", "address1"),
    ("IDS_IdentityAddress2", "address2"),
    ("IDS_IdentityCity", "city"),
    ("IDS_IdentityState", "state"),
    ("IDS_IdentityZIP", "zip"),
    ("IDS_IdentityCountry", "country"),
    ("IDS_IdentityPhone", "phone"),
];

const DEPOT_BANK: Names = &[
    ("IDS_ECHolder", "name"),
    ("IDS_ECAccountNumber", "number"),
    ("IDS_ECBLZ", "routing"),
    ("IDS_ECBankName", "bank"),
    ("IDS_ECIBAN", "iban"),
    ("IDS_ECPhone", "phone"),
    ("IDS_ECPIN", "pin"),
];

fn depot_item(entry: Node, path: &str, favorites: &HashSet<&str>, sink: &mut Sink) -> Outcome {
    let name = entry.text_of("description");
    let kind = entry.text_of("type");
    let (mut item, names): (Item, Names) = match kind {
        "1" => (Item::card(name), DEPOT_CARD),
        "2" | "4" | "7" => (Item::note(name), &[("IDS_InformationText", "notes")]),
        "3" => (Item::identity(name), DEPOT_PERSON),
        _ => (Item::login(name), &[]),
    };
    item.username(entry.text_of("username"))
        .password(entry.text_of("password"))
        .uri(entry.text_of("url"))
        .notes(entry.text_of("comment"));
    item.cipher.favorite = favorites.contains(entry.text_of("fingerprint"));
    item.cipher.revised_at = dates::parse(entry.text_of("lastmodified"));
    // A bank account can have a login. It becomes a second item then.
    let mut account = (kind == "5").then(|| Item::bank(name));

    for field in entry
        .child("customfields")
        .into_iter()
        .flat_map(|fields| fields.all("field"))
    {
        // Attributes on macOS, elements on Windows.
        let get = |name: &str| field.attribute(name).unwrap_or_else(|| field.text_of(name));
        let (label, value) = (get("name"), get("value"));
        let slot = |names: Names| {
            names
                .iter()
                .find(|(name, _)| *name == label)
                .map_or("", |(_, slot)| slot)
        };
        if let Some(account) = &mut account
            && !slot(DEPOT_BANK).is_empty()
        {
            account.put(slot(DEPOT_BANK), label, value);
            continue;
        }
        // The name of a predefined field, `IDS_CardPhone`, for people.
        let plain = label.strip_prefix("IDS_").unwrap_or(label);
        let hidden = get("type") == "1" || get("visible") == "0";
        if hidden {
            item.put_hidden(slot(names), plain, value);
        } else {
            item.put(slot(names), plain, &depot_date(get("type"), value));
        }
    }
    for tan in entry
        .child("tans")
        .into_iter()
        .flat_map(|tans| tans.all("tan"))
    {
        let number = tan.text_of("number");
        for part in tan.children().filter(|part| part.is_element()) {
            let label = part.tag_name().name();
            if label != "number" {
                item.hidden(&format!("TAN {number} {label}"), part.text().unwrap_or(""));
            }
        }
    }
    for (tag, label) in [
        ("category", "Category"),
        ("tags", "Tags"),
        ("expirydate", "Expires"),
    ] {
        let value = entry.text_of(tag);
        // The date of an entry that does not expire.
        if !value.starts_with("00.00.") {
            item.field(label, value);
        }
    }
    if let Some(account) = account {
        let bare = item
            .cipher
            .login()
            .is_some_and(|login| *login == Default::default())
            && item.cipher.fields.is_empty();
        let mut account = account;
        if bare {
            account.notes(&item.cipher.notes);
            account.cipher.favorite = item.cipher.favorite;
        }
        sink.add(account, path)?;
        if bare {
            return Ok(());
        }
    }
    sink.add(item, path)
}

/// Dates are days since 30 December 1899.
fn depot_date(kind: &str, value: &str) -> String {
    let date = (kind == "3")
        .then(|| value.trim().parse::<i32>().ok())
        .flatten()
        .and_then(|days| {
            let start = time::Date::from_calendar_date(1899, time::Month::December, 30).ok()?;
            start.checked_add(time::Duration::days(days.into()))
        });
    date.map_or_else(|| value.to_owned(), dates::iso_day)
}

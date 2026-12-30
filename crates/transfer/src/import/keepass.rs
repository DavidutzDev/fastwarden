//! KeePass 2: the database itself, and the XML file with the same structure.

use base64::{Engine, prelude::BASE64_STANDARD};
use fastwarden_model::OffsetDateTime;
use keepass::{
    Database, DatabaseKey,
    db::{Entry, GroupRef},
};
use zeroize::Zeroizing;

use super::{
    ImportError, Options,
    item::{Item, Sink},
    text::{Element, decode, xml},
};
use crate::{dates, ssh_keys::unhex, totp};

const MAX_DEPTH: usize = 100;

/// A text of an entry: its name, its value, whether it is protected.
type Text<'a> = (&'a str, &'a str, bool);

/// A password an entry had, and until when.
type Old = (String, Option<OffsetDateTime>);

pub(super) fn kdbx(
    bytes: &[u8],
    options: &mut Options,
    sink: &mut Sink,
) -> Result<(), ImportError> {
    if !bytes.starts_with(&[0x03, 0xd9, 0xa2, 0x9a]) {
        return Err(ImportError::WrongFormat);
    }
    header::check(bytes)?;
    let mut key = DatabaseKey::new();
    if let Some(password) = options.password.filter(|password| !password.is_empty()) {
        key = key.with_password(password);
    }
    if let Some(mut file) = options.key_file {
        key = key
            .with_keyfile(&mut file)
            .map_err(|_| ImportError::Damaged)?;
    }
    if key.is_empty() {
        // An empty password is a password too, but nobody means it.
        return Err(ImportError::PasswordNeeded);
    }
    let database = Database::parse(bytes, key).map_err(|error| {
        use keepass::db::DatabaseOpenError as E;
        match error {
            E::Key(_) => ImportError::WrongPassword,
            E::UnsupportedVersion => ImportError::Unsupported,
            _ => ImportError::Damaged,
        }
    })?;
    let bin = database.recycle_bin().map(|bin| bin.id());
    let attachments = database.num_attachments();
    if attachments > 0 {
        sink.warn(format!(
            "{attachments} attachments are not imported, add them by hand."
        ));
    }
    group(&database.root(), "", bin, 0, sink)
}

fn group(
    node: &GroupRef,
    path: &str,
    bin: Option<keepass::db::GroupId>,
    depth: usize,
    sink: &mut Sink,
) -> Result<(), ImportError> {
    if depth > MAX_DEPTH {
        sink.warn(format!("The groups below {path:?} are nested too deeply."));
        return Ok(());
    }
    for item in node.entries() {
        let mut texts: Vec<Text> = item
            .fields
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str(), value.is_protected()))
            .collect();
        // The library does not keep their order.
        texts.sort_unstable();
        let history = item
            .history
            .iter()
            .flat_map(|history| history.get_entries());
        let old = history.filter_map(|old: &Entry| {
            let until = old
                .times
                .last_modification
                .map(|time| time.and_utc().timestamp());
            Some((
                old.get_password()?.to_owned(),
                until.and_then(dates::from_unix),
            ))
        });
        let mut entry = entry(&texts, old.collect());
        let seconds = |time: Option<i64>| time.and_then(dates::from_unix);
        entry.cipher.created_at =
            seconds(item.times.creation.map(|time| time.and_utc().timestamp()));
        entry.cipher.revised_at = seconds(
            item.times
                .last_modification
                .map(|time| time.and_utc().timestamp()),
        );
        if item.times.expires == Some(true) {
            let expiry = seconds(Some(item.times.expiry.and_utc().timestamp()));
            entry.field("Expires", &expiry.map(dates::readable).unwrap_or_default());
        }
        sink.add(entry, path)?;
    }
    for child in node.groups() {
        if Some(child.id()) != bin {
            group(&child, &join(path, &child.name), bin, depth + 1, sink)?;
        }
    }
    Ok(())
}

fn join(path: &str, name: &str) -> String {
    let name = if name.trim().is_empty() { "-" } else { name };
    // A slash in a name must not make a folder.
    let name = name.replace(['/', '\\'], "-");
    if path.is_empty() {
        name
    } else {
        format!("{path}/{name}")
    }
}

pub(super) fn xml_file(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Result<(), ImportError> {
    let text = decode(bytes)?;
    let document = xml(&text)?;
    let file = document.root_element();
    if file.tag_name().name() != "KeePassFile" {
        return Err(ImportError::WrongFormat);
    }
    let root = file.child("Root").and_then(|root| root.child("Group"));
    let bin = file
        .child("Meta")
        .filter(|meta| {
            meta.text_of("RecycleBinEnabled")
                .eq_ignore_ascii_case("true")
        })
        .map_or("", |meta| meta.text_of("RecycleBinUUID"));
    xml_group(root.ok_or(ImportError::WrongFormat)?, "", bin, 0, sink)
}

fn xml_group(
    node: roxmltree::Node,
    path: &str,
    bin: &str,
    depth: usize,
    sink: &mut Sink,
) -> Result<(), ImportError> {
    if depth > MAX_DEPTH {
        sink.warn(format!("The groups below {path:?} are nested too deeply."));
        return Ok(());
    }
    for node in node.all("Entry") {
        let texts: Vec<Text> = texts(node).collect();
        let old = node
            .child("History")
            .into_iter()
            .flat_map(|history| history.all("Entry"));
        let old = old.filter_map(|old| {
            let (_, password, _) = texts_of(old).find(|(name, ..)| *name == "Password")?;
            Some((password.to_owned(), xml_time(old, "LastModificationTime")))
        });
        let mut item = entry(&texts, old.collect());
        item.cipher.created_at = xml_time(node, "CreationTime");
        item.cipher.revised_at = xml_time(node, "LastModificationTime");
        if node
            .child("Times")
            .is_some_and(|times| times.text_of("Expires") == "True")
        {
            let expiry = xml_time(node, "ExpiryTime");
            item.field("Expires", &expiry.map(dates::readable).unwrap_or_default());
        }
        if node.child("Binary").is_some() {
            sink.warn(format!(
                "The attachments of {:?} are not imported.",
                item.cipher.name
            ));
        }
        sink.add(item, path)?;
    }
    for child in node.all("Group") {
        if bin.is_empty() || child.text_of("UUID") != bin {
            xml_group(
                child,
                &join(path, child.text_of("Name")),
                bin,
                depth + 1,
                sink,
            )?;
        }
    }
    Ok(())
}

fn texts<'a>(entry: roxmltree::Node<'a, 'a>) -> impl Iterator<Item = Text<'a>> {
    texts_of(entry)
}

fn texts_of<'a, 'i: 'a>(entry: roxmltree::Node<'a, 'i>) -> impl Iterator<Item = Text<'a>> {
    entry.all("String").map(|text| {
        let value = text.child("Value");
        let protected = value.is_some_and(|value| {
            ["ProtectInMemory", "Protected"].iter().any(|name| {
                value
                    .attribute(*name)
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            })
        });
        (
            text.text_of("Key"),
            value.and_then(|value| value.text()).unwrap_or(""),
            protected,
        )
    })
}

fn xml_time(entry: roxmltree::Node, name: &str) -> Option<OffsetDateTime> {
    dates::parse(entry.child("Times")?.text_of(name))
}

fn entry(texts: &[Text], old: Vec<Old>) -> Item {
    let get = |name: &str| {
        texts
            .iter()
            .find(|(key, ..)| *key == name)
            .map_or("", |text| text.1)
    };
    let mut item = Item::login(get("Title"));
    item.username(get("UserName")).password(get("Password"));
    // The first is the entry's own code, however old the program is.
    let code = one_time_code(&get);
    let has_code = code.is_some();
    item.totp(&code.unwrap_or_default());
    item.uri(get("URL"));
    for (name, value, protected) in texts {
        match *name {
            "Title" | "UserName" | "Password" | "URL" => {}
            "Notes" => _ = item.notes(value),
            // More addresses, as KeePassXC and its phone apps store them.
            name if name.starts_with("KP2A_URL") => _ = item.uri(value),
            name if is_code(name) && has_code => {}
            name if *protected => item.hidden(name, value),
            name => item.field(name, value),
        }
    }
    let current = Zeroizing::new(get("Password").to_owned());
    let mut last = String::new();
    for (password, until) in old {
        // Most changes concern something else and repeat the password.
        if password != *current && password != last {
            item.history(&password, until);
        }
        last = password;
    }
    item
}

fn is_code(name: &str) -> bool {
    name == "otp" || name.starts_with("TimeOtp-") || matches!(name, "TOTP Seed" | "TOTP Settings")
}

/// The one-time code in the forms that KeePass, KeePassXC and plugins use.
fn one_time_code<'a>(get: &impl Fn(&str) -> &'a str) -> Option<Zeroizing<String>> {
    let otp = get("otp").trim();
    if otp.contains("://") {
        return Some(Zeroizing::new(otp.to_owned()));
    }
    let (mut secret, mut period, mut digits, mut algorithm) =
        (Zeroizing::default(), "", "", "SHA1");
    if !otp.is_empty() {
        // `key=...&step=30&size=6`, or only the secret.
        for part in otp.split('&') {
            match part.split_once('=') {
                Some(("key", value)) => secret = plain(value),
                Some(("step", value)) => period = value,
                Some(("size", value)) => digits = value,
                Some(("otpHashMode", value)) => algorithm = value,
                _ if secret.is_empty() => secret = plain(part),
                _ => {}
            }
        }
    } else if !get("TOTP Seed").trim().is_empty() {
        secret = plain(get("TOTP Seed"));
        // `30;6`
        (period, digits) = get("TOTP Settings").split_once(';').unwrap_or_default();
    } else {
        let encode = |bytes: Option<Vec<u8>>| totp::encode_base32(&Zeroizing::new(bytes?)).into();
        secret = [
            ("TimeOtp-Secret-Base32", get("TimeOtp-Secret-Base32")),
            ("TimeOtp-Secret-Base64", get("TimeOtp-Secret-Base64")),
            ("TimeOtp-Secret-Hex", get("TimeOtp-Secret-Hex")),
            ("TimeOtp-Secret", get("TimeOtp-Secret")),
        ]
        .into_iter()
        .filter(|(_, value)| !value.trim().is_empty())
        .find_map(|(name, value)| match name {
            "TimeOtp-Secret-Base32" => Some(plain(value)),
            "TimeOtp-Secret-Base64" => encode(BASE64_STANDARD.decode(value.trim()).ok()),
            "TimeOtp-Secret-Hex" => encode(unhex(value.trim())),
            _ => encode(Some(value.as_bytes().to_vec())),
        })?;
        (period, digits) = (get("TimeOtp-Period"), get("TimeOtp-Length"));
        algorithm = get("TimeOtp-Algorithm");
    }
    if secret.is_empty() {
        return None;
    }
    let algorithm = algorithm
        .to_uppercase()
        .replace("HMAC", "")
        .replace('-', "");
    let usual = |value: &str, default: &str| value.trim().is_empty() || value.trim() == default;
    if usual(period, "30") && usual(digits, "6") && usual(&algorithm, "SHA1") {
        return Some(secret);
    }
    let or = |value: &str, default: &str| {
        if value.trim().parse::<u32>().is_ok() {
            value.trim().to_owned()
        } else {
            default.into()
        }
    };
    let algorithm = if algorithm.is_empty() {
        "SHA1"
    } else {
        &algorithm
    };
    Some(Zeroizing::new(format!(
        "otpauth://totp/KeePass?secret={}&algorithm={algorithm}&digits={}&period={}",
        *secret,
        or(digits, "6"),
        or(period, "30")
    )))
}

fn plain(secret: &str) -> Zeroizing<String> {
    Zeroizing::new(
        secret
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '=')
            .collect(),
    )
}

/// Reads how much work and memory a database demands before any of it is done.
mod header {
    use super::ImportError;

    const MAX_MEMORY: u64 = 1024 * 1024 * 1024;
    const MAX_ARGON2_WORK: u64 = 32 * MAX_MEMORY;
    /// KeePass suggests what takes a second, which is less than this on any
    /// machine.
    const MAX_AES_ROUNDS: u64 = 1_000_000_000;

    pub(super) fn check(bytes: &[u8]) -> Result<(), ImportError> {
        let version = u16::from_le_bytes(take(bytes, 10)?);
        let mut at = 12;
        // Lengths have 2 bytes in version 3 and 4 bytes in version 4.
        while at < bytes.len() {
            let id = bytes[at];
            let (start, length) = if version >= 4 {
                (at + 5, u32::from_le_bytes(take(bytes, at + 1)?) as usize)
            } else {
                (
                    at + 3,
                    usize::from(u16::from_le_bytes(take(bytes, at + 1)?)),
                )
            };
            let end = start.checked_add(length).ok_or(ImportError::Damaged)?;
            let value = bytes.get(start..end).ok_or(ImportError::Damaged)?;
            match id {
                0 => return Ok(()),
                6 if version < 4 => rounds(u64::from_le_bytes(take(value, 0)?))?,
                11 => parameters(value)?,
                _ => {}
            }
            at = end;
        }
        Err(ImportError::Damaged)
    }

    fn rounds(rounds: u64) -> Result<(), ImportError> {
        if rounds > MAX_AES_ROUNDS {
            Err(ImportError::Unsupported)
        } else {
            Ok(())
        }
    }

    /// A list of type, name and value, each with its length. Of interest are
    /// `R` (AES rounds), `M` (bytes of memory) and `I` (iterations).
    fn parameters(list: &[u8]) -> Result<(), ImportError> {
        let (mut memory, mut iterations) = (0, 1);
        let mut at = 2;
        while list.get(at).is_some_and(|kind| *kind != 0) {
            let name_at = at + 5;
            let name_end = name_at + u32::from_le_bytes(take(list, at + 1)?) as usize;
            let name = list.get(name_at..name_end).ok_or(ImportError::Damaged)?;
            let value_at = name_end + 4;
            let value_end = value_at + u32::from_le_bytes(take(list, name_end)?) as usize;
            let value = list.get(value_at..value_end).ok_or(ImportError::Damaged)?;
            match name {
                b"R" => rounds(u64::from_le_bytes(take(value, 0)?))?,
                b"M" => memory = u64::from_le_bytes(take(value, 0)?),
                b"I" => iterations = u64::from_le_bytes(take(value, 0)?),
                _ => {}
            }
            at = value_end;
        }
        let work = memory.saturating_mul(iterations);
        if memory > MAX_MEMORY || work > MAX_ARGON2_WORK || iterations > 10_000 {
            return Err(ImportError::Unsupported);
        }
        Ok(())
    }

    fn take<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N], ImportError> {
        bytes
            .get(at..)
            .and_then(|rest| rest.first_chunk())
            .copied()
            .ok_or(ImportError::Damaged)
    }
}

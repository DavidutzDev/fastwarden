//! Tables where each login is a row and each value has its column.

use super::{
    ImportError,
    item::{Item, Sink},
    text::{Row, Table},
};

/// The column of each value. `|` separates names from different versions or
/// languages; the first that has a value wins.
pub(super) struct Simple {
    /// Without one of these it is another format.
    required: &'static str,
    name: &'static str,
    uri: &'static str,
    username: &'static str,
    password: &'static str,
    notes: &'static str,
    totp: &'static str,
    folder: &'static str,
    favorite: &'static str,
    /// Of no use to the user. Every other column becomes a field.
    ignored: &'static str,
}

const NONE: Simple = Simple {
    required: "password",
    name: "",
    uri: "url",
    username: "username",
    password: "password",
    notes: "",
    totp: "",
    folder: "",
    favorite: "",
    ignored: "",
};

impl Simple {
    pub(super) const CHROMIUM: Self = Self {
        name: "name",
        notes: "note|notes",
        ..NONE
    };
    pub(super) const FIREFOX: Self = Self {
        uri: "url|hostname",
        ignored: "httprealm|formactionorigin|formsubmiturl|guid|timecreated|timelastused|\
                  timepasswordchanged|usernamefield|passwordfield",
        ..NONE
    };
    pub(super) const SAFARI: Self = Self {
        name: "title",
        notes: "notes",
        totp: "otpauth",
        ..NONE
    };
    pub(super) const KEEPASSX: Self = Self {
        name: "title",
        notes: "notes",
        totp: "totp",
        folder: "group",
        ignored: "icon|last modified|created",
        ..NONE
    };
    pub(super) const AVAST: Self = Self {
        name: "name",
        uri: "web",
        username: "login",
        ..NONE
    };
    pub(super) const AVIRA: Self = Self {
        name: "name",
        uri: "website",
        username: "username|secondary_username",
        ..NONE
    };
    pub(super) const BLACKBERRY: Self = Self {
        name: "name",
        notes: "extra",
        folder: "grouping",
        favorite: "fav",
        ..NONE
    };
    pub(super) const BLUR: Self = Self {
        name: "label",
        uri: "domain",
        username: "username|email",
        ..NONE
    };
    pub(super) const BUTTERCUP: Self = Self {
        name: "title",
        notes: "note|notes",
        folder: "!group_name",
        ignored: "!group_id|!group_parent|!type|id",
        ..NONE
    };
    pub(super) const CODEBOOK: Self = Self {
        name: "entry",
        uri: "website",
        username: "username|email",
        notes: "note",
        totp: "totp",
        folder: "category",
        favorite: "favorite",
        ..NONE
    };
    pub(super) const DELINEA: Self = Self {
        name: "secret name",
        notes: "notes",
        folder: "folder|folderpath|folder path",
        ..NONE
    };
    pub(super) const LOGMEONCE: Self = Self {
        name: "name",
        notes: "note",
        folder: "group",
        ..NONE
    };
    pub(super) const MELDIUM: Self = Self {
        name: "displayname",
        notes: "notes",
        ..NONE
    };
    pub(super) const PASSKEEP: Self = Self {
        name: "title",
        uri: "site",
        notes: "description",
        folder: "category",
        ..NONE
    };
    pub(super) const SAFERPASS: Self = Self {
        notes: "notes",
        ..NONE
    };
    pub(super) const SECURESAFE: Self = Self {
        name: "title",
        notes: "comment",
        ..NONE
    };
    pub(super) const YOTI: Self = Self {
        name: "name",
        username: "user name",
        ..NONE
    };

    pub(super) fn read(&self, bytes: &[u8], sink: &mut Sink) -> Result<(), ImportError> {
        let table = Table::parse(bytes)?;
        if !table.has(self.required) {
            return Err(ImportError::WrongFormat);
        }
        for row in &table.rows {
            let uri = table.get(row, self.uri);
            // Firefox keeps the keys of its sync account among the passwords.
            if uri.starts_with("chrome://FirefoxAccounts") {
                continue;
            }
            let mut item = Item::login(table.get(row, self.name));
            item.uri(uri)
                .username(table.get(row, self.username))
                .password(table.get(row, self.password))
                .totp(table.get(row, self.totp))
                .notes(table.get(row, self.notes));
            item.cipher.favorite = is_yes(table.get(row, self.favorite));
            let folder = table.get(row, self.folder);
            // The name of the database itself, which every group starts with.
            let folder = folder.strip_prefix("Root").map_or(folder, |rest| {
                if rest.is_empty() || rest.starts_with('/') {
                    rest
                } else {
                    folder
                }
            });
            keep_rest(&mut item, &table, row, self.ignored);
            sink.add(item, folder)?;
        }
        Ok(())
    }
}

/// Keeps the columns that nobody read as fields, except the ignored ones.
pub(super) fn keep_rest(item: &mut Item, table: &Table, row: &Row, ignored: &str) {
    for (name, value) in table.rest(row) {
        if !ignored
            .split('|')
            .any(|ignored| ignored.trim().eq_ignore_ascii_case(name))
        {
            keep(item, name, value);
        }
    }
}

/// Keeps a value whose meaning only its name tells. Hidden when the name says
/// that it is a secret.
pub(super) fn keep(item: &mut Item, name: &str, value: &str) {
    if sounds_secret(name) {
        item.hidden(name, value)
    } else {
        item.field(name, value)
    }
}

pub(super) fn sounds_secret(name: &str) -> bool {
    let name = name.to_lowercase();
    let words: Vec<&str> = name.split(|c: char| !c.is_alphanumeric()).collect();
    ["pin", "cvv", "cvc", "tan", "ssn", "puk", "key", "token"]
        .iter()
        .any(|word| words.contains(word))
        || [
            "password",
            "passwort",
            "secret",
            "passcode",
            "passphrase",
            "security code",
        ]
        .iter()
        .any(|part| name.contains(part))
}

pub(super) fn is_yes(text: &str) -> bool {
    matches!(
        text.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "y" | "x"
    )
}

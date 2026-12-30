//! Proton Pass: one JSON file, alone or in an archive.

use serde_json::Value;

use super::{
    ImportError, Options,
    item::{Item, Sink},
    slots::{Names, slot_of},
    text::{Archive, Json, Lenient, is_zip},
};

const PERSON: Names = &[
    ("fullname", "name"),
    ("firstname", "first"),
    ("middlename", "middle"),
    ("lastname", "last"),
    ("email", "email"),
    ("phonenumber", "phone"),
    ("company", "company"),
    ("socialsecuritynumber", "ssn"),
    ("passportnumber", "passport"),
    ("licensenumber", "license"),
    ("streetaddress", "address1"),
    ("floor", "address2"),
    ("county", "address3"),
    ("city", "city"),
    ("stateorprovince", "state"),
    ("ziporpostalcode", "zip"),
    ("countryorregion", "country"),
];

const BANK: Names = &[
    ("bank name", "bank"),
    ("account number", "number"),
    ("routing number", "routing"),
    ("account type", "account type"),
    ("iban", "iban"),
    ("swift/bic", "swift"),
    ("holder name", "name"),
    ("pin", "pin"),
];

const PASSPORT: Names = &[
    ("full name", "name"),
    ("passport number", "number"),
    ("country", "country"),
    ("nationality", "nationality"),
    ("date of birth", "born"),
    ("place of birth", "birth place"),
    ("sex", "sex"),
    ("issuing authority", "authority"),
    ("issued on", "issued"),
    ("issue date", "issued"),
    ("expiry date", "expires"),
    ("expiration date", "expires"),
];

const LICENSE: Names = &[
    ("full name", "name"),
    ("license number", "number"),
    ("state/province", "state"),
    ("state", "state"),
    ("country", "country"),
    ("class", "class"),
    ("date of birth", "born"),
    ("issue date", "issued"),
    ("issued on", "issued"),
    ("expiry date", "expires"),
    ("expiration date", "expires"),
];

pub(super) fn read(bytes: &[u8], _: &mut Options, sink: &mut Sink) -> Result<(), ImportError> {
    let json = if is_zip(bytes) {
        let mut archive = Archive::open(bytes)?;
        if archive.names().any(|name| name.ends_with(".pgp")) {
            return Err(ImportError::Encrypted);
        }
        let files = archive
            .names()
            .filter(|name| name.contains("/files/"))
            .count();
        if files > 0 {
            sink.warn(format!(
                "The archive has {files} files that are not imported."
            ));
        }
        let data = archive.read(|name| name.rsplit('/').next() == Some("data.json"))?;
        Json::decode(&data.ok_or(ImportError::WrongFormat)?)?
    } else {
        Json::decode(bytes)?
    };
    if json.flag("encrypted") {
        return Err(ImportError::Encrypted);
    }
    let vaults = json
        .at("vaults")
        .as_object()
        .ok_or(ImportError::WrongFormat)?;
    let (mut trashed, mut passkeys) = (0, 0);
    for vault in vaults.values() {
        for entry in vault.list("items") {
            // 1 is active, 2 is in the trash.
            if entry.at("state").as_i64() == Some(2) {
                trashed += 1;
                continue;
            }
            passkeys += entry.at("data").at("content").list("passkeys").len();
            let mut item = item(entry, sink);
            item.cipher.favorite = entry.flag("pinned");
            item.cipher.created_at = entry.moment("createTime");
            item.cipher.revised_at = entry.moment("modifyTime");
            sink.add(item, &vault.text("name"))?;
        }
    }
    if trashed > 0 {
        sink.warn(format!("{trashed} items from the trash were left out."));
    }
    if passkeys > 0 {
        sink.warn(format!(
            "{passkeys} passkeys are not imported. Make new ones on the sites."
        ));
    }
    Ok(())
}

fn item(entry: &Value, sink: &mut Sink) -> Item {
    let data = entry.at("data");
    let content = data.at("content");
    let name = data.at("metadata").text("name");
    let extra = data.list("extraFields");
    let has = |label: &str| extra.iter().any(|field| field.text("fieldName") == label);
    let mut names: Names = &[];
    let mut item = match &*data.text("type") {
        "login" => {
            let mut item = Item::login(&name);
            for url in content.list("urls") {
                item.uri(&url.as_text());
            }
            for app in content.list("allowedAndroidApps") {
                item.uri(&format!("androidapp://{}", app.as_text()));
            }
            // Before 1.18 the user name was called so whatever it was.
            for key in ["itemUsername", "username"] {
                item.username(&content.text(key));
            }
            let email = content.text("itemEmail");
            if item
                .cipher
                .login()
                .is_some_and(|login| login.username.is_empty())
            {
                item.username(&email);
            } else {
                item.field("Email", &email);
            }
            item.password(&content.text("password"))
                .totp(&content.text("totpUri"));
            item
        }
        "alias" => {
            let mut item = Item::login(&name);
            item.username(&entry.text("aliasEmail"));
            item
        }
        "creditCard" => {
            let mut item = Item::card(&name);
            item.set("name", &content.text("cardholderName"));
            item.set("number", &content.text("number"));
            item.set("code", &content.text("verificationNumber"));
            item.set("expiry", &content.text("expirationDate"));
            item.hidden("PIN", &content.text("pin"));
            item
        }
        "identity" => identity(&name, content),
        "sshKey" => {
            let key = content.text("privateKey");
            let item = Item::ssh_key(&name, &key);
            if matches!(item.cipher.data, fastwarden_model::CipherData::SecureNote)
                && !key.is_empty()
            {
                sink.warn(format!(
                    "The SSH key {:?} has a passphrase or is of an unsupported type, it is a note \
                     now.",
                    item.cipher.name
                ));
            }
            item
        }
        "wifi" => {
            let mut item = Item::note(&name);
            item.field("SSID", &content.text("ssid"));
            item.hidden("Password", &content.text("password"));
            let security = match content.at("security").as_i64() {
                Some(1) => "WPA",
                Some(2) => "WPA2",
                Some(3) => "WPA3",
                Some(4) => "WEP",
                _ => "",
            };
            item.field("Security", security);
            item
        }
        "custom" if has("Bank Name") && has("Account Number") => {
            names = BANK;
            Item::bank(&name)
        }
        "custom" if has("Passport Number") => {
            names = PASSPORT;
            Item::passport(&name)
        }
        "custom" if has("License Number") => {
            names = LICENSE;
            Item::license(&name)
        }
        "note" | "custom" => Item::note(&name),
        other => {
            sink.warn(format!(
                "{name:?} is of the unknown type {other:?}, it is a note now."
            ));
            let mut item = Item::note(&name);
            for (key, value) in content.as_object().into_iter().flatten() {
                item.field(key, &value.as_text());
            }
            item
        }
    };
    item.notes(&data.at("metadata").text("note"));
    fields(&mut item, names, extra);
    for section in content.list("sections") {
        fields(&mut item, names, section.list("sectionFields"));
    }
    item
}

fn identity(name: &str, content: &Value) -> Item {
    let mut item = Item::identity(name);
    // The parts of the name are more exact than the whole.
    let parts = ["firstName", "middleName", "lastName"];
    let has_parts = parts.iter().any(|part| !content.text(part).is_empty());
    for (key, value) in content.as_object().into_iter().flatten() {
        if value.is_string() {
            let slot = slot_of(PERSON, key);
            if slot == "name" && has_parts {
                continue;
            }
            item.put(slot, &words(key), &value.as_text());
        } else if key == "extraSections" {
            for section in value.items() {
                fields(&mut item, &[], section.list("sectionFields"));
            }
        } else {
            // `extraWorkDetails` and three more lists of fields.
            fields(&mut item, &[], value.items());
        }
    }
    item
}

/// `workPhoneNumber` as `Work phone number`.
fn words(key: &str) -> String {
    let mut words = String::new();
    for c in key.chars() {
        if words.is_empty() {
            words.extend(c.to_uppercase());
        } else if c.is_uppercase() {
            words.push(' ');
            words.extend(c.to_lowercase());
        } else {
            words.push(c);
        }
    }
    words
}

fn fields(item: &mut Item, names: Names, fields: &[Value]) {
    for field in fields {
        let (label, data) = (field.text("fieldName"), field.at("data"));
        let slot = slot_of(names, &label);
        match &*field.text("type") {
            "totp" => _ = item.totp(&data.text("totpUri")),
            "hidden" => item.put_hidden(slot, &label, &data.text("content")),
            "timestamp" => {
                // Dates, stored with a time of zero.
                let time = data.text("timestamp");
                item.put(slot, &label, time.split('T').next().unwrap_or(""));
            }
            _ => item.put(slot, &label, &data.text("content")),
        }
    }
}

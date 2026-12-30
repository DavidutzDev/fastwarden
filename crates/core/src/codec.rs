//! Items between the server's encrypted JSON and the decrypted model.
//!
//! An item is stored in one of two forms: each text encrypted on its own, or,
//! for the newest accounts, all of it in one sealed blob. The JSON inside the
//! blob has nearly the same shape, so one reader and one writer serve both.
//! Saving starts from the JSON the server sent, so a field a newer client
//! added survives.

use std::cell::Cell;

use fastwarden_crypto::{EncString, ItemEnvelope, SymmetricKey, encode_base64};
use fastwarden_model::*;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Error, Result,
    json::{Json, date, object, wipe},
    keys::Keys,
};

/// Text that is a `String` or a `Secret`, so one table serves both.
trait Text {
    fn read(&self) -> &str;
    fn write(&mut self, text: &str);
}

impl Text for String {
    fn read(&self) -> &str {
        self
    }
    fn write(&mut self, text: &str) {
        *self = text.to_owned();
    }
}

impl Text for Secret {
    fn read(&self) -> &str {
        self.expose()
    }
    fn write(&mut self, text: &str) {
        *self = text.into();
    }
}

type Slots<'a> = Vec<(&'static str, &'a mut dyn Text)>;

macro_rules! slots {
    ($data:expr, $($name:literal $field:ident),* $(,)?) => {
        vec![$(($name, &mut $data.$field as &mut dyn Text)),*]
    };
}

/// The plain texts of each kind, by their name on the wire.
fn slots(data: &mut CipherData, blob: bool) -> Slots<'_> {
    match data {
        CipherData::Login(login) => {
            slots!(login, "username" username, "password" password, "totp" totp)
        }
        CipherData::SecureNote => Vec::new(),
        CipherData::Card(card) => slots!(card,
            "cardholderName" cardholder_name, "brand" brand, "number" number,
            "expMonth" exp_month, "expYear" exp_year, "code" code),
        CipherData::Identity(identity) => slots!(identity,
            "title" title, "firstName" first_name, "middleName" middle_name,
            "lastName" last_name, "address1" address1, "address2" address2,
            "address3" address3, "city" city, "state" state, "postalCode" postal_code,
            "country" country, "company" company, "email" email, "phone" phone, "ssn" ssn,
            "username" username, "passportNumber" passport_number,
            "licenseNumber" license_number),
        CipherData::SshKey(key) => {
            let mut slots = slots!(key, "privateKey" private_key, "publicKey" public_key);
            slots.push((
                if blob {
                    "fingerprint"
                } else {
                    "keyFingerprint"
                },
                &mut key.fingerprint,
            ));
            slots
        }
        CipherData::BankAccount(account) => slots!(account,
            "bankName" bank_name, "nameOnAccount" name_on_account, "accountType" account_type,
            "accountNumber" account_number, "routingNumber" routing_number,
            "branchNumber" branch_number, "pin" pin, "swiftCode" swift_code, "iban" iban,
            "bankContactPhone" bank_contact_phone),
        CipherData::DriversLicense(license) => slots!(license,
            "firstName" first_name, "middleName" middle_name, "lastName" last_name,
            "dateOfBirth" date_of_birth, "licenseNumber" license_number,
            "issuingCountry" issuing_country, "issuingState" issuing_state,
            "issueDate" issue_date, "issuingAuthority" issuing_authority,
            "expirationDate" expiration_date, "licenseClass" license_class),
        CipherData::Passport(passport) => slots!(passport,
            "surname" surname, "givenName" given_name, "dateOfBirth" date_of_birth, "sex" sex,
            "birthPlace" birth_place, "nationality" nationality,
            "passportNumber" passport_number, "passportType" passport_type,
            "issuingCountry" issuing_country, "issuingAuthority" issuing_authority,
            "issueDate" issue_date, "expirationDate" expiration_date,
            "nationalIdentificationNumber" national_identification_number),
    }
}

/// The object that holds the kind's own fields, and the blob's name for it.
fn part_name(kind: CipherKind) -> &'static str {
    match kind {
        CipherKind::Login => "login",
        CipherKind::SecureNote => "secureNote",
        CipherKind::Card => "card",
        CipherKind::Identity => "identity",
        CipherKind::SshKey => "sshKey",
        CipherKind::BankAccount => "bankAccount",
        CipherKind::DriversLicense => "driversLicense",
        CipherKind::Passport => "passport",
    }
}

/// Reads texts that are encrypted, or plain inside an opened blob. Remembers
/// whether one failed.
struct Reader<'a> {
    key: Option<&'a SymmetricKey>,
    failed: Cell<bool>,
}

impl Reader<'_> {
    fn secret(&self, from: &Value, name: &str) -> Secret {
        let Some(text) = from.text(name) else {
            return Secret::default();
        };
        let Some(key) = self.key else {
            return text.into();
        };
        match text
            .parse::<EncString>()
            .and_then(|sealed| key.decrypt_text(&sealed))
        {
            Ok(text) => text.as_str().into(),
            Err(_) => {
                self.failed.set(true);
                Secret::default()
            }
        }
    }

    fn string(&self, from: &Value, name: &str) -> String {
        self.secret(from, name).expose().to_owned()
    }

    fn optional(&self, from: &Value, name: &str) -> Option<String> {
        from.part(name).map(|_| self.string(from, name))
    }
}

/// Is the item sealed as one blob?
fn blob(raw: &Value) -> Option<ItemEnvelope> {
    ItemEnvelope::from_json(raw.text("data")?).ok()
}

/// `None` only when it has no id, so it can neither be shown nor deleted.
pub fn read_cipher(raw: &Value, keys: &Keys) -> Option<Cipher> {
    let id = raw.id("id")?;
    let kind = raw.number("type").and_then(CipherKind::from_number);
    let mut cipher = Cipher::new(CipherData::empty(kind.unwrap_or(CipherKind::SecureNote)));
    cipher.id = Some(id);
    cipher.organization_id = raw.id("organizationId");
    cipher.folder_id = raw.id("folderId");
    cipher.collection_ids = raw
        .list("collectionIds")
        .iter()
        .filter_map(|id| id.as_str()?.parse().ok())
        .collect();
    cipher.favorite = raw.flag("favorite").unwrap_or(false);
    cipher.reprompt = raw.number("reprompt").unwrap_or(0) != 0;
    cipher.created_at = raw.date("creationDate");
    cipher.revised_at = raw.date("revisionDate");
    cipher.deleted_at = raw.date("deletedDate");
    cipher.archived_at = raw.date("archivedDate");
    cipher.access = access(raw, cipher.organization_id.is_some());
    // A kind from a newer server is listed, but there is no way to show it.
    cipher.broken = kind.is_none();

    let Ok(key) = keys.item(raw) else {
        cipher.broken = true;
        return Some(cipher);
    };
    let reader = Reader {
        key: Some(&key),
        failed: Cell::new(false),
    };
    for raw in raw.list("attachments") {
        cipher.attachments.push(Attachment {
            id: raw.text("id").unwrap_or_default().to_owned(),
            file_name: reader.string(raw, "fileName"),
            size: raw
                .number("size")
                .and_then(|size| size.try_into().ok())
                .unwrap_or(0),
        });
    }
    // One damaged attachment name does not spoil the item.
    reader.failed.set(false);
    match blob(raw) {
        Some(sealed) => match sealed.open(&key) {
            Ok(mut content) => {
                let reader = Reader {
                    key: None,
                    failed: Cell::new(false),
                };
                let part = content.get("typeData").cloned().unwrap_or(Value::Null);
                read_content(&mut cipher, &content, part, &reader, true);
                wipe(&mut content);
            }
            Err(_) => cipher.broken = true,
        },
        None => {
            let part = kind.and_then(|kind| raw.part(part_name(kind))).cloned();
            read_content(
                &mut cipher,
                raw,
                part.unwrap_or(Value::Null),
                &reader,
                false,
            );
            cipher.broken |= reader.failed.get();
        }
    }
    Some(cipher)
}

fn read_content(
    cipher: &mut Cipher,
    content: &Value,
    mut part: Value,
    reader: &Reader,
    blob: bool,
) {
    cipher.name = reader.string(content, "name");
    cipher.notes = reader.secret(content, "notes");
    for (name, slot) in slots(&mut cipher.data, blob) {
        slot.write(&reader.secret(&part, name));
    }
    if let CipherData::Login(login) = &mut cipher.data {
        login.password_revised_at = part.date("passwordRevisionDate");
        login.autofill_on_page_load = part.flag("autofillOnPageLoad");
        login.http_authentication = part.flag("httpAuthenticationEnabled");
        // A server can put another secret of the item in place of an address,
        // and it would show on the screen. Items with a key of their own carry
        // a checksum against that. The blob is protected as a whole.
        let checked = !blob && content.text("key").is_some();
        login.uris = part
            .list("uris")
            .iter()
            .filter(|raw| {
                !checked || raw.part("uri").is_none() || {
                    let sum = encode_base64(Sha256::digest(reader.secret(raw, "uri").as_bytes()));
                    raw.part("uriChecksum").is_some() && reader.string(raw, "uriChecksum") == sum
                }
            })
            .map(|raw| LoginUri {
                uri: reader.string(raw, "uri"),
                match_rule: raw.number("match").and_then(UriMatch::from_number),
            })
            .collect();
        login.passkeys = part
            .list("fido2Credentials")
            .iter()
            .map(|raw| read_passkey(raw, reader))
            .collect();
    }
    cipher.fields = content
        .list("fields")
        .iter()
        .map(|raw| CustomField {
            name: reader.string(raw, "name"),
            value: match raw.number("type") {
                Some(1) => FieldValue::Hidden(reader.secret(raw, "value")),
                Some(2) => FieldValue::Boolean(reader.string(raw, "value") == "true"),
                Some(3) => FieldValue::Linked(
                    raw.number("linkedId")
                        .and_then(|id| id.try_into().ok())
                        .unwrap_or(0),
                ),
                _ => FieldValue::Text(reader.string(raw, "value")),
            },
        })
        .collect();
    cipher.password_history = content
        .list("passwordHistory")
        .iter()
        .filter_map(|raw| {
            Some(PasswordHistoryEntry {
                password: reader.secret(raw, "password"),
                last_used_at: raw.date("lastUsedDate")?,
            })
        })
        .collect();
    cipher
        .password_history
        .sort_by_key(|entry| std::cmp::Reverse(entry.last_used_at));
    if blob {
        wipe(&mut part);
    }
}

fn read_passkey(raw: &Value, reader: &Reader) -> Passkey {
    // The blob has a number and a boolean where the other form has text.
    let loose = |name: &str| match raw.get(name) {
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        _ => reader.string(raw, name),
    };
    Passkey {
        credential_id: reader.string(raw, "credentialId"),
        key_type: reader.string(raw, "keyType"),
        key_algorithm: reader.string(raw, "keyAlgorithm"),
        key_curve: reader.string(raw, "keyCurve"),
        key_value: reader.secret(raw, "keyValue"),
        rp_id: reader.string(raw, "rpId"),
        rp_name: reader.optional(raw, "rpName"),
        user_handle: reader.optional(raw, "userHandle"),
        user_name: reader.optional(raw, "userName"),
        user_display_name: reader.optional(raw, "userDisplayName"),
        counter: loose("counter"),
        discoverable: loose("discoverable"),
        created_at: raw
            .date("creationDate")
            .unwrap_or(OffsetDateTime::UNIX_EPOCH),
    }
}

/// `manage` depends on the collections and is filled in with them.
fn access(raw: &Value, shared: bool) -> CipherAccess {
    if !shared {
        return CipherAccess::default();
    }
    let edit = raw.flag("edit").unwrap_or(false);
    let permission = |name: &str| raw.part("permissions").and_then(|given| given.flag(name));
    CipherAccess {
        edit,
        view_password: raw.flag("viewPassword").unwrap_or(false),
        delete: permission("delete").unwrap_or(edit),
        restore: permission("restore").unwrap_or(edit),
        manage: false,
    }
}

/// Encrypts texts, or leaves them plain for the blob.
#[derive(Clone, Copy)]
struct Writer<'a>(Option<&'a SymmetricKey>);

impl Writer<'_> {
    fn required(&self, text: &str) -> Result<Value> {
        Ok(Value::String(match self.0 {
            Some(key) => key.encrypt_text(text)?.to_string(),
            None => text.to_owned(),
        }))
    }

    fn text(&self, text: &str) -> Result<Value> {
        if text.is_empty() {
            Ok(Value::Null)
        } else {
            self.required(text)
        }
    }

    fn optional(&self, text: &Option<String>) -> Result<Value> {
        text.as_deref()
            .map_or(Ok(Value::Null), |text| self.required(text))
    }
}

/// What the server adds to an item and does not take back.
const ANSWER_ONLY: [&str; 13] = [
    "id",
    "object",
    "data",
    "edit",
    "viewPassword",
    "permissions",
    "organizationUseTotp",
    "collectionIds",
    "attachments",
    "creationDate",
    "revisionDate",
    "deletedDate",
    "partial",
];

/// The request that stores `cipher`. `old` is what the server has now.
pub fn write_cipher(
    cipher: &Cipher,
    old: Option<&Value>,
    keys: &Keys,
    user: Uuid,
) -> Result<Value> {
    if cipher.broken {
        return Err(Error::Invalid(
            "the item could not be decrypted, so it cannot be saved".into(),
        ));
    }
    let owner = keys.owner(cipher.organization_id)?;
    let old_blob = old.and_then(blob);
    let mut request = old.cloned().unwrap_or_else(|| json!({}));
    for name in ANSWER_ONLY {
        object(&mut request).remove(name);
    }
    let key = match old {
        // The same key, or fields this version does not know become unreadable.
        Some(old) => keys.item(old)?,
        None => {
            let key = SymmetricKey::generate();
            request["key"] = json!(owner.wrap(&key)?.to_string());
            key
        }
    };
    let kind = cipher.kind();
    request["type"] = json!(kind as u8);
    request["organizationId"] = json!(cipher.organization_id);
    request["folderId"] = json!(cipher.folder_id);
    request["favorite"] = json!(cipher.favorite);
    request["reprompt"] = json!(u8::from(cipher.reprompt));
    // Checked by the server, so an item is never stored for the wrong account.
    request["encryptedFor"] = json!(user);
    // Leaving it out would take the item out of the archive.
    request["archivedDate"] = cipher.archived_at.map_or(Value::Null, date);
    if let Some(revised) = cipher.revised_at {
        request["lastKnownRevisionDate"] = date(revised);
    }

    let sealed = old_blob.is_some()
        || (old.is_none() && cipher.organization_id.is_none() && keys.security_version >= 2);
    if sealed {
        let mut content = match &old_blob {
            Some(old) => old.open(&key)?,
            None => json!({}),
        };
        let part = content.get("typeData").cloned().unwrap_or(Value::Null);
        content["typeData"] = write_content(cipher, &mut content, part, Writer(None), true)?;
        let envelope = ItemEnvelope::seal(&content, &key)?;
        wipe(&mut content);
        request["data"] = json!(envelope.to_json());
        for name in [
            "name",
            "notes",
            "fields",
            "passwordHistory",
            part_name(kind),
        ] {
            request[name] = Value::Null;
        }
    } else {
        let part = request.get(part_name(kind)).cloned().unwrap_or(Value::Null);
        request[part_name(kind)] =
            write_content(cipher, &mut request, part, Writer(Some(&key)), false)?;
    }
    Ok(request)
}

/// Fills `content` and returns the object of the item's kind.
fn write_content(
    cipher: &Cipher,
    content: &mut Value,
    mut part: Value,
    writer: Writer,
    blob: bool,
) -> Result<Value> {
    // Fields of a list are matched with their older selves, to keep what
    // this version does not know about them.
    let reader = Reader {
        key: writer.0,
        failed: Cell::new(false),
    };
    let mut old_fields = Old::new(content.list("fields"), "name", &reader);
    let mut old_uris = Old::new(part.list("uris"), "uri", &reader);
    let mut old_passkeys = Old::new(part.list("fido2Credentials"), "credentialId", &reader);

    content["name"] = writer.required(&cipher.name)?;
    content["notes"] = writer.text(&cipher.notes)?;
    content["fields"] = cipher
        .fields
        .iter()
        .map(|field| {
            let (kind, value, linked) = match &field.value {
                FieldValue::Text(text) => (0, writer.text(text)?, None),
                FieldValue::Hidden(text) => (1, writer.text(text)?, None),
                FieldValue::Boolean(on) => (
                    2,
                    writer.required(if *on { "true" } else { "false" })?,
                    None,
                ),
                FieldValue::Linked(id) => (3, Value::Null, Some(*id)),
            };
            let mut raw = old_fields.take(&field.name);
            raw["name"] = writer.text(&field.name)?;
            raw["type"] = json!(kind);
            raw["value"] = value;
            raw["linkedId"] = json!(linked);
            Ok(raw)
        })
        .collect::<Result<_>>()?;
    content["passwordHistory"] = cipher
        .password_history
        .iter()
        .map(|entry| {
            Ok(json!({
                "password": writer.required(&entry.password)?,
                "lastUsedDate": date(entry.last_used_at),
            }))
        })
        .collect::<Result<_>>()?;

    let mut data = cipher.data.clone();
    object(&mut part);
    for (name, slot) in slots(&mut data, blob) {
        // The server insists on every text of an SSH key.
        part[name] = match cipher.kind() {
            CipherKind::SshKey => writer.required(slot.read())?,
            _ => writer.text(slot.read())?,
        };
    }
    if blob {
        part["type"] = json!(part_name(cipher.kind()));
    }
    match &cipher.data {
        CipherData::SecureNote => {
            part[if blob { "secureNoteType" } else { "type" }] = json!(0);
        }
        CipherData::Login(login) => {
            part["passwordRevisionDate"] = login.password_revised_at.map_or(Value::Null, date);
            part["autofillOnPageLoad"] = json!(login.autofill_on_page_load);
            if let Some(on) = login.http_authentication {
                part["httpAuthenticationEnabled"] = json!(on);
            }
            // An older copy of the first address, which the server derives.
            object(&mut part).remove("uri");
            part["uris"] = login
                .uris
                .iter()
                .map(|uri| {
                    let mut raw = old_uris.take(&uri.uri);
                    raw["uri"] = writer.text(&uri.uri)?;
                    raw["match"] = json!(uri.match_rule.map(|rule| rule as u8));
                    if !blob {
                        // Lets clients notice a server that swaps addresses
                        // between items.
                        let sum = encode_base64(Sha256::digest(uri.uri.as_bytes()));
                        raw["uriChecksum"] = writer.required(&sum)?;
                    }
                    Ok(raw)
                })
                .collect::<Result<_>>()?;
            part["fido2Credentials"] = login
                .passkeys
                .iter()
                .map(|passkey| {
                    write_passkey(
                        passkey,
                        old_passkeys.take(&passkey.credential_id),
                        writer,
                        blob,
                    )
                })
                .collect::<Result<_>>()?;
        }
        _ => {}
    }
    Ok(part)
}

fn write_passkey(passkey: &Passkey, mut raw: Value, writer: Writer, blob: bool) -> Result<Value> {
    for (name, text) in [
        ("credentialId", passkey.credential_id.as_str()),
        ("keyType", &passkey.key_type),
        ("keyAlgorithm", &passkey.key_algorithm),
        ("keyCurve", &passkey.key_curve),
        ("keyValue", passkey.key_value.expose()),
        ("rpId", &passkey.rp_id),
    ] {
        raw[name] = writer.required(text)?;
    }
    for (name, text) in [
        ("rpName", &passkey.rp_name),
        ("userHandle", &passkey.user_handle),
        ("userName", &passkey.user_name),
        ("userDisplayName", &passkey.user_display_name),
    ] {
        raw[name] = writer.optional(text)?;
    }
    if blob {
        raw["counter"] = json!(passkey.counter.parse::<u64>().unwrap_or(0));
        raw["discoverable"] = json!(passkey.discoverable == "true");
    } else {
        raw["counter"] = writer.required(&passkey.counter)?;
        raw["discoverable"] = writer.required(&passkey.discoverable)?;
    }
    raw["creationDate"] = date(passkey.created_at);
    Ok(raw)
}

/// The older entries of a list, each handed out once by its decrypted name.
struct Old(Vec<(Secret, Value)>);

impl Old {
    fn new(list: &[Value], name: &str, reader: &Reader) -> Self {
        Self(
            list.iter()
                .map(|raw| (reader.secret(raw, name), raw.clone()))
                .collect(),
        )
    }

    fn take(&mut self, name: &str) -> Value {
        match self.0.iter().position(|(old, _)| old.expose() == name) {
            Some(at) => self.0.remove(at).1,
            None => json!({}),
        }
    }
}

/// The request that gives a personal item to an organization, and the new
/// keys of its attachments. Attachments without a key of their own must have
/// been replaced before.
pub fn share_cipher(raw: &Value, keys: &Keys, organization: Uuid, user: Uuid) -> Result<Value> {
    let target = keys.owner(Some(organization))?;
    if blob(raw).is_some() {
        // Organizations do not have the sealed form. The item key stays, so
        // the attachments do too.
        let mut cipher = read_cipher(raw, keys).ok_or(Error::NotFound)?;
        cipher.organization_id = Some(organization);
        let key = keys.item(raw)?;
        let wrapped = target.wrap(&key)?.to_string();
        let stub = json!({ "organizationId": organization, "key": wrapped });
        let mut request = write_cipher(&cipher, Some(&stub), keys, user)?;
        request["id"] = raw["id"].clone();
        return Ok(request);
    }
    let mut request = raw.clone();
    for name in ANSWER_ONLY.iter().filter(|name| **name != "id") {
        object(&mut request).remove(*name);
    }
    request["organizationId"] = json!(organization);
    request["encryptedFor"] = json!(user);
    request["lastKnownRevisionDate"] = raw["revisionDate"].clone();
    let old = keys.item(raw)?;
    if raw.text("key").is_some() {
        request["key"] = json!(target.wrap(&old)?.to_string());
        return Ok(request);
    }
    let key = SymmetricKey::generate();
    rekey(&mut request, &old, &key)?;
    let mut attachments = Map::new();
    for attachment in raw.list("attachments") {
        let (Some(id), Some(_)) = (attachment.text("id"), attachment.text("key")) else {
            return Err(Error::Invalid(
                "an attachment of the item has no key".into(),
            ));
        };
        let mut new = json!({ "fileName": attachment["fileName"], "key": attachment["key"] });
        rekey(&mut new, &old, &key)?;
        attachments.insert(id.to_owned(), new);
    }
    if !attachments.is_empty() {
        request["attachments2"] = Value::Object(attachments);
    }
    request["key"] = json!(target.wrap(&key)?.to_string());
    Ok(request)
}

/// Encrypts for `to` everything inside that `from` opens. Works on fields
/// this version does not know. Values with the name `key` are keys.
pub fn rekey(value: &mut Value, from: &SymmetricKey, to: &SymmetricKey) -> Result<()> {
    match value {
        Value::Object(map) => {
            for (name, value) in map {
                match value.as_str().map(str::parse::<EncString>) {
                    Some(Ok(sealed)) if name == "key" => {
                        *value = json!(to.wrap(&from.unwrap_key(&sealed)?)?.to_string());
                    }
                    _ => rekey(value, from, to)?,
                }
            }
        }
        Value::Array(list) => {
            for value in list {
                rekey(value, from, to)?;
            }
        }
        Value::String(text) => {
            // Text that only looks encrypted does not open and stays.
            if let Ok(sealed) = text.parse::<EncString>()
                && let Ok(plain) = from.decrypt_text(&sealed)
            {
                *text = to.encrypt_text(&plain)?.to_string();
            }
        }
        _ => {}
    }
    Ok(())
}

/// The history the official clients keep: the last five passwords and hidden
/// fields that were replaced.
pub fn fill_history(new: &mut Cipher, old: &Cipher, now: OffsetDateTime) {
    let mut replaced = Vec::new();
    if let (CipherData::Login(new), Some(old)) = (&mut new.data, old.login())
        && new.password != old.password
    {
        new.password_revised_at = Some(now);
        if !old.password.is_empty() {
            replaced.push(old.password.clone());
        }
    }
    for field in &old.fields {
        let FieldValue::Hidden(value) = &field.value else {
            continue;
        };
        let kept = new.fields.iter().any(|new| {
            new.name == field.name && matches!(&new.value, FieldValue::Hidden(new) if new == value)
        });
        if !kept && !value.is_empty() && !field.name.is_empty() {
            replaced.push(format!("{}: {}", field.name, value.expose()).into());
        }
    }
    let replaced = replaced.into_iter().map(|password| PasswordHistoryEntry {
        password,
        last_used_at: now,
    });
    new.password_history.splice(0..0, replaced);
    new.password_history.truncate(5);
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn keys(version: u64) -> Keys {
        Keys {
            user: SymmetricKey::generate(),
            private: None,
            organizations: HashMap::from([(Uuid::from_u128(7), SymmetricKey::generate())]),
            signing: None,
            security_version: version,
        }
    }

    pub fn full(kind: CipherKind) -> Cipher {
        let mut data = CipherData::empty(kind);
        for (at, (name, slot)) in slots(&mut data, false).into_iter().enumerate() {
            slot.write(&format!("{name} {at} \u{e9}"));
        }
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        if let CipherData::Login(login) = &mut data {
            login.password_revised_at = Some(now);
            login.autofill_on_page_load = Some(true);
            login.http_authentication = Some(true);
            login.uris = vec![
                LoginUri {
                    uri: "https://a.b".into(),
                    match_rule: Some(UriMatch::Host),
                },
                LoginUri {
                    uri: "https://c.d".into(),
                    match_rule: None,
                },
            ];
            login.passkeys = vec![Passkey {
                credential_id: "id".into(),
                key_type: "public-key".into(),
                key_algorithm: "ECDSA".into(),
                key_curve: "P-256".into(),
                key_value: "secret".into(),
                rp_id: "a.b".into(),
                rp_name: None,
                user_handle: Some("handle".into()),
                user_name: Some("alice".into()),
                user_display_name: None,
                counter: "3".into(),
                discoverable: "true".into(),
                created_at: now,
            }];
        }
        let mut cipher = Cipher::new(data);
        cipher.name = "Name".into();
        cipher.notes = "Notes".into();
        cipher.favorite = true;
        cipher.reprompt = true;
        cipher.fields = [
            FieldValue::Text("x".into()),
            FieldValue::Hidden("y".into()),
            FieldValue::Boolean(true),
            FieldValue::Boolean(false),
            FieldValue::Linked(100),
        ]
        .into_iter()
        .map(|value| CustomField {
            name: "f".into(),
            value,
        })
        .collect();
        cipher.password_history = vec![PasswordHistoryEntry {
            password: "old".into(),
            last_used_at: now,
        }];
        cipher
    }

    /// As the server would: takes the request, adds an id, gives it back.
    fn stored(mut request: Value) -> Value {
        request["id"] = json!(Uuid::from_u128(1));
        request
    }

    #[test]
    fn every_kind_survives_in_both_forms() {
        for version in [0, 2] {
            let keys = keys(version);
            for kind in CipherKind::ALL {
                let cipher = full(kind);
                let request = write_cipher(&cipher, None, &keys, Uuid::nil()).unwrap();
                assert_eq!(request["name"].is_null(), version == 2);
                assert!(!request.to_string().contains("Notes"));
                let mut read = read_cipher(&stored(request), &keys).unwrap();
                read.id = None;
                assert_eq!(read, cipher);
            }
        }
    }

    #[test]
    fn unknown_fields_survive_an_edit() {
        for version in [0, 2] {
            let keys = keys(version);
            let mut cipher = full(CipherKind::Login);
            let mut raw = stored(write_cipher(&cipher, None, &keys, Uuid::nil()).unwrap());
            let add = |content: &mut Value, part: &str| {
                content[part]["newer"] = json!("n");
                content[part]["uris"][0]["newer"] = json!("n");
            };
            raw["newer"] = json!({"a": 1});
            let key = keys.item(&raw).unwrap();
            match blob(&raw) {
                Some(sealed) => {
                    let mut content = sealed.open(&key).unwrap();
                    add(&mut content, "typeData");
                    raw["data"] = json!(ItemEnvelope::seal(&content, &key).unwrap().to_json());
                }
                None => add(&mut raw, "login"),
            }
            cipher.name = "Other".into();
            if let CipherData::Login(login) = &mut cipher.data {
                login.uris.reverse();
            }
            let saved = write_cipher(&cipher, Some(&raw), &keys, Uuid::nil()).unwrap();
            assert_eq!(saved["newer"], raw["newer"]);
            let login = match blob(&saved) {
                Some(sealed) => sealed.open(&key).unwrap()["typeData"].clone(),
                None => saved["login"].clone(),
            };
            assert_eq!(login["newer"], "n");
            assert_eq!(login["uris"][1]["newer"], "n");
            assert!(login["uris"][0].get("newer").is_none());
        }
    }

    #[test]
    fn an_address_without_its_checksum_is_left_out() {
        let keys = keys(1);
        let own = SymmetricKey::generate();
        let seal = |text: &str| json!(own.encrypt_text(text).unwrap().to_string());
        let sum = |text: &str| seal(&encode_base64(Sha256::digest(text.as_bytes())));
        let secret = seal("hunter2.example");
        let raw = json!({
            "id": Uuid::from_u128(1), "type": 1, "name": seal("x"),
            "key": keys.user.wrap(&own).unwrap().to_string(),
            "login": { "password": secret, "uris": [
                { "uri": seal("https://a.example"), "uriChecksum": sum("https://a.example") },
                { "uri": secret, "uriChecksum": sum("https://b.example") },
                { "uri": secret },
            ]},
        });
        let cipher = read_cipher(&raw, &keys).unwrap();
        assert!(!cipher.broken);
        let CipherData::Login(login) = cipher.data else {
            panic!("a login");
        };
        let uris: Vec<_> = login.uris.iter().map(|uri| uri.uri.as_str()).collect();
        assert_eq!(uris, ["https://a.example"]);
    }

    #[test]
    fn damaged_items_are_listed_and_marked() {
        let keys = keys(0);
        let good =
            stored(write_cipher(&full(CipherKind::Login), None, &keys, Uuid::nil()).unwrap());
        let broken = |change: &dyn Fn(&mut Value)| {
            let mut raw = good.clone();
            change(&mut raw);
            read_cipher(&raw, &keys).unwrap()
        };
        assert!(!broken(&|_| ()).broken);
        assert!(broken(&|raw| raw["login"]["password"] = json!("2.x|y|z")).broken);
        assert!(broken(&|raw| raw["key"] = raw["name"].clone()).broken);
        assert!(broken(&|raw| raw["organizationId"] = json!(Uuid::from_u128(9))).broken);
        let unknown = broken(&|raw| raw["type"] = json!(99));
        assert!(unknown.broken);
        assert_eq!(unknown.name, "Name");
        assert!(write_cipher(&unknown, Some(&good), &keys, Uuid::nil()).is_err());
        assert!(read_cipher(&json!({"id": "x"}), &keys).is_none());
        for odd in [
            json!({"id": Uuid::nil()}),
            json!({"id": Uuid::nil(), "type": 1, "login": [], "fields": 3}),
        ] {
            read_cipher(&odd, &keys).unwrap();
        }
    }

    #[test]
    fn sharing_changes_the_owner_and_nothing_else() {
        let organization = Uuid::from_u128(7);
        for (version, own_key) in [(0, true), (0, false), (2, true)] {
            let keys = keys(version);
            let cipher = full(CipherKind::Login);
            let mut raw = stored(write_cipher(&cipher, None, &keys, Uuid::nil()).unwrap());
            if !own_key {
                let key = keys.item(&raw).unwrap();
                raw["key"] = Value::Null;
                rekey(&mut raw, &key, &keys.user).unwrap();
                let file_key = SymmetricKey::generate();
                raw["attachments"] = json!([{
                    "id": "a",
                    "fileName": keys.user.encrypt_text("file").unwrap().to_string(),
                    "key": keys.user.wrap(&file_key).unwrap().to_string(),
                }]);
            }
            let shared = share_cipher(&raw, &keys, organization, Uuid::nil()).unwrap();
            assert_eq!(shared["attachments2"].is_object(), !own_key);
            let mut read = read_cipher(&shared, &keys).unwrap();
            assert_eq!(read.organization_id, Some(organization));
            assert!(!read.broken);
            read.id = None;
            read.organization_id = None;
            read.access = CipherAccess::default();
            assert_eq!(read, cipher);
        }
    }

    #[test]
    fn replaced_secrets_go_to_the_history() {
        let old = full(CipherKind::Login);
        let mut new = old.clone();
        let now = OffsetDateTime::now_utc();
        fill_history(&mut new, &old, now);
        assert_eq!(new, old);
        if let CipherData::Login(login) = &mut new.data {
            login.password = "changed".into();
        }
        new.fields.remove(1);
        fill_history(&mut new, &old, now);
        let history: Vec<_> = new
            .password_history
            .iter()
            .map(|entry| entry.password.expose())
            .collect();
        assert_eq!(
            history,
            [old.login().unwrap().password.expose(), "f: y", "old"]
        );
        assert_eq!(new.login().unwrap().password_revised_at, Some(now));
    }
}

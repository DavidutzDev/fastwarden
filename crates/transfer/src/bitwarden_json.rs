//! The JSON form of an item, shared by export and import.
//!
//! The account-encrypted export has the same shape as the plain one, with
//! every text encrypted. So both directions take a function that converts each
//! text, and what is not text (ids, dates, types, switches) stays as it is.

use fastwarden_model::{
    BankAccount, Card, Cipher, CipherData, CipherKind, CustomField, DriversLicense, FieldValue,
    Identity, Login, LoginUri, OffsetDateTime, Passkey, Passport, PasswordHistoryEntry, Secret,
    SshKey, UriMatch, Uuid,
};
use serde_json::{Map, Value, json};

use crate::dates;

/// Builds the JSON object of an item. `text` converts each text that has
/// content.
pub(crate) fn to_json(cipher: &Cipher, text: &mut dyn FnMut(&str) -> String) -> Value {
    let mut t = |value: &str| {
        if value.is_empty() {
            Value::Null
        } else {
            Value::String(text(value))
        }
    };
    let mut item = Map::new();
    let mut put = |key: &str, value: Value| {
        item.insert(key.to_owned(), value);
    };
    put(
        "passwordHistory",
        if cipher.password_history.is_empty() {
            Value::Null
        } else {
            cipher
                .password_history
                .iter()
                .map(|entry| {
                    json!({
                        "lastUsedDate": dates::to_json(entry.last_used_at),
                        "password": t(&entry.password),
                    })
                })
                .collect()
        },
    );
    put("revisionDate", date(cipher.revised_at));
    put("creationDate", date(cipher.created_at));
    put("deletedDate", date(cipher.deleted_at));
    put("archivedDate", date(cipher.archived_at));
    put("id", json!(cipher.id));
    put("organizationId", json!(cipher.organization_id));
    put("folderId", json!(cipher.folder_id));
    put("type", json!(cipher.kind() as i64));
    put("reprompt", json!(u8::from(cipher.reprompt)));
    put("name", Value::String(text_of(t(&cipher.name))));
    put("notes", t(&cipher.notes));
    put("favorite", json!(cipher.favorite));
    let fields: Vec<Value> = cipher
        .fields
        .iter()
        .map(|field| {
            let (kind, value, linked) = match &field.value {
                FieldValue::Text(value) => (0, t(value), None),
                FieldValue::Hidden(value) => (1, t(value), None),
                FieldValue::Boolean(value) => (2, t(if *value { "true" } else { "false" }), None),
                FieldValue::Linked(id) => (3, Value::Null, Some(id)),
            };
            json!({ "name": t(&field.name), "value": value, "type": kind, "linkedId": linked })
        })
        .collect();
    put("fields", Value::Array(fields));
    let (key, data) = match &cipher.data {
        CipherData::Login(login) => ("login", login_to_json(login, &mut t)),
        CipherData::SecureNote => ("secureNote", json!({ "type": 0 })),
        CipherData::Card(card) => (
            "card",
            json!({
                "cardholderName": t(&card.cardholder_name),
                "brand": t(&card.brand),
                "number": t(&card.number),
                "expMonth": t(&card.exp_month),
                "expYear": t(&card.exp_year),
                "code": t(&card.code),
            }),
        ),
        CipherData::Identity(identity) => (
            "identity",
            json!({
                "title": t(&identity.title),
                "firstName": t(&identity.first_name),
                "middleName": t(&identity.middle_name),
                "lastName": t(&identity.last_name),
                "address1": t(&identity.address1),
                "address2": t(&identity.address2),
                "address3": t(&identity.address3),
                "city": t(&identity.city),
                "state": t(&identity.state),
                "postalCode": t(&identity.postal_code),
                "country": t(&identity.country),
                "company": t(&identity.company),
                "email": t(&identity.email),
                "phone": t(&identity.phone),
                "ssn": t(&identity.ssn),
                "username": t(&identity.username),
                "passportNumber": t(&identity.passport_number),
                "licenseNumber": t(&identity.license_number),
            }),
        ),
        CipherData::SshKey(key) => (
            "sshKey",
            json!({
                "privateKey": t(&key.private_key),
                "publicKey": t(&key.public_key),
                "keyFingerprint": t(&key.fingerprint),
            }),
        ),
        CipherData::BankAccount(account) => (
            "bankAccount",
            json!({
                "bankName": t(&account.bank_name),
                "nameOnAccount": t(&account.name_on_account),
                "accountType": t(&account.account_type),
                "accountNumber": t(&account.account_number),
                "routingNumber": t(&account.routing_number),
                "branchNumber": t(&account.branch_number),
                "pin": t(&account.pin),
                "swiftCode": t(&account.swift_code),
                "iban": t(&account.iban),
                "bankContactPhone": t(&account.bank_contact_phone),
            }),
        ),
        CipherData::DriversLicense(license) => (
            "driversLicense",
            json!({
                "firstName": t(&license.first_name),
                "middleName": t(&license.middle_name),
                "lastName": t(&license.last_name),
                "dateOfBirth": t(&license.date_of_birth),
                "licenseNumber": t(&license.license_number),
                "issuingCountry": t(&license.issuing_country),
                "issuingState": t(&license.issuing_state),
                "issueDate": t(&license.issue_date),
                "expirationDate": t(&license.expiration_date),
                "issuingAuthority": t(&license.issuing_authority),
                "licenseClass": t(&license.license_class),
            }),
        ),
        CipherData::Passport(passport) => (
            "passport",
            json!({
                "surname": t(&passport.surname),
                "givenName": t(&passport.given_name),
                "dateOfBirth": t(&passport.date_of_birth),
                "sex": t(&passport.sex),
                "birthPlace": t(&passport.birth_place),
                "nationality": t(&passport.nationality),
                "issuingCountry": t(&passport.issuing_country),
                "passportNumber": t(&passport.passport_number),
                "passportType": t(&passport.passport_type),
                "nationalIdentificationNumber": t(&passport.national_identification_number),
                "issuingAuthority": t(&passport.issuing_authority),
                "issueDate": t(&passport.issue_date),
                "expirationDate": t(&passport.expiration_date),
            }),
        ),
    };
    item.insert(key.to_owned(), data);
    item.insert("collectionIds".to_owned(), json!(cipher.collection_ids));
    Value::Object(item)
}

fn login_to_json(login: &Login, t: &mut dyn FnMut(&str) -> Value) -> Value {
    let passkeys: Vec<Value> = login
        .passkeys
        .iter()
        .map(|key| {
            let mut optional = |value: &Option<String>| t(value.as_deref().unwrap_or_default());
            let (rp_name, user_handle) = (optional(&key.rp_name), optional(&key.user_handle));
            let (user_name, display) = (optional(&key.user_name), optional(&key.user_display_name));
            json!({
                "credentialId": t(&key.credential_id),
                "keyType": t(&key.key_type),
                "keyAlgorithm": t(&key.key_algorithm),
                "keyCurve": t(&key.key_curve),
                "keyValue": t(&key.key_value),
                "rpId": t(&key.rp_id),
                "userHandle": user_handle,
                "userName": user_name,
                "counter": t(&key.counter),
                "rpName": rp_name,
                "userDisplayName": display,
                "discoverable": t(&key.discoverable),
                "creationDate": dates::to_json(key.created_at),
            })
        })
        .collect();
    let uris: Vec<Value> = login
        .uris
        .iter()
        .map(|uri| json!({ "match": uri.match_rule.map(|rule| rule as i64), "uri": t(&uri.uri) }))
        .collect();
    let mut data = json!({
        "uris": uris,
        "fido2Credentials": passkeys,
        "username": t(&login.username),
        "password": t(&login.password),
        "totp": t(&login.totp),
    });
    if let Some(on) = login.http_authentication {
        data["httpAuthenticationEnabled"] = json!(on);
    }
    data
}

fn date(date: Option<OffsetDateTime>) -> Value {
    date.map_or(Value::Null, |date| Value::String(dates::to_json(date)))
}

fn text_of(value: Value) -> String {
    match value {
        Value::String(text) => text,
        _ => String::new(),
    }
}

/// Reads an item. `text` converts each text back; it returns `None` when that
/// fails, which counts in the second result.
///
/// `None` when the item has no known type.
pub(crate) fn from_json(
    item: &Value,
    text: &mut dyn FnMut(&str) -> Option<Secret>,
) -> Option<(Cipher, usize)> {
    let kind = CipherKind::from_number(item.get("type")?.as_i64()?)?;
    let mut reader = Reader { text, failures: 0 };
    let data = reader.data(kind, item);
    let mut cipher = Cipher::new(data);
    cipher.id = id(item, "id");
    cipher.organization_id = id(item, "organizationId");
    cipher.folder_id = id(item, "folderId");
    cipher.collection_ids = list(item, "collectionIds")
        .iter()
        .filter_map(|id| Uuid::parse_str(id.as_str()?).ok())
        .collect();
    cipher.name = reader.plain(item, "name");
    cipher.notes = reader.secret(item, "notes");
    cipher.favorite = item
        .get("favorite")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    cipher.reprompt = item.get("reprompt").and_then(Value::as_i64) == Some(1);
    cipher.fields = list(item, "fields")
        .iter()
        .map(|field| reader.field(field))
        .collect();
    cipher.password_history = list(item, "passwordHistory")
        .iter()
        .map(|entry| PasswordHistoryEntry {
            password: reader.secret(entry, "password"),
            last_used_at: moment(entry, "lastUsedDate").unwrap_or(OffsetDateTime::UNIX_EPOCH),
        })
        .collect();
    cipher.created_at = moment(item, "creationDate");
    cipher.revised_at = moment(item, "revisionDate");
    cipher.deleted_at = moment(item, "deletedDate");
    cipher.archived_at = moment(item, "archivedDate");
    Some((cipher, reader.failures))
}

struct Reader<'a> {
    text: &'a mut dyn FnMut(&str) -> Option<Secret>,
    failures: usize,
}

impl Reader<'_> {
    fn secret(&mut self, object: &Value, key: &str) -> Secret {
        let text = match object.get(key) {
            Some(Value::String(text)) if !text.is_empty() => (self.text)(text),
            // Files edited by hand contain bare numbers.
            Some(Value::Number(number)) => (self.text)(&number.to_string()),
            _ => return Secret::default(),
        };
        text.unwrap_or_else(|| {
            self.failures += 1;
            Secret::default()
        })
    }

    fn plain(&mut self, object: &Value, key: &str) -> String {
        self.secret(object, key).expose().to_owned()
    }

    fn optional(&mut self, object: &Value, key: &str) -> Option<String> {
        Some(self.plain(object, key)).filter(|text| !text.is_empty())
    }

    fn field(&mut self, field: &Value) -> CustomField {
        let value = match field.get("type").and_then(Value::as_i64) {
            Some(1) => FieldValue::Hidden(self.secret(field, "value")),
            Some(2) => FieldValue::Boolean(self.secret(field, "value").expose() == "true"),
            Some(3) => FieldValue::Linked(
                field
                    .get("linkedId")
                    .and_then(Value::as_u64)
                    .and_then(|id| id.try_into().ok())
                    .unwrap_or_default(),
            ),
            _ => FieldValue::Text(self.plain(field, "value")),
        };
        CustomField {
            name: self.plain(field, "name"),
            value,
        }
    }

    fn data(&mut self, kind: CipherKind, item: &Value) -> CipherData {
        let part = |key: &str| item.get(key).unwrap_or(&Value::Null);
        match kind {
            CipherKind::Login => CipherData::Login(self.login(part("login"))),
            CipherKind::SecureNote => CipherData::SecureNote,
            CipherKind::Card => {
                let o = part("card");
                CipherData::Card(Card {
                    cardholder_name: self.plain(o, "cardholderName"),
                    brand: self.plain(o, "brand"),
                    number: self.secret(o, "number"),
                    exp_month: self.plain(o, "expMonth"),
                    exp_year: self.plain(o, "expYear"),
                    code: self.secret(o, "code"),
                })
            }
            CipherKind::Identity => {
                let o = part("identity");
                CipherData::Identity(Box::new(Identity {
                    title: self.plain(o, "title"),
                    first_name: self.plain(o, "firstName"),
                    middle_name: self.plain(o, "middleName"),
                    last_name: self.plain(o, "lastName"),
                    address1: self.plain(o, "address1"),
                    address2: self.plain(o, "address2"),
                    address3: self.plain(o, "address3"),
                    city: self.plain(o, "city"),
                    state: self.plain(o, "state"),
                    postal_code: self.plain(o, "postalCode"),
                    country: self.plain(o, "country"),
                    company: self.plain(o, "company"),
                    email: self.plain(o, "email"),
                    phone: self.plain(o, "phone"),
                    ssn: self.secret(o, "ssn"),
                    username: self.plain(o, "username"),
                    passport_number: self.secret(o, "passportNumber"),
                    license_number: self.secret(o, "licenseNumber"),
                }))
            }
            CipherKind::SshKey => {
                let o = part("sshKey");
                CipherData::SshKey(SshKey {
                    private_key: self.secret(o, "privateKey"),
                    public_key: self.plain(o, "publicKey"),
                    fingerprint: self.plain(o, "keyFingerprint"),
                })
            }
            CipherKind::BankAccount => {
                let o = part("bankAccount");
                CipherData::BankAccount(Box::new(BankAccount {
                    bank_name: self.plain(o, "bankName"),
                    name_on_account: self.plain(o, "nameOnAccount"),
                    account_type: self.plain(o, "accountType"),
                    account_number: self.secret(o, "accountNumber"),
                    routing_number: self.plain(o, "routingNumber"),
                    branch_number: self.plain(o, "branchNumber"),
                    pin: self.secret(o, "pin"),
                    swift_code: self.plain(o, "swiftCode"),
                    iban: self.secret(o, "iban"),
                    bank_contact_phone: self.plain(o, "bankContactPhone"),
                }))
            }
            CipherKind::DriversLicense => {
                let o = part("driversLicense");
                CipherData::DriversLicense(Box::new(DriversLicense {
                    first_name: self.plain(o, "firstName"),
                    middle_name: self.plain(o, "middleName"),
                    last_name: self.plain(o, "lastName"),
                    date_of_birth: self.plain(o, "dateOfBirth"),
                    license_number: self.secret(o, "licenseNumber"),
                    issuing_country: self.plain(o, "issuingCountry"),
                    issuing_state: self.plain(o, "issuingState"),
                    issue_date: self.plain(o, "issueDate"),
                    issuing_authority: self.plain(o, "issuingAuthority"),
                    expiration_date: self.plain(o, "expirationDate"),
                    license_class: self.plain(o, "licenseClass"),
                }))
            }
            CipherKind::Passport => {
                let o = part("passport");
                CipherData::Passport(Box::new(Passport {
                    surname: self.plain(o, "surname"),
                    given_name: self.plain(o, "givenName"),
                    date_of_birth: self.plain(o, "dateOfBirth"),
                    sex: self.plain(o, "sex"),
                    birth_place: self.plain(o, "birthPlace"),
                    nationality: self.plain(o, "nationality"),
                    passport_number: self.secret(o, "passportNumber"),
                    passport_type: self.plain(o, "passportType"),
                    issuing_country: self.plain(o, "issuingCountry"),
                    issuing_authority: self.plain(o, "issuingAuthority"),
                    issue_date: self.plain(o, "issueDate"),
                    expiration_date: self.plain(o, "expirationDate"),
                    national_identification_number: self.secret(o, "nationalIdentificationNumber"),
                }))
            }
        }
    }

    fn login(&mut self, o: &Value) -> Login {
        Login {
            username: self.plain(o, "username"),
            password: self.secret(o, "password"),
            password_revised_at: moment(o, "passwordRevisionDate"),
            totp: self.secret(o, "totp"),
            uris: list(o, "uris")
                .iter()
                .map(|uri| LoginUri {
                    uri: self.plain(uri, "uri"),
                    match_rule: uri
                        .get("match")
                        .and_then(Value::as_i64)
                        .and_then(UriMatch::from_number),
                })
                .filter(|uri| !uri.uri.is_empty())
                .collect(),
            autofill_on_page_load: None,
            http_authentication: o.get("httpAuthenticationEnabled").and_then(Value::as_bool),
            passkeys: list(o, "fido2Credentials")
                .iter()
                .map(|key| Passkey {
                    credential_id: self.plain(key, "credentialId"),
                    key_type: self.plain(key, "keyType"),
                    key_algorithm: self.plain(key, "keyAlgorithm"),
                    key_curve: self.plain(key, "keyCurve"),
                    key_value: self.secret(key, "keyValue"),
                    rp_id: self.plain(key, "rpId"),
                    rp_name: self.optional(key, "rpName"),
                    user_handle: self.optional(key, "userHandle"),
                    user_name: self.optional(key, "userName"),
                    user_display_name: self.optional(key, "userDisplayName"),
                    counter: self.plain(key, "counter"),
                    discoverable: self.plain(key, "discoverable"),
                    created_at: moment(key, "creationDate").unwrap_or(OffsetDateTime::UNIX_EPOCH),
                })
                .collect(),
        }
    }
}

fn list<'a>(object: &'a Value, key: &str) -> &'a [Value] {
    object
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn id(object: &Value, key: &str) -> Option<Uuid> {
    Uuid::parse_str(object.get(key)?.as_str()?).ok()
}

fn moment(object: &Value, key: &str) -> Option<OffsetDateTime> {
    dates::parse(object.get(key)?.as_str()?)
}

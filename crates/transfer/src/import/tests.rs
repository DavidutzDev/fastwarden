//! Files made by hand after the formats, with invented content, and files from
//! real programs where one was at hand. `tests/fixtures/make.py` tells how
//! those were made.

mod hostile;
mod main_formats;
mod small_formats;

use fastwarden_model::{CipherData, FieldValue};

use super::*;

pub(super) fn read(format: &str, file: impl AsRef<[u8]>) -> Imported {
    import(format, file.as_ref(), &mut Options::default())
        .unwrap_or_else(|error| panic!("{format}: {error}"))
}

pub(super) fn fails(format: &str, file: impl AsRef<[u8]>) -> ImportError {
    import(format, file.as_ref(), &mut Options::default()).expect_err(format)
}

/// Compares what was read with a line per item, written by [`show`].
#[track_caller]
pub(super) fn check(format: &str, file: impl AsRef<[u8]>, expected: &[&str]) -> Imported {
    let imported = read(format, file);
    compare(&imported, expected);
    imported
}

#[track_caller]
pub(super) fn compare(imported: &Imported, expected: &[&str]) {
    let shown = show(imported);
    let expected: Vec<&str> = expected.iter().map(|line| line.trim()).collect();
    assert_eq!(shown, expected, "\nread:\n{}\n", shown.join("\n"));
}

/// `login Name [Folder] | user=... | Field=... | *Hidden field=...`
pub(super) fn show(imported: &Imported) -> Vec<String> {
    let line = |(index, cipher): (usize, &Cipher)| {
        let mut parts = vec![format!("{} {}", kind(cipher), cipher.name)];
        for (_, folder) in imported.links.iter().filter(|(item, _)| *item == index) {
            parts[0] += &format!(" [{}]", imported.folders[*folder]);
        }
        let mut push = |name: &str, value: &str| {
            if !value.is_empty() {
                parts.push(format!("{name}={}", value.replace('\n', "⏎")));
            }
        };
        match &cipher.data {
            CipherData::Login(login) => {
                push("user", &login.username);
                push("pass", &login.password);
                push("totp", &login.totp);
                for uri in &login.uris {
                    push("uri", &uri.uri);
                }
            }
            CipherData::SecureNote => {}
            CipherData::Card(card) => {
                push("holder", &card.cardholder_name);
                push("brand", &card.brand);
                push("number", &card.number);
                push("month", &card.exp_month);
                push("year", &card.exp_year);
                push("code", &card.code);
            }
            CipherData::Identity(person) => {
                for (name, value) in [
                    ("title", &*person.title),
                    ("first", &*person.first_name),
                    ("middle", &*person.middle_name),
                    ("last", &*person.last_name),
                    ("address1", &*person.address1),
                    ("address2", &*person.address2),
                    ("address3", &*person.address3),
                    ("city", &*person.city),
                    ("state", &*person.state),
                    ("zip", &*person.postal_code),
                    ("country", &*person.country),
                    ("company", &*person.company),
                    ("email", &*person.email),
                    ("phone", &*person.phone),
                    ("ssn", &*person.ssn),
                    ("user", &*person.username),
                    ("passport", &*person.passport_number),
                    ("license", &*person.license_number),
                ] {
                    push(name, value);
                }
            }
            CipherData::SshKey(key) => push("fingerprint", &key.fingerprint),
            CipherData::BankAccount(bank) => {
                push("bank", &bank.bank_name);
                push("holder", &bank.name_on_account);
                push("type", &bank.account_type);
                push("number", &bank.account_number);
                push("routing", &bank.routing_number);
                push("pin", &bank.pin);
                push("swift", &bank.swift_code);
                push("iban", &bank.iban);
                push("phone", &bank.bank_contact_phone);
            }
            CipherData::DriversLicense(license) => {
                push("first", &license.first_name);
                push("middle", &license.middle_name);
                push("last", &license.last_name);
                push("born", &license.date_of_birth);
                push("number", &license.license_number);
                push("country", &license.issuing_country);
                push("state", &license.issuing_state);
                push("issued", &license.issue_date);
                push("expires", &license.expiration_date);
                push("class", &license.license_class);
            }
            CipherData::Passport(passport) => {
                push("given", &passport.given_name);
                push("surname", &passport.surname);
                push("born", &passport.date_of_birth);
                push("sex", &passport.sex);
                push("birthplace", &passport.birth_place);
                push("nationality", &passport.nationality);
                push("number", &passport.passport_number);
                push("type", &passport.passport_type);
                push("country", &passport.issuing_country);
                push("authority", &passport.issuing_authority);
                push("issued", &passport.issue_date);
                push("expires", &passport.expiration_date);
            }
        }
        for field in &cipher.fields {
            match &field.value {
                FieldValue::Text(text) => push(&field.name, text),
                FieldValue::Hidden(text) => push(&format!("*{}", field.name), text),
                FieldValue::Boolean(value) => push(&field.name, &value.to_string()),
                FieldValue::Linked(id) => push(&field.name, &format!("-> {id}")),
            }
        }
        push("notes", &cipher.notes);
        for old in &cipher.password_history {
            push("old", &old.password);
        }
        let flags = [
            ("favorite", cipher.favorite),
            ("reprompt", cipher.reprompt),
            ("archived", cipher.archived_at.is_some()),
        ];
        parts.extend(
            flags
                .iter()
                .filter(|(_, set)| *set)
                .map(|(name, _)| (*name).to_owned()),
        );
        parts.join(" | ")
    };
    imported.ciphers.iter().enumerate().map(line).collect()
}

fn kind(cipher: &Cipher) -> &'static str {
    match cipher.data {
        CipherData::Login(_) => "login",
        CipherData::SecureNote => "note",
        CipherData::Card(_) => "card",
        CipherData::Identity(_) => "identity",
        CipherData::SshKey(_) => "key",
        CipherData::BankAccount(_) => "bank",
        CipherData::DriversLicense(_) => "license",
        CipherData::Passport(_) => "passport",
    }
}

/// An archive with these files.
pub(super) fn archive(files: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Write;
    let mut archive = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, content) in files {
        archive
            .start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        archive.write_all(content).unwrap();
    }
    archive.finish().unwrap().into_inner()
}

#[test]
fn the_list_is_complete_and_usable() {
    let mut ids: Vec<&str> = formats().iter().map(|format| format.id).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), formats().len(), "an id is there twice");
    let first_other = formats()
        .iter()
        .position(|format| !format.featured)
        .unwrap();
    let (featured, others) = formats().split_at(first_other);
    assert_eq!(featured.len(), 10);
    assert!(others.iter().all(|format| !format.featured));
    assert!(others.is_sorted_by_key(|format| format.name.to_lowercase()));
    for format in formats() {
        assert!(!format.extensions.is_empty() && format.instructions.ends_with('.'));
    }
    assert_eq!(fails("nothing", ""), ImportError::UnknownFormat);
}

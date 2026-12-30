//! What an item has to show, as groups of labeled values. No drawing here.

use fastwarden_core::model::{Cipher, CipherData, CustomField, FieldValue, Identity, Secret};
use fastwarden_transfer::uri;
use gpui_kit::SharedString;

use crate::{format, tr};

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Text(SharedString),
    /// Long text with line breaks.
    Lines(SharedString),
    /// Public, in the mono font: keys and fingerprints.
    Code(SharedString),
    /// Dots until revealed. The text is what is copied; `shown` is grouped or
    /// formatted for the eye.
    Secret {
        text: Secret,
        shown: Secret,
        password: bool,
    },
    /// Hidden from this user by the organization.
    Withheld,
    Totp(Secret),
    Website {
        shown: SharedString,
        full: SharedString,
        open: Option<String>,
        insecure: bool,
    },
    Passkey(SharedString),
    Bool(bool),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    pub label: SharedString,
    pub value: Value,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Group {
    pub title: SharedString,
    pub fields: Vec<Field>,
}

/// Collects the fields that have something in them.
#[derive(Default)]
struct Fields(Vec<Field>);

impl Fields {
    fn push(&mut self, label: SharedString, value: Value) {
        self.0.push(Field { label, value });
    }

    fn text(&mut self, label: SharedString, text: &str) {
        if !text.trim().is_empty() {
            self.push(label, Value::Text(text.to_owned().into()));
        }
    }

    fn date(&mut self, label: SharedString, text: &str) {
        if !text.trim().is_empty() {
            self.push(label, Value::Text(format::stored_date(text)));
        }
    }

    fn secret(&mut self, label: SharedString, text: &Secret) {
        if !text.is_empty() {
            self.push(
                label,
                Value::Secret {
                    text: text.clone(),
                    shown: text.clone(),
                    password: false,
                },
            );
        }
    }

    fn code(&mut self, label: SharedString, text: &str) {
        if !text.is_empty() {
            self.push(label, Value::Code(text.to_owned().into()));
        }
    }

    fn into_group(self, title: SharedString, groups: &mut Vec<Group>) {
        if !self.0.is_empty() {
            groups.push(Group {
                title,
                fields: self.0,
            });
        }
    }
}

/// Everything of `cipher` except attachments, history and dates, which have
/// buttons of their own.
pub fn groups(cipher: &Cipher) -> Vec<Group> {
    let mut groups = Vec::new();
    match &cipher.data {
        CipherData::Login(login) => {
            let mut fields = Fields::default();
            fields.text(tr!("username"), &login.username);
            if !login.password.is_empty() {
                let value = if cipher.access.view_password {
                    Value::Secret {
                        text: login.password.clone(),
                        shown: login.password.clone(),
                        password: true,
                    }
                } else {
                    Value::Withheld
                };
                fields.push(tr!("password"), value);
            }
            if !login.totp.is_empty() {
                fields.push(tr!("totp"), Value::Totp(login.totp.clone()));
            }
            for passkey in &login.passkeys {
                fields.push(
                    tr!("passkey"),
                    Value::Passkey(tr!(
                        "passkey-created",
                        date = format::date_time(passkey.created_at).as_ref()
                    )),
                );
            }
            fields.into_group(tr!("group-login"), &mut groups);

            let mut sites = Fields::default();
            for (at, address) in login.uris.iter().enumerate() {
                let label = if login.uris.len() == 1 {
                    tr!("website")
                } else {
                    tr!("website-number", number = at + 1)
                };
                sites.push(
                    label,
                    Value::Website {
                        shown: uri::display(address).into(),
                        full: address.uri.clone().into(),
                        open: uri::launch_target(address),
                        insecure: is_insecure(&address.uri),
                    },
                );
            }
            sites.into_group(tr!("group-websites"), &mut groups);
        }
        CipherData::SecureNote => {}
        CipherData::Card(card) => {
            let mut fields = Fields::default();
            fields.text(tr!("cardholder"), &card.cardholder_name);
            if !card.number.is_empty() {
                fields.push(
                    tr!("card-number"),
                    Value::Secret {
                        text: card.number.clone(),
                        shown: format::card_number(&card.number).into(),
                        password: false,
                    },
                );
            }
            fields.text(tr!("card-brand"), &card.brand);
            fields.text(
                tr!("card-expires"),
                &expiration(&card.exp_month, &card.exp_year),
            );
            fields.secret(tr!("security-code"), &card.code);
            fields.into_group(tr!("group-card"), &mut groups);
        }
        CipherData::Identity(identity) => identity_groups(identity, &mut groups),
        CipherData::SshKey(key) => {
            let mut fields = Fields::default();
            fields.secret(tr!("private-key"), &key.private_key);
            fields.code(tr!("public-key"), &key.public_key);
            fields.code(tr!("fingerprint"), &key.fingerprint);
            fields.into_group(tr!("group-ssh"), &mut groups);
        }
        CipherData::BankAccount(bank) => {
            let mut fields = Fields::default();
            fields.text(tr!("bank-name"), &bank.bank_name);
            fields.text(tr!("name-on-account"), &bank.name_on_account);
            fields.text(tr!("account-type"), &account_type(&bank.account_type));
            fields.secret(tr!("account-number"), &bank.account_number);
            fields.text(tr!("routing-number"), &bank.routing_number);
            fields.text(tr!("branch-number"), &bank.branch_number);
            fields.secret(tr!("pin"), &bank.pin);
            fields.text(tr!("swift-code"), &bank.swift_code);
            fields.secret(tr!("iban"), &bank.iban);
            fields.text(tr!("bank-phone"), &bank.bank_contact_phone);
            fields.into_group(tr!("group-bank"), &mut groups);
        }
        CipherData::DriversLicense(license) => {
            let mut fields = Fields::default();
            fields.text(
                tr!("full-name"),
                &joined(&[
                    &license.first_name,
                    &license.middle_name,
                    &license.last_name,
                ]),
            );
            fields.date(tr!("birth-date"), &license.date_of_birth);
            fields.secret(tr!("license-number"), &license.license_number);
            fields.text(tr!("license-class"), &license.license_class);
            fields.text(tr!("issuing-country"), &license.issuing_country);
            fields.text(tr!("issuing-state"), &license.issuing_state);
            fields.text(tr!("issuing-authority"), &license.issuing_authority);
            fields.date(tr!("issue-date"), &license.issue_date);
            fields.date(tr!("expiration-date"), &license.expiration_date);
            fields.into_group(tr!("group-license"), &mut groups);
        }
        CipherData::Passport(passport) => {
            let mut fields = Fields::default();
            fields.text(tr!("surname"), &passport.surname);
            fields.text(tr!("given-names"), &passport.given_name);
            fields.date(tr!("birth-date"), &passport.date_of_birth);
            fields.text(tr!("sex"), &passport.sex);
            fields.text(tr!("birth-place"), &passport.birth_place);
            fields.text(tr!("nationality"), &passport.nationality);
            fields.secret(tr!("passport-number"), &passport.passport_number);
            fields.text(tr!("passport-type"), &passport.passport_type);
            fields.secret(tr!("national-id"), &passport.national_identification_number);
            fields.text(tr!("issuing-country"), &passport.issuing_country);
            fields.text(tr!("issuing-authority"), &passport.issuing_authority);
            fields.date(tr!("issue-date"), &passport.issue_date);
            fields.date(tr!("expiration-date"), &passport.expiration_date);
            fields.into_group(tr!("group-passport"), &mut groups);
        }
    }

    if !cipher.notes.is_empty() {
        let mut fields = Fields::default();
        fields.push(
            tr!("notes-label"),
            Value::Lines(cipher.notes.expose().to_owned().into()),
        );
        fields.into_group(tr!("group-notes"), &mut groups);
    }

    let mut custom = Fields::default();
    for field in &cipher.fields {
        custom.push(custom_label(field), custom_value(field, cipher));
    }
    custom.into_group(tr!("group-custom"), &mut groups);
    groups
}

fn identity_groups(identity: &Identity, groups: &mut Vec<Group>) {
    let mut personal = Fields::default();
    personal.text(
        tr!("full-name"),
        &joined(&[
            &identity.title,
            &identity.first_name,
            &identity.middle_name,
            &identity.last_name,
        ]),
    );
    personal.text(tr!("username"), &identity.username);
    personal.text(tr!("company"), &identity.company);
    personal.into_group(tr!("group-personal"), groups);

    let mut numbers = Fields::default();
    numbers.secret(tr!("ssn"), &identity.ssn);
    numbers.secret(tr!("passport-number"), &identity.passport_number);
    numbers.secret(tr!("license-number"), &identity.license_number);
    numbers.into_group(tr!("group-identification"), groups);

    let mut contact = Fields::default();
    contact.text(tr!("email"), &identity.email);
    contact.text(tr!("phone"), &identity.phone);
    let place = joined(&[&identity.postal_code, &identity.city]);
    let lines = [
        &identity.address1,
        &identity.address2,
        &identity.address3,
        &place,
        &identity.state,
        &identity.country,
    ];
    let address = lines
        .into_iter()
        .filter(|line| !line.trim().is_empty())
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");
    if !address.is_empty() {
        contact.push(tr!("address"), Value::Lines(address.into()));
    }
    contact.into_group(tr!("group-contact"), groups);
}

fn joined(parts: &[&String]) -> String {
    parts
        .iter()
        .map(|part| part.trim())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// `03/2028`, or whichever half there is.
fn expiration(month: &str, year: &str) -> String {
    match (month.trim(), year.trim()) {
        ("", year) => year.to_owned(),
        (month, "") => month.to_owned(),
        (month, year) => format!("{month:0>2}/{year}"),
    }
}

/// An address that sends the password in the clear. Machines on this computer
/// have no network to listen on.
fn is_insecure(address: &str) -> bool {
    address.starts_with("http://")
        && uri::host(address).is_some_and(|host| host != "localhost" && !host.starts_with("127."))
}

fn custom_label(field: &CustomField) -> SharedString {
    if field.name.trim().is_empty() {
        tr!("no-name")
    } else {
        field.name.clone().into()
    }
}

fn custom_value(field: &CustomField, cipher: &Cipher) -> Value {
    match &field.value {
        FieldValue::Text(text) if text.contains('\n') => Value::Lines(text.clone().into()),
        FieldValue::Text(text) => Value::Text(text.clone().into()),
        FieldValue::Hidden(_) if !cipher.access.view_password => Value::Withheld,
        FieldValue::Hidden(text) => Value::Secret {
            text: text.clone(),
            shown: text.clone(),
            password: false,
        },
        FieldValue::Boolean(on) => Value::Bool(*on),
        FieldValue::Linked(number) => linked(*number, cipher),
    }
}

/// The value a linked field mirrors. The numbers are the server's.
fn linked(number: u32, cipher: &Cipher) -> Value {
    let text = |text: &str| Value::Text(text.to_owned().into());
    let secret = |text: &Secret, password: bool| {
        if cipher.access.view_password {
            Value::Secret {
                text: text.clone(),
                shown: text.clone(),
                password,
            }
        } else {
            Value::Withheld
        }
    };
    match (number, &cipher.data) {
        (100, CipherData::Login(login)) => text(&login.username),
        (101, CipherData::Login(login)) => secret(&login.password, true),
        (300, CipherData::Card(card)) => text(&card.cardholder_name),
        (301, CipherData::Card(card)) => text(&card.exp_month),
        (302, CipherData::Card(card)) => text(&card.exp_year),
        (303, CipherData::Card(card)) => secret(&card.code, false),
        (304, CipherData::Card(card)) => text(&card.brand),
        (305, CipherData::Card(card)) => secret(&card.number, false),
        (400, CipherData::Identity(identity)) => text(&identity.title),
        (401, CipherData::Identity(identity)) => text(&identity.middle_name),
        (402, CipherData::Identity(identity)) => text(&identity.address1),
        (403, CipherData::Identity(identity)) => text(&identity.address2),
        (404, CipherData::Identity(identity)) => text(&identity.address3),
        (405, CipherData::Identity(identity)) => text(&identity.city),
        (406, CipherData::Identity(identity)) => text(&identity.state),
        (407, CipherData::Identity(identity)) => text(&identity.postal_code),
        (408, CipherData::Identity(identity)) => text(&identity.country),
        (409, CipherData::Identity(identity)) => text(&identity.company),
        (410, CipherData::Identity(identity)) => text(&identity.email),
        (411, CipherData::Identity(identity)) => text(&identity.phone),
        (412, CipherData::Identity(identity)) => secret(&identity.ssn, false),
        (413, CipherData::Identity(identity)) => text(&identity.username),
        (414, CipherData::Identity(identity)) => secret(&identity.passport_number, false),
        (415, CipherData::Identity(identity)) => secret(&identity.license_number, false),
        (416, CipherData::Identity(identity)) => text(&identity.first_name),
        (417, CipherData::Identity(identity)) => text(&identity.last_name),
        (418, CipherData::Identity(identity)) => text(&joined(&[
            &identity.title,
            &identity.first_name,
            &identity.middle_name,
            &identity.last_name,
        ])),
        _ => Value::Text(tr!("linked-missing")),
    }
}

/// The server stores a key. What it does not know is shown as it is.
pub fn account_type(key: &str) -> SharedString {
    match key {
        "checking" => tr!("bank-checking"),
        "savings" => tr!("bank-savings"),
        "certificateOfDeposit" => tr!("bank-certificate"),
        "lineOfCredit" => tr!("bank-credit-line"),
        "investmentBrokerage" => tr!("bank-investment"),
        "moneyMarket" => tr!("bank-money-market"),
        "other" => tr!("bank-other"),
        other => other.to_owned().into(),
    }
}

#[cfg(test)]
mod tests {
    use fastwarden_core::model::{Card, CipherKind, Login, LoginUri};

    use super::*;

    #[test]
    fn empty_items_have_no_groups() {
        for kind in CipherKind::ALL {
            assert_eq!(
                groups(&Cipher::new(CipherData::empty(kind))),
                [],
                "{kind:?}"
            );
        }
    }

    #[test]
    fn a_hidden_password_never_reaches_the_view() {
        let login = Login {
            password: "secret".into(),
            ..Login::default()
        };
        let mut cipher = Cipher::new(CipherData::Login(login));
        cipher.access.view_password = false;
        cipher.fields.push(CustomField {
            name: "x".into(),
            value: FieldValue::Hidden("secret".into()),
        });
        cipher.fields.push(CustomField {
            name: "y".into(),
            value: FieldValue::Linked(101),
        });
        let values: Vec<_> = groups(&cipher)
            .into_iter()
            .flat_map(|group| group.fields)
            .map(|f| f.value)
            .collect();
        assert_eq!(values, [Value::Withheld, Value::Withheld, Value::Withheld]);
    }

    #[test]
    fn cards_and_addresses() {
        assert_eq!(expiration("3", "2028"), "03/2028");
        assert_eq!(expiration("", "2028"), "2028");
        assert!(is_insecure("http://example.org/login"));
        assert!(!is_insecure("https://example.org") && !is_insecure("http://localhost:8080"));
        let card = Card {
            number: "4111111111111111".into(),
            ..Card::default()
        };
        let groups = groups(&Cipher::new(CipherData::Card(card)));
        let Value::Secret { text, shown, .. } = &groups[0].fields[0].value else {
            panic!()
        };
        assert_eq!(
            (text.expose(), shown.expose()),
            ("4111111111111111", "4111 1111 1111 1111")
        );
    }

    #[test]
    fn a_link_to_nothing_says_so() {
        let mut cipher = Cipher::new(CipherData::Login(Login {
            uris: vec![LoginUri {
                uri: "not a url".into(),
                match_rule: None,
            }],
            ..Login::default()
        }));
        cipher.fields.push(CustomField {
            name: "z".into(),
            value: FieldValue::Linked(9999),
        });
        assert_eq!(groups(&cipher).len(), 2);
    }
}

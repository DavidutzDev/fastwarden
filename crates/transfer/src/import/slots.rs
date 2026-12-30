//! One name for each value an item can have, so that a format only has to say
//! which of its columns or fields is which.

use fastwarden_model::{CipherData, Secret};

use super::{
    item::{Item, account_type, day, split_name},
    simple::keep,
};

enum Slot<'a> {
    Text(&'a mut String),
    Secret(&'a mut Secret),
}

/// Pairs of a name in the file, in lower case, and a slot.
pub(super) type Names = &'static [(&'static str, &'static str)];

pub(super) fn slot_of(names: Names, name: &str) -> &'static str {
    let name = name.trim().to_lowercase();
    names
        .iter()
        .find(|(known, _)| *known == name)
        .map_or("", |(_, slot)| slot)
}

impl Item {
    /// Puts a value in its place, or keeps it as a field when the item has no
    /// such place or it is taken.
    pub(super) fn put(&mut self, slot: &str, label: &str, value: &str) {
        if !self.set(slot, value) {
            keep(self, label, value);
        }
    }

    /// Like [`put`](Self::put), for a value the file marks as secret.
    pub(super) fn put_hidden(&mut self, slot: &str, label: &str, value: &str) {
        if !self.set(slot, value) {
            self.hidden(label, value);
        }
    }

    /// Whether the value has found its place. An empty value always has.
    pub(super) fn set(&mut self, slot: &str, value: &str) -> bool {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return true;
        }
        match (slot, &self.cipher.data) {
            ("", _) => return false,
            ("notes", _) => {
                self.notes(value);
                return true;
            }
            ("username", CipherData::Login(_)) => {
                self.username(value);
                return true;
            }
            ("password", CipherData::Login(_)) => {
                self.password(value);
                return true;
            }
            ("totp", CipherData::Login(_)) => {
                self.totp(value);
                return true;
            }
            ("uri", CipherData::Login(_)) => {
                self.uri(value);
                return true;
            }
            ("expiry", CipherData::Card(card)) => {
                let empty = card.exp_month.is_empty() && card.exp_year.is_empty();
                return empty && {
                    self.expiry(value);
                    true
                };
            }
            ("name", _) => return self.set_name(trimmed),
            _ => {}
        }
        match self.slot(slot) {
            Some(Slot::Text(target)) if target.is_empty() => {
                *target = match slot {
                    "born" | "issued" | "expires" => day(trimmed),
                    "account type" => account_type(trimmed),
                    "exp month" => trimmed.trim_start_matches('0').to_owned(),
                    "exp year" if trimmed.len() == 2 => format!("20{trimmed}"),
                    _ => trimmed.to_owned(),
                };
                // The kind of account may say more than the list of kinds.
                slot != "account type" || target != "other"
            }
            Some(Slot::Text(target)) => target == trimmed,
            Some(Slot::Secret(target)) if target.is_empty() => {
                *target = value.into();
                true
            }
            Some(Slot::Secret(target)) => target.expose() == value,
            None => false,
        }
    }

    fn set_name(&mut self, value: &str) -> bool {
        let (first, middle, last) = split_name(value);
        let (targets, values) = match &mut self.cipher.data {
            CipherData::Identity(identity) => (
                [
                    &mut identity.first_name,
                    &mut identity.middle_name,
                    &mut identity.last_name,
                ],
                [first, middle, last],
            ),
            CipherData::DriversLicense(license) => (
                [
                    &mut license.first_name,
                    &mut license.middle_name,
                    &mut license.last_name,
                ],
                [first, middle, last],
            ),
            CipherData::Passport(passport) if passport.given_name.is_empty() => {
                if !passport.surname.is_empty() {
                    return false;
                }
                passport.given_name = [first, middle].join(" ").trim().to_owned();
                passport.surname = last;
                return true;
            }
            CipherData::Card(card) if card.cardholder_name.is_empty() => {
                card.cardholder_name = value.to_owned();
                return true;
            }
            CipherData::BankAccount(account) if account.name_on_account.is_empty() => {
                account.name_on_account = value.to_owned();
                return true;
            }
            _ => return false,
        };
        if targets.iter().any(|target| !target.is_empty()) {
            return false;
        }
        for (target, value) in targets.into_iter().zip(values) {
            *target = value;
        }
        true
    }

    fn slot(&mut self, slot: &str) -> Option<Slot<'_>> {
        use Slot::{Secret, Text};
        Some(match &mut self.cipher.data {
            CipherData::Login(_) | CipherData::SecureNote => return None,
            CipherData::Card(card) => match slot {
                "number" => Secret(&mut card.number),
                "code" => Secret(&mut card.code),
                "brand" => Text(&mut card.brand),
                "exp month" => Text(&mut card.exp_month),
                "exp year" => Text(&mut card.exp_year),
                _ => return None,
            },
            CipherData::Identity(identity) => match slot {
                "title" => Text(&mut identity.title),
                "first" => Text(&mut identity.first_name),
                "middle" => Text(&mut identity.middle_name),
                "last" => Text(&mut identity.last_name),
                "address1" => Text(&mut identity.address1),
                "address2" => Text(&mut identity.address2),
                "address3" => Text(&mut identity.address3),
                "city" => Text(&mut identity.city),
                "state" => Text(&mut identity.state),
                "zip" => Text(&mut identity.postal_code),
                "country" => Text(&mut identity.country),
                "company" => Text(&mut identity.company),
                "email" => Text(&mut identity.email),
                "phone" => Text(&mut identity.phone),
                "username" => Text(&mut identity.username),
                "ssn" => Secret(&mut identity.ssn),
                "passport" => Secret(&mut identity.passport_number),
                "license" => Secret(&mut identity.license_number),
                _ => return None,
            },
            CipherData::SshKey(key) => match slot {
                "private key" => Secret(&mut key.private_key),
                "public key" => Text(&mut key.public_key),
                "fingerprint" => Text(&mut key.fingerprint),
                _ => return None,
            },
            CipherData::BankAccount(account) => match slot {
                "bank" => Text(&mut account.bank_name),
                "account type" => Text(&mut account.account_type),
                "number" => Secret(&mut account.account_number),
                "routing" => Text(&mut account.routing_number),
                "branch" => Text(&mut account.branch_number),
                "pin" => Secret(&mut account.pin),
                "swift" => Text(&mut account.swift_code),
                "iban" => Secret(&mut account.iban),
                "phone" => Text(&mut account.bank_contact_phone),
                _ => return None,
            },
            CipherData::DriversLicense(license) => match slot {
                "first" => Text(&mut license.first_name),
                "middle" => Text(&mut license.middle_name),
                "last" => Text(&mut license.last_name),
                "born" => Text(&mut license.date_of_birth),
                "number" => Secret(&mut license.license_number),
                "country" => Text(&mut license.issuing_country),
                "state" => Text(&mut license.issuing_state),
                "issued" => Text(&mut license.issue_date),
                "authority" => Text(&mut license.issuing_authority),
                "expires" => Text(&mut license.expiration_date),
                "class" => Text(&mut license.license_class),
                _ => return None,
            },
            CipherData::Passport(passport) => match slot {
                "first" => Text(&mut passport.given_name),
                "last" => Text(&mut passport.surname),
                "born" => Text(&mut passport.date_of_birth),
                "sex" => Text(&mut passport.sex),
                "birth place" => Text(&mut passport.birth_place),
                "nationality" => Text(&mut passport.nationality),
                "number" => Secret(&mut passport.passport_number),
                "type" => Text(&mut passport.passport_type),
                "country" => Text(&mut passport.issuing_country),
                "authority" => Text(&mut passport.issuing_authority),
                "issued" => Text(&mut passport.issue_date),
                "expires" => Text(&mut passport.expiration_date),
                "national id" => Secret(&mut passport.national_identification_number),
                _ => return None,
            },
        })
    }

    pub(super) fn bank(name: &str) -> Self {
        Self::new(name, CipherData::BankAccount(Box::default()))
    }

    pub(super) fn license(name: &str) -> Self {
        Self::new(name, CipherData::DriversLicense(Box::default()))
    }

    pub(super) fn passport(name: &str) -> Self {
        Self::new(name, CipherData::Passport(Box::default()))
    }

    /// An SSH key in any format [`crate::ssh_keys`] reads. Text that is not
    /// one stays as a hidden note.
    pub(super) fn ssh_key(name: &str, private_key: &str) -> Self {
        match crate::ssh_keys::import(private_key, None) {
            Ok(key) => Self::new(name, CipherData::SshKey(key)),
            Err(_) => {
                let mut item = Self::note(name);
                item.hidden("Private key", private_key);
                item
            }
        }
    }
}

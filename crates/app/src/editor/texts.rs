//! The names of fields, kinds and problems.

use fastwarden_core::model::{CipherKind, UriMatch};
use gpui_kit::SharedString;

use super::form::{Problem, Section, Slot};
use crate::tr;

pub fn new_title(kind: CipherKind) -> SharedString {
    match kind {
        CipherKind::Login => tr!("new-login"),
        CipherKind::Card => tr!("new-card"),
        CipherKind::Identity => tr!("new-identity"),
        CipherKind::SecureNote => tr!("new-note"),
        CipherKind::SshKey => tr!("new-ssh-key"),
        CipherKind::BankAccount => tr!("new-bank-account"),
        CipherKind::DriversLicense => tr!("new-license"),
        CipherKind::Passport => tr!("new-passport"),
    }
}

pub fn edit_title(kind: CipherKind) -> SharedString {
    match kind {
        CipherKind::Login => tr!("edit-login"),
        CipherKind::Card => tr!("edit-card"),
        CipherKind::Identity => tr!("edit-identity"),
        CipherKind::SecureNote => tr!("edit-note"),
        CipherKind::SshKey => tr!("edit-ssh-key"),
        CipherKind::BankAccount => tr!("edit-bank-account"),
        CipherKind::DriversLicense => tr!("edit-license"),
        CipherKind::Passport => tr!("edit-passport"),
    }
}

pub fn save_action(kind: CipherKind) -> SharedString {
    match kind {
        CipherKind::Login => tr!("save-login"),
        CipherKind::Card => tr!("save-card"),
        CipherKind::Identity => tr!("save-identity"),
        CipherKind::SecureNote => tr!("save-note"),
        CipherKind::SshKey => tr!("save-ssh-key"),
        CipherKind::BankAccount => tr!("save-bank-account"),
        CipherKind::DriversLicense => tr!("save-license"),
        CipherKind::Passport => tr!("save-passport"),
    }
}

pub fn section(section: Section) -> SharedString {
    match section {
        Section::Login => tr!("group-login"),
        Section::Card => tr!("group-card"),
        Section::Personal => tr!("group-personal"),
        Section::Identification => tr!("group-identification"),
        Section::Contact => tr!("group-contact"),
        Section::Ssh => tr!("group-ssh"),
        Section::Bank => tr!("group-bank"),
        Section::License => tr!("group-license"),
        Section::Passport => tr!("group-passport"),
    }
}

pub fn label(slot: Slot) -> SharedString {
    match slot {
        Slot::Name => tr!("item-name"),
        Slot::Notes => tr!("group-notes"),
        Slot::Username => tr!("username"),
        Slot::Password => tr!("password"),
        Slot::Totp => tr!("totp-key"),
        Slot::Cardholder => tr!("cardholder"),
        Slot::CardNumber => tr!("card-number"),
        Slot::Brand => tr!("card-brand"),
        Slot::ExpMonth => tr!("expires-month"),
        Slot::ExpYear => tr!("expires-year"),
        Slot::CardCode => tr!("security-code"),
        Slot::Title => tr!("name-title"),
        Slot::FirstName => tr!("first-name"),
        Slot::MiddleName => tr!("middle-name"),
        Slot::LastName => tr!("last-name"),
        Slot::Company => tr!("company"),
        Slot::Ssn => tr!("ssn"),
        Slot::PassportNumber => tr!("passport-number"),
        Slot::LicenseNumber => tr!("license-number"),
        Slot::Email => tr!("email"),
        Slot::Phone => tr!("phone"),
        Slot::Address1 => tr!("address-line", number = 1),
        Slot::Address2 => tr!("address-line", number = 2),
        Slot::Address3 => tr!("address-line", number = 3),
        Slot::PostalCode => tr!("postal-code"),
        Slot::City => tr!("city"),
        Slot::State => tr!("state"),
        Slot::Country => tr!("country"),
        Slot::PrivateKey => tr!("private-key"),
        Slot::PublicKey => tr!("public-key"),
        Slot::Fingerprint => tr!("fingerprint"),
        Slot::BankName => tr!("bank-name"),
        Slot::NameOnAccount => tr!("name-on-account"),
        Slot::AccountType => tr!("account-type"),
        Slot::AccountNumber => tr!("account-number"),
        Slot::RoutingNumber => tr!("routing-number"),
        Slot::BranchNumber => tr!("branch-number"),
        Slot::Pin => tr!("pin"),
        Slot::SwiftCode => tr!("swift-code"),
        Slot::Iban => tr!("iban"),
        Slot::BankPhone => tr!("bank-phone"),
        Slot::BirthDate => tr!("birth-date"),
        Slot::LicenseClass => tr!("license-class"),
        Slot::IssuingCountry => tr!("issuing-country"),
        Slot::IssuingState => tr!("issuing-state"),
        Slot::IssuingAuthority => tr!("issuing-authority"),
        Slot::IssueDate => tr!("issue-date"),
        Slot::ExpirationDate => tr!("expiration-date"),
        Slot::Surname => tr!("surname"),
        Slot::GivenNames => tr!("given-names"),
        Slot::Sex => tr!("sex"),
        Slot::BirthPlace => tr!("birth-place"),
        Slot::Nationality => tr!("nationality"),
        Slot::PassportType => tr!("passport-type"),
        Slot::NationalId => tr!("national-id"),
    }
}

/// What a linked field points at.
pub fn link(number: u32) -> SharedString {
    match super::form::link_slot(number) {
        Some(slot) => label(slot),
        None if number == 418 => tr!("full-name"),
        None => tr!("linked-missing"),
    }
}

pub fn problem(problem: Problem) -> SharedString {
    match problem {
        Problem::NameMissing => tr!("item-needs-name"),
        Problem::TotpInvalid => tr!("totp-invalid"),
        Problem::DateInvalid => tr!("date-invalid"),
        Problem::YearInvalid => tr!("year-invalid"),
        Problem::KeyMissing => tr!("key-missing"),
        Problem::CollectionMissing => tr!("assign-needs-one"),
        Problem::OwnerForbidden => tr!("owner-forbidden"),
        Problem::FieldNameMissing => tr!("field-needs-name"),
    }
}

pub fn rule(rule: Option<UriMatch>) -> SharedString {
    match rule {
        None => tr!("match-default"),
        Some(UriMatch::Domain) => tr!("match-domain"),
        Some(UriMatch::Host) => tr!("match-host"),
        Some(UriMatch::StartsWith) => tr!("match-starts"),
        Some(UriMatch::Exact) => tr!("match-exact"),
        Some(UriMatch::RegularExpression) => tr!("match-expression"),
        Some(UriMatch::Never) => tr!("match-never"),
    }
}

/// Why a rule can hand the password to the wrong site.
pub fn rule_risk(rule: Option<UriMatch>) -> Option<SharedString> {
    match rule {
        Some(UriMatch::StartsWith) => Some(tr!("match-starts-risk")),
        Some(UriMatch::RegularExpression) => Some(tr!("match-expression-risk")),
        _ => None,
    }
}

//! The item being written, and what saving it takes. No interface here.
//!
//! The draft is a whole [`Cipher`]. A field writes to it only when the user
//! changes that field, so a value the editor does not understand, or does not
//! show, is saved as it was.

use fastwarden_core::model::{
    Cipher, CipherAccess, CipherData, CipherKind, CustomField, FieldValue, LoginUri, SshKey, Uuid,
};
use fastwarden_transfer::totp::Totp;

/// A value that is text. The same name serves several kinds where it means the
/// same thing.
macro_rules! slots {
    ($($kind:ident { $($section:ident [ $($slot:ident $field:ident),* ])* })*) => {
        /// The slots of a kind by section, in the order the editor shows them.
        pub fn sections(kind: CipherKind) -> &'static [(Section, &'static [Slot])] {
            match kind {
                $(CipherKind::$kind => &[$((Section::$section, &[$(Slot::$slot),*])),*],)*
                CipherKind::SecureNote => &[],
            }
        }

        /// `None` when this kind has no such value.
        pub fn read(slot: Slot, cipher: &Cipher) -> Option<&str> {
            match (slot, &cipher.data) {
                (Slot::Name, _) => Some(&cipher.name),
                (Slot::Notes, _) => Some(&cipher.notes),
                $($($((Slot::$slot, CipherData::$kind(data)) => Some(&data.$field[..]),)*)*)*
                _ => None,
            }
        }

        pub fn write(slot: Slot, cipher: &mut Cipher, text: &str) {
            match (slot, &mut cipher.data) {
                (Slot::Name, _) => cipher.name = text.into(),
                (Slot::Notes, _) => cipher.notes = text.into(),
                $($($((Slot::$slot, CipherData::$kind(data)) => data.$field = text.into(),)*)*)*
                _ => {}
            }
        }
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Slot {
    Name,
    Notes,
    Username,
    Password,
    Totp,
    Cardholder,
    CardNumber,
    Brand,
    ExpMonth,
    ExpYear,
    CardCode,
    Title,
    FirstName,
    MiddleName,
    LastName,
    Company,
    Ssn,
    PassportNumber,
    LicenseNumber,
    Email,
    Phone,
    Address1,
    Address2,
    Address3,
    PostalCode,
    City,
    State,
    Country,
    PrivateKey,
    PublicKey,
    Fingerprint,
    BankName,
    NameOnAccount,
    AccountType,
    AccountNumber,
    RoutingNumber,
    BranchNumber,
    Pin,
    SwiftCode,
    Iban,
    BankPhone,
    BirthDate,
    LicenseClass,
    IssuingCountry,
    IssuingState,
    IssuingAuthority,
    IssueDate,
    ExpirationDate,
    Surname,
    GivenNames,
    Sex,
    BirthPlace,
    Nationality,
    PassportType,
    NationalId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Section {
    Login,
    Card,
    Personal,
    Identification,
    Contact,
    Ssh,
    Bank,
    License,
    Passport,
}

slots! {
    Login {
        Login [Username username, Password password, Totp totp]
    }
    Card {
        Card [
            Cardholder cardholder_name, CardNumber number, Brand brand,
            ExpMonth exp_month, ExpYear exp_year, CardCode code
        ]
    }
    Identity {
        Personal [
            Title title, FirstName first_name, MiddleName middle_name, LastName last_name,
            Username username, Company company
        ]
        Identification [
            Ssn ssn, PassportNumber passport_number, LicenseNumber license_number
        ]
        Contact [
            Email email, Phone phone, Address1 address1, Address2 address2, Address3 address3,
            PostalCode postal_code, City city, State state, Country country
        ]
    }
    SshKey {
        Ssh [PrivateKey private_key, PublicKey public_key, Fingerprint fingerprint]
    }
    BankAccount {
        Bank [
            BankName bank_name, NameOnAccount name_on_account, AccountType account_type,
            AccountNumber account_number, RoutingNumber routing_number,
            BranchNumber branch_number, Pin pin, SwiftCode swift_code, Iban iban,
            BankPhone bank_contact_phone
        ]
    }
    DriversLicense {
        License [
            FirstName first_name, MiddleName middle_name, LastName last_name,
            BirthDate date_of_birth, LicenseNumber license_number, LicenseClass license_class,
            IssuingCountry issuing_country, IssuingState issuing_state,
            IssuingAuthority issuing_authority, IssueDate issue_date,
            ExpirationDate expiration_date
        ]
    }
    Passport {
        Passport [
            Surname surname, GivenNames given_name, BirthDate date_of_birth, Sex sex,
            BirthPlace birth_place, Nationality nationality, PassportNumber passport_number,
            PassportType passport_type, NationalId national_identification_number,
            IssuingCountry issuing_country, IssuingAuthority issuing_authority,
            IssueDate issue_date, ExpirationDate expiration_date
        ]
    }
}

impl Slot {
    pub fn is_secret(self) -> bool {
        matches!(
            self,
            Self::Password
                | Self::Totp
                | Self::CardNumber
                | Self::CardCode
                | Self::Ssn
                | Self::PassportNumber
                | Self::LicenseNumber
                | Self::PrivateKey
                | Self::AccountNumber
                | Self::Pin
                | Self::Iban
                | Self::NationalId
        )
    }

    pub fn is_date(self) -> bool {
        matches!(
            self,
            Self::BirthDate | Self::IssueDate | Self::ExpirationDate
        )
    }
}

/// The values a linked field can mirror. The numbers are the server's.
pub fn links(kind: CipherKind) -> &'static [u32] {
    match kind {
        CipherKind::Login => &[100, 101],
        CipherKind::Card => &[300, 301, 302, 303, 304, 305],
        CipherKind::Identity => &[
            400, 416, 401, 417, 418, 413, 409, 412, 414, 415, 410, 411, 402, 403, 404, 405, 406,
            407, 408,
        ],
        _ => &[],
    }
}

/// What a link mirrors. 418 is the whole name, which is no slot.
pub fn link_slot(number: u32) -> Option<Slot> {
    Some(match number {
        100 | 413 => Slot::Username,
        101 => Slot::Password,
        300 => Slot::Cardholder,
        301 => Slot::ExpMonth,
        302 => Slot::ExpYear,
        303 => Slot::CardCode,
        304 => Slot::Brand,
        305 => Slot::CardNumber,
        400 => Slot::Title,
        401 => Slot::MiddleName,
        402 => Slot::Address1,
        403 => Slot::Address2,
        404 => Slot::Address3,
        405 => Slot::City,
        406 => Slot::State,
        407 => Slot::PostalCode,
        408 => Slot::Country,
        409 => Slot::Company,
        410 => Slot::Email,
        411 => Slot::Phone,
        412 => Slot::Ssn,
        414 => Slot::PassportNumber,
        415 => Slot::LicenseNumber,
        416 => Slot::FirstName,
        417 => Slot::LastName,
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    NameMissing,
    TotpInvalid,
    DateInvalid,
    YearInvalid,
    KeyMissing,
    CollectionMissing,
    OwnerForbidden,
    FieldNameMissing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Slot(Slot),
    Owner,
    Collections,
    Field(usize),
}

/// One call to the engine.
#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    Save(Box<Cipher>),
    Share(Uuid, Vec<Uuid>),
    SetCollections(Vec<Uuid>),
}

pub struct Draft {
    /// The item as it is stored, or as the form started.
    original: Cipher,
    pub cipher: Cipher,
    /// The copied item had passkeys or files, which stay with it.
    pub left_behind: bool,
}

impl Draft {
    /// A new item. What is filled in already does not count as a change.
    pub fn new(cipher: Cipher) -> Self {
        Self {
            original: cipher.clone(),
            cipher,
            left_behind: false,
        }
    }

    pub fn copy_of(source: &Cipher, name: String) -> Self {
        let mut cipher = Cipher {
            id: None,
            name,
            access: CipherAccess::default(),
            created_at: None,
            revised_at: None,
            deleted_at: None,
            archived_at: None,
            ..source.clone()
        };
        let mut left_behind = !cipher.attachments.is_empty();
        cipher.attachments.clear();
        cipher.password_history.clear();
        if let CipherData::Login(login) = &mut cipher.data {
            // A site accepts a passkey from one place. Two copies with a
            // counter each would lock both out.
            left_behind |= !login.passkeys.is_empty();
            login.passkeys.clear();
            login.password_revised_at = None;
        }
        Self {
            left_behind,
            ..Self::new(cipher)
        }
    }

    pub fn is_new(&self) -> bool {
        self.original.id.is_none()
    }

    pub fn is_dirty(&self) -> bool {
        self.cipher != self.original
    }

    /// Who owns the stored item. It cannot leave an organization again.
    pub fn stored_owner(&self) -> Option<Uuid> {
        self.original.id.and(self.original.organization_id)
    }

    /// Whether the user changed this value.
    fn changed(&self, slot: Slot) -> bool {
        read(slot, &self.cipher) != read(slot, &self.original)
    }

    fn slots(&self) -> impl Iterator<Item = Slot> + use<> {
        sections(self.cipher.kind())
            .iter()
            .flat_map(|(_, slots)| slots.iter().copied())
    }

    /// Why it cannot be saved yet, in the order of the form. Only values the
    /// user touched are judged: an odd one from another client must not stand
    /// in the way of changing the rest.
    pub fn problems(&self, no_personal_items: bool) -> Vec<(Place, Problem)> {
        let mut problems = Vec::new();
        if self.cipher.name.trim().is_empty() && (self.is_new() || self.changed(Slot::Name)) {
            problems.push((Place::Slot(Slot::Name), Problem::NameMissing));
        }
        match self.cipher.organization_id {
            None if no_personal_items && self.is_new() => {
                problems.push((Place::Owner, Problem::OwnerForbidden));
            }
            Some(_)
                if self.cipher.collection_ids.is_empty()
                    && (self.is_new() || self.place_changed()) =>
            {
                problems.push((Place::Collections, Problem::CollectionMissing));
            }
            _ => {}
        }
        for slot in self.slots() {
            let text = read(slot, &self.cipher).unwrap_or_default().trim();
            let problem = match slot {
                Slot::PrivateKey if text.is_empty() && self.is_new() => Problem::KeyMissing,
                _ if text.is_empty() || !self.changed(slot) => continue,
                Slot::Totp if Totp::parse(text).is_err() => Problem::TotpInvalid,
                Slot::ExpYear if full_year(text).is_none() => Problem::YearInvalid,
                slot if slot.is_date() && !is_date(text) => Problem::DateInvalid,
                _ => continue,
            };
            problems.push((Place::Slot(slot), problem));
        }
        for (at, field) in self.cipher.fields.iter().enumerate() {
            if field.name.trim().is_empty()
                && !is_blank(field)
                && !self.original.fields.contains(field)
            {
                problems.push((Place::Field(at), Problem::FieldNameMissing));
            }
        }
        problems
    }

    /// The item as it goes to the server. An untouched item comes out
    /// unchanged, stray spaces included.
    pub fn prepared(&self) -> Cipher {
        let mut cipher = self.cipher.clone();
        for slot in [Slot::Name, Slot::Totp] {
            if self.changed(slot) {
                let text = read(slot, &cipher).unwrap_or_default().trim().to_owned();
                write(slot, &mut cipher, &text);
            }
        }
        for slot in self.slots().filter(|slot| self.changed(*slot)) {
            let text = read(slot, &cipher).unwrap_or_default().trim().to_owned();
            if slot == Slot::ExpYear
                && let Some(year) = full_year(&text)
            {
                write(slot, &mut cipher, &year);
            } else if slot.is_date() {
                write(slot, &mut cipher, &text);
            }
        }
        if let (CipherData::Login(login), CipherData::Login(before)) =
            (&mut cipher.data, &self.original.data)
        {
            let stored = !self.is_new();
            login.uris.retain_mut(|uri| {
                (stored && before.uris.contains(uri)) || {
                    uri.uri = uri.uri.trim().to_owned();
                    !uri.uri.is_empty()
                }
            });
        }
        cipher
            .fields
            .retain(|field| self.original.fields.contains(field) || !is_blank(field));
        cipher
    }

    fn place_changed(&self) -> bool {
        let sorted = |cipher: &Cipher| {
            let mut ids = cipher.collection_ids.clone();
            ids.sort();
            (cipher.organization_id, ids)
        };
        sorted(&self.cipher) != sorted(&self.original)
    }

    /// The calls that save it. The owner and the collections of a stored item
    /// have calls of their own, after the content, because handing it over
    /// cannot be undone.
    pub fn steps(&self) -> Vec<Step> {
        let mut content = self.prepared();
        let collections = content.collection_ids.clone();
        if self.is_new() {
            return vec![Step::Save(Box::new(content))];
        }
        content.organization_id = self.original.organization_id;
        content.collection_ids = self.original.collection_ids.clone();
        let mut steps = Vec::new();
        if content != self.original {
            steps.push(Step::Save(Box::new(content)));
        }
        if self.place_changed()
            && let Some(organization) = self.cipher.organization_id
        {
            steps.push(if self.original.organization_id.is_none() {
                Step::Share(organization, collections)
            } else {
                Step::SetCollections(collections)
            });
        }
        steps
    }

    /// The content is stored. What is left of the draft is where it belongs,
    /// so trying again after a failure sends only that.
    pub fn saved(&mut self, stored: Cipher) {
        self.cipher = Cipher {
            organization_id: self.cipher.organization_id,
            collection_ids: self.cipher.collection_ids.clone(),
            ..stored.clone()
        };
        self.original = stored;
    }

    /// The vault was read again. Files, the star and the folder change with
    /// buttons elsewhere while the form is open, and must not look like a
    /// conflict. Returns `false` when more than that changed: the engine will
    /// say so on saving.
    pub fn follow(&mut self, stored: &Cipher) -> bool {
        let expected = Cipher {
            attachments: stored.attachments.clone(),
            favorite: stored.favorite,
            folder_id: stored.folder_id,
            revised_at: stored.revised_at,
            ..self.original.clone()
        };
        if expected != *stored {
            return false;
        }
        self.merge(stored);
        true
    }

    /// Puts the user's changes on top of a newer version of the item.
    pub fn merge(&mut self, newest: &Cipher) {
        let old = std::mem::replace(&mut self.original, newest.clone());
        let mine = std::mem::replace(&mut self.cipher, newest.clone());
        let cipher = &mut self.cipher;
        for slot in sections(mine.kind())
            .iter()
            .flat_map(|(_, slots)| slots.iter().copied())
            .chain([Slot::Name, Slot::Notes])
        {
            if read(slot, &mine) != read(slot, &old) {
                write(slot, cipher, read(slot, &mine).unwrap_or_default());
            }
        }
        macro_rules! keep {
            ($mine:expr, $old:expr, $to:expr, $($field:ident),*) => {
                $(if $mine.$field != $old.$field { $to.$field = $mine.$field.clone(); })*
            };
        }
        keep!(
            mine,
            old,
            cipher,
            organization_id,
            collection_ids,
            folder_id,
            favorite,
            reprompt,
            fields
        );
        if let (CipherData::Login(mine), CipherData::Login(old), CipherData::Login(login)) =
            (&mine.data, &old.data, &mut cipher.data)
        {
            keep!(mine, old, login, uris, autofill_on_page_load, passkeys);
        }
    }

    pub fn set_key(&mut self, key: SshKey) {
        self.cipher.data = CipherData::SshKey(key);
    }

    pub fn uris(&mut self) -> Option<&mut Vec<LoginUri>> {
        match &mut self.cipher.data {
            CipherData::Login(login) => Some(&mut login.uris),
            _ => None,
        }
    }
}

/// A new field nobody wrote into. A switch always says something.
fn is_blank(field: &CustomField) -> bool {
    field.name.trim().is_empty()
        && match &field.value {
            FieldValue::Text(text) => text.is_empty(),
            FieldValue::Hidden(text) => text.is_empty(),
            FieldValue::Boolean(on) => !on,
            FieldValue::Linked(_) => false,
        }
}

fn is_date(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' || !text.is_ascii() {
        return false;
    }
    let number = |range: std::ops::Range<usize>| {
        let part = &text[range];
        part.bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| part.parse::<u16>().ok())
            .flatten()
    };
    let (Some(year), Some(month), Some(day)) = (number(0..4), number(5..7), number(8..10)) else {
        return false;
    };
    time::Month::try_from(month as u8).is_ok_and(|month| {
        time::Date::from_calendar_date(i32::from(year), month, day as u8).is_ok()
    })
}

/// `28` on a card means 2028.
fn full_year(text: &str) -> Option<String> {
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    match text.len() {
        2 => Some(format!("20{text}")),
        4 => Some(text.to_owned()),
        _ => None,
    }
}

/// The brands the server's other clients know, with their number ranges as the
/// networks publish them. The first match wins, so the narrow ranges that lie
/// inside a wide one come first.
const BRANDS: [(&str, &[(u32, u32)]); 9] = [
    ("Visa", &[(4, 4)]),
    ("Mastercard", &[(51, 55), (2221, 2720)]),
    ("Amex", &[(34, 34), (37, 37)]),
    ("Diners Club", &[(300, 305), (309, 309), (36, 36), (38, 39)]),
    ("JCB", &[(3528, 3589)]),
    (
        "Maestro",
        &[
            (5018, 5018),
            (5020, 5020),
            (5038, 5038),
            (5893, 5893),
            (6304, 6304),
            (6759, 6759),
            (6761, 6763),
        ],
    ),
    ("RuPay", &[(508, 508), (6521, 6522), (81, 82)]),
    ("Discover", &[(6011, 6011), (644, 649), (65, 65)]),
    ("UnionPay", &[(62, 62)]),
];

/// All brands to choose from.
pub fn brands() -> impl Iterator<Item = &'static str> {
    BRANDS.iter().map(|(name, _)| *name).chain(["Other"])
}

/// `None` until enough digits are there to tell.
pub fn brand_of(number: &str) -> Option<&'static str> {
    let digits: String = number.chars().filter(|c| !c.is_whitespace()).collect();
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let inside = |(from, to): &(u32, u32)| {
        let length = from.to_string().len();
        digits
            .get(..length)
            .and_then(|start| start.parse::<u32>().ok())
            .is_some_and(|start| (*from..=*to).contains(&start))
    };
    BRANDS
        .iter()
        .find(|(_, ranges)| ranges.iter().any(inside))
        .map(|(name, _)| *name)
}

/// The number as it is stored: digits alone, or the text as typed when there
/// is more than digits in it.
pub fn plain_number(text: &str) -> String {
    let digits: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.bytes().all(|byte| byte.is_ascii_digit()) {
        digits
    } else {
        text.to_owned()
    }
}

/// Where the cursor belongs in `grouped`, so that as many digits are left of
/// it as before.
pub fn cursor_after(grouped: &str, digits: usize) -> usize {
    if digits == 0 {
        return 0;
    }
    grouped
        .char_indices()
        .filter(|(_, c)| !c.is_whitespace())
        .nth(digits - 1)
        .map_or(grouped.len(), |(at, c)| at + c.len_utf8())
}

#[cfg(test)]
pub mod tests {
    // gpui has a `test` of its own, which `super::*` could bring in.
    use std::prelude::v1::test;

    use fastwarden_core::model::*;

    use super::*;

    /// An item with every value set, each to something else.
    pub fn full(kind: CipherKind) -> Cipher {
        let mut cipher = Cipher::new(CipherData::empty(kind));
        let all: Vec<_> = sections(kind)
            .iter()
            .flat_map(|(_, slots)| *slots)
            .collect();
        for slot in all {
            // Spaces, a tab and a line break: fields of one line drop some of
            // these when they show them.
            write(*slot, &mut cipher, &format!(" {slot:?}\tünd\nmore "));
        }
        write(Slot::Name, &mut cipher, " A name ");
        write(Slot::Notes, &mut cipher, "two\nlines\r\n\tand a tab ");
        if let CipherData::Login(login) = &mut cipher.data {
            login.uris = vec![
                LoginUri {
                    uri: " https://a.example ".into(),
                    match_rule: Some(UriMatch::RegularExpression),
                },
                LoginUri::default(),
            ];
            login.autofill_on_page_load = Some(false);
            login.password_revised_at = Some(OffsetDateTime::UNIX_EPOCH);
            login.passkeys = vec![Passkey {
                credential_id: "id".into(),
                key_type: "public-key".into(),
                key_algorithm: "ECDSA".into(),
                key_curve: "P-256".into(),
                key_value: "key".into(),
                rp_id: "a.example".into(),
                rp_name: None,
                user_handle: None,
                user_name: None,
                user_display_name: None,
                counter: "3".into(),
                discoverable: "true".into(),
                created_at: OffsetDateTime::UNIX_EPOCH,
            }];
        }
        cipher.id = Some(Uuid::from_u128(kind as u128 + 1));
        cipher.folder_id = Some(Uuid::from_u128(50));
        cipher.favorite = true;
        cipher.reprompt = true;
        cipher.revised_at = Some(OffsetDateTime::UNIX_EPOCH);
        cipher.fields = [
            ("text", FieldValue::Text("one\nline more".into())),
            ("", FieldValue::Text(String::new())),
            ("hidden", FieldValue::Hidden(" secret\tx ".into())),
            ("switch", FieldValue::Boolean(true)),
            ("link", FieldValue::Linked(9999)),
        ]
        .into_iter()
        .map(|(name, value)| CustomField {
            name: name.into(),
            value,
        })
        .collect();
        cipher.attachments = vec![Attachment {
            id: "a".into(),
            file_name: "f".into(),
            size: 3,
        }];
        cipher.password_history = vec![PasswordHistoryEntry {
            password: "old".into(),
            last_used_at: OffsetDateTime::UNIX_EPOCH,
        }];
        cipher
    }

    #[test]
    fn an_edit_that_changes_nothing_saves_nothing() {
        for kind in CipherKind::ALL {
            let draft = Draft::new(full(kind));
            assert!(!draft.is_dirty());
            assert_eq!(draft.prepared(), full(kind), "{kind:?}");
            assert_eq!(draft.steps(), [], "{kind:?}");
            assert_eq!(draft.problems(true), [], "{kind:?}");
        }
    }

    #[test]
    fn every_value_has_a_slot_of_its_own() {
        for kind in CipherKind::ALL {
            let mut cipher = full(kind);
            let slots: Vec<Slot> = sections(kind)
                .iter()
                .flat_map(|(_, slots)| slots.iter().copied())
                .collect();
            for slot in &slots {
                let text = read(*slot, &cipher).unwrap();
                assert!(text.starts_with(&format!(" {slot:?}\t")), "{slot:?}");
            }
            // Clearing all of them leaves nothing: no field was forgotten.
            for slot in slots {
                write(slot, &mut cipher, "");
            }
            if let CipherData::Login(login) = &mut cipher.data {
                login.uris.clear();
                login.passkeys.clear();
                login.autofill_on_page_load = None;
                login.password_revised_at = None;
            }
            assert_eq!(cipher.data, CipherData::empty(kind), "{kind:?}");
        }
    }

    #[test]
    fn one_change_leaves_the_rest() {
        for kind in CipherKind::ALL {
            let mut draft = Draft::new(full(kind));
            write(Slot::Name, &mut draft.cipher, "  Other ");
            let expected = Cipher {
                name: "Other".into(),
                ..full(kind)
            };
            assert_eq!(draft.steps(), [Step::Save(Box::new(expected))]);
        }
    }

    #[test]
    fn links_point_at_values_of_their_kind() {
        for kind in CipherKind::ALL {
            let cipher = full(kind);
            for number in links(kind) {
                match link_slot(*number) {
                    Some(slot) => assert!(read(slot, &cipher).is_some(), "{number}"),
                    None => assert_eq!(*number, 418),
                }
            }
        }
    }

    #[test]
    fn problems_are_about_changes() {
        let mut draft = Draft::new(Cipher::new(CipherData::empty(CipherKind::Card)));
        write(Slot::ExpYear, &mut draft.cipher, "2x");
        assert_eq!(
            draft.problems(false),
            [
                (Place::Slot(Slot::Name), Problem::NameMissing),
                (Place::Slot(Slot::ExpYear), Problem::YearInvalid)
            ]
        );
        write(Slot::ExpYear, &mut draft.cipher, "28");
        assert_eq!(read(Slot::ExpYear, &draft.prepared()), Some("2028"));

        let mut draft = Draft::new(full(CipherKind::Passport));
        write(Slot::IssueDate, &mut draft.cipher, "2023-02-29");
        assert_eq!(
            draft.problems(false),
            [(Place::Slot(Slot::IssueDate), Problem::DateInvalid)]
        );
        write(Slot::IssueDate, &mut draft.cipher, "2024-02-29");
        assert_eq!(draft.problems(false), []);

        let mut draft = Draft::new(full(CipherKind::Login));
        write(Slot::Totp, &mut draft.cipher, "not a key!");
        assert_eq!(draft.problems(false)[0].1, Problem::TotpInvalid);
    }

    #[test]
    fn an_owner_needs_collections() {
        let mut draft = Draft::new(Cipher::new(CipherData::SecureNote));
        draft.cipher.name = "x".into();
        assert_eq!(
            draft.problems(true),
            [(Place::Owner, Problem::OwnerForbidden)]
        );
        draft.cipher.organization_id = Some(Uuid::from_u128(1));
        assert_eq!(
            draft.problems(true),
            [(Place::Collections, Problem::CollectionMissing)]
        );
    }

    #[test]
    fn blank_rows_are_left_out() {
        let mut draft = Draft::new(full(CipherKind::Login));
        let uris = draft.uris().unwrap();
        uris.push(LoginUri {
            uri: "  ".into(),
            match_rule: None,
        });
        uris.push(LoginUri {
            uri: " https://b.example ".into(),
            match_rule: None,
        });
        draft.cipher.fields.push(CustomField {
            name: " ".into(),
            value: FieldValue::Text(String::new()),
        });
        let saved = draft.prepared();
        assert_eq!(saved.fields.len(), 5);
        let uris = &saved.login().unwrap().uris;
        assert_eq!(uris.len(), 3);
        assert_eq!(uris[2].uri, "https://b.example");

        // A new login starts with an empty website.
        let mut new = Cipher::new(CipherData::empty(CipherKind::Login));
        if let CipherData::Login(login) = &mut new.data {
            login.uris.push(LoginUri::default());
        }
        let draft = Draft::new(new);
        assert!(!draft.is_dirty());
        assert_eq!(draft.prepared().login().unwrap().uris, []);
    }

    #[test]
    fn handing_over_comes_last_and_only_once() {
        let (organization, collection) = (Uuid::from_u128(7), Uuid::from_u128(8));
        let mut draft = Draft::new(full(CipherKind::Login));
        draft.cipher.organization_id = Some(organization);
        draft.cipher.collection_ids = vec![collection];
        draft.cipher.name = "New".into();
        let steps = draft.steps();
        let [Step::Save(content), Step::Share(to, collections)] = &steps[..] else {
            panic!("{steps:?}")
        };
        assert_eq!(content.organization_id, None);
        assert_eq!(
            (*to, collections.as_slice()),
            (organization, &[collection][..])
        );
        // The first call worked, the second did not.
        let mut stored = Cipher::clone(content);
        stored.revised_at = Some(OffsetDateTime::now_utc());
        draft.saved(stored);
        assert_eq!(draft.steps(), [Step::Share(organization, vec![collection])]);
    }

    #[test]
    fn a_newer_version_keeps_both_changes() {
        let mut draft = Draft::new(full(CipherKind::Login));
        write(Slot::Username, &mut draft.cipher, "mine");
        let mut newest = full(CipherKind::Login);
        newest.revised_at = Some(OffsetDateTime::now_utc());
        newest.attachments.clear();
        assert!(draft.follow(&newest));
        write(Slot::Password, &mut newest, "theirs");
        assert!(!draft.follow(&newest));
        draft.merge(&newest);
        let mut expected = newest;
        write(Slot::Username, &mut expected, "mine");
        assert_eq!(draft.cipher, expected);
        assert!(draft.is_dirty());
    }

    #[test]
    fn a_copy_takes_the_content_and_not_the_identity() {
        let copy = Draft::copy_of(&full(CipherKind::Login), "Copy".into());
        assert!(copy.is_new() && copy.left_behind);
        assert!(copy.cipher.attachments.is_empty() && copy.cipher.password_history.is_empty());
        assert!(copy.cipher.login().unwrap().passkeys.is_empty());
        assert_eq!(copy.cipher.fields.len(), 5);
        assert_eq!(copy.steps().len(), 1);
    }

    #[test]
    fn brands_from_the_first_digits() {
        for (number, brand) in [
            ("4111 1111", Some("Visa")),
            ("5", None),
            ("5105", Some("Mastercard")),
            ("2221", Some("Mastercard")),
            ("2720", Some("Mastercard")),
            ("2721", None),
            ("378282246310005", Some("Amex")),
            ("6011111111111117", Some("Discover")),
            ("30569309025904", Some("Diners Club")),
            ("3530111333300000", Some("JCB")),
            ("3566002020360505", Some("JCB")),
            ("3540", Some("JCB")),
            ("6759649826438453", Some("Maestro")),
            ("6200000000000005", Some("UnionPay")),
            ("6521000000000000", Some("RuPay")),
            ("abcd", None),
            ("", None),
        ] {
            assert_eq!(brand_of(number), brand, "{number}");
        }
    }

    #[test]
    fn the_cursor_stays_behind_its_digit() {
        assert_eq!(plain_number("4111 1111"), "41111111");
        assert_eq!(plain_number("4111 x"), "4111 x");
        assert_eq!(cursor_after("4111 1", 5), 6);
        assert_eq!(cursor_after("4111 1", 4), 4);
        assert_eq!(cursor_after("4111 1", 0), 0);
        assert_eq!(cursor_after("4111", 9), 4);
    }
}

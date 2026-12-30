//! Building items from what other programs export.

use std::collections::HashMap;

use fastwarden_model::{
    Card, Cipher, CipherData, CustomField, FieldValue, Identity, Login, LoginUri, OffsetDateTime,
    PasswordHistoryEntry, Secret,
};

use super::{ImportError, Imported};
use crate::{dates, uri};

/// Longer text belongs in the notes, where one can read it.
const MAX_FIELD_CHARS: usize = 200;
const MAX_URI_CHARS: usize = 1000;
const MAX_HISTORY: usize = 5;
/// No vault has this many. It bounds the work a hostile file can cause.
const MAX_ITEMS: usize = 200_000;
const MAX_GROUP_DEPTH: usize = 50;

/// An item under construction. Empty values are ignored everywhere, so
/// callers pass on whatever a file has.
pub(super) struct Item {
    pub(super) cipher: Cipher,
    /// The file says which kind the item is, so an empty login stays one.
    exact: bool,
}

impl Item {
    pub(super) fn login(name: &str) -> Self {
        Self::new(name, CipherData::Login(Login::default()))
    }

    pub(super) fn note(name: &str) -> Self {
        Self::new(name, CipherData::SecureNote)
    }

    pub(super) fn new(name: &str, data: CipherData) -> Self {
        let mut cipher = Cipher::new(data);
        cipher.name = name.trim().to_owned();
        Self {
            cipher,
            exact: false,
        }
    }

    /// An item from a Bitwarden export, kept as the file has it.
    pub(super) fn exact(cipher: Cipher) -> Self {
        Self {
            cipher,
            exact: true,
        }
    }

    pub(super) fn card(name: &str) -> Self {
        Self::new(name, CipherData::Card(Card::default()))
    }

    pub(super) fn identity(name: &str) -> Self {
        Self::new(name, CipherData::Identity(Box::default()))
    }

    fn login_mut(&mut self) -> Option<&mut Login> {
        match &mut self.cipher.data {
            CipherData::Login(login) => Some(login),
            _ => None,
        }
    }

    /// The card, when this is one.
    pub(super) fn card_mut(&mut self) -> Option<&mut Card> {
        match &mut self.cipher.data {
            CipherData::Card(card) => Some(card),
            _ => None,
        }
    }

    pub(super) fn identity_mut(&mut self) -> Option<&mut Identity> {
        match &mut self.cipher.data {
            CipherData::Identity(identity) => Some(identity),
            _ => None,
        }
    }

    /// The first user name is the login's, others become fields. So it goes
    /// for the password and the one-time code.
    pub(super) fn username(&mut self, value: &str) -> &mut Self {
        let value = value.trim();
        match self.login_mut() {
            Some(login) if login.username.is_empty() => login.username = value.to_owned(),
            Some(login) if login.username == value => {}
            _ => self.field("Username", value),
        }
        self
    }

    pub(super) fn password(&mut self, value: &str) -> &mut Self {
        match self.login_mut() {
            Some(login) if login.password.is_empty() => login.password = value.into(),
            Some(login) if login.password.expose() == value => {}
            _ => self.hidden("Password", value),
        }
        self
    }

    pub(super) fn totp(&mut self, value: &str) -> &mut Self {
        let value = value.trim();
        match self.login_mut() {
            Some(login) if login.totp.is_empty() => login.totp = value.into(),
            Some(login) if login.totp.expose() == value => {}
            _ => self.hidden("One-time code", value),
        }
        self
    }

    pub(super) fn uri(&mut self, value: &str) -> &mut Self {
        let Some(value) = clean_uri(value) else {
            return self;
        };
        match self.login_mut() {
            Some(login) if login.uris.iter().any(|uri| uri.uri == value) => {}
            Some(login) => login.uris.push(LoginUri {
                uri: value,
                match_rule: None,
            }),
            None => self.field("URL", &value),
        }
        self
    }

    pub(super) fn field(&mut self, name: &str, value: &str) {
        let (name, value) = (name.trim(), value.trim());
        if value.is_empty() {
        } else if value.contains('\n') || value.chars().count() > MAX_FIELD_CHARS {
            self.notes(&if name.is_empty() {
                value.to_owned()
            } else {
                format!("{name}: {value}")
            });
        } else {
            self.push(name, FieldValue::Text(value.to_owned()));
        }
    }

    /// A field the file lists without a value.
    pub(super) fn empty_field(&mut self, name: &str) {
        if !name.trim().is_empty() {
            self.push(name.trim(), FieldValue::Text(String::new()));
        }
    }

    pub(super) fn hidden(&mut self, name: &str, value: &str) {
        if !value.trim().is_empty() {
            self.push(name.trim(), FieldValue::Hidden(value.into()));
        }
    }

    pub(super) fn flag(&mut self, name: &str, value: bool) {
        self.push(name, FieldValue::Boolean(value));
    }

    fn push(&mut self, name: &str, value: FieldValue) {
        self.cipher.fields.push(CustomField {
            name: name.to_owned(),
            value,
        });
    }

    /// Adds a paragraph.
    pub(super) fn notes(&mut self, text: &str) -> &mut Self {
        if !text.trim().is_empty() {
            let notes = &self.cipher.notes;
            let break_ = if notes.is_empty() { "" } else { "\n" };
            let notes = zeroize::Zeroizing::new(format!("{}{break_}{text}", notes.expose()));
            self.cipher.notes = Secret::from(notes.as_str());
        }
        self
    }

    pub(super) fn history(&mut self, password: &str, used: Option<OffsetDateTime>) {
        if !password.is_empty() {
            self.cipher.password_history.push(PasswordHistoryEntry {
                password: password.into(),
                last_used_at: used.unwrap_or(OffsetDateTime::UNIX_EPOCH),
            });
        }
    }

    /// Fills what is empty and cuts what is too much. `None` when there is
    /// nothing to keep.
    fn finish(mut self) -> Option<Cipher> {
        if !self.exact
            && let CipherData::Login(login) = &self.cipher.data
            && login.username.is_empty()
            && login.password.is_empty()
            && login.totp.is_empty()
            && login.uris.is_empty()
            && login.passkeys.is_empty()
        {
            self.cipher.data = CipherData::SecureNote;
        }
        if !self.exact
            && let Some(card) = self.card_mut()
            && card.brand.is_empty()
        {
            card.brand = card_brand(&card.number).to_owned();
        }
        let cipher = &mut self.cipher;
        let empty_note = matches!(cipher.data, CipherData::SecureNote)
            && cipher.notes.is_empty()
            && cipher.fields.is_empty();
        if empty_note && cipher.name.is_empty() {
            return None;
        }
        if cipher.name.is_empty() {
            let host = cipher
                .login()
                .and_then(|login| uri::host(&login.uris.first()?.uri));
            cipher.name = match &host {
                Some(host) => host.strip_prefix("www.").unwrap_or(host).to_owned(),
                None => "--".to_owned(),
            };
        }
        cipher
            .password_history
            .sort_by_key(|entry| std::cmp::Reverse(entry.last_used_at));
        cipher.password_history.truncate(MAX_HISTORY);
        Some(self.cipher)
    }
}

/// Collects the items, their groups and what went wrong.
#[derive(Default)]
pub(super) struct Sink {
    pub(super) imported: Imported,
    pub(super) groups: HashMap<String, usize>,
    pub(super) empty: usize,
    pub(super) one_group: bool,
    pub(super) split: usize,
}

impl Sink {
    /// Adds an item to a folder. `/` and `\` nest.
    pub(super) fn add(&mut self, item: Item, group: &str) -> Result<(), ImportError> {
        self.add_to(item, &[group])
    }

    pub(super) fn add_to(&mut self, item: Item, groups: &[&str]) -> Result<(), ImportError> {
        let Some(cipher) = self.finish(item) else {
            return Ok(());
        };
        let linked = groups
            .iter()
            .filter_map(|group| self.group(group))
            .collect();
        self.push(cipher, linked)
    }

    /// Adds an item to groups that exist.
    pub(super) fn link(&mut self, item: Item, groups: Vec<usize>) -> Result<(), ImportError> {
        match self.finish(item) {
            Some(cipher) => self.push(cipher, groups),
            None => Ok(()),
        }
    }

    fn finish(&mut self, item: Item) -> Option<Cipher> {
        let cipher = item.finish();
        self.empty += usize::from(cipher.is_none());
        cipher
    }

    fn push(&mut self, cipher: Cipher, mut linked: Vec<usize>) -> Result<(), ImportError> {
        let index = self.imported.ciphers.len();
        if index >= MAX_ITEMS {
            return Err(ImportError::TooLarge);
        }
        self.imported.ciphers.push(cipher);
        linked.dedup();
        if self.one_group && linked.len() > 1 {
            linked.truncate(1);
            self.split += 1;
        }
        self.imported
            .links
            .extend(linked.into_iter().map(|group| (index, group)));
        Ok(())
    }

    /// The position of a group, made on first use together with its parents.
    pub(super) fn group(&mut self, path: &str) -> Option<usize> {
        let path = path.replace('\\', "/");
        let parts: Vec<&str> = path
            .split('/')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .take(MAX_GROUP_DEPTH)
            .collect();
        let mut last = None;
        for depth in 1..=parts.len() {
            let name = parts[..depth].join("/");
            let folders = &mut self.imported.folders;
            last = Some(*self.groups.entry(name).or_insert_with_key(|name| {
                folders.push(name.clone());
                folders.len() - 1
            }));
        }
        last
    }

    /// The position of a group with exactly this name. Its parents are not made.
    pub(super) fn exact_group(&mut self, name: &str) -> usize {
        let folders = &mut self.imported.folders;
        *self
            .groups
            .entry(name.to_owned())
            .or_insert_with_key(|name| {
                folders.push(name.clone());
                folders.len() - 1
            })
    }

    /// Tells the user what was lost. Never put a secret here.
    pub(super) fn warn(&mut self, text: impl Into<String>) {
        self.imported.warnings.push(text.into());
    }

    pub(super) fn done(mut self) -> Imported {
        let (empty, split) = (self.empty, self.split);
        if empty > 0 {
            self.warn(format!("{empty} entries were empty and were left out."));
        }
        if split > 0 {
            self.warn(format!(
                "{split} items were in several groups. An item has one folder, so they are in the \
                 first."
            ));
        }
        self.imported
    }
}

fn clean_uri(text: &str) -> Option<String> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    // Chrome writes `android://<hash>@<package>/` for passwords of apps.
    if let Some((_, package)) = text
        .strip_prefix("android://")
        .and_then(|rest| rest.split_once('@'))
    {
        return Some(format!("androidapp://{}", package.trim_end_matches('/')));
    }
    let bare = !text.contains("://") && text.contains('.') && !text.contains(char::is_whitespace);
    let scheme = if bare { "http://" } else { "" };
    Some(
        scheme
            .chars()
            .chain(text.chars())
            .take(MAX_URI_CHARS)
            .collect(),
    )
}

/// The network a card belongs to, from the ranges the networks publish.
pub(super) fn card_brand(number: &str) -> &'static str {
    let digits: String = number
        .chars()
        .filter(char::is_ascii_digit)
        .take(4)
        .collect();
    let Ok(start) = format!("{digits:0<4}").parse::<u32>() else {
        return "";
    };
    if digits.len() < 2 && digits != "4" {
        return "";
    }
    match start {
        4000..=4999 => "Visa",
        2221..=2720 | 5100..=5599 => "Mastercard",
        3400..=3499 | 3700..=3799 => "Amex",
        3000..=3059 | 3095 | 3600..=3699 | 3800..=3999 => "Diners Club",
        3528..=3589 => "JCB",
        6011 | 6440..=6599 => "Discover",
        5018 | 5020 | 5038 | 5893 | 6304 | 6759 | 6761..=6763 => "Maestro",
        6200..=6299 => "UnionPay",
        5080..=5089 | 6000..=6099 | 8100..=8299 => "RuPay",
        _ => "",
    }
}

impl Item {
    /// Fills a card's expiry from any of the usual forms, or keeps the text as
    /// a field.
    pub(super) fn expiry(&mut self, text: &str) {
        let parsed = expiry(text);
        match (self.card_mut(), parsed) {
            (Some(card), Some((month, year))) => {
                card.exp_month = month;
                card.exp_year = year;
            }
            _ => self.field("Expiry", text),
        }
    }
}

/// `5/27`, `05/2027`, `2027-05`, `0527`, `202705` as month and year in the
/// form the vault stores: `5` and `2027`.
pub(super) fn expiry(text: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = text
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .collect();
    let (month, year) = match *parts.as_slice() {
        [year, month] | [year, month, _] if year.len() == 4 => (month, year),
        [month, year] => (month, year),
        [month, _, year] if year.len() == 4 => (month, year),
        [both] if both.len() == 4 => both.split_at(2),
        [both] if both.len() == 6 && both.starts_with("20") => {
            let (year, month) = both.split_at(4);
            (month, year)
        }
        [both] if both.len() == 6 => both.split_at(2),
        _ => return None,
    };
    let month: u8 = month
        .parse()
        .ok()
        .filter(|month| (1..=12).contains(month))?;
    let year = match year.len() {
        2 => format!("20{year}"),
        4 => year.to_owned(),
        _ => return None,
    };
    Some((month.to_string(), year))
}

/// First, middle and last name. Everything after the second word is the last
/// name.
pub(super) fn split_name(text: &str) -> (String, String, String) {
    let words: Vec<&str> = text.split_whitespace().collect();
    let owned = str::to_owned;
    match words.as_slice() {
        [] => Default::default(),
        [first] => (owned(first), String::new(), String::new()),
        [first, last] => (owned(first), String::new(), owned(last)),
        [first, middle, last @ ..] => (owned(first), owned(middle), last.join(" ")),
    }
}

/// `YYYY-MM-DD` from ISO or, with slashes, from the American order. Other text
/// stays what it is.
pub(super) fn day(text: &str) -> String {
    let text = text.trim();
    let parts: Vec<&str> = text.split(['/', '.']).collect();
    let date = match parts.as_slice() {
        [month, day, year] if year.len() == 4 => dates::day(year, month, day),
        [year, month, day] if year.len() == 4 => dates::day(year, month, day),
        _ => dates::parse_day(text),
    };
    date.map_or_else(|| text.to_owned(), dates::iso_day)
}

/// The value the vault stores for a kind of bank account.
pub(super) fn account_type(text: &str) -> String {
    let word = text.trim().to_lowercase();
    let known = [
        ("check", "checking"),
        ("current", "checking"),
        ("saving", "savings"),
        ("certificate", "certificateOfDeposit"),
        ("credit", "lineOfCredit"),
        ("loc", "lineOfCredit"),
        ("investment", "investmentBrokerage"),
        ("brokerage", "investmentBrokerage"),
        ("money", "moneyMarket"),
    ];
    if word.is_empty() {
        return word;
    }
    known
        .iter()
        .find(|(start, _)| word.starts_with(start))
        .map_or("other", |(_, kind)| kind)
        .into()
}

/// Turns the kinds of items that older servers reject into ones they accept,
/// without losing a value.
pub(super) fn without_new_kinds(cipher: Cipher) -> Cipher {
    let mut item = Item::exact(cipher);
    match std::mem::replace(&mut item.cipher.data, CipherData::SecureNote) {
        CipherData::BankAccount(account) => {
            item.field("Bank name", &account.bank_name);
            item.field("Name on account", &account.name_on_account);
            item.field("Account type", &account.account_type);
            item.hidden("Account number", &account.account_number);
            item.field("Routing number", &account.routing_number);
            item.field("Branch number", &account.branch_number);
            item.hidden("PIN", &account.pin);
            item.field("SWIFT code", &account.swift_code);
            item.hidden("IBAN", &account.iban);
            item.field("Bank phone", &account.bank_contact_phone);
        }
        CipherData::DriversLicense(license) => {
            item.cipher.data = CipherData::Identity(Box::new(Identity {
                first_name: license.first_name,
                middle_name: license.middle_name,
                last_name: license.last_name,
                license_number: license.license_number,
                country: license.issuing_country,
                state: license.issuing_state,
                ..Default::default()
            }));
            item.field("Date of birth", &license.date_of_birth);
            item.field("Issue date", &license.issue_date);
            item.field("Issuing authority", &license.issuing_authority);
            item.field("Expiration date", &license.expiration_date);
            item.field("License class", &license.license_class);
        }
        CipherData::Passport(passport) => {
            let (first_name, middle_name, rest) = split_name(&passport.given_name);
            item.cipher.data = CipherData::Identity(Box::new(Identity {
                first_name,
                // With two given names the second counts as a middle name.
                middle_name: if middle_name.is_empty() {
                    rest
                } else {
                    [middle_name, rest].join(" ")
                },
                last_name: passport.surname,
                passport_number: passport.passport_number,
                country: passport.issuing_country,
                ..Default::default()
            }));
            item.field("Date of birth", &passport.date_of_birth);
            item.field("Sex", &passport.sex);
            item.field("Birth place", &passport.birth_place);
            item.field("Nationality", &passport.nationality);
            item.field("Passport type", &passport.passport_type);
            item.field("Issuing authority", &passport.issuing_authority);
            item.field("Issue date", &passport.issue_date);
            item.field("Expiration date", &passport.expiration_date);
            item.hidden(
                "National identification number",
                &passport.national_identification_number,
            );
        }
        other => item.cipher.data = other,
    }
    item.cipher
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_expiry_dates() {
        let june = Some(("6".to_owned(), "2027".to_owned()));
        for text in [
            "6/27",
            "06/2027",
            "2027-06",
            "0627",
            "202706",
            "062027",
            "06 / 27",
            "2027-06-30",
        ] {
            assert_eq!(expiry(text), june, "{text}");
        }
        for text in ["", "13/27", "0/27", "27", "x", "1/2/3/4", "6/7"] {
            assert_eq!(expiry(text), None, "{text}");
        }
    }

    #[test]
    fn knows_card_networks() {
        // Test numbers the networks and payment processors publish.
        for (number, brand) in [
            ("4242 4242 4242 4242", "Visa"),
            ("5555555555554444", "Mastercard"),
            ("2223003122003222", "Mastercard"),
            ("378282246310005", "Amex"),
            ("6011111111111117", "Discover"),
            ("3056930009020004", "Diners Club"),
            ("3566002020360505", "JCB"),
            ("6200000000000005", "UnionPay"),
            ("6759649826438453", "Maestro"),
            ("", ""),
            ("9999", ""),
        ] {
            assert_eq!(card_brand(number), brand, "{number}");
        }
    }

    #[test]
    fn splits_names_and_days() {
        let split = |text| {
            let (a, b, c) = split_name(text);
            [a, b, c].join("|")
        };
        assert_eq!(split("Ada"), "Ada||");
        assert_eq!(split("Ada Lovelace"), "Ada||Lovelace");
        assert_eq!(split("Ada King of Lovelace"), "Ada|King|of Lovelace");
        assert_eq!(day("2/29/2024"), "2024-02-29");
        assert_eq!(day("2024-2-9"), "2024-02-09");
        assert_eq!(day("soon"), "soon");
    }

    #[test]
    fn keeps_second_values_and_long_ones() {
        let mut item = Item::login("");
        item.username("a")
            .username("b")
            .username("a")
            .password("x")
            .password("y");
        item.uri("www.example.com")
            .uri("http://www.example.com")
            .uri("android://x@y/");
        item.field("Long", &"z".repeat(201));
        item.field("Empty", " ");
        let cipher = item.finish().unwrap();
        assert_eq!(cipher.name, "example.com");
        assert_eq!(cipher.login().unwrap().uris.len(), 2);
        assert_eq!(cipher.fields.len(), 2);
        assert!(cipher.notes.starts_with("Long: zzz"));
    }

    #[test]
    fn makes_parent_groups_once() {
        let mut sink = Sink::default();
        sink.add(Item::note("a"), "Work\\Servers").unwrap();
        sink.add(Item::note("b"), "/Work").unwrap();
        sink.add(Item::note(""), "Never").unwrap();
        let imported = sink.done();
        assert_eq!(imported.folders, ["Work", "Work/Servers"]);
        assert_eq!(imported.links, [(0, 1), (1, 0)]);
        assert_eq!(imported.warnings.len(), 1);
    }
}

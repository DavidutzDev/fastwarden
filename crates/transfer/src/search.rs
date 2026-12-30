//! Finding items as the user types.
//!
//! [`SearchIndex::new`] folds the text of every item once, when the vault
//! changes. [`SearchIndex::search`] then only compares, so it keeps up with
//! typing in vaults of many thousand items.

use std::cmp::Ordering;

use fastwarden_model::{Cipher, CipherData, CipherKind, FieldValue, Uuid};
use memchr::memmem;
use serde::{Deserialize, Serialize};
use unicode_normalization::{UnicodeNormalization, char::is_combining_mark};
use zeroize::Zeroizing;

use crate::uri;

/// Which part of the vault the user looks at. The trash holds deleted items
/// and nothing else shows them; the same goes for the archive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Place {
    #[default]
    Vault,
    Archive,
    Trash,
}

/// Every condition that is set must hold.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    pub place: Place,
    pub kind: Option<CipherKind>,
    pub favorite: bool,
    /// `Some(None)` is "no folder".
    pub folder: Option<Option<Uuid>>,
    /// `Some(None)` is "in no collection", among an organization's items.
    pub collection: Option<Option<Uuid>>,
    /// `Some(None)` is the user's own vault.
    pub organization: Option<Option<Uuid>>,
}

impl Filter {
    pub fn accepts(&self, cipher: &Cipher) -> bool {
        let place = match (cipher.is_deleted(), cipher.is_archived()) {
            (true, _) => Place::Trash,
            (false, true) => Place::Archive,
            (false, false) => Place::Vault,
        };
        place == self.place
            && self.kind.is_none_or(|kind| cipher.kind() == kind)
            && (!self.favorite || cipher.favorite)
            && self.folder.is_none_or(|folder| cipher.folder_id == folder)
            && self
                .organization
                .is_none_or(|organization| cipher.organization_id == organization)
            && match self.collection {
                None => true,
                Some(Some(id)) => cipher.collection_ids.contains(&id),
                Some(None) => cipher.organization_id.is_some() && cipher.collection_ids.is_empty(),
            }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Sort {
    /// Best match first. By name when there is no query.
    #[default]
    Relevance,
    Name,
    NameDescending,
    NewestCreated,
    OldestCreated,
    NewestChanged,
    OldestChanged,
}

/// The folded text of a vault. It contains notes, so its memory is wiped.
pub struct SearchIndex {
    entries: Vec<Entry>,
}

struct Entry {
    name: Zeroizing<String>,
    /// The name with numbers padded, so `Host 2` comes before `Host 10`.
    sort_key: Zeroizing<String>,
    /// User name, card holder, email: what the list shows below the name.
    subtitle: Zeroizing<String>,
    hosts: Zeroizing<String>,
    /// Whole addresses and visible fields.
    details: Zeroizing<String>,
    notes: Zeroizing<String>,
    id: String,
}

/// An id prefix this short matches by accident.
const MIN_ID_PREFIX: usize = 8;

impl SearchIndex {
    pub fn new(ciphers: &[Cipher]) -> Self {
        Self {
            entries: ciphers.iter().map(Entry::new).collect(),
        }
    }

    /// Positions in `ciphers` of the items that pass the filter and contain
    /// every word of the query, in order. `ciphers` must be the slice the
    /// index was made from.
    ///
    /// Case and accents do not matter. Hidden fields, passwords and card
    /// numbers are never searched. The first eight characters of an item's id
    /// find it too.
    pub fn search(
        &self,
        ciphers: &[Cipher],
        query: &str,
        filter: &Filter,
        sort: Sort,
    ) -> Vec<usize> {
        let query = fold(query.trim());
        let words: Vec<&str> = query.split_whitespace().collect();
        let finders: Vec<memmem::Finder> = words
            .iter()
            .map(|word| memmem::Finder::new(word.as_bytes()))
            .collect();
        let mut found: Vec<(u32, usize)> = ciphers
            .iter()
            .zip(&self.entries)
            .enumerate()
            .filter(|(_, (cipher, _))| filter.accepts(cipher))
            .filter_map(|(index, (_, entry))| Some((entry.score(&query, &words, &finders)?, index)))
            .collect();

        let by_name = |a: usize, b: usize| {
            self.entries[a]
                .sort_key
                .cmp(&self.entries[b].sort_key)
                .then(a.cmp(&b))
        };
        found.sort_unstable_by(|(score_a, a), (score_b, b)| {
            let (first, second) = (&ciphers[*a], &ciphers[*b]);
            let order = match sort {
                Sort::Relevance => score_b.cmp(score_a),
                Sort::Name => Ordering::Equal,
                Sort::NameDescending => by_name(*b, *a),
                Sort::NewestCreated => second.created_at.cmp(&first.created_at),
                Sort::OldestCreated => first.created_at.cmp(&second.created_at),
                Sort::NewestChanged => second.revised_at.cmp(&first.revised_at),
                Sort::OldestChanged => first.revised_at.cmp(&second.revised_at),
            };
            order.then_with(|| by_name(*a, *b))
        });
        found.into_iter().map(|(_, index)| index).collect()
    }
}

impl Entry {
    fn new(cipher: &Cipher) -> Self {
        let mut hosts = Zeroizing::new(String::new());
        let mut details = Zeroizing::new(String::new());
        if let Some(login) = cipher.login() {
            for address in &login.uris {
                if let Some(host) = uri::host(&address.uri) {
                    append(&mut hosts, &host);
                }
                append(&mut details, &address.uri);
            }
        }
        for field in &cipher.fields {
            append(&mut details, &field.name);
            if let FieldValue::Text(text) = &field.value {
                append(&mut details, text);
            }
        }
        let name = fold(&cipher.name);
        Self {
            sort_key: Zeroizing::new(pad_numbers(&name)),
            name,
            subtitle: fold(&subtitle(cipher)),
            hosts,
            details,
            notes: fold(&cipher.notes),
            id: cipher.id.map(|id| id.to_string()).unwrap_or_default(),
        }
    }

    /// `None` when a word occurs nowhere.
    fn score(&self, query: &str, words: &[&str], finders: &[memmem::Finder]) -> Option<u32> {
        let mut total = 0;
        for (word, finder) in words.iter().zip(finders) {
            // A place in the name is worth more than any place outside it.
            total += if let Some(quality) = quality(&self.name, word, finder) {
                100 + 40 * quality
            } else if let Some(quality) = quality(&self.subtitle, word, finder) {
                60 + 10 * quality
            } else if let Some(quality) = quality(&self.hosts, word, finder) {
                25 + 10 * quality
            } else if finder.find(self.details.as_bytes()).is_some() {
                20
            } else if finder.find(self.notes.as_bytes()).is_some() {
                10
            } else if word.len() >= MIN_ID_PREFIX && self.id.starts_with(word) {
                200
            } else {
                return None;
            };
        }
        if !words.is_empty() && *self.name == query {
            total += 1_000;
        }
        Some(total)
    }
}

/// 3 for a whole word at the start, 2 at the start, 1 where a word begins, 0
/// inside a word.
fn quality(text: &str, word: &str, finder: &memmem::Finder) -> Option<u32> {
    let mut best = None;
    for at in finder.find_iter(text.as_bytes()).take(8) {
        let begins = !text[..at].ends_with(char::is_alphanumeric);
        let ends = !text[at + word.len()..].starts_with(char::is_alphanumeric);
        let quality = match (at, begins, ends) {
            (0, _, true) => 3,
            (0, ..) => 2,
            (_, true, _) => 1,
            _ => 0,
        };
        best = best.max(Some(quality));
        if quality > 0 {
            break;
        }
    }
    best
}

/// The line below the name in a list.
pub fn subtitle(cipher: &Cipher) -> String {
    let join = |parts: &[&str]| {
        parts
            .iter()
            .filter(|part| !part.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join(" ")
    };
    match &cipher.data {
        CipherData::Login(login) => login.username.clone(),
        CipherData::SecureNote => String::new(),
        CipherData::Card(card) => {
            // Four digits identify a card to its owner and nobody else.
            let digits: Vec<char> = card.number.chars().filter(char::is_ascii_digit).collect();
            let last: String = digits[digits.len().saturating_sub(4)..].iter().collect();
            join(&[&card.brand, &last, &card.cardholder_name])
        }
        CipherData::Identity(identity) => join(&[
            &identity.first_name,
            &identity.last_name,
            &identity.email,
            &identity.username,
        ]),
        CipherData::SshKey(key) => key.fingerprint.clone(),
        CipherData::BankAccount(account) => join(&[&account.bank_name, &account.name_on_account]),
        CipherData::DriversLicense(license) => join(&[&license.first_name, &license.last_name]),
        CipherData::Passport(passport) => join(&[&passport.given_name, &passport.surname]),
    }
}

fn append(target: &mut Zeroizing<String>, text: &str) {
    if !text.is_empty() {
        target.push_str(&fold(text));
        // No query contains a line break, so no match spans two values.
        target.push('\n');
    }
}

/// Lower case without accents. `Ł`, `ø` and similar letters have no accent to
/// remove, so they are replaced by hand.
pub fn fold(text: &str) -> Zeroizing<String> {
    if text.is_ascii() {
        return Zeroizing::new(text.to_ascii_lowercase());
    }
    let mut folded = Zeroizing::new(String::with_capacity(text.len() * 2));
    for c in text
        .nfkd()
        .filter(|c| !is_combining_mark(*c))
        .flat_map(char::to_lowercase)
    {
        match c {
            'ß' => folded.push_str("ss"),
            'æ' => folded.push_str("ae"),
            'œ' => folded.push_str("oe"),
            'ø' => folded.push('o'),
            'đ' | 'ð' => folded.push('d'),
            'ł' => folded.push('l'),
            'ħ' => folded.push('h'),
            'ı' => folded.push('i'),
            'þ' => folded.push_str("th"),
            // Lowercasing `İ` leaves a mark behind.
            c if is_combining_mark(c) => {}
            c => folded.push(c),
        }
    }
    folded
}

fn pad_numbers(text: &str) -> String {
    let mut padded = String::with_capacity(text.len() + 8);
    let mut digits = String::new();
    for c in text.chars().chain(['\0']) {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        if !digits.is_empty() {
            padded.push_str(&format!("{:0>10}", digits.trim_start_matches('0')));
            digits.clear();
        }
        if c != '\0' {
            padded.push(c);
        }
    }
    padded
}

#[cfg(test)]
mod tests {
    use fastwarden_model::{Card, CustomField, Login, LoginUri, OffsetDateTime, Secret};

    use super::*;

    fn login(name: &str, username: &str, uri: &str) -> Cipher {
        let mut cipher = Cipher::new(CipherData::Login(Login {
            username: username.into(),
            password: "topsecret".into(),
            uris: vec![LoginUri {
                uri: uri.into(),
                match_rule: None,
            }],
            ..Default::default()
        }));
        cipher.name = name.into();
        cipher
    }

    fn find(ciphers: &[Cipher], query: &str) -> Vec<usize> {
        SearchIndex::new(ciphers).search(ciphers, query, &Filter::default(), Sort::Relevance)
    }

    #[test]
    fn ranks_better_matches_first() {
        let mut note = login("Zed", "", "");
        note.notes = "about mail".into();
        let ciphers = [
            note,
            login("Webmail", "", ""),
            login("Bank", "me@mail.example", ""),
            login("Old mail", "", ""),
            login("Mailbox", "", ""),
            login("Mail server", "", ""),
            login("Mail", "", ""),
            login("Shop", "", "https://mail.example/x"),
        ];
        assert_eq!(find(&ciphers, "mail"), [6, 5, 4, 3, 1, 2, 7, 0]);
    }

    #[test]
    fn needs_every_word_anywhere() {
        let mut cipher = login("Email Work", "alice@corp.example", "https://a.example");
        cipher.notes = "Archived".into();
        cipher.fields.push(CustomField {
            name: "Customer".into(),
            value: FieldValue::Text("K-4711".into()),
        });
        cipher.fields.push(CustomField {
            name: "Code".into(),
            value: FieldValue::Hidden("9876".into()),
        });
        let ciphers = [cipher];
        for query in [
            "work email",
            "alice archived",
            "k-4711 corp",
            "customer",
            "code",
            "  ",
        ] {
            assert_eq!(find(&ciphers, query), [0], "{query}");
        }
        for query in ["work missing", "9876", "topsecret"] {
            assert!(find(&ciphers, query).is_empty(), "{query}");
        }
    }

    #[test]
    fn ignores_accents_both_ways() {
        let ciphers = [login("Café Łódź Straße", "", ""), login("Creme", "", "")];
        for query in ["cafe", "CAFÉ", "lodz", "łódź", "strasse", "Cafe\u{301}"] {
            assert_eq!(find(&ciphers, query), [0], "{query}");
        }
        assert_eq!(find(&ciphers, "crème"), [1]);
    }

    #[test]
    fn card_numbers_stay_private() {
        let mut card = Cipher::new(CipherData::Card(Card {
            brand: "Visa".into(),
            number: Secret::from("4111 1111 1111 1234"),
            ..Default::default()
        }));
        card.name = "Card".into();
        assert_eq!(subtitle(&card), "Visa 1234");
        let ciphers = [card];
        assert_eq!(find(&ciphers, "1234"), [0]);
        assert!(find(&ciphers, "4111").is_empty());
    }

    #[test]
    fn finds_an_id() {
        let mut cipher = login("A", "", "");
        let id = Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0);
        cipher.id = Some(id);
        let ciphers = [cipher];
        assert_eq!(find(&ciphers, "12345678"), [0]);
        assert_eq!(find(&ciphers, &id.to_string()), [0]);
        assert!(find(&ciphers, "1234567").is_empty());
    }

    #[test]
    fn filters() {
        let now = OffsetDateTime::from_unix_timestamp(1).ok();
        let (folder, collection, organization) =
            (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        let mut own = login("own", "", "");
        own.folder_id = Some(folder);
        own.favorite = true;
        let mut shared = login("shared", "", "");
        shared.organization_id = Some(organization);
        shared.collection_ids = vec![collection];
        let mut trash = login("trash", "", "");
        trash.deleted_at = now;
        trash.archived_at = now;
        let mut archive = login("archive", "", "");
        archive.archived_at = now;
        let mut note = Cipher::new(CipherData::SecureNote);
        note.name = "note".into();
        let ciphers = [own, shared, trash, archive, note];
        let index = SearchIndex::new(&ciphers);
        let find = |filter| index.search(&ciphers, "", &filter, Sort::Name);
        let base = Filter::default;
        assert_eq!(find(base()), [4, 0, 1]);
        assert_eq!(
            find(Filter {
                place: Place::Trash,
                ..base()
            }),
            [2]
        );
        assert_eq!(
            find(Filter {
                place: Place::Archive,
                ..base()
            }),
            [3]
        );
        assert_eq!(
            find(Filter {
                favorite: true,
                ..base()
            }),
            [0]
        );
        assert_eq!(
            find(Filter {
                kind: Some(CipherKind::SecureNote),
                ..base()
            }),
            [4]
        );
        assert_eq!(
            find(Filter {
                folder: Some(Some(folder)),
                ..base()
            }),
            [0]
        );
        assert_eq!(
            find(Filter {
                folder: Some(None),
                ..base()
            }),
            [4, 1]
        );
        assert_eq!(
            find(Filter {
                collection: Some(Some(collection)),
                ..base()
            }),
            [1]
        );
        assert_eq!(
            find(Filter {
                organization: Some(None),
                ..base()
            }),
            [4, 0]
        );
        assert_eq!(
            find(Filter {
                organization: Some(Some(organization)),
                ..base()
            }),
            [1]
        );
        assert!(
            find(Filter {
                collection: Some(None),
                ..base()
            })
            .is_empty()
        );
    }

    #[test]
    fn sorts() {
        let mut ciphers = [
            login("Host 10", "", ""),
            login("host 2", "", ""),
            login("Élan", "", ""),
        ];
        for (cipher, time) in ciphers.iter_mut().zip([20, 30, 10]) {
            cipher.created_at = OffsetDateTime::from_unix_timestamp(time).ok();
            cipher.revised_at = OffsetDateTime::from_unix_timestamp(-time).ok();
        }
        let index = SearchIndex::new(&ciphers);
        let sorted = |sort| index.search(&ciphers, "", &Filter::default(), sort);
        assert_eq!(sorted(Sort::Name), [2, 1, 0]);
        assert_eq!(sorted(Sort::Relevance), [2, 1, 0]);
        assert_eq!(sorted(Sort::NameDescending), [0, 1, 2]);
        assert_eq!(sorted(Sort::NewestCreated), [1, 0, 2]);
        assert_eq!(sorted(Sort::OldestCreated), [2, 0, 1]);
        assert_eq!(sorted(Sort::NewestChanged), [2, 0, 1]);
        assert_eq!(sorted(Sort::OldestChanged), [1, 0, 2]);
    }

    /// The limit holds for release builds: `cargo test --release`.
    #[test]
    fn five_thousand_items_are_fast() {
        let ciphers: Vec<Cipher> = (0..5_000)
            .map(|n| {
                let mut cipher = login(
                    &format!("Sérvice {n}"),
                    &format!("user{n}@example.com"),
                    &format!("https://www.site{n}.example.com/login"),
                );
                cipher.notes = "Lorem ipsum dolor sit amet. ".repeat(20).into();
                cipher
            })
            .collect();
        let start = std::time::Instant::now();
        let index = SearchIndex::new(&ciphers);
        let built = start.elapsed();
        for query in ["", "s", "service", "user49 example", "nothing", "dolor 499"] {
            let start = std::time::Instant::now();
            let found = index.search(&ciphers, query, &Filter::default(), Sort::Relevance);
            let took = start.elapsed();
            println!(
                "{query:?}: {} found in {took:?} (index: {built:?})",
                found.len()
            );
            if !cfg!(debug_assertions) {
                assert!(took.as_millis() < 5, "{query:?} took {took:?}");
            }
        }
    }
}

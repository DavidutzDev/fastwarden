//! The invented vault. The personal items match `tools/seed.py`.

use std::time::Duration;

use fastwarden_core::{AccountSummary, LockState, Server, model::*};

use super::{methods, self_hosted};

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

fn ago(days: u64) -> OffsetDateTime {
    now() - Duration::from_secs(days * 86_400 + 4_000)
}

pub fn accounts() -> Vec<AccountSummary> {
    let account =
        |number: u128, email: &str, name: &str, server: Server, host: &str, active: bool| {
            AccountSummary {
                id: Uuid::from_u128(number),
                email: email.into(),
                name: Some(name.into()),
                server,
                server_name: host.into(),
                avatar_color: None,
                state: if active {
                    LockState::Unlocked
                } else {
                    LockState::Locked
                },
                active,
                premium: true,
                last_sync: Some(now() - Duration::from_secs(150)),
                syncing: false,
                methods: methods(),
            }
        };
    vec![
        account(
            1,
            "alice@example.org",
            "Alice Martin",
            self_hosted("https://vault.example.org"),
            "vault.example.org",
            true,
        ),
        account(
            2,
            "alice.martin@atelier-nord.example",
            "Alice Martin",
            Server::Europe,
            "bitwarden.eu",
            false,
        ),
    ]
}

struct Builder {
    vault: Vault,
    next: u128,
}

impl Builder {
    fn id(&mut self) -> Uuid {
        self.next += 1;
        // Spread out, so ids do not share a prefix.
        Uuid::from_u128(
            self.next
                .wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835),
        )
    }

    fn folder(&mut self, name: &str) -> Uuid {
        let id = self.id();
        self.vault.folders.push(Folder {
            id,
            name: name.into(),
        });
        id
    }

    fn organization(&mut self, name: &str, is_family: bool, role: OrganizationRole) -> Uuid {
        let id = self.id();
        self.vault.organizations.push(Organization {
            id,
            name: name.into(),
            enabled: true,
            role,
            use_totp: true,
            is_family,
        });
        id
    }

    fn collection(&mut self, organization_id: Uuid, name: &str) -> Uuid {
        let id = self.id();
        self.vault.collections.push(Collection {
            id,
            organization_id,
            name: name.into(),
            read_only: false,
            hide_passwords: false,
            manage: true,
            is_default: false,
        });
        id
    }

    fn add(&mut self, name: &str, folder: Option<Uuid>, data: CipherData) -> &mut Cipher {
        let id = self.id();
        let mut cipher = Cipher::new(data);
        cipher.id = Some(id);
        cipher.name = name.into();
        cipher.folder_id = folder;
        cipher.created_at = Some(ago(30 + (self.next % 700) as u64));
        cipher.revised_at = Some(ago((self.next % 29) as u64));
        self.vault.ciphers.push(cipher);
        self.vault.ciphers.last_mut().expect("just pushed")
    }

    fn login(
        &mut self,
        name: &str,
        site: &str,
        user: &str,
        secret: &str,
        folder: Option<Uuid>,
    ) -> &mut Cipher {
        let uris = match site {
            "" => Vec::new(),
            site => vec![LoginUri {
                uri: site.into(),
                match_rule: None,
            }],
        };
        let login = Login {
            username: user.into(),
            password: secret.into(),
            uris,
            ..Login::default()
        };
        self.add(name, folder, CipherData::Login(login))
    }
}

fn login_of(cipher: &mut Cipher) -> &mut Login {
    match &mut cipher.data {
        CipherData::Login(login) => login,
        _ => unreachable!("built as a login"),
    }
}

fn field(name: &str, value: FieldValue) -> CustomField {
    CustomField {
        name: name.into(),
        value,
    }
}

pub fn vault(extra: usize) -> Vault {
    let mut b = Builder {
        vault: Vault::default(),
        next: 0,
    };
    let work = Some(b.folder("Work"));
    let servers = Some(b.folder("Work/Servers"));
    let banking = Some(b.folder("Banking"));
    let shopping = Some(b.folder("Shopping"));
    let social = Some(b.folder("Social"));
    b.folder("Travel");
    let atelier = b.organization("Atelier Nord", false, OrganizationRole::Admin);
    let family = b.organization("Martin family", true, OrganizationRole::Owner);
    let production = b.collection(atelier, "Production");
    let databases = b.collection(atelier, "Production/Databases");
    let office = b.collection(atelier, "Office");
    let home = b.collection(family, "Home");

    let github = b.login(
        "GitHub",
        "https://github.com/login",
        "alice-martin",
        "vT9#kQ2m!Zr7pLx4",
        work,
    );
    github.favorite = true;
    github.notes = "Recovery codes are in the safe.\nWork account since 2021.".into();
    github.fields = vec![
        field("Team", FieldValue::Text("Platform".into())),
        field(
            "API token",
            FieldValue::Hidden("ghp_example0123456789".into()),
        ),
        field("Two-step", FieldValue::Boolean(true)),
        field("Login name", FieldValue::Linked(100)),
    ];
    github.password_history = vec![
        PasswordHistoryEntry {
            password: "oldPassword1".into(),
            last_used_at: ago(90),
        },
        PasswordHistoryEntry {
            password: "evenOlder!".into(),
            last_used_at: ago(400),
        },
    ];
    github.attachments = vec![
        Attachment {
            id: "a1".into(),
            file_name: "github-recovery-codes.txt".into(),
            size: 206,
        },
        Attachment {
            id: "a2".into(),
            file_name: "Scan of the signed contributor agreement, 2021.pdf".into(),
            size: 1_482_300,
        },
    ];
    let login = login_of(github);
    login.totp = "JBSWY3DPEHPK3PXP".into();
    login.uris.push(LoginUri {
        uri: "https://gist.github.com".into(),
        match_rule: Some(UriMatch::Host),
    });
    login.password_revised_at = Some(ago(90));
    login.passkeys = vec![Passkey {
        credential_id: "3f1c".into(),
        key_type: "public-key".into(),
        key_algorithm: "ECDSA".into(),
        key_curve: "P-256".into(),
        key_value: Secret::default(),
        rp_id: "github.com".into(),
        rp_name: Some("GitHub".into()),
        user_handle: None,
        user_name: Some("alice-martin".into()),
        user_display_name: Some("Alice Martin".into()),
        counter: "0".into(),
        discoverable: "true".into(),
        created_at: ago(120),
    }];

    b.login(
        "GitLab",
        "https://gitlab.com",
        "alice@example.org",
        "Yw8$nB3x@Lq6",
        work,
    );
    let hetzner = b.login(
        "Hetzner Cloud",
        "https://console.hetzner.cloud",
        "alice@example.org",
        "mR5%tC9v^Hs2",
        servers,
    );
    login_of(hetzner).totp =
        "otpauth://totp/Hetzner:alice?secret=GEZDGNBVGY3TQOJQ&digits=8&period=60".into();
    b.login(
        "Grafana",
        "http://grafana.internal:3000",
        "admin",
        "admin",
        servers,
    );
    let bank = b.login(
        "Crédit Coopératif",
        "https://www.credit-cooperatif.coop",
        "004512389",
        "482913",
        banking,
    );
    bank.favorite = true;
    bank.reprompt = true;
    b.login(
        "Wise",
        "https://wise.com",
        "alice@example.org",
        "Pq7&dF1z*Jk8",
        banking,
    );
    b.login(
        "Amazon",
        "https://www.amazon.fr",
        "alice@example.org",
        "hunter2",
        shopping,
    );
    b.login(
        "Etsy",
        "https://www.etsy.com",
        "alice.m",
        "hunter2",
        shopping,
    );
    b.login(
        "Mastodon",
        "https://mastodon.social",
        "@alice",
        "Gb4!wS6y#Nc3",
        social,
    );
    b.login(
        "Reddit",
        "https://www.reddit.com",
        "alice_m",
        "Kx2@fV8r$Tj5",
        social,
    );
    let steam = b.login(
        "Steam",
        "https://store.steampowered.com",
        "alicem",
        "Zh9^gD3u&Ww1",
        None,
    );
    login_of(steam).totp = "steam://JBSWY3DPEHPK3PXP".into();
    let proton = b.login(
        "Proton Mail",
        "https://account.proton.me",
        "alice@example.org",
        "Lm6*jH2e(Rv9",
        None,
    );
    login_of(proton).totp = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into();
    let long = b.login(
        "A login with an extremely long name that has to be cut somewhere sensible in every list",
        "https://example.com/a/very/long/path?with=query",
        "someone.with.a.very.long.address@subdomain.example.org",
        "x",
        None,
    );
    login_of(long).password =
        "correct-Horse7battery!staple_and-Then9some?more#words%until8it+wraps*around".into();
    login_of(long).totp = "not base32!".into();
    b.login(
        "",
        "https://nameless.example.net",
        "alice",
        "Tz5!mQ8s",
        None,
    );
    let broken = b.login("", "", "", "", None);
    broken.broken = true;

    for number in 1..=30 {
        b.login(
            &format!("Service {number:02}"),
            &format!("https://service{number}.example.com"),
            &format!("user{number}"),
            &format!("generated-{number}-Xy7!"),
            None,
        );
    }

    let card = |holder: &str, brand: &str, number: &str, month: &str, year: &str, code: &str| {
        CipherData::Card(Card {
            cardholder_name: holder.into(),
            brand: brand.into(),
            number: number.into(),
            exp_month: month.into(),
            exp_year: year.into(),
            code: code.into(),
        })
    };
    b.add(
        "Visa Débit",
        banking,
        card(
            "ALICE MARTIN",
            "Visa",
            "4111111111111111",
            "9",
            "2029",
            "123",
        ),
    );
    b.add(
        "Mastercard Pro",
        work,
        card(
            "ALICE MARTIN",
            "Mastercard",
            "5555555555554444",
            "11",
            "2025",
            "321",
        ),
    );
    b.add(
        "Home address",
        None,
        CipherData::Identity(Box::new(Identity {
            title: "Mx".into(),
            first_name: "Alice".into(),
            last_name: "Martin".into(),
            address1: "12 rue des Lilas".into(),
            address2: "Bâtiment B".into(),
            city: "Lyon".into(),
            postal_code: "69003".into(),
            country: "FR".into(),
            company: "Atelier Nord".into(),
            email: "alice@example.org".into(),
            phone: "+33 6 00 00 00 00".into(),
            ssn: "2 85 05 78 006 084 36".into(),
            username: "alicem".into(),
            passport_number: "12AB34567".into(),
            license_number: "850578300123".into(),
            ..Identity::default()
        })),
    );
    b.add("Wi-Fi at the office", work, CipherData::SecureNote).notes =
        "Network: Atelier\nPassword: tournesol-2026\n\nThe guest network is **Atelier-Guest**, no password.".into();
    let door = b.add("Door code", None, CipherData::SecureNote);
    door.notes = "4B 1937".into();
    door.favorite = true;
    b.add(
        "Laptop key",
        servers,
        CipherData::SshKey(SshKey {
            private_key: super::system::PRIVATE_KEY.into(),
            public_key: super::system::PUBLIC_KEY.into(),
            fingerprint: super::system::KEY_FINGERPRINT.into(),
        }),
    );
    b.add(
        "Current account",
        banking,
        CipherData::BankAccount(Box::new(BankAccount {
            bank_name: "Crédit Coopératif".into(),
            name_on_account: "Alice Martin".into(),
            account_type: "checking".into(),
            account_number: "00012345678".into(),
            routing_number: "42559".into(),
            branch_number: "10000".into(),
            pin: "4821".into(),
            swift_code: "CCOPFRPPXXX".into(),
            iban: "FR7642559100000001234567890".into(),
            bank_contact_phone: "+33 9 80 98 00 01".into(),
        })),
    );
    b.add(
        "Driving licence",
        None,
        CipherData::DriversLicense(Box::new(DriversLicense {
            first_name: "Alice".into(),
            middle_name: "Jeanne".into(),
            last_name: "Martin".into(),
            date_of_birth: "1985-05-14".into(),
            license_number: "850578300123".into(),
            issuing_country: "France".into(),
            issuing_state: "Rhône".into(),
            issue_date: "2019-03-02".into(),
            issuing_authority: "ANTS".into(),
            expiration_date: "2034-03-02".into(),
            license_class: "B".into(),
        })),
    );
    b.add(
        "Passport",
        None,
        CipherData::Passport(Box::new(Passport {
            surname: "Martin".into(),
            given_name: "Alice Jeanne".into(),
            date_of_birth: "1985-05-14".into(),
            sex: "F".into(),
            birth_place: "Lyon".into(),
            nationality: "French".into(),
            passport_number: "12AB34567".into(),
            passport_type: "P".into(),
            issuing_country: "France".into(),
            issuing_authority: "Préfecture du Rhône".into(),
            issue_date: "2022-06-20".into(),
            expiration_date: "2032-06-19".into(),
            national_identification_number: "850578300123".into(),
        })),
    );

    for (name, site, user, organization, collections) in [
        (
            "Production console",
            "https://console.atelier-nord.example",
            "ops@atelier-nord.example",
            atelier,
            vec![production],
        ),
        (
            "Postgres primary",
            "https://db1.atelier-nord.example",
            "postgres",
            atelier,
            vec![production, databases],
        ),
        (
            "Print shop",
            "https://print.example.com",
            "atelier",
            atelier,
            vec![office],
        ),
        (
            "Railway pass",
            "https://railway.example.com",
            "alice@example.org",
            family,
            vec![home],
        ),
        (
            "Family calendar",
            "https://calendar.example.com",
            "martin",
            family,
            vec![home],
        ),
    ] {
        let item = b.login(name, site, user, "Sh4red!between#us", None);
        item.organization_id = Some(organization);
        item.collection_ids = collections;
    }
    if let Some(postgres) = b
        .vault
        .ciphers
        .iter_mut()
        .find(|cipher| cipher.name == "Postgres primary")
    {
        postgres.access = CipherAccess {
            edit: false,
            view_password: false,
            delete: false,
            restore: false,
            manage: false,
        };
    }

    b.login(
        "Old forum",
        "https://forum.example.net",
        "alice",
        "forgotten",
        None,
    )
    .deleted_at = Some(ago(6));
    b.login(
        "Closed shop",
        "https://shop.example.net",
        "alice",
        "forgotten",
        None,
    )
    .deleted_at = Some(ago(21));
    b.login(
        "Previous landlord",
        "https://rent.example.net",
        "alice@example.org",
        "Tr4nquil!",
        None,
    )
    .archived_at = Some(ago(45));
    b.login(
        "University portal",
        "https://portal.example.edu",
        "amartin",
        "Gr4duate!",
        None,
    )
    .archived_at = Some(ago(300));

    for number in 0..extra {
        let folder = [work, servers, banking, shopping, social, None][number % 6];
        b.login(
            &format!("Generated item {number}"),
            &format!("https://site{number}.example.com"),
            &format!("user{number}@example.org"),
            "generated-Xy7!",
            folder,
        );
    }

    let send = |name: &str, content: SendContent, days: u64| Send {
        id: Some(Uuid::from_u128(days as u128 + 7_000)),
        access_id: Some("invented".into()),
        name: name.into(),
        notes: String::new(),
        content,
        max_access_count: Some(5),
        access_count: 1,
        auth: SendAuth::Anyone,
        disabled: false,
        hide_email: false,
        revised_at: Some(ago(1)),
        expires_at: None,
        deletes_at: now() + Duration::from_secs(days * 86_400),
        link: Some("https://vault.example.org/#/send/invented/invented".into()),
    };
    b.vault.sends = vec![
        send(
            "Wi-Fi for the guests",
            SendContent::Text {
                text: "tournesol-2026".into(),
                hidden: true,
            },
            6,
        ),
        send(
            "Signed lease",
            SendContent::File {
                id: None,
                file_name: "lease.pdf".into(),
                size: 482_113,
            },
            2,
        ),
    ];
    super::share::more_sends(&mut b.vault.sends);
    b.vault
}

/// Without the items that are there to test the layout.
pub fn tour() -> Vault {
    let mut vault = vault(0);
    vault.ciphers.retain(|cipher| {
        !cipher.name.is_empty()
            && !cipher.name.starts_with("Service ")
            && !cipher.name.starts_with("A login with")
    });
    vault
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covers_every_kind_and_state() {
        let vault = vault(0);
        assert!(vault.ciphers.len() >= 60);
        for kind in CipherKind::ALL {
            assert!(
                vault.ciphers.iter().any(|cipher| cipher.kind() == kind),
                "{kind:?}"
            );
        }
        assert!(vault.ciphers.iter().any(|cipher| cipher.broken));
        assert!(vault.ciphers.iter().any(Cipher::is_archived));
        assert!(vault.ciphers.iter().any(Cipher::is_deleted));
        assert_eq!(vault.organizations.len(), 2);
        let ids: std::collections::HashSet<_> =
            vault.ciphers.iter().map(|cipher| cipher.id).collect();
        assert_eq!(ids.len(), vault.ciphers.len());
    }
}

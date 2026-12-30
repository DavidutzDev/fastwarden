//! The exported files, read back by the importer and by Python.

use std::{
    io::{Cursor, Error, Read},
    path::Path,
    process::Command,
};

use fastwarden_model::{
    Attachment, Cipher, CipherData, CipherKind, Collection, CustomField, FieldValue, Folder, Login,
    LoginUri, OffsetDateTime, PasswordHistoryEntry, UriMatch, Uuid,
};
use fastwarden_transfer::{
    export::{self, Exported, Kdf, Scope, Source},
    import::{self, ImportError, Imported, Options},
};
use serde_json::{Value, json};

const ORGANIZATION: Uuid = Uuid::from_u128(1);

struct Vault {
    ciphers: Vec<Cipher>,
    folders: Vec<Folder>,
    collections: Vec<Collection>,
}

impl Vault {
    fn source(&self) -> Source<'_> {
        Source {
            ciphers: &self.ciphers,
            folders: &self.folders,
            collections: &self.collections,
        }
    }
}

fn vault() -> Vault {
    let time = |seconds| OffsetDateTime::from_unix_timestamp(seconds).unwrap();
    let mut login = Cipher::new(CipherData::Login(Login {
        username: "ada".into(),
        password: "p\"w, é\n".into(),
        totp: "JBSWY3DPEHPK3PXP".into(),
        http_authentication: Some(true),
        uris: vec![
            LoginUri {
                uri: "https://example.com".into(),
                match_rule: Some(UriMatch::Exact),
            },
            LoginUri {
                uri: "https://example.org/?a=1,2".into(),
                match_rule: None,
            },
        ],
        ..Login::default()
    }));
    login.id = Some(Uuid::from_u128(10));
    login.folder_id = Some(Uuid::from_u128(20));
    login.name = "Example".into();
    login.notes = "line 1\nline 2".into();
    login.favorite = true;
    login.reprompt = true;
    login.created_at = Some(time(1_700_000_000));
    login.revised_at = Some(time(1_700_000_100));
    login.archived_at = Some(time(1_700_000_200));
    login.fields = [
        ("Text", FieldValue::Text("a: b".into())),
        ("Hidden", FieldValue::Hidden("h".into())),
        ("Check", FieldValue::Boolean(true)),
        ("Same", FieldValue::Linked(100)),
    ]
    .map(|(name, value)| CustomField {
        name: name.into(),
        value,
    })
    .into();
    login.password_history = vec![PasswordHistoryEntry {
        password: "older".into(),
        last_used_at: time(1_600_000_000),
    }];
    let attachment = |id: &str, name: &str| Attachment {
        id: id.into(),
        file_name: name.into(),
        size: 5,
    };
    login.attachments = vec![
        attachment("1", "a.txt"),
        attachment("2", "../A.txt"),
        attachment("3", "gone"),
    ];
    login.attachments.push(attachment("4", "A.TXT"));

    let mut ciphers = vec![login];
    for kind in CipherKind::ALL.into_iter().skip(1) {
        let mut cipher = Cipher::new(CipherData::empty(kind));
        cipher.name = format!("{kind:?}");
        ciphers.push(cipher);
    }
    // A second item with the same name, whose files need their own place.
    let mut twin = Cipher::new(CipherData::SecureNote);
    twin.name = "example".into();
    twin.attachments = vec![attachment("5", "a.txt")];
    ciphers.push(twin);
    let mut trashed = ciphers[1].clone();
    trashed.deleted_at = Some(time(1_700_000_000));
    ciphers.push(trashed);
    let mut broken = ciphers[1].clone();
    broken.broken = true;
    ciphers.push(broken);
    for (name, collection) in [("Managed", 30), ("Other", 31), ("Unassigned", 0)] {
        let mut shared = ciphers[0].clone();
        shared.name = name.into();
        shared.organization_id = Some(ORGANIZATION);
        shared.collection_ids = (collection > 0)
            .then(|| Uuid::from_u128(collection))
            .into_iter()
            .collect();
        ciphers.push(shared);
    }
    let collection = |id, name: &str, manage| Collection {
        id: Uuid::from_u128(id),
        organization_id: ORGANIZATION,
        name: name.into(),
        read_only: false,
        hide_passwords: false,
        manage,
        is_default: false,
    };
    Vault {
        ciphers,
        folders: vec![Folder {
            id: Uuid::from_u128(20),
            name: "Work/Servers".into(),
        }],
        collections: vec![
            collection(30, "Team", true),
            collection(31, "Secret, plans", false),
        ],
    }
}

fn read(format: &str, file: &[u8], options: &mut Options) -> Imported {
    import::import(format, file, options).unwrap_or_else(|error| panic!("{format}: {error}"))
}

/// What an importer keeps of an item. The ids and files stay behind.
fn moved(cipher: &Cipher) -> Cipher {
    let mut cipher = cipher.clone();
    cipher.id = None;
    cipher.organization_id = None;
    cipher.folder_id = None;
    cipher.collection_ids.clear();
    cipher.attachments.clear();
    cipher
}

fn parsed(file: &Exported) -> Value {
    serde_json::from_slice(&file.content).unwrap()
}

#[test]
fn json_survives_a_round_trip() {
    let vault = vault();
    let file = export::json(vault.source(), Scope::Individual);
    assert_eq!((file.items, file.skipped), (9, 1));
    let imported = read("bitwardenjson", &file.content, &mut Options::default());
    let expected: Vec<Cipher> = vault.ciphers[..9].iter().map(moved).collect();
    assert_eq!(imported.ciphers, expected);
    assert_eq!(imported.folders, ["Work/Servers"]);
    assert_eq!(imported.links, [(0, 0)]);
    assert!(imported.warnings.is_empty());

    let json = parsed(&file);
    assert_eq!(json["encrypted"], json!(false));
    let item = &json["items"][0];
    assert_eq!(item["type"], json!(1));
    assert_eq!(item["folderId"], json!(Uuid::from_u128(20)));
    assert_eq!(item["collectionIds"], Value::Null);
    assert_eq!(item["creationDate"], json!("2023-11-14T22:13:20.000Z"));
    assert_eq!(
        item["login"]["uris"][0],
        json!({"match": 3, "uri": "https://example.com"})
    );
    assert_eq!(
        item["fields"][3],
        json!({"name": "Same", "value": null, "type": 3, "linkedId": 100})
    );
    assert!(item.get("key").is_none());
}

#[test]
fn organizations_export_their_own_items() {
    let vault = vault();
    let scope = |managed_only| Scope::Organization {
        id: ORGANIZATION,
        managed_only,
    };
    let all = parsed(&export::json(vault.source(), scope(false)));
    assert!(all.get("folders").is_none());
    assert_eq!(all["collections"].as_array().unwrap().len(), 2);
    assert_eq!(all["items"].as_array().unwrap().len(), 3);
    assert_eq!(all["items"][0]["folderId"], Value::Null);
    assert_eq!(
        all["items"][0]["collectionIds"],
        json!([Uuid::from_u128(30)])
    );

    let managed = export::json(vault.source(), scope(true));
    let imported = read(
        "bitwardenjson",
        &managed.content,
        &mut Options {
            organization: true,
            ..Options::default()
        },
    );
    assert_eq!(imported.folders, ["Team"]);
    assert_eq!(imported.ciphers.len(), 1);
    assert_eq!(imported.ciphers[0].name, "Managed");

    let table = export::csv(vault.source(), scope(false));
    let text = std::str::from_utf8(&table.content).unwrap();
    assert!(text.starts_with("collections,type,name,"), "{text}");
    let other = Scope::Organization {
        id: Uuid::from_u128(2),
        managed_only: false,
    };
    assert_eq!(export::json(vault.source(), other).items, 0);
}

#[test]
fn csv_keeps_what_it_can() {
    let vault = vault();
    let file = export::csv(vault.source(), Scope::Individual);
    // One broken item and six of kinds without a place in the table.
    assert_eq!((file.items, file.skipped), (3, 7));
    let text = std::str::from_utf8(&file.content).unwrap();
    assert!(text.starts_with(
        "folder,favorite,type,name,notes,fields,reprompt,archivedDate,login_uri,login_username,\
         login_password,login_totp\r\n"
    ));
    let imported = read("bitwardencsv", &file.content, &mut Options::default());
    let (new, old) = (&imported.ciphers[0], &vault.ciphers[0]);
    let (login, before) = (new.login().unwrap(), old.login().unwrap());
    assert_eq!(
        (&login.username, &login.password),
        (&before.username, &before.password)
    );
    assert_eq!(login.totp, before.totp);
    assert_eq!(
        (&new.name, &new.notes, new.favorite, new.reprompt),
        (&old.name, &old.notes, true, true)
    );
    assert_eq!(new.archived_at, old.archived_at);
    assert_eq!(imported.folders, ["Work", "Work/Servers"]);
}

#[test]
fn password_protected_json_opens_elsewhere() {
    let vault = vault();
    let cheap = Kdf::Pbkdf2 { iterations: 5_000 };
    let argon2 = Kdf::Argon2id {
        iterations: 2,
        memory_mib: 16,
        parallelism: 2,
    };
    let plain = export::json(vault.source(), Scope::Individual);
    for (kdf, name) in [(cheap, "pbkdf2"), (argon2, "argon2id")] {
        let file =
            export::password_protected_json(vault.source(), Scope::Individual, "pässword", kdf)
                .unwrap();
        assert_eq!((file.items, file.skipped), (plain.items, plain.skipped));
        let mut options = Options {
            password: Some("pässword"),
            ..Options::default()
        };
        let imported = read("bitwardenjson", &file.content, &mut options);
        assert_eq!(imported.ciphers.len(), 9);
        let mut wrong = Options {
            password: Some("password"),
            ..Options::default()
        };
        let wrong = import::import("bitwardenjson", &file.content, &mut wrong);
        assert_eq!(wrong, Err(ImportError::WrongPassword));

        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/open_export.py");
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("export.json");
        std::fs::write(&path, &*file.content).unwrap();
        let python = std::env::var("PYTHON").unwrap_or_else(|_| "python3".into());
        let Ok(output) = Command::new(&python)
            .arg(script)
            .arg(path)
            .arg("pässword")
            .output()
        else {
            eprintln!("skipped {name}: no {python}");
            continue;
        };
        let errors = String::from_utf8_lossy(&output.stderr);
        if errors.contains("No module named 'argon2'") {
            eprintln!("skipped {name}: {python} has no argon2-cffi");
            continue;
        }
        assert!(output.status.success(), "{name}: {errors}");
        let opened: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(opened, parsed(&plain));
        eprintln!("{name} opened by {python}");
    }
    let refused = |password: &str, kdf| {
        export::password_protected_json(vault.source(), Scope::Individual, password, kdf).is_err()
    };
    assert!(refused("", cheap));
    assert!(refused("x", Kdf::Pbkdf2 { iterations: 1 }));
}

#[test]
fn account_encrypted_json_comes_back() {
    let vault = vault();
    let mut encrypt = |text: &str| format!("2.{}", text.chars().rev().collect::<String>());
    let file = export::account_encrypted_json(vault.source(), Scope::Individual, &mut encrypt);
    let text = std::str::from_utf8(&file.content).unwrap();
    for secret in [
        "Example",
        "\"older\"",
        "line 1",
        "JBSWY3DP",
        "Work/Servers",
        "https://",
    ] {
        assert!(!text.contains(secret), "{secret}");
    }
    let mut decrypt = |text: &str, key: Option<&str>| {
        assert_eq!(key, None);
        Some(
            text.strip_prefix("2.")?
                .chars()
                .rev()
                .collect::<String>()
                .as_str()
                .into(),
        )
    };
    let mut options = Options {
        decrypt: Some(&mut decrypt),
        ..Options::default()
    };
    let imported = read("bitwardenjson", &file.content, &mut options);
    let expected: Vec<Cipher> = vault.ciphers[..9].iter().map(moved).collect();
    assert_eq!(imported.ciphers, expected);
    assert_eq!(imported.folders, ["Work/Servers"]);
    assert!(imported.warnings.is_empty());
}

#[test]
fn zip_has_every_attachment_in_its_place() {
    let vault = vault();
    let mut target = Cursor::new(Vec::new());
    let report = export::zip(vault.source(), &mut target, |_, attachment| {
        if attachment.file_name == "gone" {
            return Err(Error::other("no network"));
        }
        Ok(Cursor::new(format!("file {}", attachment.id)))
    })
    .unwrap();
    assert_eq!(
        (report.items, report.skipped, report.attachments),
        (9, 1, 4)
    );
    assert_eq!(report.missing, [("Example".to_owned(), "gone".to_owned())]);

    let bytes = target.into_inner();
    let mut archive = zip::ZipArchive::new(Cursor::new(&bytes)).unwrap();
    let mut file = |name: &str| {
        let mut text = String::new();
        archive
            .by_name(name)
            .unwrap_or_else(|_| panic!("{name}"))
            .read_to_string(&mut text)
            .unwrap();
        text
    };
    assert_eq!(file("attachments/Example/a.txt"), "file 1");
    assert_eq!(file("attachments/Example/.._A.txt"), "file 2");
    assert_eq!(file("attachments/Example/A_1.TXT"), "file 4");
    assert_eq!(file("attachments/example_1/a.txt"), "file 5");
    let plain = export::json(vault.source(), Scope::Individual);
    assert_eq!(file("data.json").as_bytes(), &**plain.content);
    let imported = read("bitwardenjson", &bytes, &mut Options::default());
    assert_eq!(imported.ciphers.len(), 9);

    let broken = export::zip(vault.source(), Cursor::new(Vec::new()), |_, _| Ok(Failing));
    assert!(broken.is_err());
}

struct Failing;

impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(Error::other("connection lost"))
    }
}

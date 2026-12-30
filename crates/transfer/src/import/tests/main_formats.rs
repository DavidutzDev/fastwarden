use std::path::Path;

use super::*;

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn with_password(format: &str, file: &[u8], password: &str) -> Result<Imported, ImportError> {
    import(
        format,
        file,
        &mut Options {
            password: Some(password),
            ..Options::default()
        },
    )
}

#[test]
fn bitwarden_json() {
    let file = r#"{
      "encrypted": false,
      "folders": [{"id": "f1", "name": "Work/Servers"}, {"id": "f2", "name": "Empty"}],
      "items": [
        {"id": "5c0a3b1e-0000-4000-8000-000000000001", "organizationId": null, "folderId": "f1",
         "type": 1, "reprompt": 1, "name": "Example", "notes": "a\nb", "favorite": true,
         "creationDate": "2024-01-02T03:04:05.678Z", "revisionDate": "2024-02-03T04:05:06.000Z",
         "deletedDate": null, "archivedDate": "2025-01-01T00:00:00.000Z",
         "passwordHistory": [{"lastUsedDate": "2023-01-01T00:00:00.000Z", "password": "older"}],
         "fields": [{"name": "Text", "value": "t", "type": 0, "linkedId": null},
                    {"name": "Hidden", "value": "h", "type": 1, "linkedId": null},
                    {"name": "Check", "value": "true", "type": 2, "linkedId": null},
                    {"name": "Same", "value": null, "type": 3, "linkedId": 100}],
         "login": {"uris": [{"match": 3, "uri": "https://example.com"}], "username": "ada",
                   "password": "pw", "totp": "JBSWY3DPEHPK3PXP", "fido2Credentials": []}},
        {"type": 2, "name": "Note", "notes": "text", "secureNote": {"type": 0}},
        {"type": 3, "name": "Card", "card": {"cardholderName": "Ada L", "brand": "Visa",
          "number": "4242424242424242", "expMonth": "5", "expYear": "2027", "code": "123"}},
        {"type": 4, "name": "Person", "identity": {"firstName": "Ada", "lastName": "L", "ssn": "1"}},
        {"type": 1, "name": "Empty login", "login": {}},
        {"type": 99, "name": "From the future"},
        "nonsense"
      ]}"#;
    let imported = check(
        "bitwardenjson",
        file,
        &[
            "login Example [Work/Servers] | user=ada | pass=pw | totp=JBSWY3DPEHPK3PXP | \
             uri=https://example.com | Text=t | *Hidden=h | Check=true | Same=-> 100 | notes=a⏎b | \
             old=older | favorite | reprompt | archived",
            "note Note | notes=text",
            "card Card | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | \
             year=2027 | code=123",
            "identity Person | first=Ada | last=L | ssn=1",
            "login Empty login",
        ],
    );
    // As the file has them, with no parent made up.
    assert_eq!(imported.folders, ["Work/Servers", "Empty"]);
    assert_eq!(imported.warnings.len(), 2, "{:?}", imported.warnings);
    let first = &imported.ciphers[0];
    assert_eq!((first.id, first.folder_id), (None, None));
    assert_eq!(first.created_at.unwrap().unix_timestamp(), 1_704_164_645);
    assert_eq!(
        first.login().unwrap().uris[0].match_rule,
        Some(fastwarden_model::UriMatch::Exact)
    );
    let zip = archive(&[
        ("data.json", file.as_bytes()),
        ("attachments/Example/a.txt", b"x"),
    ]);
    let zipped = read("bitwardenjson", zip);
    assert_eq!(zipped.ciphers, imported.ciphers);
    assert!(zipped.warnings[0].contains("1 attachments"));
}

#[test]
fn bitwarden_json_with_a_password() {
    // Encrypted by Python and OpenSSL.
    for name in ["export/pbkdf2.json", "export/argon2id.json"] {
        let file = fixture(name);
        let imported = with_password("bitwardenjson", &file, "file password").unwrap();
        compare(
            &imported,
            &["login Prüfung | user=ada | pass=s3cret | favorite"],
        );
        assert_eq!(
            with_password("bitwardenjson", &file, "x"),
            Err(ImportError::WrongPassword)
        );
        assert_eq!(fails("bitwardenjson", &file), ImportError::PasswordNeeded);
        let text = String::from_utf8(file).unwrap();
        for (from, to) in [
            ("600000", "4000000000"),
            ("\"kdfMemory\": 16", "\"kdfMemory\": 999999"),
        ] {
            if text.contains(from) {
                let costly = with_password("bitwardenjson", text.replace(from, to).as_bytes(), "x");
                assert_eq!(costly, Err(ImportError::Unsupported));
            }
        }
    }
}

#[test]
fn bitwarden_json_of_an_account() {
    let file = r#"{"encrypted": true, "encKeyValidation_DO_NOT_EDIT": "2.check",
      "folders": [{"id": "f", "name": "2.Folder"}],
      "items": [{"type": 1, "name": "2.Name", "folderId": "f", "key": "2.itemkey",
                 "login": {"username": "2.ada", "password": "broken"}}]}"#;
    assert_eq!(fails("bitwardenjson", file), ImportError::OtherAccount);
    let mut keys = Vec::new();
    let mut decrypt = |text: &str, key: Option<&str>| {
        keys.push(key.map(str::to_owned));
        text.strip_prefix("2.").map(Secret::from)
    };
    let options = &mut Options {
        decrypt: Some(&mut decrypt),
        ..Options::default()
    };
    let imported = import("bitwardenjson", file.as_bytes(), options).unwrap();
    compare(&imported, &["login Name [Folder] | user=ada"]);
    assert_eq!(
        imported.warnings,
        ["1 values of item 1 could not be decrypted."]
    );
    assert_eq!(keys[..2], [None, None]);
    assert!(
        keys[2..]
            .iter()
            .all(|key| key.as_deref() == Some("2.itemkey"))
    );

    let mut stranger = |_: &str, _: Option<&str>| None;
    let options = &mut Options {
        decrypt: Some(&mut stranger),
        ..Options::default()
    };
    assert_eq!(
        import("bitwardenjson", file.as_bytes(), options),
        Err(ImportError::OtherAccount)
    );
}

#[test]
fn bitwarden_csv() {
    let file = "\u{feff}folder,favorite,type,name,notes,fields,reprompt,archivedDate,login_uri,\
        login_username,login_password,login_totp\r\n\
        Work/Servers,1,login,Example,\"a\nb\",\"PIN: 12: 34\nEmpty: \nplain\",1,\
        2025-01-01T00:00:00.000Z,\"https://example.com,https://example.org\",ada,\"p\"\"w, x\",\
        JBSWY3DPEHPK3PXP\r\n\
        ,,note,Note,text,,0,,,,,\r\n\
        ,,card,Card,,,0,,,,,\r\n\
        ,,login,Empty login,,,0,,,,,\r\n";
    let imported = check(
        "bitwardencsv",
        file,
        &[
            "login Example [Work/Servers] | user=ada | pass=p\"w, x | totp=JBSWY3DPEHPK3PXP | \
             uri=https://example.com | uri=https://example.org | PIN: 12=34 | =plain | notes=a⏎b | \
             favorite | reprompt | archived",
            "note Note | notes=text",
            "login Empty login",
        ],
    );
    let fields = &imported.ciphers[0].fields;
    let empty = fastwarden_model::FieldValue::Text(String::new());
    assert_eq!((&*fields[1].name, &fields[1].value), ("Empty", &empty));
    assert_eq!(imported.warnings, ["Row 4 is a \"card\" and was left out."]);

    let file = "collections,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
        \"One,Two/Three\",login,Shared,,,0,,ada,pw,\n";
    let options = &mut Options {
        organization: true,
        ..Options::default()
    };
    let imported = import("bitwardencsv", file.as_bytes(), options).unwrap();
    compare(
        &imported,
        &["login Shared [One] [Two/Three] | user=ada | pass=pw"],
    );
    assert!(imported.warnings.is_empty());
    let imported = check(
        "bitwardencsv",
        file,
        &["login Shared [One] | user=ada | pass=pw"],
    );
    assert_eq!(imported.warnings.len(), 1);
}

#[test]
fn browsers_csv() {
    for id in [
        "chromecsv",
        "arccsv",
        "bravecsv",
        "edgecsv",
        "operacsv",
        "vivaldicsv",
    ] {
        check(
            id,
            "name,url,username,password,note\n\
             example.com,https://example.com/login,ada,\"a,b\"\"c\",hello\n\
             ,android://aGFzaA==@com.example.app/,bob,x,\n",
            &[
                "login example.com | user=ada | pass=a,b\"c | uri=https://example.com/login | \
                 notes=hello",
                "login com.example.app | user=bob | pass=x | uri=androidapp://com.example.app",
            ],
        );
    }
    check(
        "firefoxcsv",
        "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\
         \"https://www.example.com\",\"ada\",\"pw\",,\"https://example.com\",\"{1}\",\"1700000000000\",\"1700000000000\",\"1700000000000\"\n\
         \"chrome://FirefoxAccounts\",\"id\",\"{keys}\",\"r\",,\"{2}\",\"1\",\"1\",\"1\"\n",
        &["login example.com | user=ada | pass=pw | uri=https://www.example.com"],
    );
    check(
        "safaricsv",
        "Title,URL,Username,Password,Notes,OTPAuth\n\
         Example,https://example.com/,ada,pw,\"a\nb\",otpauth://totp/x?secret=JBSWY3DPEHPK3PXP\n",
        &[
            "login Example | user=ada | pass=pw | totp=otpauth://totp/x?secret=JBSWY3DPEHPK3PXP | \
           uri=https://example.com/ | notes=a⏎b",
        ],
    );
    for id in ["chromecsv", "firefoxcsv", "safaricsv"] {
        assert_eq!(fails(id, "a,b\n1,2\n"), ImportError::WrongFormat);
        assert_eq!(fails(id, ""), ImportError::WrongFormat);
    }
}

#[test]
fn chromium_profile() {
    let file = fixture("chromium/login-data.db");
    let known = [
        "login example.com | user=ada | pass=pässword 1 | uri=https://example.com/login | \
         notes=a note",
        "login com.example.app | user=eve | pass=third | uri=androidapp://com.example.app",
    ];
    let imported = browser::chromium(&[&file], Some(b"keyring secret")).unwrap();
    compare(
        &imported,
        &[
            known[0],
            "login example.org | user=bob | pass=second | uri=https://example.org/",
            known[1],
            "login other.example | user=lost | uri=https://other.example/",
        ],
    );
    assert_eq!(
        imported.ciphers[0].created_at.unwrap().unix_timestamp(),
        1_700_000_000
    );
    assert!(
        imported.warnings[0].starts_with("1 passwords"),
        "{:?}",
        imported.warnings
    );
    let locked = browser::chromium(&[&file, &file], None).unwrap();
    assert_eq!(locked.ciphers.len(), 8);
    assert!(locked.warnings[0].starts_with("4 passwords"));
    assert_eq!(
        browser::chromium(&[b"x"], None),
        Err(ImportError::WrongFormat)
    );
    let other = fixture("firefox/plain.db");
    assert_eq!(
        browser::chromium(&[&other], None),
        Err(ImportError::WrongFormat)
    );
}

#[test]
fn firefox_profile() {
    // The first two were written by NSS itself.
    for (name, password, expected) in [
        (
            "plain",
            None,
            "login example.com | user=ada@example.com | pass=pässword 1 | uri=https://example.com",
        ),
        (
            "primary",
            Some("test password"),
            "login example.com | user=ada@example.com | pass=pässword 1 | uri=https://example.com",
        ),
        (
            "old",
            Some("old password"),
            "login old.example | user=ada | pass=from the old days | uri=https://old.example | Realm=Staff",
        ),
    ] {
        let logins = fixture(&format!("firefox/{name}.json"));
        let keys = fixture(&format!("firefox/{name}.db"));
        let imported = browser::firefox(&logins, &keys, password)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        compare(&imported, &[expected]);
        assert!(imported.warnings.is_empty());
        let wrong = browser::firefox(&logins, &keys, Some("wrong"));
        assert_eq!(wrong, Err(ImportError::WrongPassword), "{name}");
        if password.is_some() {
            let missing = browser::firefox(&logins, &keys, None);
            assert_eq!(missing, Err(ImportError::PasswordNeeded), "{name}");
        }
    }
    let strangers = browser::firefox(
        &fixture("firefox/primary.json"),
        &fixture("firefox/old.db"),
        Some("old password"),
    );
    let strangers = strangers.unwrap();
    compare(&strangers, &["login example.com | uri=https://example.com"]);
    assert_eq!(strangers.warnings.len(), 1);
}

#[test]
fn keepass_xml() {
    let expected = [
        "login Example | user=ada | pass=new & \"good\" | \
         totp=otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=30&digits=6 | \
         uri=https://example.com | uri=https://example.org | *Recovery=1234-5678 | Branch=Paris | \
         Expires=2030-01-01 00:00:00 UTC | notes=line 1⏎line 2 | old=old one",
        "login Seed [Work/A-B] | user=bob | pass=x | totp=otpauth://totp/KeePass?\
         secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=30",
        "note Only text [Work/A-B] | notes=note",
    ];
    let imported = check("keepass2xml", fixture("keepass/source.xml"), &expected);
    assert_eq!(imported.folders, ["Work", "Work/A-B"]);
    let first = &imported.ciphers[0];
    assert_eq!(first.created_at.unwrap().unix_timestamp(), 1_704_164_645);
    assert_eq!(
        first.password_history[0].last_used_at.unix_timestamp(),
        1_704_412_800
    );
    // The same content, written by KeePassXC. It sorts the texts.
    let again = read("keepass2xml", fixture("keepass/keepassxc.xml"));
    let sorted = |imported: &Imported| -> Vec<Vec<String>> {
        let split = |line: String| {
            let mut parts: Vec<String> = line.split(" | ").map(str::to_owned).collect();
            parts.sort_unstable();
            parts
        };
        show(imported).into_iter().map(split).collect()
    };
    assert_eq!(sorted(&again), sorted(&imported));

    // The databases that KeePassXC made from it.
    let database = with_password("keepasskdbx", &fixture("keepass/v4.kdbx"), "db password");
    assert_eq!(sorted(&database.unwrap()), sorted(&imported));
    let key = fixture("keepass/test.keyx");
    let options = &mut Options {
        key_file: Some(&key),
        ..Options::default()
    };
    let database = import("keepasskdbx", &fixture("keepass/key.kdbx"), options).unwrap();
    assert_eq!(sorted(&database), sorted(&imported));
}

#[test]
fn keepass_database() {
    let file = fixture("keepass/argon2.kdbx");
    let imported = with_password("keepasskdbx", &file, "db password").unwrap();
    compare(
        &imported,
        &[
            "login Argon [Work] | user=ada | pass=pässword | uri=https://example.com | *PIN=1234 | \
           notes=n",
        ],
    );
    assert_eq!(
        with_password("keepasskdbx", &file, "wrong"),
        Err(ImportError::WrongPassword)
    );
    assert_eq!(fails("keepasskdbx", &file), ImportError::PasswordNeeded);
    assert_eq!(
        fails("keepasskdbx", b"PK\x03\x04"),
        ImportError::WrongFormat
    );
}

#[test]
fn keepassxc_csv() {
    check(
        "keepassxcsv",
        fixture("keepass/keepassxc.csv"),
        &[
            "login Example | user=ada | pass=new & \"good\" | totp=otpauth://totp/Example:ada?\
             secret=JBSWY3DPEHPK3PXP&period=30&digits=6&issuer=Example | uri=https://example.com | \
             notes=line 1⏎line 2",
            "login Seed [Work/A/B] | user=bob | pass=x",
            "note Only text [Work/A/B] | notes=note",
            "note Deleted [Recycle Bin]",
        ],
    );
}

#[test]
fn lastpass() {
    let file = "url,username,password,totp,extra,name,grouping,fav\n\
        https://example.com,ada,p&w,JBSWY3DPEHPK3PXP,note,Example,Work\\Servers,1\n\
        http://sn,,,,plain text,Plain,(none),0\n\
        http://sn,,,,\"NoteType:Credit Card\nLanguage:en-US\nName on Card:Ada L\nType:Visa\n\
        Number:4242424242424242\nSecurity Code:123\nStart Date:,\nExpiration Date:May,2027\n\
        Notes:first\nsecond: line\",My card,,0\n\
        http://sn,,,,\"NoteType:Bank Account\nBank Name:B\nAccount Type:Checking\n\
        Routing Number:111\nAccount Number:222\nSWIFT Code:S\nIBAN Number:I\nPin:9\n\
        Branch Address:Street\nBranch Phone:555\nNotes:\",My bank,,0\n\
        http://sn,,,,\"NoteType:Address\nTitle:mr\nFirst Name:Ada\nLast Name:L\nAddress 1:Street 1\n\
        City / Town:Paris\nCountry:FR\nBirthday:June,2,1990\nEmail Address:a@example.com\nNotes:\",Home,,0\n\
        http://sn,,,,\"NoteType:Passport\nType:P\nName:Ada L\nCountry:FR\nNumber:N1\n\
        Date of Birth:June,2,1990\nExpiration Date:January,31,2030\nNotes:\",Pass,,0\n\
        http://sn,,,,\"NoteType:Driver's License\nNumber:D1\nExpiration Date:January,31,2030\n\
        License Class:B\nName:Ada L\nState:X\nNotes:\",Licence,,0\n\
        http://sn,,,,\"NoteType:Wi-Fi Password\nSSID:net\nPassword:pw\",Wifi,,0\n";
    let expected = [
        "login Example [Work/Servers] | user=ada | pass=p&w | totp=JBSWY3DPEHPK3PXP | \
         uri=https://example.com | notes=note | favorite",
        "note Plain | notes=plain text",
        "card My card | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | \
         year=2027 | code=123 | notes=first⏎second: line",
        "bank My bank | bank=B | type=checking | number=222 | routing=111 | pin=9 | swift=S | \
         iban=I | phone=555 | Branch Address=Street",
        "identity Home | title=mr | first=Ada | last=L | address1=Street 1 | city=Paris | \
         country=FR | email=a@example.com | Birthday=1990-06-02",
        "passport Pass | given=Ada | surname=L | born=1990-06-02 | number=N1 | type=P | \
         country=FR | expires=2030-01-31",
        "license Licence | first=Ada | last=L | number=D1 | state=X | expires=2030-01-31 | class=B",
        "note Wifi | notes=NoteType:Wi-Fi Password⏎SSID:net⏎Password:pw",
    ];
    check("lastpasscsv", file, &expected);
    let page = format!(
        "<html><body><pre>{}</pre></body></html>",
        file.replace('&', "&amp;").replace('<', "&lt;")
    );
    check("lastpasscsv", page, &expected);
    assert_eq!(
        fails("lastpasscsv", "url,b\n1,2\n"),
        ImportError::WrongFormat
    );

    let options = &mut Options {
        old_kinds_only: true,
        ..Options::default()
    };
    let old = import("lastpasscsv", file.as_bytes(), options).unwrap();
    let shown = show(&old);
    assert_eq!(
        shown[3],
        "note My bank | Branch Address=Street | Bank name=B | Account type=checking | \
         *Account number=222 | Routing number=111 | *PIN=9 | SWIFT code=S | *IBAN=I | \
         Bank phone=555"
    );
    assert_eq!(
        shown[5],
        "identity Pass | first=Ada | last=L | country=FR | passport=N1 | \
         Date of birth=1990-06-02 | Passport type=P | Expiration date=2030-01-31"
    );
}

#[test]
fn lastpass_ssh_key_and_form() {
    let key = String::from_utf8(fixture("ssh/p256.enc.pem")).unwrap();
    let file = format!(
        "url,username,password,extra,name,grouping,fav\nhttp://sn,,,\"NoteType:SSH Key\nLanguage:en-US\n\
         Bit Strength:256\nFormat:RSA\nPassphrase:test passphrase\nPrivate Key:{}\nPublic Key:x\n\
         Hostname:server\nDate:June,2,2020\nNotes:n\",Key,,0\n",
        key.trim_end()
    );
    let print = String::from_utf8(fixture("ssh/p256.fp")).unwrap();
    let print = print
        .split_whitespace()
        .find(|word| word.starts_with("SHA256:"))
        .unwrap();
    let expected = format!(
        "key Key | fingerprint={print} | *Passphrase=test passphrase | Hostname=server | \
         Date=2020-06-02 | notes=n"
    );
    check("lastpasscsv", file, &[&expected]);
    check(
        "lastpasscsv",
        "profilename,profilelanguage,title,firstname,lastname,address1,city,zip,country,email,phone,\
         ccname,ccnum,ccexp,cccsc,notes,timezone\n\
         Me,en-US,ms,Ada,L,Street 1,Paris,75000,FR,a@example.com,555,Ada L,4242424242424242,2027-05,123,n,UTC\n",
        &[
            "identity Me | title=ms | first=Ada | last=L | address1=Street 1 | city=Paris | \
             zip=75000 | country=FR | email=a@example.com | phone=555 | timezone=UTC | notes=n",
            "card Me | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | year=2027 | \
             code=123",
        ],
    );
}

#[test]
fn onepassword_1pux() {
    let key = String::from_utf8(fixture("ssh/ed25519.pkcs8")).unwrap();
    let print = String::from_utf8(fixture("ssh/ed25519.fp")).unwrap();
    let print = print
        .split_whitespace()
        .find(|word| word.starts_with("SHA256:"))
        .unwrap();
    let data = r#"{"accounts": [{"attrs": {"name": "Me"}, "vaults": [{"attrs": {}, "items": [
        {"uuid": "1", "favIndex": 1, "createdAt": 1700000000, "updatedAt": 1700000100, "state": "active", "categoryUuid": "001",
         "overview": {"title": "Login", "url": "https://example.com", "urls": [{"label": "website", "url": "https://example.com"}, {"label": "b", "url": "https://example.org"}], "tags": ["Work", "Other"]},
         "details": {
            "loginFields": [
                {"value": "ada", "id": "", "name": "user", "fieldType": "T", "designation": "username"},
                {"value": "pw", "id": "", "name": "pass", "fieldType": "P", "designation": "password"},
                {"value": "✓", "id": "", "name": "remember", "fieldType": "C"},
                {"value": "Sign in", "id": "", "name": "go", "fieldType": "I"}],
            "notesPlain": "note",
            "sections": [{"title": "Security", "name": "s", "fields": [
                {"title": "PIN", "id": "x1", "value": {"concealed": "12345"}, "guarded": true},
                {"title": "one-time password", "id": "TOTP_1", "value": {"totp": "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP"}},
                {"title": "since", "id": "x2", "value": {"date": 1700000000}},
                {"title": "until", "id": "x3", "value": {"monthYear": 202705}},
                {"title": "mail", "id": "x4", "value": {"email": {"email_address": "a@example.com", "provider": null}}},
                {"title": "", "id": "x5", "value": {"string": "no title"}},
                {"title": "nothing", "id": "x6", "value": {}}]}],
            "passwordHistory": [{"value": "older", "time": 1600000000}]}},
        {"uuid": "2", "favIndex": 0, "state": "archived", "updatedAt": 1700000100, "categoryUuid": "002", "overview": {"title": "Card"},
         "details": {"sections": [{"title": "", "fields": [
            {"title": "cardholder name", "id": "cardholder", "value": {"string": "Ada L"}},
            {"title": "type", "id": "type", "value": {"creditCardType": "visa"}},
            {"title": "number", "id": "ccnum", "value": {"creditCardNumber": "4242424242424242"}},
            {"title": "verification number", "id": "cvv", "value": {"concealed": "123"}},
            {"title": "expiry date", "id": "expiry", "value": {"monthYear": 202705}},
            {"title": "PIN", "id": "pin", "value": {"concealed": "9"}}]}]}},
        {"uuid": "3", "categoryUuid": "004", "overview": {"title": "Me"}, "details": {"sections": [{"title": "Identification", "fields": [
            {"title": "first name", "id": "firstname", "value": {"string": "Ada"}},
            {"title": "last name", "id": "lastname", "value": {"string": "L"}},
            {"title": "address", "id": "address", "value": {"address": {"street": "Street 1", "city": "Paris", "country": "fr", "zip": "75000", "state": ""}}},
            {"title": "second", "id": "a2", "value": {"address": {"street": "Street 2", "city": "Lyon", "country": "fr", "zip": "", "state": ""}}},
            {"title": "default phone", "id": "defphone", "value": {"phone": "555"}},
            {"title": "email", "id": "email", "value": {"email": {"email_address": "a@example.com", "provider": null}}}]}]}},
        {"uuid": "4", "categoryUuid": "003", "overview": {"title": "Note"}, "details": {"notesPlain": "text"}},
        {"uuid": "5", "categoryUuid": "114", "overview": {"title": "Key"}, "details": {"sections": [{"title": "", "fields": [
            {"title": "private key", "id": "private_key", "value": {"sshKey": {"privateKey": "KEY", "metadata": {"privateKey": "KEY", "publicKey": "", "fingerprint": "", "keyType": {"t": "ed25519"}}}}}]}]}},
        {"uuid": "6", "categoryUuid": "106", "overview": {"title": "Pass"}, "details": {"sections": [{"title": "", "fields": [
            {"title": "type", "id": "type", "value": {"string": "P"}},
            {"title": "issuing country", "id": "issuing_country", "value": {"string": "FR"}},
            {"title": "number", "id": "number", "value": {"string": "N1"}},
            {"title": "full name", "id": "fullname", "value": {"string": "Ada L"}},
            {"title": "date of birth", "id": "birthdate", "value": {"date": 644284800}},
            {"title": "expiry date", "id": "expiry_date", "value": {"date": 1896004800}}]}]}},
        {"uuid": "7", "categoryUuid": "101", "overview": {"title": "Bank"}, "details": {"sections": [{"title": "", "fields": [
            {"title": "bank name", "id": "bankName", "value": {"string": "B"}},
            {"title": "type", "id": "accountType", "value": {"menu": "savings"}},
            {"title": "account number", "id": "accountNo", "value": {"string": "222"}},
            {"title": "PIN", "id": "telephonePin", "value": {"concealed": "9"}}]}]}},
        {"uuid": "8", "categoryUuid": "005", "overview": {"title": "Password"}, "details": {"password": "alone"}},
        "nonsense"
    ]}]}]}"#.replace("KEY", &key.replace('\n', "\\n"));
    let key_line = format!("key Key | fingerprint={print}");
    let expected = [
        "login Login [Work] | user=ada | pass=pw | totp=otpauth://totp/a?secret=JBSWY3DPEHPK3PXP | \
         uri=https://example.com | uri=https://example.org | remember=true | *PIN=12345 | \
         since=2023-11-14 | until=5/2027 | mail=a@example.com | Security=no title | notes=note | \
         old=older | favorite | reprompt",
        "card Card | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | year=2027 | \
         code=123 | *PIN=9 | archived",
        "identity Me | first=Ada | last=L | address1=Street 1 | city=Paris | zip=75000 | \
         country=FR | email=a@example.com | phone=555 | second=Street 2, Lyon, FR",
        "note Note | notes=text",
        &key_line,
        "passport Pass | given=Ada | surname=L | born=1990-06-02 | number=N1 | type=P | \
         country=FR | expires=2030-01-30",
        "bank Bank | bank=B | type=savings | number=222 | pin=9",
        "login Password | pass=alone",
    ];
    let imported = check("1password1pux", &data, &expected);
    assert_eq!(imported.warnings.len(), 2, "{:?}", imported.warnings);
    let zip = archive(&[
        ("export.attributes", b"{}"),
        ("export.data", data.as_bytes()),
        ("files/abc__scan.pdf", b"x"),
    ]);
    let zipped = check("1password1pux", zip, &expected);
    assert!(zipped.warnings[0].contains("1 files"));
    assert_eq!(
        fails("1password1pux", archive(&[("x", b"")])),
        ImportError::WrongFormat
    );
    assert_eq!(fails("1password1pux", "{}"), ImportError::WrongFormat);
}

#[test]
fn onepassword_1pif() {
    let mac = r#"{"uuid":"1","updatedAt":1700000100,"createdAt":1700000000,"location":"https://example.com","typeName":"webforms.WebForm","title":"Login","openContents":{"tags":["Work"],"faveIndex":2},"secureContents":{"URLs":[{"label":"w","url":"https://example.com"}],"fields":[{"value":"ada","name":"user","type":"T","designation":"username"},{"value":"pw","name":"pass","type":"P","designation":"password"},{"value":"s","name":"other","type":"P"}],"passwordHistory":[{"value":"older","time":1600000000}],"notesPlain":"note","sections":[{"name":"a","title":"b","fields":[{"k":"concealed","n":"TOTP_1","v":"JBSWY3DPEHPK3PXP","t":"code"},{"k":"string","n":"x","v":"Paris","t":"branch"}]}]}}
***5642bee8-a5ff-11dc-8314-0800200c9a66***
{"uuid":"2","typeName":"wallet.financial.CreditCard","title":"Card","secureContents":{"sections":[{"fields":[{"k":"string","n":"cardholder","v":"Ada L","t":"cardholder name"},{"k":"cctype","n":"type","v":"visa","t":"type"},{"k":"string","n":"ccnum","v":"4242424242424242","t":"number"},{"k":"concealed","n":"cvv","v":"123","t":"verification number"},{"k":"monthYear","n":"expiry","v":202705,"t":"expiry date"}]}]}}
***5642bee8-a5ff-11dc-8314-0800200c9a66***
{"uuid":"3","typeName":"identities.Identity","title":"Me","secureContents":{"sections":[{"fields":[{"k":"string","n":"firstname","v":"Ada","t":"first name"},{"k":"address","n":"address","v":{"street":"Street 1","city":"Paris","country":"fr","zip":"75000"},"t":"address"}]}]}}
***5642bee8-a5ff-11dc-8314-0800200c9a66***
{"uuid":"4","typeName":"webforms.WebForm","title":"Gone","trashed":true,"secureContents":{}}
{"uuid":"5","typeName":"system.folder.Regular","title":"Folder","secureContents":{}}
{"uuid":"6", damaged
"#;
    let imported = check(
        "1password1pif",
        mac,
        &[
            "login Login [Work] | user=ada | pass=pw | totp=JBSWY3DPEHPK3PXP | \
             uri=https://example.com | *other=s | branch=Paris | notes=note | old=older | favorite",
            "card Card | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | \
             year=2027 | code=123",
            "identity Me | first=Ada | address1=Street 1 | city=Paris | zip=75000 | country=FR",
        ],
    );
    assert_eq!(imported.warnings, ["Line 9 is damaged and was left out."]);
    let windows = r#"{"hmac":"x","uuid":"1","overview":{"title":"Card","tags":["Money"]},"details":{"ccnum":"4242","sections":[{"fields":[{"n":"ccnum","k":"string","v":"4242424242424242","t":"number"}]}],"notesPlain":"n"}}"#;
    check(
        "1password1pif",
        windows,
        &["card Card [Money] | brand=Visa | number=4242424242424242 | notes=n"],
    );
    assert_eq!(fails("1password1pif", "x"), ImportError::WrongFormat);
}

#[test]
fn onepassword_tables() {
    check(
        "1passwordwincsv",
        "\"title\",\"username\",\"password\",\"urls\",\"notes\",\"tags\",\"1: expiry date\",\"1: number\",\"1: cardholder name\",\"1: verification number\",\"1: first name\"\n\
         \"Example\",\"ada\",\"p\\\"w\",\"https://example.com\nhttps://example.org\",\"note\",\"Work\",\"\",\"\",\"\",\"\",\"\"\n\
         \"Card\",\"\",\"\",\"\",\"\",\"\",\"5/2027\",\"4242424242424242\",\"Ada L\",\"123\",\"\"\n\
         \"Me\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"Ada\"\n",
        &[
            "login Example [Work] | user=ada | pass=p\"w | uri=https://example.com | \
             uri=https://example.org | notes=note",
            "card Card | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | \
             year=2027 | code=123",
            "identity Me | first=Ada",
        ],
    );
    check(
        "1passwordmaccsv",
        "title,type,username,password,url,notes,credit card: number,credit card: expiry date (monthYear)\n\
         Example,Login,ada,pw,https://example.com,note,,\n\
         Card,Credit Card,,,,,4242424242424242,05/2027\n\
         Text,Secure Note,,,,words,,\n",
        &[
            "login Example | user=ada | pass=pw | uri=https://example.com | notes=note",
            "card Card | brand=Visa | number=4242424242424242 | month=5 | year=2027",
            "note Text | notes=words",
        ],
    );
}

#[test]
fn proton_pass() {
    let extra = |name: &str, value: &str| serde_json::json!({"fieldName": name, "type": "text", "data": {"content": value}});
    let item =
        |kind: &str, name: &str, content: serde_json::Value, extra: Vec<serde_json::Value>| {
            serde_json::json!({"itemId": "x", "state": 1, "aliasEmail": null, "pinned": false,
            "createTime": 1700000000, "modifyTime": 1700000100,
            "data": {"metadata": {"name": name, "note": "", "itemUuid": "u"}, "type": kind,
                     "extraFields": extra, "content": content}})
        };
    let mut login = item(
        "login",
        "Example",
        serde_json::json!({"itemEmail": "a@example.com", "itemUsername": "ada", "password": "pw",
            "urls": ["https://example.com/", "https://example.org/"], "passkeys": [{"keyId": "k"}],
            "totpUri": "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP"}),
        vec![
            extra("Branch", "Paris"),
            serde_json::json!({"fieldName": "Recovery", "type": "hidden", "data": {"content": "1234"}}),
            serde_json::json!({"fieldName": "2nd", "type": "totp", "data": {"totpUri": "ABCDEFGH"}}),
        ],
    );
    login["pinned"] = true.into();
    login["data"]["metadata"]["note"] = "note".into();
    let mut alias = item("alias", "Alias", serde_json::json!({}), vec![]);
    alias["aliasEmail"] = "x@passmail.net".into();
    let mut gone = item("note", "Gone", serde_json::json!({}), vec![]);
    gone["state"] = 2.into();
    let data = serde_json::json!({"version": "1.30.0", "userId": "u", "encrypted": false, "vaults": {
        "v1": {"name": "Personal", "description": "", "items": [
            login, alias, gone,
            item("login", "Mail only", serde_json::json!({"itemEmail": "b@example.com", "itemUsername": "", "password": "", "urls": []}), vec![]),
            item("creditCard", "Card", serde_json::json!({"cardholderName": "Ada L", "cardType": 0, "number": "4242424242424242",
                "verificationNumber": "123", "expirationDate": "2027-05", "pin": "9"}), vec![]),
        ]},
        "v2": {"name": "Work", "items": [
            item("identity", "Me", serde_json::json!({"fullName": "Ada L", "firstName": "Ada", "lastName": "Lovelace", "streetAddress": "Street 1",
                "zipOrPostalCode": "75000", "workPhoneNumber": "555", "extraPersonalDetails": [extra("Pet", "Rex")],
                "extraSections": [{"sectionName": "More", "sectionFields": [extra("Color", "red")]}]}), vec![]),
            item("wifi", "Net", serde_json::json!({"ssid": "home", "password": "pw", "security": 2}), vec![]),
            item("custom", "Bank", serde_json::json!({"sections": [{"sectionName": "", "sectionFields": [extra("IBAN", "I1")]}]}),
                vec![extra("Bank Name", "B"), extra("Account Number", "222")]),
            item("hologram", "New", serde_json::json!({"a": "b"}), vec![]),
        ]}}}).to_string();
    let expected = [
        "login Example [Personal] | user=ada | pass=pw | \
         totp=otpauth://totp/a?secret=JBSWY3DPEHPK3PXP | uri=https://example.com/ | \
         uri=https://example.org/ | Email=a@example.com | Branch=Paris | *Recovery=1234 | \
         *One-time code=ABCDEFGH | notes=note | favorite",
        "login Alias [Personal] | user=x@passmail.net",
        "login Mail only [Personal] | user=b@example.com",
        "card Card [Personal] | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | \
         year=2027 | code=123 | *PIN=9",
        "identity Me [Work] | first=Ada | last=Lovelace | address1=Street 1 | zip=75000 | \
         Work phone number=555 | Pet=Rex | Color=red",
        "note Net [Work] | SSID=home | *Password=pw | Security=WPA2",
        "bank Bank [Work] | bank=B | number=222 | iban=I1",
        "note New [Work] | a=b",
    ];
    let plain = read("protonpass", &data);
    let mut shown = show(&plain);
    // The order of the parts of an identity is the file's own, sorted here.
    let at = shown
        .iter()
        .position(|line| line.starts_with("identity"))
        .unwrap();
    assert_eq!(
        shown
            .remove(at)
            .split(" | ")
            .collect::<std::collections::BTreeSet<_>>(),
        expected[4].split(" | ").collect()
    );
    let others: Vec<&str> = expected
        .iter()
        .copied()
        .filter(|line| !line.starts_with("identity"))
        .collect();
    assert_eq!(shown, others);
    assert_eq!(plain.warnings.len(), 3, "{:?}", plain.warnings);
    let zip = archive(&[("Proton Pass/data.json", data.as_bytes())]);
    assert_eq!(read("protonpass", zip).ciphers, plain.ciphers);
    let pgp = archive(&[("Proton Pass/data.pgp", b"x")]);
    assert_eq!(fails("protonpass", pgp), ImportError::Encrypted);
}

#[test]
fn dashlane() {
    let credentials = "username,username2,username3,title,password,note,url,category,otpUrl\n\
        ada,a@example.com,,Example,pw,note,https://example.com,Work,otpauth://totp/a?secret=JBSWY3DPEHPK3PXP\n";
    let payments = "type,account_name,account_holder,cc_number,code,expiration_month,expiration_year,routing_number,account_number,country,issuing_bank,note,name\n\
        payment_card,Ada L,,4242424242424242,123,05,2027,,,FR,,,My card\n\
        bank,Giro,Ada L,,,,,111,222,FR,B,n,\n";
    let ids = "type,number,name,issue_date,expiration_date,place_of_issue,state\n\
        passport,N1,Ada L,2020-01-31,2030-01-31,FR,\n\
        license,D1,Ada L,2020-01-31,2030-01-31,US,X\n\
        social_security,S1,Ada L,,,,\n\
        tax_number,T1,,,,,\n";
    let personal = "type,title,first_name,middle_name,last_name,login,date_of_birth,place_of_birth,email,email_type,item_name,phone_number,address,country,state,city,zip,address_recipient,url\n\
        name,MS,Ada,,L,ada,1990-06-02,,,,,,,,,,,,\n\
        email,,,,,,,,a@example.com,personal,Mail,,,,,,,,\n\
        email,,,,,,,,b@example.com,business,Work mail,,,,,,,,\n\
        phone,,,,,,,,,,Phone,555,,,,,,,\n";
    let notes = "title,note\nText,words\n";
    let logins = ["login Example [Work] | user=ada | pass=pw | \
        totp=otpauth://totp/a?secret=JBSWY3DPEHPK3PXP | uri=https://example.com | \
        username2=a@example.com | notes=note"];
    check("dashlanecsv", credentials, &logins);
    let zip = archive(&[
        ("credentials.csv", credentials.as_bytes()),
        ("ids.csv", ids.as_bytes()),
        ("payments.csv", payments.as_bytes()),
        ("personalInfo.csv", personal.as_bytes()),
        ("securenotes.csv", notes.as_bytes()),
        ("empty.csv", b""),
        ("other.csv", b"a,b\n1,2\n"),
    ]);
    let imported = check(
        "dashlanecsv",
        zip,
        &[
            logins[0],
            "passport Ada L passport | given=Ada | surname=L | number=N1 | country=FR | \
             issued=2020-01-31 | expires=2030-01-31",
            "license Ada L driver's license | first=Ada | last=L | number=D1 | country=US | \
             state=X | issued=2020-01-31 | expires=2030-01-31",
            "identity Ada L social security | first=Ada | last=L | ssn=S1",
            "identity tax number | *Number=T1",
            "card My card | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | \
             year=2027 | code=123 | country=FR",
            "bank Giro | bank=B | holder=Ada L | number=222 | routing=111 | country=FR | note=n",
            "identity Ada L | title=MS | first=Ada | last=L | email=a@example.com | phone=555 | \
             user=ada | date_of_birth=1990-06-02 | email_type=personal | Work mail=b@example.com | \
             email_type=business",
            "note Text | notes=words",
        ],
    );
    assert_eq!(imported.warnings, ["other.csv is not known."]);

    check(
        "dashlanejson",
        r#"{"AUTHENTIFIANT": [{"title": "Example", "domain": "example.com", "email": "a@example.com",
              "login": "ada", "secondaryLogin": "", "password": "pw", "note": "n"}],
            "PAYMENTMEANS_CREDITCARD": [{"bank": "", "cardNumber": "4242424242424242",
              "owner": "Ada L", "securityCode": "123", "expireMonth": "05", "expireYear": "27"}],
            "SOMETHING": [{"title": "New", "pin": "9"}, 5]}"#,
        &[
            "login Example | user=ada | pass=pw | uri=http://example.com | \
             Username=a@example.com | notes=n",
            "card Card | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | \
             year=2027 | code=123",
            "note New | *pin=9",
        ],
    );
}

#[test]
fn enpass() {
    let imported = check(
        "enpassjson",
        r#"{"folders": [{"uuid": "a", "title": "Work", "parent_uuid": ""}, {"uuid": "b", "title": "Servers", "parent_uuid": "a"},
                        {"uuid": "c", "title": "Loop", "parent_uuid": "c"}],
            "items": [
              {"uuid": "1", "title": "Example", "template_type": "login.default", "favorite": 1, "archived": 1, "trashed": 0,
               "createdAt": 1700000000, "updated_at": 1700000100, "folders": ["b"], "note": "note", "attachments": [{}],
               "fields": [
                 {"type": "username", "label": "Username", "value": "ada", "sensitive": 0, "deleted": 0},
                 {"type": "email", "label": "E-mail", "value": "a@example.com", "sensitive": 0, "deleted": 0},
                 {"type": "password", "label": "Password", "value": "pw", "sensitive": 1, "deleted": 0},
                 {"type": "password", "label": "Second", "value": "pw2", "sensitive": 1, "deleted": 0},
                 {"type": "url", "label": "Website", "value": "https://example.com", "sensitive": 0, "deleted": 0},
                 {"type": "totp", "label": "TOTP", "value": "JBSWY3DPEHPK3PXP", "sensitive": 0, "deleted": 0},
                 {"type": "section", "label": "Additional", "value": "", "deleted": 0},
                 {"type": "text", "label": "Old", "value": "x", "deleted": 1},
                 {"type": ".Android#", "label": "Autofill", "value": "com.example.app", "deleted": 0}]},
              {"uuid": "2", "title": "Card", "template_type": "creditcard.default", "folders": ["c"], "fields": [
                 {"type": "ccName", "label": "Cardholder", "value": "Ada L"},
                 {"type": "ccType", "label": "Type", "value": "Visa"},
                 {"type": "ccNumber", "label": "Number", "value": "4242424242424242", "sensitive": 1},
                 {"type": "ccCvc", "label": "CVC", "value": "123", "sensitive": 1},
                 {"type": "ccPin", "label": "PIN", "value": "9", "sensitive": 1},
                 {"type": "ccExpiry", "label": "Expiry date", "value": "05/27"}]},
              {"uuid": "3", "title": "Text", "template_type": "note.default", "note": "words"},
              {"uuid": "4", "title": "Gone", "template_type": "note.default", "trashed": 1}]}"#,
        &[
            "login Example [Work/Servers] | user=ada | pass=pw | totp=JBSWY3DPEHPK3PXP | \
             uri=https://example.com | uri=androidapp://com.example.app | E-mail=a@example.com | \
             *Second=pw2 | notes=note | favorite | archived",
            "card Card [Loop/Loop/Loop/Loop] | holder=Ada L | brand=Visa | \
             number=4242424242424242 | month=5 | year=2027 | code=123 | *PIN=9",
            "note Text | notes=words",
        ],
    );
    assert_eq!(imported.warnings.len(), 2);
    check(
        "enpasscsv",
        "Title,Field,Value\n\
         Example,Username,ada,Email,a@example.com,*Password,pw,Website,https://example.com,*PIN,9,note\n\
         Card,Cardholder,Ada L,Type,Visa,*Number,4242424242424242,*CVC,123,Expiry date,05/27\n\
         Text,words\n",
        &[
            "login Example | user=ada | pass=pw | uri=https://example.com | Email=a@example.com | \
             *PIN=9 | notes=note",
            "card Card | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | \
             year=2027 | code=123",
            "note Text | notes=words",
        ],
    );
}

#[test]
fn nordpass() {
    let header = "name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,pin,\
        expirydate,zipcode,folder,full_name,phone_number,email,address1,address2,city,country,state,\
        type,custom_fields\n";
    let file = format!(
        "{header}\
         Work,,,,,,,,,,,,,,,,,,,,,folder,\n\
         Example,https://example.com,\"[\"\"https://example.org\"\"]\",ada,pw,note,,,,,,,Work,,,,,,,,,password,\
         \"[{{\"\"label\"\":\"\"Branch\"\",\"\"type\"\":\"\"text\"\",\"\"value\"\":\"\"Paris\"\"}},{{\"\"label\"\":\"\"Code\"\",\"\"type\"\":\"\"hidden\"\",\"\"value\"\":\"\"9\"\"}}]\"\n\
         Card,,,,,,Ada L,4242424242424242,123,9,05/27,75000,,,,,,,,,,credit_card,\n\
         Me,,,,,,,,,,,75000,,Ada L,555,a@example.com,Street 1,,Paris,FR,,identity,\n\
         Text,,,,,words,,,,,,,,,,,,,,,,note,\n\
         Bent,https://example.net,,x,y,,,,,,,,,,,,,,,,,password,{{\n"
    );
    let imported = check(
        "nordpasscsv",
        file,
        &[
            "login Example [Work] | user=ada | pass=pw | uri=https://example.com | \
             uri=https://example.org | Branch=Paris | *Code=9 | notes=note",
            "card Card | holder=Ada L | brand=Visa | number=4242424242424242 | month=5 | \
             year=2027 | code=123 | *pin=9 | zipcode=75000",
            "identity Me | first=Ada | last=L | address1=Street 1 | city=Paris | zip=75000 | \
             country=FR | email=a@example.com | phone=555",
            "note Text | notes=words",
            "login Bent | user=x | pass=y | uri=https://example.net",
        ],
    );
    assert_eq!(imported.folders, ["Work"]);
    assert_eq!(imported.warnings.len(), 1);
}

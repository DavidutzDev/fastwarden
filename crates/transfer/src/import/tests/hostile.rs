//! What a broken or hostile file must not do.

use super::*;

const SAMPLES: &[&str] = &[
    "",
    " ",
    "\0",
    "\u{feff}",
    "{}",
    "[]",
    "null",
    "[null]",
    "[[]]",
    "\"",
    ",",
    "\"a\nb",
    "a,b\n\"\"\"",
    "<a/>",
    "<a><b/></a>",
    "PK\x03\x04",
    "{\"items\":[null,1,\"a\",[],{}],\"folders\":[null,{}],\"vaults\":{\"a\":null,\"b\":{\"items\":[null,{}]}}}",
    "{\"accounts\":[{\"vaults\":[{\"items\":[{},{\"overview\":1,\"details\":[]},null]}]}],\"records\":[1,{}],\"data\":{\"a\":1},\"logins\":[1],\"passwords\":[1]}",
    "password,name,title,type,kind,nickname,entry type,entry name,url,username,extra\n,,,\n1\n\"\",\"\",\"\",x,x,x,x,x,x,x,x,x,x,x,x,x\n",
    "<KeePassFile><Root><Group><Group/><Entry/><Entry><String/></Entry></Group></Root></KeePassFile>",
    "<database><card/><card><field/><label_id/></card></database>",
    "<textarea>[null,{}]</textarea>",
];

#[test]
fn no_format_panics() {
    // Every other test's file would do too; these reach most of the branches.
    let mut samples: Vec<Vec<u8>> = SAMPLES
        .iter()
        .map(|text| text.as_bytes().to_vec())
        .collect();
    samples.push(vec![0xff; 100]);
    samples.push(vec![0xff, 0xfe, 0x00]);
    samples.push(archive(&[
        ("data.json", b"{"),
        ("export.data", b"["),
        ("a.csv", b"\""),
    ]));
    let whole = archive(&[("data.json", b"{\"items\":[]}")]);
    samples.extend((0..whole.len()).step_by(3).map(|end| whole[..end].to_vec()));
    for format in formats() {
        for sample in &samples {
            for organization in [false, true] {
                let mut options = Options {
                    password: Some("x"),
                    organization,
                    ..Options::default()
                };
                let _ = import(format.id, sample, &mut options);
            }
        }
    }
}

#[test]
fn damaged_files_never_panic() {
    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let load = |name: &str| std::fs::read(folder.join(name)).unwrap();
    let mut random = 1_u32;
    let mut next = |below: usize| {
        random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (random >> 8) as usize % below
    };
    let logins = load("firefox/plain.json");
    let keys = load("firefox/plain.db");
    let chromium = load("chromium/login-data.db");
    let xml = load("keepass/source.xml");
    let kdbx = load("keepass/argon2.kdbx");
    for round in 0..400 {
        let mut bend = |bytes: &[u8]| {
            let mut bytes = bytes.to_vec();
            for _ in 0..1 + round % 8 {
                let at = next(bytes.len());
                bytes[at] = next(256) as u8;
            }
            if round % 5 == 0 {
                bytes.truncate(next(bytes.len()));
            }
            bytes
        };
        let _ = browser::firefox(&logins, &bend(&keys), None);
        let _ = browser::firefox(&bend(&logins), &keys, None);
        let _ = browser::chromium(&[&bend(&chromium)], Some(b"keyring secret"));
        let _ = import("keepass2xml", &bend(&xml), &mut Options::default());
        if round % 40 == 0 {
            // The start decides what the key derivation costs.
            let mut options = Options {
                password: Some("db password"),
                ..Options::default()
            };
            let _ = import("keepasskdbx", &bend(&kdbx), &mut options);
        }
    }
}

#[test]
fn xml_entities_are_refused() {
    let bomb = r#"<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;">]><KeePassFile>&b;</KeePassFile>"#;
    let external =
        r#"<!DOCTYPE x [<!ENTITY a SYSTEM "file:///etc/passwd">]><database>&a;</database>"#;
    for format in formats()
        .iter()
        .filter(|format| format.extensions == ["xml"])
    {
        for file in [bomb, external] {
            assert_eq!(
                fails(format.id, file),
                ImportError::Forbidden,
                "{}",
                format.id
            );
        }
    }
}

#[test]
fn deep_nesting_is_an_error() {
    let deep = 200_000;
    let json = "[".repeat(deep);
    let object = "{\"folders\":[".repeat(deep);
    for format in formats()
        .iter()
        .filter(|format| format.extensions.contains(&"json"))
    {
        fails(format.id, &json);
        fails(format.id, &object);
    }
    let groups = |depth: usize| {
        format!(
            "<KeePassFile><Root><Group><Name>r</Name>{}<Entry><String><Key>Title</Key><Value>x\
             </Value></String></Entry>{}</Group></Root></KeePassFile>",
            "<Group><Name>g</Name>".repeat(depth),
            "</Group>".repeat(depth)
        )
    };
    let options = &mut Options::default();
    let _ = import("keepass2xml", groups(deep).as_bytes(), options);
    let cut = read("keepass2xml", groups(150));
    assert!(cut.ciphers.is_empty());
    assert_eq!(cut.warnings.len(), 1);
    assert_eq!(read("keepass2xml", groups(20)).folders.len(), 20);
}

#[test]
fn zip_bombs_are_stopped() {
    // 80 MB of zeros become 80 KB.
    let bomb = archive(&[("data.json", &vec![b' '; 80 * 1024 * 1024])]);
    assert!(bomb.len() < 1024 * 1024);
    assert_eq!(fails("bitwardenjson", &bomb), ImportError::TooLarge);
    assert_eq!(fails("protonpass", &bomb), ImportError::TooLarge);
}

#[test]
fn costly_databases_are_refused_before_the_work() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/keepass/argon2.kdbx");
    let mut file = std::fs::read(path).unwrap();
    // The value of `M` in the header: name, length 8, number.
    let at = file
        .windows(5)
        .position(|bytes| bytes == b"M\x08\0\0\0")
        .unwrap()
        + 5;
    file[at..at + 8].copy_from_slice(&(1_u64 << 40).to_le_bytes());
    let mut options = Options {
        password: Some("db password"),
        ..Options::default()
    };
    assert_eq!(
        import("keepasskdbx", &file, &mut options),
        Err(ImportError::Unsupported)
    );
}

#[test]
fn errors_and_warnings_have_no_secrets() {
    let secret = "correct horse";
    let file = format!("{{\"uuid\":\"6\", \"password\":\"{secret}\"\n{{\"title\":\"a\"}}");
    let imported = read("1password1pif", file);
    assert_eq!(imported.warnings.len(), 1);
    assert!(!imported.warnings.concat().contains(secret));
}

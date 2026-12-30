//! The fixtures were made for these tests with ssh-keygen, OpenSSL and
//! puttygen. They unlock nothing.

use std::{fs, io::Write, path::PathBuf, process::Command};

use fastwarden_transfer::ssh_keys::{SshKeyError, SshKeyKind, generate, import};

const PASSPHRASE: &str = "test passphrase";

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ssh")
}

fn read(name: &str) -> String {
    fs::read_to_string(fixtures().join(name)).unwrap()
}

#[test]
fn reads_every_format() {
    let mut count = 0;
    for file in fs::read_dir(fixtures()).unwrap() {
        let name = file.unwrap().file_name().into_string().unwrap();
        let (kind, format) = name.split_once('.').unwrap();
        if matches!(format, "pub" | "fp") {
            continue;
        }
        count += 1;
        let text = read(&name);
        let encrypted = format.starts_with("enc") || text.contains("Proc-Type");
        if encrypted {
            assert_eq!(
                import(&text, None),
                Err(SshKeyError::PassphraseNeeded),
                "{name}"
            );
            assert_eq!(
                import(&text, Some("")),
                Err(SshKeyError::PassphraseNeeded),
                "{name}"
            );
            assert_eq!(
                import(&text, Some("no")),
                Err(SshKeyError::WrongPassphrase),
                "{name}"
            );
        }
        let key = import(&text, encrypted.then_some(PASSPHRASE))
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(
            key.public_key,
            read(&format!("{kind}.pub")).trim(),
            "{name}"
        );
        assert_eq!(
            key.fingerprint,
            read(&format!("{kind}.fp")).trim(),
            "{name}"
        );
        assert_eq!(
            import(&key.private_key, None).unwrap().public_key,
            key.public_key
        );
        // A line that a text field flattened.
        if !format.ends_with("ppk") && !text.contains("Proc-Type") {
            let flat = text.replace('\n', " ");
            assert!(
                import(&flat, encrypted.then_some(PASSPHRASE)).is_ok(),
                "{name} on one line"
            );
        }
        assert!(
            import(&text.replace('\n', "\r\n"), Some(PASSPHRASE)).is_ok(),
            "{name} with CRLF"
        );
    }
    assert_eq!(count, 42);
}

#[test]
fn damage_is_an_error() {
    assert_eq!(import("", None), Err(SshKeyError::Invalid));
    assert_eq!(import("ssh-ed25519 AAAA", None), Err(SshKeyError::Invalid));
    assert_eq!(
        import(
            "-----BEGIN DSA PRIVATE KEY-----\nAAAA\n-----END DSA PRIVATE KEY-----",
            None
        ),
        Err(SshKeyError::Unsupported)
    );
    for name in [
        "ed25519.openssh",
        "ed25519.ppk",
        "p256.pkcs8",
        "p384.pem",
        "rsa.enc.v2.ppk",
    ] {
        let text = read(name);
        for cut in (0..text.len()).step_by(7) {
            let _ = import(&text[..cut], Some(PASSPHRASE));
            let mut bent = text.clone().into_bytes();
            bent[cut] = bent[cut].wrapping_add(1) & 0x7f;
            let _ = import(&String::from_utf8(bent).unwrap(), Some(PASSPHRASE));
        }
    }
}

#[test]
fn generated_keys_satisfy_ssh_keygen() {
    for kind in SshKeyKind::ALL {
        // Slow without optimization, and no different from 2048.
        if cfg!(debug_assertions) && matches!(kind, SshKeyKind::Rsa3072 | SshKeyKind::Rsa4096) {
            continue;
        }
        let key = generate(kind);
        assert_ne!(key, generate(SshKeyKind::Ed25519));
        // `NamedTempFile` is only readable by the user, as ssh-keygen demands.
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(key.private_key.as_bytes()).unwrap();
        let run = |option: &str| {
            Command::new("ssh-keygen")
                .args([option, "-f"])
                .arg(file.path())
                .output()
                .map(|out| {
                    assert!(out.status.success(), "{kind:?}");
                    String::from_utf8(out.stdout).unwrap()
                })
        };
        let Ok(public) = run("-y") else {
            eprintln!("skipped: ssh-keygen is not installed");
            return;
        };
        assert_eq!(public.trim(), key.public_key);
        let listed = run("-l").unwrap();
        assert!(listed.contains(&key.fingerprint), "{listed}");
        let bits = kind.name().rsplit([' ', '-']).next().unwrap();
        assert!(
            kind == SshKeyKind::Ed25519 || listed.starts_with(bits),
            "{listed}"
        );
    }
}

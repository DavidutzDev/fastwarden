//! Opens accounts the official SDK made. The vectors belong to Bitwarden and
//! are not part of this repository, so point `FASTWARDEN_TEST_VECTORS` at the
//! `test-vectors` directory of a sdk-internal checkout and run with
//! `--ignored`.

use std::{fs, io::Cursor, path::PathBuf};

use fastwarden_crypto::*;
use serde_json::Value;

fn load(directory: &str) -> Vec<Value> {
    let root =
        PathBuf::from(std::env::var("FASTWARDEN_TEST_VECTORS").expect("FASTWARDEN_TEST_VECTORS"));
    let files = fs::read_dir(root.join(directory)).expect("the vectors");
    files
        .map(|file| serde_json::from_slice(&fs::read(file.unwrap().path()).unwrap()).unwrap())
        .collect()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_else(|| panic!("no text"))
}

fn enc(value: &Value) -> EncString {
    text(value).parse().unwrap()
}

fn number(value: &Value) -> u32 {
    value.as_u64().unwrap() as u32
}

fn kdf(value: &Value) -> Kdf {
    let argon = &value["argon2id"];
    if argon.is_object() {
        Kdf::Argon2id {
            iterations: number(&argon["iterations"]),
            memory_mib: number(&argon["memory"]),
            parallelism: number(&argon["parallelism"]),
        }
    } else {
        Kdf::Pbkdf2 {
            iterations: number(&value["pBKDF2"]["iterations"]),
        }
    }
}

/// Every encrypted text in an item is decrypted at the same place in the
/// decrypted one.
fn compare(key: &SymmetricKey, sealed: &Value, plain: &Value, path: &str, count: &mut u32) {
    match (sealed, plain) {
        (Value::Object(sealed), _) => {
            for (name, value) in sealed {
                if !["key", "attachments", "uriChecksum"].contains(&name.as_str()) {
                    compare(key, value, &plain[name], &format!("{path}.{name}"), count);
                }
            }
        }
        (Value::Array(sealed), Value::Array(plain)) => {
            for (sealed, plain) in sealed.iter().zip(plain) {
                compare(key, sealed, plain, path, count);
            }
        }
        (Value::String(sealed), Value::String(plain)) if sealed != plain => {
            let opened = key.decrypt_text(&sealed.parse().expect(path)).expect(path);
            assert_eq!(*opened, *plain, "{path}");
            *count += 1;
        }
        _ => {}
    }
}

#[test]
#[ignore = "needs a checkout of sdk-internal"]
fn accounts_open() {
    let mut opened = 0;
    for user in load("users") {
        let name = text(&user["name"]).to_owned();
        println!("{name}");
        let raw = &user["rawCryptographicState"];
        let user_key = SymmetricKey::from_base64(text(&raw["userKey"])).unwrap();
        if let Some(id) = raw["userKeyId"].as_str() {
            assert_eq!(user_key.id().unwrap().to_string(), id);
        }

        let password = user["account"]["password"].as_str();
        for method in user["unlockMethods"].as_array().unwrap() {
            let unlock = &method["masterPasswordUnlock"];
            if unlock.is_object() {
                let data = &unlock["master_password_unlock"];
                let master = MasterKey::derive(
                    text(&unlock["password"]),
                    text(&data["salt"]),
                    &kdf(&data["kdf"]),
                )
                .unwrap();
                let key = master
                    .unwrap_user_key(&enc(&data["masterKeyWrappedUserKey"]))
                    .unwrap();
                assert!(key == user_key, "{name}: master password");
                assert_eq!(
                    *master.password_hash(password.unwrap(), HashPurpose::Server),
                    text(&user["masterPasswordAuthenticationHash"])
                );
            }
            let pin = &method["pinEnvelope"];
            if pin.is_object() {
                let envelope =
                    PinEnvelope::from_base64(text(&pin["pin_protected_user_key_envelope"]))
                        .unwrap();
                assert!(
                    envelope.open(text(&pin["pin"])).unwrap() == user_key,
                    "{name}: PIN"
                );
                assert_eq!(envelope.open("0").err(), Some(Error::Mac));
            }
            let device = &method["deviceKey"];
            if device.is_object() {
                let device_key = SymmetricKey::from_base64(text(&device["device_key"])).unwrap();
                let private = PrivateKey::unwrap_with(
                    &device_key,
                    &enc(&device["protected_device_private_key"]),
                )
                .unwrap();
                let key = private
                    .open(
                        text(&device["device_protected_user_key"]),
                        SharedKeyPurpose::TrustedDevice,
                    )
                    .unwrap();
                assert!(key == user_key, "{name}: device");
            }
            let connector = &method["keyConnector"];
            if connector.is_object() {
                let master =
                    MasterKey::from_bytes(&decode_base64(text(&connector["master_key"])).unwrap())
                        .unwrap();
                let key = master
                    .unwrap_user_key(&enc(&connector["user_key"]))
                    .unwrap();
                assert!(key == user_key, "{name}: key connector");
            }
        }

        let state = &user["account"]["accountCryptographicState"];
        let v2 = &state["V2"];
        let wrapped = if v2.is_object() {
            &v2["private_key"]
        } else {
            &state["V1"]["private_key"]
        };
        let private = PrivateKey::unwrap_with(&user_key, &enc(wrapped)).unwrap();
        let public = private.public_key();
        assert_eq!(
            public.to_base64().unwrap(),
            text(&raw["publicKey"]),
            "{name}: public key"
        );
        assert_eq!(
            fingerprint(text(&user["account"]["userId"]), &public).unwrap(),
            text(&raw["fingerprint"])
        );
        if v2.is_object() {
            let signing = SigningKey::unwrap_with(&user_key, &enc(&v2["signing_key"])).unwrap();
            let verifying = signing.verifying_key();
            assert_eq!(verifying.to_base64().unwrap(), text(&raw["verifyingKey"]));
            let state = SecurityState::verify(text(&v2["security_state"]), &verifying).unwrap();
            assert_eq!(
                state.version,
                user["account"]["securityVersion"].as_u64().unwrap()
            );
            let signed = verify_public_key(text(&v2["signed_public_key"]), &verifying).unwrap();
            assert_eq!(signed.to_base64().unwrap(), public.to_base64().unwrap());
        }

        if let Some(organizations) = user["account"]["organizationKeys"].as_object() {
            for shared in organizations.values() {
                private
                    .open(text(shared), SharedKeyPurpose::Organization)
                    .unwrap();
            }
        }

        let mut count = 0;
        for item in user["vault"]["ciphers"].as_array().into_iter().flatten() {
            let (sealed, plain) = (&item["encrypted"], &item["decrypted"]);
            let key = match sealed["key"].as_str() {
                Some(key) => user_key.unwrap_key(&key.parse().unwrap()).unwrap(),
                None => user_key.clone(),
            };
            if item["blobEncrypted"] == true {
                let blob = ItemEnvelope::from_json(text(&sealed["data"])).unwrap();
                let content = blob.open(&key).unwrap();
                assert_eq!(content["name"], plain["name"]);
                // Sealing what was read must give it back.
                let again = ItemEnvelope::seal(&content, &key).unwrap();
                assert_eq!(again.open(&key).unwrap(), content);
                count += 1;
            } else {
                compare(&key, sealed, plain, &name, &mut count);
            }
            for file in sealed["attachments"].as_array().into_iter().flatten() {
                let entry = &item["keys"]["attachments"][text(&file["id"])];
                let contents = &entry["contents"];
                let file_key = match file["key"].as_str() {
                    Some(wrapped) => key.unwrap_key(&wrapped.parse().unwrap()).unwrap(),
                    None => key.clone(),
                };
                key.decrypt_text(&enc(&file["fileName"])).unwrap();
                if let Some(data) = contents["encrypted"].as_str() {
                    let mut out = Vec::new();
                    FileDecryptor::new(&file_key)
                        .run(
                            &mut Cursor::new(decode_base64(data).unwrap()),
                            &mut out,
                            |_| (),
                        )
                        .unwrap();
                    if let Some(expected) = contents["decrypted"].as_str() {
                        assert_eq!(encode_base64(&out), expected);
                    }
                    count += 1;
                }
            }
        }
        for folder in user["vault"]["folders"].as_array().into_iter().flatten() {
            compare(
                &user_key,
                &folder["encrypted"],
                &folder["decrypted"],
                &name,
                &mut count,
            );
        }
        for send in user["vault"]["sends"].as_array().into_iter().flatten() {
            let key = SendKey::unwrap_with(&user_key, &enc(&send["encrypted"]["key"])).unwrap();
            assert!(key.link("", "").ends_with(text(&send["decrypted"]["key"])));
            let content = key.content_key();
            compare(
                &content,
                &send["encrypted"],
                &send["decrypted"],
                &name,
                &mut count,
            );
        }
        println!("  {count} values");
        opened += 1;
    }
    assert!(opened >= 10);
}

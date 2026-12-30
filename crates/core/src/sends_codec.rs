//! Sends between the server's encrypted JSON and the decrypted model.

use fastwarden_crypto::{EncString, SendKey};
use fastwarden_model::*;
use serde_json::{Value, json};

use crate::{
    Error, Result,
    json::{Json, date},
    keys::Keys,
};

pub fn send_key(raw: &Value, keys: &Keys) -> Result<SendKey> {
    let wrapped: EncString = raw.text("key").ok_or(Error::NotFound)?.parse()?;
    Ok(SendKey::unwrap_with(&keys.user, &wrapped)?)
}

/// `None` when it does not open. There is no way to show a broken Send.
pub fn read_send(raw: &Value, keys: &Keys, link_base: &str) -> Option<Send> {
    let key = send_key(raw, keys).ok()?;
    let content_key = key.content_key();
    let text = |from: &Value, name: &str| -> Option<Secret> {
        match from.text(name) {
            None => Some(Secret::default()),
            Some(sealed) => {
                let sealed = sealed.parse::<EncString>().ok()?;
                Some(content_key.decrypt_text(&sealed).ok()?.as_str().into())
            }
        }
    };
    let content = match raw.number("type")? {
        0 => {
            let part = raw.part("text")?;
            SendContent::Text {
                text: text(part, "text")?,
                hidden: part.flag("hidden").unwrap_or(false),
            }
        }
        1 => {
            let part = raw.part("file")?;
            SendContent::File {
                id: part.text("id").map(str::to_owned),
                file_name: text(part, "fileName")?.expose().to_owned(),
                size: part
                    .number("size")
                    .and_then(|size| size.try_into().ok())
                    .unwrap_or(0),
            }
        }
        _ => return None,
    };
    let access_id = raw.text("accessId").map(str::to_owned);
    let count = |name: &str| raw.number(name).and_then(|count| count.try_into().ok());
    let emails: Vec<String> = raw
        .text("emails")
        .unwrap_or_default()
        .split(',')
        .map(|email| email.trim().to_owned())
        .filter(|email| !email.is_empty())
        .collect();
    Some(Send {
        id: Some(raw.id("id")?),
        name: text(raw, "name")?.expose().to_owned(),
        notes: text(raw, "notes")?.expose().to_owned(),
        content,
        max_access_count: count("maxAccessCount"),
        access_count: count("accessCount").unwrap_or(0),
        auth: if !emails.is_empty() {
            SendAuth::Emails(emails)
        } else if raw.text("password").is_some() || raw.number("authType") == Some(1) {
            SendAuth::PasswordSet
        } else {
            SendAuth::Anyone
        },
        disabled: raw.flag("disabled").unwrap_or(false),
        hide_email: raw.flag("hideEmail").unwrap_or(false),
        revised_at: raw.date("revisionDate"),
        expires_at: raw.date("expirationDate"),
        deletes_at: raw.date("deletionDate")?,
        link: access_id
            .as_deref()
            .map(|id| key.link(link_base, id).as_str().into()),
        access_id,
    })
}

/// The request that stores the Send, and the encrypted file name of a file
/// Send. `file_len` is the encrypted length of a new file.
pub fn write_send(send: &Send, key: &SendKey, keys: &Keys, file_len: Option<u64>) -> Result<Value> {
    let content_key = key.content_key();
    let seal = |text: &str| -> Result<String> { Ok(content_key.encrypt_text(text)?.to_string()) };
    let mut request = json!({
        "key": key.wrap_with(&keys.user)?.to_string(),
        "name": seal(&send.name)?,
        "notes": if send.notes.is_empty() { None } else { Some(seal(&send.notes)?) },
        "maxAccessCount": send.max_access_count,
        "expirationDate": send.expires_at.map_or(Value::Null, date),
        "deletionDate": date(send.deletes_at),
        "disabled": send.disabled,
        "hideEmail": send.hide_email,
        "password": null,
        "emails": null,
        "authType": 2,
    });
    match &send.content {
        SendContent::Text { text, hidden } => {
            request["type"] = json!(0);
            request["text"] = json!({ "text": seal(text)?, "hidden": hidden });
        }
        SendContent::File { file_name, .. } => {
            request["type"] = json!(1);
            request["file"] = json!({ "fileName": seal(file_name)? });
            request["fileLength"] = json!(file_len);
        }
    }
    match &send.auth {
        SendAuth::Anyone => {}
        // The server keeps the password it has.
        SendAuth::PasswordSet => request["authType"] = json!(1),
        SendAuth::NewPassword(password) => {
            request["authType"] = json!(1);
            request["password"] = json!(key.password_hash(password).as_str());
        }
        SendAuth::Emails(emails) => {
            request["authType"] = json!(0);
            request["emails"] = json!(emails.join(","));
        }
    }
    Ok(request)
}

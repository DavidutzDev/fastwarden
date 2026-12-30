//! Changes to Sends.

use std::{path::PathBuf, sync::Arc};

use fastwarden_crypto::SendKey;
use fastwarden_model::{Send, SendAuth, SendContent, Uuid};
use serde_json::{Value, json};

use crate::{
    files::{Progress, Undo, new_address},
    json::Json,
    sends_codec::{read_send, send_key, write_send},
    state::{Inner, Open},
    *,
};

impl Inner {
    pub async fn save_send(
        self: &Arc<Self>,
        mut send: Send,
        file: Option<PathBuf>,
        progress: Progress,
    ) -> Result<Send> {
        let open = self.active_open()?;
        {
            let limits = &open.account.live().limits;
            if limits.send_disabled {
                return Err(Error::Policy(
                    "An organization does not allow Sends.".into(),
                ));
            }
            if limits.hide_email_disabled && send.hide_email {
                return Err(Error::Policy(
                    "An organization does not allow Sends that hide the email.".into(),
                ));
            }
        }
        let answer = match (send.id, &send.content, file) {
            (Some(id), ..) => {
                let _changes = open.account.changes.lock().await;
                return self.update_send(&open, id, &send).await;
            }
            (None, SendContent::File { .. }, Some(path)) => {
                if let SendContent::File { file_name, .. } = &mut send.content
                    && file_name.is_empty()
                {
                    *file_name = path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .ok_or_else(|| Error::Invalid("the file has no usable name".into()))?
                        .to_owned();
                }
                self.send_file(&open, &send, path, &progress).await?
            }
            (None, SendContent::File { .. }, None) => {
                return Err(Error::Invalid("a file Send needs a file".into()));
            }
            (None, SendContent::Text { .. }, _) => {
                let request = write_send(&send, &SendKey::generate(), &open.keys, None)?;
                open.session.post("/sends", &request).await?
            }
        };
        progress.tell(1.);
        let _changes = open.account.changes.lock().await;
        self.keep_send(&open, answer).await
    }

    async fn update_send(self: &Arc<Self>, open: &Open, id: Uuid, send: &Send) -> Result<Send> {
        let old = open
            .account
            .live()
            .vault
            .sends
            .get(&id)
            .cloned()
            .ok_or(Error::NotFound)?;
        let key = send_key(&old, &open.keys)?;
        let request = write_send(send, &key, &open.keys, None)?;
        let path = format!("/sends/{id}");
        let mut answer = open.session.put(&path, &request).await?;
        // Older servers keep the password when none is sent.
        let locked = answer.text("password").is_some() || old.text("password").is_some();
        if locked && matches!(send.auth, SendAuth::Anyone | SendAuth::Emails(_)) {
            answer = open
                .session
                .put(&format!("{path}/remove-password"), &json!({}))
                .await?;
        }
        self.keep_send(open, answer).await
    }

    async fn keep_send(self: &Arc<Self>, open: &Open, answer: Value) -> Result<Send> {
        let id = answer
            .id("id")
            .ok_or_else(|| Error::Invalid("the server sent no Send back".into()))?;
        let send = read_send(&answer, &open.keys, &open.session.urls.send)
            .ok_or_else(|| Error::Crypto("the Send that came back does not open".into()))?;
        self.change_vault(&open.account, |vault| {
            vault.sends.insert(id, Arc::new(answer));
        })
        .await?;
        Ok(send)
    }

    async fn send_file(
        &self,
        open: &Open,
        send: &Send,
        path: PathBuf,
        progress: &Progress,
    ) -> Result<Value> {
        let key = SendKey::generate();
        let sealed = self
            .seal_file(path, key.content_key(), progress.clone())
            .await?;
        let request = write_send(send, &key, &open.keys, Some(sealed.len))?;
        let answer = open.session.post("/sends/file/v2", &request).await?;
        let made = answer
            .part("sendResponse")
            .cloned()
            .ok_or_else(|| Error::Invalid("the server prepared no upload".into()))?;
        let missing = || Error::Invalid("the server prepared no upload".into());
        let id = made.id("id").ok_or_else(missing)?;
        let undo = Undo::new(self, &open.session, format!("/sends/{id}"));
        let file = made
            .part("file")
            .and_then(|file| file.text("id"))
            .filter(|file| file.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
            .ok_or_else(missing)?;
        let path = format!("/sends/{id}/file/{file}");
        self.upload(
            &open.session,
            &sealed,
            request["file"]["fileName"].as_str().unwrap_or_default(),
            answer.number("fileUploadType").unwrap_or(0),
            answer.text("url").unwrap_or_default(),
            &path,
            &|| Box::pin(new_address(&open.session, &path)),
            progress,
        )
        .await?;
        undo.keep();
        Ok(made)
    }

    pub async fn delete_send(self: &Arc<Self>, id: Uuid) -> Result<()> {
        let open = self.active_open()?;
        let _changes = open.account.changes.lock().await;
        open.session.delete(&format!("/sends/{id}"), None).await?;
        self.change_vault(&open.account, |vault| {
            vault.sends.remove(&id);
        })
        .await
    }

    pub async fn remove_send_password(self: &Arc<Self>, id: Uuid) -> Result<()> {
        let open = self.active_open()?;
        let _changes = open.account.changes.lock().await;
        let old = open
            .account
            .live()
            .vault
            .sends
            .get(&id)
            .cloned()
            .ok_or(Error::NotFound)?;
        if old.text("password").is_none() && old.number("authType") != Some(1) {
            return Ok(());
        }
        let answer = open
            .session
            .put(&format!("/sends/{id}/remove-password"), &json!({}))
            .await?;
        self.keep_send(&open, answer).await.map(|_| ())
    }
}

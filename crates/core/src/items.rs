//! Changes to items and folders. Each one goes to the server first, then its
//! answer goes into the stored vault.

use std::{collections::HashMap, sync::Arc};

use fastwarden_model::{Cipher, CipherKind, OffsetDateTime, Uuid};
use reqwest::Method;
use serde_json::{Value, json};

use crate::{
    codec::{fill_history, read_cipher, share_cipher, write_cipher},
    json::Json,
    listen::forget_folder,
    state::{Account, Inner, Open},
    *,
};

/// More than this many changed items are fetched with one sync.
const FEW: usize = 8;
const IMPORT_CHUNK: usize = 500;

/// Some answers leave out what did not change.
fn complete(mut answer: Value, old: Option<&Value>) -> Value {
    if let Some(old) = old {
        for name in [
            "collectionIds",
            "edit",
            "viewPassword",
            "permissions",
            "folderId",
            "favorite",
        ] {
            if answer.get(name).is_none()
                && let Some(value) = old.get(name)
            {
                answer[name] = value.clone();
            }
        }
    }
    answer
}

impl Inner {
    /// Stores the server's answer to a change of one item.
    pub async fn keep_cipher(self: &Arc<Self>, open: &Open, answer: Value) -> Result<Uuid> {
        let id = answer
            .id("id")
            .ok_or_else(|| Error::Invalid("the server sent no item back".into()))?;
        let old = open.raw(id).ok();
        let answer = Arc::new(complete(answer, old.as_deref()));
        self.change_vault(&open.account, |vault| {
            vault.ciphers.insert(id, answer);
        })
        .await?;
        Ok(id)
    }

    /// Reads items again after a change whose answer does not show them.
    pub async fn refetch(self: &Arc<Self>, open: &Open, ids: &[Uuid]) -> Result<()> {
        if ids.len() > FEW {
            return self.sync_now(&open.account, true).await;
        }
        let mut changed = Vec::new();
        for id in ids {
            changed.push(match open.session.get(&format!("/ciphers/{id}")).await {
                Ok(answer) if answer.id("id") == Some(*id) => (*id, Some(Arc::new(answer))),
                Err(Error::Server {
                    status: 400 | 404, ..
                }) => (*id, None),
                Ok(_) | Err(_) => return self.sync_now(&open.account, true).await,
            });
        }
        self.change_vault(&open.account, |vault| {
            for (id, raw) in changed {
                match raw {
                    Some(raw) => vault.ciphers.insert(id, raw),
                    None => vault.ciphers.remove(&id),
                };
            }
        })
        .await
    }

    pub fn decrypted(&self, open: &Open, id: Uuid) -> Result<Cipher> {
        let live = open.account.live();
        let decoded = live.decoded.as_ref().ok_or(Error::Locked)?;
        decoded.vault.cipher(id).cloned().ok_or(Error::NotFound)
    }

    pub async fn save_cipher(self: &Arc<Self>, mut cipher: Cipher) -> Result<Cipher> {
        let open = self.active_open()?;
        let _changes = open.account.changes.lock().await;
        let answer = match cipher.id {
            None => {
                self.may_create(&open, &cipher)?;
                let request = write_cipher(&cipher, None, &open.keys, open.account.id)?;
                match cipher.organization_id {
                    None => open.session.post("/ciphers", &request).await?,
                    Some(_) => {
                        let body = json!({
                            "cipher": request, "collectionIds": cipher.collection_ids,
                        });
                        open.session.post("/ciphers/create", &body).await?
                    }
                }
            }
            Some(id) => {
                let raw = open.raw(id)?;
                let old = read_cipher(&raw, &open.keys).ok_or(Error::NotFound)?;
                if old.organization_id != cipher.organization_id {
                    return Err(Error::Invalid(
                        "moving an item to another owner is a separate step".into(),
                    ));
                }
                if old.broken {
                    return Err(Error::Invalid(
                        "the item could not be decrypted, so it cannot be saved".into(),
                    ));
                }
                if !old.access.edit {
                    return self.save_partial(&open, &cipher, &old).await;
                }
                cipher.revised_at = cipher.revised_at.or(old.revised_at);
                fill_history(&mut cipher, &old, OffsetDateTime::now_utc());
                let request = write_cipher(&cipher, Some(&raw), &open.keys, open.account.id)?;
                open.session
                    .put(&format!("/ciphers/{id}"), &request)
                    .await?
            }
        };
        let id = self.keep_cipher(&open, answer).await?;
        self.decrypted(&open, id)
    }

    /// Folder and favorite are the user's own, even on items they only read.
    async fn save_partial(
        self: &Arc<Self>,
        open: &Open,
        cipher: &Cipher,
        old: &Cipher,
    ) -> Result<Cipher> {
        let mut same = cipher.clone();
        same.folder_id = old.folder_id;
        same.favorite = old.favorite;
        same.access = old.access;
        same.collection_ids = old.collection_ids.clone();
        if same != *old {
            return Err(Error::Invalid(
                "you may read this item but not change it".into(),
            ));
        }
        let id = cipher.id.ok_or(Error::NotFound)?;
        let body = json!({ "folderId": cipher.folder_id, "favorite": cipher.favorite });
        open.session
            .put(&format!("/ciphers/{id}/partial"), &body)
            .await?;
        self.refetch(open, &[id]).await?;
        self.decrypted(open, id)
    }

    fn may_create(&self, open: &Open, cipher: &Cipher) -> Result<()> {
        let live = open.account.live();
        if live.limits.personal_ownership_disabled && cipher.organization_id.is_none() {
            return Err(Error::Policy(
                "An organization wants new items to belong to it.".into(),
            ));
        }
        if live.limits.card_type_disabled && cipher.kind() == CipherKind::Card {
            return Err(Error::Policy(
                "An organization does not allow cards.".into(),
            ));
        }
        Ok(())
    }

    pub async fn set_favorite(self: &Arc<Self>, id: Uuid, favorite: bool) -> Result<()> {
        let open = self.active_open()?;
        let _changes = open.account.changes.lock().await;
        let folder = open.raw(id)?.id("folderId");
        let body = json!({ "folderId": folder, "favorite": favorite });
        open.session
            .put(&format!("/ciphers/{id}/partial"), &body)
            .await?;
        self.refetch(&open, &[id]).await
    }

    /// The changes that take a list of ids and answer with nothing useful.
    pub async fn change_many(
        self: &Arc<Self>,
        method: Method,
        path: &str,
        ids: Vec<Uuid>,
        folder: Option<Option<Uuid>>,
    ) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        let open = self.active_open()?;
        let _changes = open.account.changes.lock().await;
        // Servers take at most 500 at once.
        for some in ids.chunks(500) {
            let mut body = json!({ "ids": some });
            if let Some(folder) = folder {
                body["folderId"] = json!(folder);
            }
            if let Err(error) = open.session.call(method.clone(), path, Some(&body)).await {
                if ids.len() > 500 {
                    // The chunks before this one are done.
                    let _ = self.sync_now(&open.account, true).await;
                }
                return Err(error);
            }
        }
        if method == Method::DELETE {
            return self
                .change_vault(&open.account, |vault| {
                    vault.ciphers.retain(|id, _| !ids.contains(id));
                })
                .await;
        }
        self.refetch(&open, &ids).await
    }

    pub async fn share(
        self: &Arc<Self>,
        ids: Vec<Uuid>,
        organization: Uuid,
        collections: Vec<Uuid>,
    ) -> Result<()> {
        let open = self.active_open()?;
        let _changes = open.account.changes.lock().await;
        open.keys.owner(Some(organization))?;
        for id in &ids {
            let raw = open.raw(*id)?;
            if raw.id("organizationId").is_some() {
                return Err(Error::Invalid(
                    "an item belongs to an organization already".into(),
                ));
            }
            if read_cipher(&raw, &open.keys).is_none_or(|cipher| cipher.broken) {
                return Err(Error::Invalid("an item could not be decrypted".into()));
            }
        }
        let mut plain = Vec::new();
        for id in &ids {
            let raw = open.raw(*id)?;
            if raw.list("attachments").is_empty() && ids.len() > 1 {
                plain.push(share_cipher(
                    &raw,
                    &open.keys,
                    organization,
                    open.account.id,
                )?);
                continue;
            }
            // Files from before 2018 are encrypted with the user key itself,
            // which the organization never gets.
            self.give_attachments_keys(&open, *id).await?;
            let raw = open.raw(*id)?;
            let body = json!({
                "cipher": share_cipher(&raw, &open.keys, organization, open.account.id)?,
                "collectionIds": collections,
            });
            let answer = open
                .session
                .put(&format!("/ciphers/{id}/share"), &body)
                .await?;
            let mut answer = complete(answer, None);
            answer["collectionIds"] = json!(collections);
            self.keep_cipher(&open, answer).await?;
        }
        if plain.is_empty() {
            return Ok(());
        }
        let mut result = Ok(());
        for some in plain.chunks(100) {
            let body = json!({ "ciphers": some, "collectionIds": collections });
            result = open.session.put("/ciphers/share", &body).await.map(|_| ());
            if result.is_err() {
                break;
            }
        }
        self.sync_now(&open.account, true).await?;
        result
    }

    pub async fn set_collections(self: &Arc<Self>, id: Uuid, collections: Vec<Uuid>) -> Result<()> {
        let open = self.active_open()?;
        let _changes = open.account.changes.lock().await;
        if open.raw(id)?.id("organizationId").is_none() {
            return Err(Error::Invalid(
                "only an organization's item has collections".into(),
            ));
        }
        let body = json!({ "collectionIds": collections });
        let path = format!("/ciphers/{id}/collections");
        match open.session.put(&format!("{path}_v2"), &body).await {
            Err(Error::Server {
                status: 404 | 405, ..
            }) => {
                open.session.put(&path, &body).await?;
            }
            other => {
                other?;
            }
        }
        self.refetch(&open, &[id]).await
    }

    // ---------------------------------------------------------- folders

    pub async fn save_folder(self: &Arc<Self>, id: Option<Uuid>, name: String) -> Result<Uuid> {
        let open = self.active_open()?;
        let _changes = open.account.changes.lock().await;
        let body = json!({ "name": open.keys.user.encrypt_text(name.trim())?.to_string() });
        let answer = match id {
            Some(id) => open.session.put(&format!("/folders/{id}"), &body).await?,
            None => open.session.post("/folders", &body).await?,
        };
        let id = answer
            .id("id")
            .ok_or_else(|| Error::Invalid("the server sent no folder back".into()))?;
        self.change_vault(&open.account, |vault| {
            vault.folders.insert(id, Arc::new(answer));
        })
        .await?;
        Ok(id)
    }

    pub async fn delete_folder(self: &Arc<Self>, id: Uuid) -> Result<()> {
        let open = self.active_open()?;
        let _changes = open.account.changes.lock().await;
        open.session.delete(&format!("/folders/{id}"), None).await?;
        self.change_vault(&open.account, |vault| forget_folder(vault, id))
            .await
    }

    // ----------------------------------------------------------- import

    pub async fn import(
        self: &Arc<Self>,
        batch: ImportBatch,
        progress: impl Fn(usize, usize) + std::marker::Send + 'static,
    ) -> Result<usize> {
        let open = self.active_open()?;
        let _changes = open.account.changes.lock().await;
        let total = batch.ciphers.len();
        for (cipher, group) in &batch.links {
            if *cipher >= total || *group >= batch.groups.len() {
                return Err(Error::Invalid(
                    "the import links something that is not in it".into(),
                ));
            }
        }
        let organization = batch.organization;
        if organization.is_none() && open.account.live().limits.personal_ownership_disabled {
            return Err(Error::Policy(
                "An organization wants new items to belong to it.".into(),
            ));
        }
        let owner = open.keys.owner(organization)?;
        progress(0, total);

        let existing = self.group_ids(&open.account, organization);
        let parent = match batch.target {
            None => None,
            Some(target) => Some(
                existing
                    .iter()
                    .find(|(_, id)| **id == target)
                    .map(|(name, _)| name.clone())
                    .ok_or(Error::NotFound)?,
            ),
        };
        // Everything below the target, with the target itself as the last
        // group for what has none.
        let mut names: Vec<String> = batch
            .groups
            .iter()
            .map(|name| match &parent {
                Some(parent) => format!("{parent}/{name}"),
                None => name.clone(),
            })
            .collect();
        let mut links = batch.links;
        if let Some(parent) = parent {
            let linked: std::collections::HashSet<_> =
                links.iter().map(|(cipher, _)| *cipher).collect();
            links.extend(
                (0..total)
                    .filter(|at| !linked.contains(at))
                    .map(|at| (at, names.len())),
            );
            names.push(parent);
        }

        let mut requests = Vec::with_capacity(total);
        for cipher in &batch.ciphers {
            let mut cipher = cipher.clone();
            cipher.id = None;
            cipher.revised_at = None;
            cipher.folder_id = None;
            cipher.collection_ids.clear();
            cipher.attachments.clear();
            cipher.organization_id = organization;
            requests.push(write_cipher(&cipher, None, &open.keys, open.account.id)?);
        }
        let (path, groups_name, links_name) = match organization {
            None => (
                "/ciphers/import".to_owned(),
                "folders",
                "folderRelationships",
            ),
            Some(id) => (
                format!("/ciphers/import-organization?organizationId={id}"),
                "collections",
                "collectionRelationships",
            ),
        };
        let mut known = existing;
        let mut done = 0;
        // An import of folders alone still makes one request.
        let chunks: Vec<_> = match requests.is_empty() {
            true => vec![&requests[..]],
            false => requests.chunks(IMPORT_CHUNK).collect(),
        };
        let count = chunks.len();
        for (at, chunk) in chunks.into_iter().enumerate() {
            let result = async {
                let mut groups = Vec::with_capacity(names.len());
                for name in &names {
                    groups.push(json!({
                        "id": known.get(name),
                        "name": owner.encrypt_text(name)?.to_string(),
                    }));
                }
                let start = at * IMPORT_CHUNK;
                let own_links: Vec<_> = links
                    .iter()
                    .filter(|(cipher, _)| (start..start + chunk.len()).contains(cipher))
                    .map(|(cipher, group)| json!({ "key": cipher - start, "value": group }))
                    .collect();
                let body = json!({ "ciphers": chunk, groups_name: groups, links_name: own_links });
                open.session.post(&path, &body).await?;
                Ok::<_, Error>(())
            };
            if let Err(error) = result.await {
                if done == 0 {
                    return Err(error);
                }
                let _ = self.sync_now(&open.account, true).await;
                return Err(partial(done, total, &error));
            }
            done += chunk.len();
            progress(done, total);
            if at == 0 && count > 1 {
                // The new groups have ids now. The next chunks name them, or
                // the server would make them again.
                self.sync_now(&open.account, true)
                    .await
                    .map_err(|error| partial(done, total, &error))?;
                known = self.group_ids(&open.account, organization);
            }
        }
        if let Err(error) = self.sync_now(&open.account, true).await {
            // Everything arrived. The next sync shows it.
            tracing::info!("the sync after the import: {error}");
        }
        Ok(total)
    }

    /// Folders, or an organization's collections, by name.
    fn group_ids(&self, account: &Account, organization: Option<Uuid>) -> HashMap<String, Uuid> {
        let live = account.live();
        let Some(vault) = live.decoded.as_ref().map(|decoded| &decoded.vault) else {
            return HashMap::new();
        };
        match organization {
            None => vault
                .folders
                .iter()
                .map(|folder| (folder.name.clone(), folder.id))
                .collect(),
            Some(id) => vault
                .collections
                .iter()
                .filter(|collection| collection.organization_id == id)
                .map(|collection| (collection.name.clone(), collection.id))
                .collect(),
        }
    }
}

fn partial(done: usize, total: usize, error: &Error) -> Error {
    Error::Invalid(format!(
        "{done} of {total} items were imported, then the import stopped: {error}"
    ))
}

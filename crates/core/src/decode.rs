//! Turns the stored server data into the decrypted [`Vault`].

use std::{collections::HashMap, sync::Arc};

use fastwarden_crypto::{EncString, SymmetricKey};
use fastwarden_model::*;
use serde_json::Value;

use crate::{codec::read_cipher, json::Json, keys::Keys, sends_codec::read_send, store::VaultFile};

/// The last decrypted vault with the JSON each item came from, so that a
/// change of one item does not decrypt all the others again.
#[derive(Clone, Default)]
pub struct Decoded {
    pub vault: Arc<Vault>,
    sources: Arc<HashMap<Uuid, Arc<Value>>>,
}

pub fn decode(file: &VaultFile, keys: &Keys, before: Option<&Decoded>, link_base: &str) -> Decoded {
    let organizations = file
        .profile
        .list("organizations")
        .iter()
        .filter_map(organization);
    let mut vault = Vault {
        organizations: organizations.collect(),
        ..Vault::default()
    };
    vault
        .organizations
        .sort_by_key(|organization| organization.name.to_lowercase());

    vault.folders = named(&file.folders, |_| Some(&keys.user))
        .map(|(id, _, name)| Folder { id, name })
        .collect();
    vault
        .folders
        .sort_by_key(|folder| folder.name.to_lowercase());
    vault.collections = named(&file.collections, |raw| {
        keys.owner(Some(raw.id("organizationId")?)).ok()
    })
    .filter_map(|(id, raw, name)| {
        Some(Collection {
            id,
            organization_id: raw.id("organizationId")?,
            name,
            read_only: raw.flag("readOnly").unwrap_or(false),
            hide_passwords: raw.flag("hidePasswords").unwrap_or(false),
            manage: raw.flag("manage").unwrap_or(false),
            is_default: raw.number("type") == Some(1),
        })
    })
    .collect();
    vault
        .collections
        .sort_by_key(|collection| collection.name.to_lowercase());

    let known: HashMap<Uuid, &Cipher> = before
        .map(|before| {
            before
                .vault
                .ciphers
                .iter()
                .filter_map(|cipher| Some((cipher.id?, cipher)))
                .collect()
        })
        .unwrap_or_default();
    let mut sources = HashMap::with_capacity(file.ciphers.len());
    for (id, raw) in &file.ciphers {
        let same = before
            .and_then(|before| before.sources.get(id))
            .is_some_and(|source| Arc::ptr_eq(source, raw));
        let cipher = match known.get(id).filter(|_| same) {
            Some(cipher) => Some((*cipher).clone()),
            None => read_cipher(raw, keys),
        };
        if let Some(mut cipher) = cipher {
            sources.insert(*id, raw.clone());
            cipher.access.manage = manages(&cipher, &vault);
            vault.ciphers.push(cipher);
        }
    }
    vault
        .ciphers
        .sort_by_cached_key(|cipher| (cipher.name.to_lowercase(), cipher.id));

    vault.sends = file
        .sends
        .values()
        .filter_map(|raw| read_send(raw, keys, link_base))
        .collect();
    vault.sends.sort_by_key(|send| send.name.to_lowercase());
    Decoded {
        vault: Arc::new(vault),
        sources: Arc::new(sources),
    }
}

fn manages(cipher: &Cipher, vault: &Vault) -> bool {
    let Some(organization) = cipher.organization_id else {
        return true;
    };
    let may_all = vault.organizations.iter().any(|entry| {
        entry.id == organization
            && matches!(
                entry.role,
                OrganizationRole::Owner | OrganizationRole::Admin
            )
    });
    may_all
        || vault
            .collections
            .iter()
            .any(|collection| collection.manage && cipher.collection_ids.contains(&collection.id))
}

fn organization(raw: &Value) -> Option<Organization> {
    Some(Organization {
        id: raw.id("id")?,
        name: raw.text("name").unwrap_or_default().to_owned(),
        enabled: raw.flag("enabled").unwrap_or(true),
        role: match raw.number("type") {
            Some(0) => OrganizationRole::Owner,
            Some(1) => OrganizationRole::Admin,
            Some(4) => OrganizationRole::Custom,
            _ => OrganizationRole::User,
        },
        use_totp: raw.flag("useTotp").unwrap_or(false),
        is_family: raw
            .number("productTierType")
            .or_else(|| raw.number("planProductType"))
            == Some(1),
    })
}

/// Folders and collections: only the name is encrypted. One that does not
/// open is left out and its items stay visible.
fn named<'a>(
    list: &'a std::collections::BTreeMap<Uuid, Arc<Value>>,
    key: impl Fn(&Value) -> Option<&'a SymmetricKey> + 'a,
) -> impl Iterator<Item = (Uuid, &'a Value, String)> + 'a {
    list.iter().filter_map(move |(id, raw)| {
        let sealed = raw.text("name")?.parse::<EncString>().ok()?;
        let name = key(raw)?.decrypt_text(&sealed).ok()?;
        Some((*id, raw.as_ref(), name.as_str().to_owned()))
    })
}

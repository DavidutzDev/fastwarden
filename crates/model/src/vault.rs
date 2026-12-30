use std::collections::HashMap;

use uuid::Uuid;

use crate::{Cipher, Send};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Folder {
    pub id: Uuid,
    /// `Work/Servers` is shown as `Servers` inside `Work`.
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collection {
    pub id: Uuid,
    pub organization_id: Uuid,
    /// Nested on `/`, like folders.
    pub name: String,
    pub read_only: bool,
    pub hide_passwords: bool,
    pub manage: bool,
    /// The user's own "My items" collection in the organization.
    pub is_default: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Organization {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub role: OrganizationRole,
    pub use_totp: bool,
    /// The free families plan has its own icon.
    pub is_family: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrganizationRole {
    Owner,
    Admin,
    User,
    Custom,
}

/// Everything decrypted at one moment. Replaced as a whole after each change,
/// so a view that holds one sees a consistent state.
#[derive(Clone, Debug, Default)]
pub struct Vault {
    pub ciphers: Vec<Cipher>,
    pub folders: Vec<Folder>,
    pub collections: Vec<Collection>,
    pub organizations: Vec<Organization>,
    pub sends: Vec<Send>,
}

impl Vault {
    pub fn cipher(&self, id: Uuid) -> Option<&Cipher> {
        self.ciphers.iter().find(|cipher| cipher.id == Some(id))
    }

    pub fn folder_names(&self) -> HashMap<Uuid, &str> {
        self.folders
            .iter()
            .map(|folder| (folder.id, folder.name.as_str()))
            .collect()
    }
}

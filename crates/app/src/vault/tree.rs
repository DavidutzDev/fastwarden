//! Folders and collections as a tree, with the number of items in each place.

use std::collections::HashMap;

use fastwarden_core::model::{Uuid, Vault};
use gpui_kit::SharedString;

use super::model::{Counts, Scope};

#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    pub id: Uuid,
    /// The part of the name below its parent.
    pub label: SharedString,
    pub depth: usize,
    pub has_children: bool,
    pub parents: Vec<Uuid>,
}

pub struct Organization {
    pub id: Uuid,
    pub name: SharedString,
    pub is_family: bool,
    pub enabled: bool,
    pub collections: Vec<Node>,
}

pub struct Tree {
    pub folders: Vec<Node>,
    pub organizations: Vec<Organization>,
    pub counts: Counts,
    /// Folders by full name, collections and organizations by their own.
    pub names: HashMap<Uuid, SharedString>,
}

impl Tree {
    pub fn new(vault: &Vault) -> Self {
        let folders = nest(
            vault
                .folders
                .iter()
                .map(|folder| (folder.id, folder.name.as_str())),
        );
        let mut organizations: Vec<_> = vault
            .organizations
            .iter()
            .map(|organization| Organization {
                id: organization.id,
                name: organization.name.clone().into(),
                is_family: organization.is_family,
                enabled: organization.enabled,
                collections: nest(
                    vault
                        .collections
                        .iter()
                        .filter(|collection| collection.organization_id == organization.id)
                        .map(|collection| (collection.id, collection.name.as_str())),
                ),
            })
            .collect();
        organizations.sort_by_key(|organization| organization.name.to_lowercase());

        let mut counts = Counts::new();
        let mut add = |scope| *counts.entry(scope).or_default() += 1;
        for cipher in &vault.ciphers {
            if cipher.is_deleted() {
                add(Scope::Trash);
                continue;
            }
            if cipher.is_archived() {
                add(Scope::Archive);
                continue;
            }
            add(Scope::All);
            add(Scope::Kind(cipher.kind()));
            add(Scope::Folder(cipher.folder_id));
            if cipher.favorite {
                add(Scope::Favorites);
            }
            if let Some(organization) = cipher.organization_id {
                add(Scope::Organization(organization));
            }
            for collection in &cipher.collection_ids {
                add(Scope::Collection(*collection));
            }
        }

        let names = (vault.folders.iter().map(|folder| (folder.id, &folder.name)))
            .chain(
                vault
                    .collections
                    .iter()
                    .map(|collection| (collection.id, &collection.name)),
            )
            .chain(
                vault
                    .organizations
                    .iter()
                    .map(|organization| (organization.id, &organization.name)),
            )
            .map(|(id, name)| (id, name.clone().into()))
            .collect();
        Self {
            folders,
            organizations,
            counts,
            names,
        }
    }

    pub fn count(&self, scope: Scope) -> usize {
        self.counts.get(&scope).copied().unwrap_or(0)
    }
}

/// A name with an empty part, such as `/` or `Work//x`, is no path. Cut up, it
/// would leave a row without a label.
fn path(name: &str) -> Vec<String> {
    let parts: Vec<String> = name
        .split('/')
        .map(|part| part.trim().to_lowercase())
        .collect();
    if parts.iter().any(String::is_empty) {
        vec![name.to_lowercase()]
    } else {
        parts
    }
}

/// `Work/Servers` goes below `Work` when there is a `Work`. Without one it
/// keeps its full name, because there is nothing to click for the parent.
fn nest<'a>(names: impl Iterator<Item = (Uuid, &'a str)>) -> Vec<Node> {
    let mut all: Vec<(Uuid, &str, Vec<String>)> =
        names.map(|(id, name)| (id, name, path(name))).collect();
    // By path and not by text, so `Work-old` does not come between `Work` and
    // `Work/Servers`.
    all.sort_by(|a, b| a.2.cmp(&b.2).then(a.0.cmp(&b.0)));
    let mut nodes: Vec<Node> = Vec::with_capacity(all.len());
    // The open branches above the current node.
    let mut above: Vec<(usize, usize)> = Vec::new();
    for (at, (id, name, path)) in all.iter().enumerate() {
        while above.last().is_some_and(|(parent, _)| {
            let parent = &all[*parent].2;
            parent.len() >= path.len() || !path.starts_with(parent)
        }) {
            above.pop();
        }
        let depth_in_path = above.last().map_or(0, |(parent, _)| all[*parent].2.len());
        let label = name
            .split('/')
            .skip(depth_in_path)
            .collect::<Vec<_>>()
            .join("/");
        if let Some((_, node)) = above.last() {
            nodes[*node].has_children = true;
        }
        nodes.push(Node {
            id: *id,
            label: label.trim().to_owned().into(),
            depth: above.len(),
            has_children: false,
            parents: above.iter().map(|(parent, _)| all[*parent].0).collect(),
        });
        above.push((at, nodes.len() - 1));
    }
    nodes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape(names: &[&str]) -> Vec<(usize, String)> {
        nest(
            names
                .iter()
                .enumerate()
                .map(|(at, name)| (Uuid::from_u128(at as u128), *name)),
        )
        .into_iter()
        .map(|node| (node.depth, node.label.to_string()))
        .collect()
    }

    #[test]
    fn nests_on_slashes() {
        assert_eq!(
            shape(&[
                "Work/Servers/Paris",
                "Bank",
                "work",
                "Work/Servers",
                "Work-old"
            ]),
            [
                (0, "Bank"),
                (0, "work"),
                (1, "Servers"),
                (2, "Paris"),
                (0, "Work-old")
            ]
            .map(|(d, l)| (d, l.to_owned())),
        );
    }

    #[test]
    fn a_missing_parent_keeps_the_full_name() {
        assert_eq!(
            shape(&["A/B", "A/B/C/D"]),
            [(0, "A/B".to_owned()), (1, "C/D".to_owned())]
        );
    }

    #[test]
    fn empty_parts_are_no_path() {
        assert_eq!(
            shape(&["A", "A//B", "/", ""])
                .iter()
                .map(|(depth, _)| *depth)
                .max(),
            Some(0)
        );
        assert!(
            shape(&["A", "A//B", "/"])
                .iter()
                .all(|(_, label)| !label.is_empty())
        );
    }

    #[test]
    fn equal_names_stay_siblings() {
        assert_eq!(
            shape(&["Home", "home"])
                .iter()
                .map(|(depth, _)| *depth)
                .collect::<Vec<_>>(),
            [0, 0]
        );
    }
}

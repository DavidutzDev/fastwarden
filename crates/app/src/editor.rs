//! The form that adds and edits an item, in the place of the detail pane.
//!
//! `form` is the item being written, without any interface. `view` holds the
//! fields and saves them, `draw` lays them out, `texts` names them. `keys`
//! reads SSH keys, and `backend` is what all of it calls.

mod backend;
mod draw;
mod form;
mod keys;
mod texts;
mod view;

use fastwarden_core::model::{Cipher, CipherData, CipherKind, Collection, Uuid, Vault};
use gpui_kit::*;

pub use self::{
    backend::{Stop, progress, unless_stopped},
    form::Draft,
    texts::new_title,
    view::Editor,
};
use crate::{
    kit::{dialog, toast},
    shell::Shell,
    tr,
    vault::{Back, Scope, VaultModel, guarded},
};

actions!(editor, [Save, NewItem, EditItem, NextField, PreviousField]);

pub fn bind(cx: &mut App) {
    const NOTES: &str = "EditorNotes > Input";
    const SEARCH: &str = "VaultSearch > Input";
    let mut keys = vec![
        // Text of several lines would take a tab for itself, and the keyboard
        // could not leave it.
        KeyBinding::new("tab", NextField, Some(NOTES)),
        KeyBinding::new("shift-tab", PreviousField, Some(NOTES)),
        KeyBinding::new("escape", Back, Some("ItemEditor > Input")),
    ];
    for context in ["ItemEditor", "ItemEditor > Input"] {
        keys.push(KeyBinding::new("ctrl-s", Save, Some(context)));
    }
    for context in ["Vault", SEARCH] {
        keys.push(KeyBinding::new("ctrl-n", NewItem, Some(context)));
        keys.push(KeyBinding::new("ctrl-e", EditItem, Some(context)));
    }
    cx.bind_keys(keys);
}

fn model(cx: &App) -> Entity<VaultModel> {
    Shell::global(cx).read(cx).vault.clone()
}

/// The collections of an organization that take new items from this user.
pub fn writable(vault: &Vault, organization: Uuid) -> impl Iterator<Item = &Collection> {
    let enabled = vault
        .organizations
        .iter()
        .any(|other| other.id == organization && other.enabled);
    vault.collections.iter().filter(move |collection| {
        enabled && collection.organization_id == organization && !collection.read_only
    })
}

/// The first organization that takes new items.
fn first_owner(vault: &Vault) -> Option<Uuid> {
    vault
        .organizations
        .iter()
        .map(|organization| organization.id)
        .find(|id| writable(vault, *id).next().is_some())
}

/// What the "New" menu offers. Nothing where the organization forbids items of
/// one's own and no collection takes one.
pub fn kinds(cx: &App) -> Vec<CipherKind> {
    let shell = Shell::global(cx).read(cx);
    let limits = shell.backend.policies();
    if limits.personal_ownership_disabled && first_owner(&shell.vault.read(cx).vault).is_none() {
        return Vec::new();
    }
    CipherKind::ALL
        .into_iter()
        .filter(|kind| *kind != CipherKind::Card || !limits.card_type_disabled)
        .collect()
}

/// Whether the fields of a stored item may be changed.
pub fn can_edit(cipher: &Cipher) -> bool {
    cipher.access.edit && !cipher.broken && !cipher.is_deleted()
}

/// A copy without its password would look complete and not be.
pub fn can_copy(cipher: &Cipher, cx: &App) -> bool {
    !cipher.broken
        && !cipher.is_deleted()
        && cipher.access.view_password
        && kinds(cx).contains(&cipher.kind())
}

/// Runs `then` once no draft is open. A draft with changes is only dropped
/// after a question.
pub fn leave(
    window: &mut Window,
    cx: &mut App,
    then: impl FnOnce(&mut Window, &mut App) + 'static,
) {
    let model = model(cx);
    let Some(draft) = model.read(cx).draft.clone() else {
        return then(window, cx);
    };
    let drop_it = move |window: &mut Window, cx: &mut App| {
        model.update(cx, |model, cx| {
            model.draft = None;
            cx.notify();
        });
        then(window, cx);
    };
    if !draft.read(cx).is_dirty() {
        return drop_it(window, cx);
    }
    dialog::confirm(
        tr!("editor-discard-title"),
        tr!("editor-discard-text"),
        tr!("editor-discard"),
        true,
        window,
        cx,
        drop_it,
    );
}

fn open(draft: Draft, window: &mut Window, cx: &mut App) {
    leave(window, cx, move |_, cx| {
        model(cx).update(cx, |model, cx| {
            if let Some(id) = draft.cipher.id {
                model.open(id, cx);
            }
            model.covering = true;
            model.draft = Some(cx.new(|_| draft));
            cx.notify();
        });
        Shell::global(cx).update(cx, |shell, cx| shell.go(None, cx));
    });
}

/// Starts an item where the list is: in its folder, or its collection.
pub fn create(kind: CipherKind, window: &mut Window, cx: &mut App) {
    if !kinds(cx).contains(&kind) {
        return toast::failed(tr!("new-forbidden"), window, cx);
    }
    let shell = Shell::global(cx).read(cx);
    let own_disabled = shell.backend.policies().personal_ownership_disabled;
    let model = shell.vault.read(cx);
    let vault = &model.vault;
    let mut cipher = Cipher::new(CipherData::empty(kind));
    if let CipherData::Login(login) = &mut cipher.data {
        // A field to type into. Left empty, it is not saved.
        login.uris.push(Default::default());
    }
    let mut owner = model.narrow.owner.flatten();
    match model.scope {
        Scope::Folder(folder) => cipher.folder_id = folder,
        Scope::Favorites => cipher.favorite = true,
        Scope::Organization(id) => owner = Some(id),
        Scope::Collection(id) => {
            let collection = vault.collections.iter().find(|other| other.id == id);
            owner = collection.map(|collection| collection.organization_id);
            cipher.collection_ids = vec![id];
        }
        _ => {}
    }
    if let Some(folder) = model.narrow.folder {
        cipher.folder_id = folder;
    }
    owner = owner
        .filter(|id| writable(vault, *id).next().is_some())
        .or_else(|| own_disabled.then(|| first_owner(vault)).flatten());
    set_owner(&mut cipher, owner, vault);
    open(Draft::new(cipher), window, cx);
}

/// Keeps the collections that fit. The only one there is needs no choice.
fn set_owner(cipher: &mut Cipher, owner: Option<Uuid>, vault: &Vault) {
    cipher.organization_id = owner;
    let Some(owner) = owner else {
        return cipher.collection_ids.clear();
    };
    let allowed: Vec<Uuid> = writable(vault, owner)
        .map(|collection| collection.id)
        .collect();
    cipher.collection_ids.retain(|id| allowed.contains(id));
    if let ([only], true) = (&allowed[..], cipher.collection_ids.is_empty()) {
        cipher.collection_ids.push(*only);
    }
}

pub fn edit(cipher: &Cipher, window: &mut Window, cx: &mut App) {
    if !can_edit(cipher) {
        return;
    }
    let item = cipher.clone();
    guarded(cipher, window, cx, move |window, cx| {
        let editing = model(cx).read(cx).draft.as_ref();
        if editing.is_some_and(|draft| draft.read(cx).cipher.id == item.id) {
            return;
        }
        open(Draft::new(item), window, cx);
    });
}

/// Opens a copy as a new item. Nothing is stored before it is saved.
pub fn duplicate(cipher: &Cipher, window: &mut Window, cx: &mut App) {
    if !can_copy(cipher, cx) {
        return;
    }
    let item = cipher.clone();
    guarded(cipher, window, cx, move |window, cx| {
        let shell = Shell::global(cx).read(cx);
        let own_disabled = shell.backend.policies().personal_ownership_disabled;
        let vault = shell.vault.read(cx).vault.clone();
        let mut draft = Draft::copy_of(&item, tr!("copy-of", name = item.name.as_str()).into());
        // A collection the user can only read does not take the copy.
        let owner = item
            .organization_id
            .filter(|id| writable(&vault, *id).next().is_some())
            .or_else(|| own_disabled.then(|| first_owner(&vault)).flatten());
        set_owner(&mut draft.cipher, owner, &vault);
        open(draft, window, cx);
    });
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use fastwarden_core::model::{Organization, OrganizationRole};

    use super::*;

    fn vault() -> Vault {
        let organization = |id, enabled| Organization {
            id: Uuid::from_u128(id),
            name: "o".into(),
            enabled,
            role: OrganizationRole::User,
            use_totp: true,
            is_family: false,
        };
        let collection = |id, owner, read_only| Collection {
            id: Uuid::from_u128(id),
            organization_id: Uuid::from_u128(owner),
            name: "c".into(),
            read_only,
            hide_passwords: false,
            manage: false,
            is_default: false,
        };
        Vault {
            organizations: vec![
                organization(1, false),
                organization(2, true),
                organization(3, true),
            ],
            collections: vec![
                collection(10, 1, false),
                collection(20, 2, true),
                collection(30, 3, true),
                collection(31, 3, false),
            ],
            ..Default::default()
        }
    }

    /// Shows the form of `cipher`, and gives the draft behind it.
    #[cfg(feature = "demo")]
    fn shown(cipher: Cipher, cx: &mut TestAppContext) -> (Entity<Draft>, &mut VisualTestContext) {
        use crate::{
            backend::Backend,
            demo::{Demo, Scene},
        };
        cx.update(|cx| {
            gpui_kit::init(cx);
            crate::theme::init(std::path::PathBuf::new(), crate::theme::SYSTEM, 1., cx);
            let demo = Demo::new(Scene::Vault, 0);
            Shell::start(Backend::Demo(demo), Default::default(), cx);
            bind(cx);
        });
        let draft = cx.new(|_| Draft::new(cipher));
        let (editor, cx) = cx.add_window_view(|window, cx| Editor::new(draft.clone(), window, cx));
        cx.run_until_parked();
        editor.update(cx, |_, cx| cx.notify());
        cx.run_until_parked();
        (draft, cx)
    }

    #[cfg(feature = "demo")]
    #[gpui::test]
    fn showing_and_leaving_every_field_changes_nothing(cx: &mut TestAppContext) {
        for kind in CipherKind::ALL {
            let cipher = form::tests::full(kind);
            let mut cx = cx.new_app();
            let (draft, cx) = shown(cipher.clone(), &mut cx);
            for _ in 0..80 {
                cx.update(|window, cx| window.focus_next(cx));
                cx.run_until_parked();
            }
            draft.read_with(cx, |draft, _| {
                assert_eq!(draft.cipher, cipher, "{kind:?}");
                assert!(!draft.is_dirty(), "{kind:?}");
            });
        }
    }

    #[cfg(feature = "demo")]
    #[gpui::test]
    fn typing_a_card_number_groups_it_and_finds_the_brand(cx: &mut TestAppContext) {
        let cipher = Cipher::new(CipherData::empty(CipherKind::Card));
        let (draft, cx) = shown(cipher, cx);
        cx.simulate_input("Visa");
        // The number comes a few stops later. The ones before it take the
        // digits as text, or ignore them.
        for _ in 0..10 {
            cx.update(|window, cx| window.focus_next(cx));
            cx.simulate_input("4242424242424242");
            let done = draft.read_with(cx, |draft, _| {
                !form::read(form::Slot::CardNumber, &draft.cipher)
                    .unwrap_or_default()
                    .is_empty()
            });
            if done {
                break;
            }
        }
        draft.read_with(cx, |draft, _| {
            let read = |slot| form::read(slot, &draft.cipher);
            assert_eq!(draft.cipher.name, "Visa");
            assert_eq!(read(form::Slot::CardNumber), Some("4242424242424242"));
            assert_eq!(read(form::Slot::Brand), Some("Visa"));
        });
    }

    #[test]
    fn new_items_go_where_they_may() {
        let vault = vault();
        // The first is suspended, the second can only be read.
        assert_eq!(first_owner(&vault), Some(Uuid::from_u128(3)));
        let mut cipher = Cipher::new(CipherData::SecureNote);
        cipher.collection_ids = vec![Uuid::from_u128(30)];
        set_owner(&mut cipher, first_owner(&vault), &vault);
        assert_eq!(cipher.collection_ids, [Uuid::from_u128(31)]);
        set_owner(&mut cipher, None, &vault);
        assert!(cipher.collection_ids.is_empty() && cipher.organization_id.is_none());
    }
}

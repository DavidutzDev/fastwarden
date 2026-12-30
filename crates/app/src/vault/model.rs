//! What the vault screen shows, outside the window: the loaded vault, its
//! search index, and where the user is in it.
//!
//! Everything that scales with the vault runs here and off the main thread,
//! or once per change. Views only read rows that are on screen.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use fastwarden_core::model::{Cipher, CipherKind, Uuid, Vault};
use fastwarden_transfer::{
    search::{self, Filter, Place, SearchIndex, Sort},
    uri,
};
use gpui_kit::*;

use super::tree::Tree;
use crate::{editor::Draft, kit::tile, suggest::Target};

/// What the sidebar has selected.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Scope {
    #[default]
    All,
    Favorites,
    Kind(CipherKind),
    Archive,
    Trash,
    /// `None` is "no folder".
    Folder(Option<Uuid>),
    Organization(Uuid),
    Collection(Uuid),
}

/// The chips above the list. Each narrows the scope further.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Narrow {
    /// `Some(None)` is the user's own items.
    pub owner: Option<Option<Uuid>>,
    pub folder: Option<Option<Uuid>>,
    pub kind: Option<CipherKind>,
}

/// The parts of an item a row needs, ready to draw.
#[derive(Clone, Debug)]
pub struct RowInfo {
    pub id: Uuid,
    pub name: SharedString,
    pub subtitle: SharedString,
    pub kind: CipherKind,
    pub color: Rgba,
    /// The host whose icon it shows.
    pub host: Option<SharedString>,
    pub folder: Option<Uuid>,
    pub owner: Option<Uuid>,
    pub favorite: bool,
    pub attachments: bool,
    pub broken: bool,
}

/// Made once per vault, in the background.
struct Prepared {
    index: SearchIndex,
    infos: Vec<RowInfo>,
    tree: Tree,
}

pub struct VaultModel {
    pub vault: Arc<Vault>,
    prepared: Option<Arc<Prepared>>,
    /// Grows with every load, so a slow one does not replace a newer one.
    generation: usize,
    pub scope: Scope,
    pub narrow: Narrow,
    pub sort: Sort,
    pub query: String,
    /// Positions in `vault.ciphers` of what the list shows, in order.
    rows: Vec<usize>,
    /// The row the keyboard is on. Its item is in the detail pane.
    pub cursor: Option<Uuid>,
    /// In a narrow window: the detail pane covers the list.
    pub covering: bool,
    pub selected: HashSet<Uuid>,
    /// Where a range selection started.
    anchor: Option<Uuid>,
    /// Items whose master password was just asked for. One at a time.
    approved: Option<Uuid>,
    pub collapsed: HashSet<Uuid>,
    pub scroll: UniformListScrollHandle,
    /// The item being written, in the place of the open one. It goes with the
    /// rest on lock.
    pub draft: Option<Entity<Draft>>,
    /// Every screen has a sidebar of its own. These two are the same in all.
    pub sidebar_width: f32,
    pub sidebar_scroll: ScrollHandle,
    /// The open Send, the chosen report and what it found.
    pub kept: crate::share::Kept,
}

impl VaultModel {
    pub fn new() -> Self {
        Self {
            vault: Arc::default(),
            prepared: None,
            generation: 0,
            scope: Scope::All,
            narrow: Narrow::default(),
            sort: Sort::Relevance,
            query: String::new(),
            rows: Vec::new(),
            cursor: None,
            covering: false,
            selected: HashSet::new(),
            anchor: None,
            approved: None,
            collapsed: HashSet::new(),
            scroll: UniformListScrollHandle::new(),
            draft: None,
            sidebar_width: 240.,
            sidebar_scroll: ScrollHandle::new(),
            kept: crate::share::Kept::default(),
        }
    }

    /// Forgets the vault and everything said about it.
    pub fn reset(&mut self, cx: &mut Context<Self>) {
        let generation = self.generation + 1;
        *self = Self {
            generation,
            sort: self.sort,
            sidebar_width: self.sidebar_width,
            ..Self::new()
        };
        cx.notify();
    }

    pub fn load(&mut self, vault: Arc<Vault>, cx: &mut Context<Self>) {
        self.generation += 1;
        let generation = self.generation;
        cx.spawn(async move |this, cx| {
            let source = vault.clone();
            let prepared = cx.background_spawn(async move { prepare(&source) }).await;
            let _ = this.update(cx, |this, cx| {
                if this.generation == generation {
                    this.vault = vault;
                    this.prepared = Some(Arc::new(prepared));
                    this.forget_missing();
                    this.refresh(cx);
                }
            });
        })
        .detach();
    }

    /// A folder or item that is gone must not stay selected.
    fn forget_missing(&mut self) {
        let vault = &self.vault;
        let exists = match self.scope {
            Scope::Folder(Some(id)) => vault.folders.iter().any(|folder| folder.id == id),
            Scope::Collection(id) => vault
                .collections
                .iter()
                .any(|collection| collection.id == id),
            Scope::Organization(id) => vault
                .organizations
                .iter()
                .any(|organization| organization.id == id),
            _ => true,
        };
        if !exists {
            self.scope = Scope::All;
        }
        if self.cursor.is_some_and(|id| vault.cipher(id).is_none()) {
            self.cursor = None;
            self.covering = false;
        }
    }

    /// Searches the whole vault, whatever the list shows. For quick access.
    pub fn find(&self, query: &str, limit: usize) -> Vec<RowInfo> {
        let Some(prepared) = &self.prepared else {
            return Vec::new();
        };
        let found = prepared.index.search(
            &self.vault.ciphers,
            query,
            &Filter::default(),
            Sort::Relevance,
        );
        found
            .into_iter()
            .take(limit)
            .filter_map(|at| prepared.infos.get(at).cloned())
            .collect()
    }

    /// The logins that fit `target`, best first, and then the rest. Also how many
    /// fit, which is at most `most`.
    pub fn suggest(&self, target: &Target, most: usize, limit: usize) -> (usize, Vec<RowInfo>) {
        let ciphers: HashMap<_, _> = self
            .vault
            .ciphers
            .iter()
            .filter_map(|cipher| Some((cipher.id?, cipher)))
            .collect();
        let rows = self.find("", usize::MAX).into_iter();
        let (mut fitting, mut others): (Vec<_>, Vec<_>) = rows
            .filter(|row| !row.broken)
            .map(|row| (ciphers.get(&row.id).map_or(0, |c| target.fits(c)), row))
            .partition(|(fits, _)| *fits > 0);
        // Stable, so the order of the search stays within each group.
        fitting.sort_by_key(|(fits, _)| std::cmp::Reverse(*fits));
        others.splice(0..0, fitting.drain(most.min(fitting.len())..));
        let suggested = fitting.len();
        let rows = fitting.into_iter().chain(others).map(|(_, row)| row);
        (suggested, rows.take(limit).collect())
    }

    pub fn is_ready(&self) -> bool {
        self.prepared.is_some()
    }

    pub fn tree(&self) -> Option<&Tree> {
        self.prepared.as_ref().map(|prepared| &prepared.tree)
    }

    fn filter(&self) -> Filter {
        let mut filter = Filter {
            organization: self.narrow.owner,
            folder: self.narrow.folder,
            kind: self.narrow.kind,
            ..Filter::default()
        };
        match self.scope {
            Scope::All => {}
            Scope::Favorites => filter.favorite = true,
            Scope::Kind(kind) => filter.kind = Some(kind),
            Scope::Archive => filter.place = Place::Archive,
            Scope::Trash => filter.place = Place::Trash,
            Scope::Folder(folder) => filter.folder = Some(folder),
            Scope::Organization(id) => filter.organization = Some(Some(id)),
            Scope::Collection(id) => filter.collection = Some(Some(id)),
        }
        filter
    }

    /// Runs the search again, after any change to what it depends on.
    fn refresh(&mut self, cx: &mut Context<Self>) {
        if let Some(prepared) = &self.prepared {
            self.rows =
                prepared
                    .index
                    .search(&self.vault.ciphers, &self.query, &self.filter(), self.sort);
            if !self.selected.is_empty() {
                let shown: HashSet<Uuid> =
                    self.rows.iter().map(|at| prepared.infos[*at].id).collect();
                self.selected.retain(|id| shown.contains(id));
            }
        }
        cx.notify();
    }

    fn restart(&mut self, cx: &mut Context<Self>) {
        self.scroll.scroll_to_item(0, ScrollStrategy::Top);
        self.refresh(cx);
    }

    pub fn set_scope(&mut self, scope: Scope, cx: &mut Context<Self>) {
        if self.scope != scope {
            self.scope = scope;
            self.narrow = Narrow::default();
            self.selected.clear();
            self.cursor = None;
        }
        self.covering = false;
        self.restart(cx);
    }

    pub fn set_narrow(&mut self, narrow: Narrow, cx: &mut Context<Self>) {
        self.narrow = narrow;
        self.restart(cx);
    }

    pub fn set_sort(&mut self, sort: Sort, cx: &mut Context<Self>) {
        self.sort = sort;
        self.restart(cx);
    }

    pub fn set_query(&mut self, query: &str, cx: &mut Context<Self>) {
        if self.query != query {
            self.query = query.to_owned();
            self.restart(cx);
        }
    }

    /// Whether anything beyond the sidebar narrows the list.
    pub fn is_narrowed(&self) -> bool {
        self.narrow != Narrow::default() || !self.query.trim().is_empty()
    }

    pub fn clear_narrowing(&mut self, cx: &mut Context<Self>) {
        self.narrow = Narrow::default();
        self.query.clear();
        self.restart(cx);
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn row(&self, at: usize) -> Option<&RowInfo> {
        self.prepared.as_ref()?.infos.get(*self.rows.get(at)?)
    }

    pub fn info(&self, id: Uuid) -> Option<&RowInfo> {
        self.prepared
            .as_ref()?
            .infos
            .iter()
            .find(|row| row.id == id)
    }

    fn ids(&self) -> impl Iterator<Item = Uuid> {
        (0..self.rows.len()).filter_map(|at| self.row(at).map(|row| row.id))
    }

    fn position(&self, id: Uuid) -> Option<usize> {
        self.ids().position(|other| other == id)
    }

    /// The item in the detail pane.
    pub fn open_item(&self) -> Option<&Cipher> {
        self.vault.cipher(self.cursor?)
    }

    /// What Enter and the copy shortcuts act on: the cursor, or the best match
    /// while the user is still typing.
    pub fn target(&self) -> Option<&Cipher> {
        self.open_item()
            .filter(|_| self.covering || self.cursor.is_some_and(|id| self.position(id).is_some()))
            .or_else(|| {
                let first = self.row(0).filter(|_| !self.query.trim().is_empty())?;
                self.vault.cipher(first.id)
            })
    }

    /// The row drawn as the target without being open.
    pub fn is_best_match(&self, at: usize) -> bool {
        at == 0
            && !self.query.trim().is_empty()
            && self.cursor.is_none_or(|id| self.position(id).is_none())
    }

    pub fn open(&mut self, id: Uuid, cx: &mut Context<Self>) {
        self.move_to(id);
        self.covering = true;
        cx.notify();
    }

    /// Opens an item the list may not show, in the list of all items.
    pub fn reveal(&mut self, id: Uuid, cx: &mut Context<Self>) {
        self.query.clear();
        self.set_scope(Scope::All, cx);
        self.open(id, cx);
    }

    fn move_to(&mut self, id: Uuid) {
        if self.cursor != Some(id) {
            self.approved = None;
        }
        self.cursor = Some(id);
        self.anchor = None;
    }

    /// Moves the cursor by `by` rows and keeps it on screen. `extend` selects
    /// what it passes.
    pub fn step(&mut self, by: isize, extend: bool, cx: &mut Context<Self>) {
        let Some(last) = self.rows.len().checked_sub(1) else {
            return;
        };
        let from = self.cursor.and_then(|id| self.position(id));
        let to = match from {
            Some(from) => from.saturating_add_signed(by).min(last),
            None if by < 0 => last,
            None => 0,
        };
        let Some(id) = self.row(to).map(|row| row.id) else {
            return;
        };
        if extend {
            let anchor = self.anchor.or(self.cursor).unwrap_or(id);
            self.move_to(id);
            self.anchor = Some(anchor);
            self.select_between(anchor, id);
        } else {
            self.move_to(id);
        }
        self.scroll.scroll_to_item(to, ScrollStrategy::Nearest);
        cx.notify();
    }

    fn select_between(&mut self, a: Uuid, b: Uuid) {
        let (Some(a), Some(b)) = (self.position(a), self.position(b)) else {
            return;
        };
        self.selected = (a.min(b)..=a.max(b))
            .filter_map(|at| self.row(at).map(|row| row.id))
            .collect();
    }

    pub fn toggle_selected(&mut self, id: Uuid, cx: &mut Context<Self>) {
        if !self.selected.remove(&id) {
            self.selected.insert(id);
        }
        self.anchor = Some(id);
        cx.notify();
    }

    /// Selects from the last toggled row, or the cursor, to `id`.
    pub fn select_to(&mut self, id: Uuid, cx: &mut Context<Self>) {
        let anchor = self.anchor.or(self.cursor).unwrap_or(id);
        self.select_between(anchor, id);
        self.anchor = Some(anchor);
        cx.notify();
    }

    pub fn select_all(&mut self, cx: &mut Context<Self>) {
        self.selected = self.ids().collect();
        cx.notify();
    }

    pub fn clear_selection(&mut self, cx: &mut Context<Self>) {
        self.selected.clear();
        self.anchor = None;
        cx.notify();
    }

    /// The selected items in list order.
    pub fn selection(&self) -> Vec<Uuid> {
        self.ids().filter(|id| self.selected.contains(id)).collect()
    }

    /// Goes back one step. `false` when there is nowhere to go.
    pub fn back(&mut self, narrow_window: bool, cx: &mut Context<Self>) -> bool {
        if self.covering && narrow_window {
            self.covering = false;
        } else if !self.selected.is_empty() {
            self.selected.clear();
        } else if !self.query.is_empty() {
            self.query.clear();
            self.restart(cx);
        } else if self.cursor.is_some() {
            self.cursor = None;
            self.covering = false;
        } else {
            return false;
        }
        cx.notify();
        true
    }

    pub fn close_item(&mut self, cx: &mut Context<Self>) {
        self.cursor = None;
        self.covering = false;
        cx.notify();
    }

    /// Whether the secrets of `cipher` may be shown and used now.
    pub fn may_use(&self, cipher: &Cipher) -> bool {
        !cipher.reprompt || (cipher.id.is_some() && self.approved == cipher.id)
    }

    pub fn approve(&mut self, id: Uuid, cx: &mut Context<Self>) {
        self.approved = Some(id);
        cx.notify();
    }

    pub fn toggle_node(&mut self, id: Uuid, cx: &mut Context<Self>) {
        if !self.collapsed.remove(&id) {
            self.collapsed.insert(id);
        }
        cx.notify();
    }

    pub fn owner_name(&self, id: Uuid) -> Option<SharedString> {
        self.tree()?.names.get(&id).cloned()
    }
}

fn prepare(vault: &Vault) -> Prepared {
    let infos = vault
        .ciphers
        .iter()
        .map(|cipher| RowInfo {
            // An item without an id is not stored yet, and never in a vault.
            id: cipher.id.unwrap_or_default(),
            name: cipher.name.clone().into(),
            subtitle: subtitle(cipher),
            kind: cipher.kind(),
            color: tile::color_of(&cipher.name),
            host: icon_host(cipher),
            folder: cipher.folder_id,
            owner: cipher.organization_id,
            favorite: cipher.favorite,
            attachments: !cipher.attachments.is_empty(),
            broken: cipher.broken,
        })
        .collect();
    Prepared {
        index: SearchIndex::new(&vault.ciphers),
        infos,
        tree: Tree::new(vault),
    }
}

fn subtitle(cipher: &Cipher) -> SharedString {
    let text = search::subtitle(cipher);
    match cipher.login() {
        // A login without a user name still says where it belongs.
        Some(login) if text.is_empty() => login
            .uris
            .first()
            .map(uri::display)
            .unwrap_or_default()
            .into(),
        _ => text.into(),
    }
}

pub fn icon_host(cipher: &Cipher) -> Option<SharedString> {
    let uris = &cipher.login()?.uris;
    uris.iter()
        .filter(|uri| uri.uri.starts_with("http") || !uri.uri.contains("://"))
        .find_map(|uri| uri::host(&uri.uri))
        .filter(|host| host.contains('.'))
        .map(Into::into)
}

/// Counts per place in the sidebar.
pub type Counts = HashMap<Scope, usize>;

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use fastwarden_core::model::{CipherData, Folder, Login};

    use super::*;

    fn vault(names: &[&str]) -> Arc<Vault> {
        let ciphers = names
            .iter()
            .enumerate()
            .map(|(at, name)| {
                let mut cipher = Cipher::new(CipherData::Login(Login::default()));
                cipher.id = Some(Uuid::from_u128(at as u128 + 1));
                cipher.name = (*name).into();
                cipher
            })
            .collect();
        Arc::new(Vault {
            ciphers,
            ..Default::default()
        })
    }

    fn loaded(vault: Arc<Vault>, cx: &mut TestAppContext) -> Entity<VaultModel> {
        let model = cx.new(|_| VaultModel::new());
        model.update(cx, |model, cx| model.load(vault, cx));
        cx.run_until_parked();
        model
    }

    fn names(model: &VaultModel) -> Vec<String> {
        (0..model.len())
            .map(|at| model.row(at).unwrap().name.to_string())
            .collect()
    }

    #[gpui::test]
    fn keyboard_moves_and_extends(cx: &mut TestAppContext) {
        let model = loaded(vault(&["b", "a", "d", "c"]), cx);
        model.update(cx, |model, cx| {
            assert_eq!(names(model), ["a", "b", "c", "d"]);
            model.step(1, false, cx);
            assert_eq!(model.open_item().unwrap().name, "a");
            model.step(1, true, cx);
            model.step(1, true, cx);
            assert_eq!(model.selection().len(), 3);
            model.step(-1, true, cx);
            assert_eq!(model.selection().len(), 2);
            model.step(100, false, cx);
            assert_eq!(model.open_item().unwrap().name, "d");
        });
    }

    #[gpui::test]
    fn typing_targets_the_best_match(cx: &mut TestAppContext) {
        let model = loaded(vault(&["Bank", "GitHub"]), cx);
        model.update(cx, |model, cx| {
            assert!(model.target().is_none());
            model.set_query("git", cx);
            assert_eq!(model.target().unwrap().name, "GitHub");
            assert!(model.is_best_match(0));
            assert!(model.back(false, cx));
            assert_eq!(model.len(), 2);
            assert!(!model.back(false, cx));
        });
    }

    #[gpui::test]
    fn a_deleted_folder_leaves_the_scope(cx: &mut TestAppContext) {
        let folder = Uuid::from_u128(9);
        let mut with_folder = Vault::clone(&vault(&["a"]));
        with_folder.folders.push(Folder {
            id: folder,
            name: "Work".into(),
        });
        with_folder.ciphers[0].folder_id = Some(folder);
        let model = loaded(Arc::new(with_folder), cx);
        model.update(cx, |model, cx| {
            model.set_scope(Scope::Folder(Some(folder)), cx);
            assert_eq!(model.len(), 1);
            model.load(vault(&["a"]), cx);
        });
        cx.run_until_parked();
        model.update(cx, |model, _| assert_eq!(model.scope, Scope::All));
    }

    #[gpui::test]
    fn a_reprompt_covers_one_item(cx: &mut TestAppContext) {
        let mut guarded = Vault::clone(&vault(&["a", "b"]));
        for cipher in &mut guarded.ciphers {
            cipher.reprompt = true;
        }
        let model = loaded(Arc::new(guarded), cx);
        model.update(cx, |model, cx| {
            model.step(1, false, cx);
            let (first, second) = (
                model.vault.ciphers[0].clone(),
                model.vault.ciphers[1].clone(),
            );
            assert!(!model.may_use(&first));
            model.approve(first.id.unwrap(), cx);
            assert!(model.may_use(&first) && !model.may_use(&second));
            model.step(1, false, cx);
            assert!(!model.may_use(&first));
        });
    }
}

//! The menus of an item and of a folder, at a point in the view that owns
//! them. One host per view, instead of one menu per row.

use fastwarden_core::model::{Cipher, Uuid};
use gpui_kit::{component::menu::PopupMenu, prelude::FluentBuilder as _, *};

use super::{
    CopyCode, CopyMain, CopyPassword, CopyUsername, OpenWebsite, Remove,
    actions::{self, Part},
    assign, folders,
    model::VaultModel,
};
use crate::{
    editor,
    kit::{
        Icon,
        menu::{Rows as _, choice, entry, sized},
    },
    shell::Shell,
    tr,
};

/// An open menu, and where the focus goes when it closes.
#[derive(Default)]
pub struct MenuHost {
    open: Option<(Entity<PopupMenu>, Point<Pixels>, Subscription)>,
}

impl MenuHost {
    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// `host` finds this field in the view, to close it again.
    pub fn show<V: 'static>(
        &mut self,
        at: Point<Pixels>,
        host: fn(&mut V) -> &mut MenuHost,
        build: impl FnOnce(PopupMenu, &mut Window, &mut Context<PopupMenu>) -> PopupMenu,
        window: &mut Window,
        cx: &mut Context<V>,
    ) {
        let before = window.focused(cx);
        let menu = PopupMenu::build(window, cx, |menu, window, cx| {
            build(sized(menu), window, cx)
        });
        // The list below takes the focus of the same click a moment later. The
        // menu has to come after it, or the keys go to the list.
        let handle = menu.focus_handle(cx);
        window.defer(cx, move |window, cx| handle.focus(window, cx));
        let closed = cx.subscribe_in(
            &menu,
            window,
            move |view, menu, _: &DismissEvent, window, cx| {
                // A menu row that opened a dialog has moved the focus already.
                if menu.focus_handle(cx).contains_focused(window, cx)
                    && let Some(before) = &before
                {
                    before.focus(window, cx);
                }
                host(view).open = None;
                cx.notify();
            },
        );
        self.open = Some((menu, at, closed));
        cx.notify();
    }

    pub fn render(&self) -> Option<impl IntoElement + use<>> {
        self.open.as_ref().map(|(menu, at, _)| {
            deferred(
                anchored()
                    .position(*at)
                    .snap_to_window_with_margin(px(8.))
                    .child(div().occlude().child(menu.clone())),
            )
            .with_priority(1)
        })
    }
}

/// Everything that can be done with one item. Rows that make no sense for it
/// are left out.
pub fn item_menu(cipher: &Cipher, menu: PopupMenu, cx: &App) -> PopupMenu {
    let Some(id) = cipher.id else { return menu };
    let mut menu = menu;
    let main = Part::main(cipher);
    for part in Part::of(cipher.kind())
        .iter()
        .copied()
        .filter(|part| part.is_in(cipher))
    {
        let row = entry(part.icon(), part.copy_label());
        let row = match part {
            Part::Username => row.key(CopyUsername),
            Part::Password => row.key(CopyPassword),
            Part::Code => row.key(CopyCode),
            part if Some(part) == main => row.key(CopyMain),
            _ => row,
        };
        let cipher = cipher.clone();
        menu = menu.entry(row, move |window, cx| {
            actions::copy_part(&cipher, part, window, cx)
        });
    }
    if let Some(url) = actions::website(cipher) {
        menu = menu.entry(
            entry(Icon::Open, tr!("open-website")).key(OpenWebsite),
            move |_, cx| cx.open_url(&url),
        );
    }
    menu = menu.separator();
    if cipher.is_deleted() {
        if cipher.access.restore {
            menu = menu.entry(entry(Icon::Undo, tr!("restore")), move |window, cx| {
                actions::restore(vec![id], window, cx);
            });
        }
        return menu.when(cipher.access.delete, |menu| {
            menu.entry(
                entry(Icon::Trash, tr!("delete-forever"))
                    .danger()
                    .key(Remove),
                move |window, cx| {
                    actions::delete_forever(vec![id], window, cx);
                },
            )
        });
    }
    if editor::can_edit(cipher) {
        let item = cipher.clone();
        menu = menu.entry(
            entry(Icon::Pencil, tr!("edit")).key(editor::EditItem),
            move |window, cx| editor::edit(&item, window, cx),
        );
    }
    if editor::can_copy(cipher, cx) {
        let item = cipher.clone();
        menu = menu.entry(entry(Icon::Copy, tr!("clone")), move |window, cx| {
            editor::duplicate(&item, window, cx)
        });
    }
    if !cipher.broken {
        let (icon, label) = if cipher.favorite {
            (Icon::Star, tr!("unfavorite"))
        } else {
            (Icon::Star, tr!("favorite"))
        };
        let item = cipher.clone();
        menu = menu.entry(entry(icon, label), move |window, cx| {
            actions::set_favorite(&item, window, cx)
        });
        let current = cipher.folder_id;
        menu = menu.entry(
            entry(Icon::Folder, tr!("move-to-folder")),
            move |window, cx| {
                folders::choose(vec![id], current, window, cx);
            },
        );
        let model = Shell::global(cx).read(cx).vault.clone();
        if assign::is_possible(cipher, &model.read(cx).vault) {
            menu = menu.entry(entry(Icon::Buildings, tr!("assign")), move |window, cx| {
                assign::open(vec![id], window, cx);
            });
        }
        // Organizations have no archive of their own.
        if cipher.organization_id.is_none() || cipher.is_archived() {
            let archived = cipher.is_archived();
            let label = if archived {
                tr!("unarchive")
            } else {
                tr!("archive-action")
            };
            menu = menu.entry(entry(Icon::Archive, label), move |window, cx| {
                actions::archive(vec![id], !archived, window, cx);
            });
        }
    }
    menu.when(cipher.access.delete, |menu| {
        menu.separator().entry(
            entry(Icon::Trash, tr!("trash-action")).danger().key(Remove),
            move |window, cx| {
                actions::trash(vec![id], window, cx);
            },
        )
    })
}

/// `current` is `None` when the items are in different folders.
pub fn folder_rows(
    ids: &[Uuid],
    current: Option<Option<Uuid>>,
    menu: PopupMenu,
    cx: &App,
) -> PopupMenu {
    let model = Shell::global(cx).read(cx).vault.clone();
    let folders: Vec<(Uuid, SharedString)> = model
        .read(cx)
        .tree()
        .map(|tree| {
            tree.folders
                .iter()
                .filter_map(|node| Some((node.id, tree.names.get(&node.id)?.clone())))
                .collect()
        })
        .unwrap_or_default();
    let all = ids.to_vec();
    let mut menu = sized(menu).scrollable(true).max_h(px(360.)).entry(
        choice(tr!("no-folder"), current == Some(None)),
        move |window, cx| actions::move_to_folder(all.clone(), None, window, cx),
    );
    for (folder, name) in folders {
        let ids = ids.to_vec();
        menu = menu.entry(
            choice(name, current == Some(Some(folder))),
            move |window, cx| {
                actions::move_to_folder(ids.clone(), Some(folder), window, cx);
            },
        );
    }
    let ids = ids.to_vec();
    menu.separator().entry(
        entry(Icon::FolderPlus, tr!("new-folder")),
        move |window, cx| {
            folders::create(ids.clone(), window, cx);
        },
    )
}

/// A folder in the sidebar.
pub fn folder_menu(id: Uuid, model: &Entity<VaultModel>, menu: PopupMenu, cx: &App) -> PopupMenu {
    let name = model.read(cx).owner_name(id).unwrap_or_default();
    let to_delete = name.clone();
    menu.entry(entry(Icon::Pencil, tr!("rename")), move |window, cx| {
        folders::rename(id, name.clone(), window, cx)
    })
    .entry(
        entry(Icon::Trash, tr!("delete-folder")).danger(),
        move |window, cx| {
            folders::delete(id, to_delete.clone(), window, cx);
        },
    )
}

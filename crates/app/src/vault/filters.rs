//! The chips above the list: owner, folder, type and order.

use fastwarden_core::model::{CipherKind, Uuid};
use fastwarden_transfer::search::Sort;
use gpui_kit::{component::menu::DropdownMenu as _, *};

use super::{
    model::{Narrow, Scope, VaultModel},
    sidebar::{kind_icon, kind_name},
};
use crate::{
    kit::{
        chip, link,
        menu::{Rows as _, choice, sized},
        u,
    },
    shell::Shell,
    tr,
};

fn sort_name(sort: Sort) -> SharedString {
    match sort {
        Sort::Relevance => tr!("sort-relevance"),
        Sort::Name => tr!("sort-name"),
        Sort::NameDescending => tr!("sort-name-descending"),
        Sort::NewestCreated => tr!("sort-newest"),
        Sort::OldestCreated => tr!("sort-oldest"),
        Sort::NewestChanged => tr!("sort-changed"),
        Sort::OldestChanged => tr!("sort-unchanged"),
    }
}

const SORTS: [Sort; 7] = [
    Sort::Relevance,
    Sort::Name,
    Sort::NameDescending,
    Sort::NewestChanged,
    Sort::OldestChanged,
    Sort::NewestCreated,
    Sort::OldestCreated,
];

fn change(narrow: Narrow, cx: &mut App) {
    let model = Shell::global(cx).read(cx).vault.clone();
    model.update(cx, |model, cx| model.set_narrow(narrow, cx));
}

/// Chips for what the sidebar has not already decided.
pub fn chips(model: &VaultModel, cx: &App) -> impl IntoElement {
    let (scope, narrow, sort) = (model.scope, model.narrow, model.sort);
    // Like the other chips, no value while nothing was chosen.
    let sort_label = match sort {
        Sort::Relevance => tr!("chip-sort-default"),
        chosen => tr!("chip-sort", order = sort_name(chosen)),
    };
    let mut row = div().flex().flex_wrap().gap(u(6.));
    let Some(tree) = model.tree() else { return row };

    let owned = matches!(scope, Scope::Organization(_) | Scope::Collection(_));
    if !owned && !tree.organizations.is_empty() {
        let owners: Vec<(Uuid, SharedString)> = tree
            .organizations
            .iter()
            .map(|organization| (organization.id, organization.name.clone()))
            .collect();
        let label = match narrow.owner {
            None => tr!("chip-owner"),
            Some(None) => tr!("my-vault"),
            Some(Some(id)) => model.owner_name(id).unwrap_or_default(),
        };
        row = row.child(
            chip("owner", label, narrow.owner.is_some(), true, cx).dropdown_menu(
                move |menu, _, _| {
                    let set = move |owner| {
                        move |_: &mut Window, cx: &mut App| change(Narrow { owner, ..narrow }, cx)
                    };
                    let mut menu = sized(menu)
                        .entry(choice(tr!("all-owners"), narrow.owner.is_none()), set(None))
                        .entry(
                            choice(tr!("my-vault"), narrow.owner == Some(None)),
                            set(Some(None)),
                        );
                    for (id, name) in owners.clone() {
                        menu = menu.entry(
                            choice(name, narrow.owner == Some(Some(id))),
                            set(Some(Some(id))),
                        );
                    }
                    menu
                },
            ),
        );
    }

    if !matches!(scope, Scope::Folder(_)) && !tree.folders.is_empty() {
        let folders: Vec<(Uuid, SharedString)> = tree
            .folders
            .iter()
            .filter_map(|node| Some((node.id, tree.names.get(&node.id)?.clone())))
            .collect();
        let label = match narrow.folder {
            None => tr!("chip-folder"),
            Some(None) => tr!("no-folder"),
            Some(Some(id)) => model.owner_name(id).unwrap_or_default(),
        };
        row = row.child(
            chip("folder", label, narrow.folder.is_some(), true, cx).dropdown_menu(
                move |menu, _, _| {
                    let set = move |folder| {
                        move |_: &mut Window, cx: &mut App| change(Narrow { folder, ..narrow }, cx)
                    };
                    let mut menu = sized(menu)
                        .scrollable(true)
                        .max_h(px(400.))
                        .entry(
                            choice(tr!("all-folders"), narrow.folder.is_none()),
                            set(None),
                        )
                        .entry(
                            choice(tr!("no-folder"), narrow.folder == Some(None)),
                            set(Some(None)),
                        );
                    for (id, name) in folders.clone() {
                        menu = menu.entry(
                            choice(name, narrow.folder == Some(Some(id))),
                            set(Some(Some(id))),
                        );
                    }
                    menu
                },
            ),
        );
    }

    if !matches!(scope, Scope::Kind(_)) {
        let label = narrow.kind.map_or_else(|| tr!("chip-type"), kind_name);
        row = row.child(
            chip("type", label, narrow.kind.is_some(), true, cx).dropdown_menu(
                move |menu, _, _| {
                    let set = move |kind| {
                        move |_: &mut Window, cx: &mut App| change(Narrow { kind, ..narrow }, cx)
                    };
                    let mut menu = sized(menu)
                        .entry(choice(tr!("all-types"), narrow.kind.is_none()), set(None));
                    for kind in CipherKind::ALL {
                        let row = choice(kind_name(kind), narrow.kind == Some(kind))
                            .or_icon(kind_icon(kind));
                        menu = menu.entry(row, set(Some(kind)));
                    }
                    menu
                },
            ),
        );
    }

    row = row.child(
        chip("sort", sort_label, false, true, cx).dropdown_menu(move |menu, _, _| {
            let mut menu = sized(menu);
            for other in SORTS {
                menu = menu.entry(choice(sort_name(other), other == sort), move |_, cx| {
                    let model = Shell::global(cx).read(cx).vault.clone();
                    model.update(cx, |model, cx| model.set_sort(other, cx));
                });
            }
            menu
        }),
    );

    if narrow != Narrow::default() {
        row = row.child(
            link("clear", tr!("clear-filters"), cx)
                .h(u(30.))
                .on_click(|_, _, cx| {
                    change(Narrow::default(), cx);
                }),
        );
    }
    row
}

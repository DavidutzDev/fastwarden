//! What replaces the chips while items are selected.

use fastwarden_core::model::{Cipher, Uuid};
use gpui_kit::{component::menu::DropdownMenu as _, prelude::FluentBuilder as _, *};

use super::{
    Remove, actions, assign,
    menu::folder_rows,
    model::{Scope, VaultModel},
};
use crate::{
    kit::{
        Icon, TextScale as _,
        button::{icon_button, icon_button_for},
        u,
    },
    shell::Shell,
    theme::p,
    tr,
};

pub fn bar(model: &VaultModel, cx: &App) -> impl IntoElement {
    let ids = model.selection();
    let items: Vec<&Cipher> = ids
        .iter()
        .filter_map(|id| model.vault.cipher(*id))
        .collect();
    let in_trash = model.scope == Scope::Trash;
    let archived = model.scope == Scope::Archive;
    let mine = items.iter().all(|cipher| cipher.organization_id.is_none());
    let can_assign = mine
        && items.iter().all(|cipher| !cipher.broken)
        && model
            .vault
            .organizations
            .iter()
            .any(|organization| organization.enabled);
    let folders: Vec<Option<Uuid>> = items.iter().map(|cipher| cipher.folder_id).collect();
    let common = folders
        .first()
        .copied()
        .filter(|first| folders.iter().all(|folder| folder == first));
    let run = |action: fn(Vec<Uuid>, &mut Window, &mut App)| {
        let ids = ids.clone();
        move |_: &ClickEvent, window: &mut Window, cx: &mut App| action(ids.clone(), window, cx)
    };
    let to_move = ids.clone();
    div()
        .flex()
        .items_center()
        .gap(u(2.))
        .h(u(36.))
        // As much room as the chips it replaces, so the rows stay put.
        .my(u(-3.))
        .pl(u(12.))
        .pr(u(4.))
        .rounded(u(8.))
        .bg(p(cx).surface)
        .child(
            div()
                .flex_1()
                .one_line()
                .body()
                .font_weight(FontWeight::SEMIBOLD)
                .child(tr!("selected", count = ids.len())),
        )
        .when(!in_trash, |bar| {
            bar.child(
                icon_button("bulk-folder", Icon::Folder, tr!("move-to-folder"), cx)
                    .dropdown_menu(move |menu, _, cx| folder_rows(&to_move, common, menu, cx)),
            )
        })
        .when(!in_trash && can_assign, |bar| {
            bar.child(
                icon_button("bulk-assign", Icon::Buildings, tr!("assign"), cx)
                    .on_click(run(assign::open)),
            )
        })
        .when(!in_trash && !archived && mine, |bar| {
            bar.child(
                icon_button("bulk-archive", Icon::Archive, tr!("archive-action"), cx).on_click(
                    run(|ids, window, cx| actions::archive(ids, true, window, cx)),
                ),
            )
        })
        .when(archived, |bar| {
            bar.child(
                icon_button("bulk-unarchive", Icon::Undo, tr!("unarchive"), cx).on_click(run(
                    |ids, window, cx| actions::archive(ids, false, window, cx),
                )),
            )
        })
        .when(in_trash, |bar| {
            bar.child(
                icon_button("bulk-restore", Icon::Undo, tr!("restore"), cx)
                    .on_click(run(actions::restore)),
            )
        })
        .child(
            icon_button_for(
                "bulk-remove",
                Icon::Trash,
                if in_trash {
                    tr!("delete-forever")
                } else {
                    tr!("trash-action")
                },
                &Remove,
                cx,
            )
            .text_color(p(cx).danger_text)
            .on_click(run(actions::remove)),
        )
        .child(div().w(px(1.)).h(u(18.)).mx(u(4.)).bg(p(cx).outline))
        .child(
            icon_button("bulk-clear", Icon::Close, tr!("clear-selection"), cx).on_click(
                |_, _, cx| {
                    let model = Shell::global(cx).read(cx).vault.clone();
                    model.update(cx, |model, cx| model.clear_selection(cx));
                },
            ),
        )
}

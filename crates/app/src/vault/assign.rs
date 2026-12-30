//! "Assign to collections": gives items to an organization, or changes which
//! of its collections hold one.

use std::collections::HashSet;

use fastwarden_core::model::{Cipher, Uuid, Vault};
use gpui_kit::{prelude::FluentBuilder as _, *};

use super::tree::Node;
use crate::{
    errors,
    kit::{Icon, TextScale as _, Tile, Tone, button, check, dialog, input::error_line, toast, u},
    shell::Shell,
    theme::p,
    tr,
};

struct Assign {
    items: Vec<Uuid>,
    /// Fixed when the item belongs to an organization already: the server
    /// cannot move it to another.
    fixed: bool,
    organization: Uuid,
    /// The organizations to choose from.
    organizations: Vec<(Uuid, SharedString)>,
    chosen: HashSet<Uuid>,
    error: Option<SharedString>,
    busy: bool,
    focus: FocusHandle,
}

pub fn is_possible(cipher: &Cipher, vault: &Vault) -> bool {
    match cipher.organization_id {
        Some(_) => cipher.access.manage,
        None => vault
            .organizations
            .iter()
            .any(|organization| organization.enabled),
    }
}

pub fn open(items: Vec<Uuid>, window: &mut Window, cx: &mut App) {
    let vault = Shell::global(cx).read(cx).vault.read(cx).vault.clone();
    let first = items.first().and_then(|id| vault.cipher(*id));
    let owner = first.and_then(|cipher| cipher.organization_id);
    let organizations: Vec<_> = vault
        .organizations
        .iter()
        .filter(|organization| organization.enabled || Some(organization.id) == owner)
        .map(|organization| (organization.id, organization.name.clone().into()))
        .collect();
    let Some(organization) = owner.or(organizations.first().map(|(id, _)| *id)) else {
        return;
    };
    let chosen = first
        .map(|cipher| cipher.collection_ids.iter().copied().collect())
        .unwrap_or_default();
    let view = cx.new(|cx| Assign {
        items,
        fixed: owner.is_some(),
        organization,
        organizations,
        chosen,
        error: None,
        busy: false,
        focus: cx.focus_handle(),
    });
    dialog::open(view, 460., window, cx);
}

impl Assign {
    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if self.chosen.is_empty() {
            self.error = Some(tr!("assign-needs-one"));
            return cx.notify();
        }
        self.busy = true;
        self.error = None;
        cx.notify();
        let backend = Shell::global(cx).read(cx).backend.clone();
        let (items, organization, fixed) = (self.items.clone(), self.organization, self.fixed);
        let collections: Vec<Uuid> = self.chosen.iter().copied().collect();
        cx.spawn_in(window, async move |this, cx| {
            let result = match items[..] {
                [item] if fixed => backend.set_collections(item, collections).await,
                _ => backend.share(items, organization, collections).await,
            };
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match result {
                    Ok(()) => {
                        component::WindowExt::close_dialog(window, cx);
                        toast::done(tr!("assigned"), window, cx);
                    }
                    Err(error) => this.error = Some(errors::text(&error)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn nodes(&self, cx: &App) -> Vec<Node> {
        let shell = Shell::global(cx);
        let model = shell.read(cx).vault.read(cx);
        model
            .tree()
            .and_then(|tree| {
                tree.organizations
                    .iter()
                    .find(|organization| organization.id == self.organization)
            })
            .map(|organization| organization.collections.clone())
            .unwrap_or_default()
    }
}

impl Focusable for Assign {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for Assign {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = p(cx);
        let nodes = self.nodes(cx);
        let name = self
            .organizations
            .iter()
            .find(|(id, _)| *id == self.organization)
            .map_or("", |(_, name)| name.as_ref());
        let content = div()
            .track_focus(&self.focus)
            .flex()
            .flex_col()
            .gap(u(16.))
            .when(!self.fixed, |column| {
                column.child(
                    div()
                        .body()
                        .text_color(palette.secondary)
                        .child(tr!("assign-text", organization = name)),
                )
            })
            .when(!self.fixed && self.organizations.len() > 1, |column| {
                column.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(u(8.))
                        .child(div().section_title(cx).child(tr!("owner")))
                        .child(div().flex().flex_wrap().gap(u(8.)).children(
                            self.organizations.iter().map(|(id, name)| {
                                let id = *id;
                                crate::kit::chip(
                                    SharedString::from(id.to_string()),
                                    name.clone(),
                                    id == self.organization,
                                    false,
                                    cx,
                                )
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        if this.organization != id {
                                            this.organization = id;
                                            this.chosen.clear();
                                        }
                                        cx.notify();
                                    },
                                ))
                            }),
                        )),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(u(6.))
                    .child(div().section_title(cx).child(tr!("collections")))
                    .when(nodes.is_empty(), |list| {
                        list.child(
                            div()
                                .body()
                                .text_color(palette.secondary)
                                .child(tr!("no-collections")),
                        )
                    })
                    .child(
                        div()
                            .id("collections")
                            .max_h(u(260.))
                            .overflow_y_scroll()
                            .flex()
                            .flex_col()
                            .children(nodes.into_iter().map(|node| {
                                let id = node.id;
                                check::checkbox(
                                    SharedString::from(id.to_string()),
                                    node.label.clone(),
                                    self.chosen.contains(&id),
                                    cx,
                                )
                                .py(u(7.))
                                .pl(u(4. + node.depth as f32 * 20.))
                                .on_click(cx.listener(
                                    move |this, _, _, cx| {
                                        if !this.chosen.remove(&id) {
                                            this.chosen.insert(id);
                                        }
                                        this.error = None;
                                        cx.notify();
                                    },
                                ))
                            })),
                    ),
            )
            .children(self.error.clone().map(|error| error_line(error, cx)));
        let title = if self.fixed {
            tr!("change-collections")
        } else {
            tr!("assign-title", count = self.items.len())
        };
        dialog::frame(
            title,
            content,
            [
                button("cancel", tr!("cancel"), Tone::Plain, cx)
                    .on_click(|_, window, cx| component::WindowExt::close_dialog(window, cx)),
                button("save", tr!("assign-action"), Tone::Primary, cx)
                    .loading(self.busy)
                    .on_click(cx.listener(|this, _, window, cx| this.save(window, cx))),
            ],
            cx,
        )
    }
}

/// The tile of an organization, for the sidebar and rows.
pub fn organization_tile(name: &str, is_family: bool, size: f32) -> Tile {
    if is_family {
        Tile::glyph(Icon::Users, name)
    } else {
        Tile::glyph(Icon::Buildings, name)
    }
    .size(size)
}

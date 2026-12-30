//! The sidebar: places, kinds, folders, organizations, and the sync state.

use fastwarden_core::model::{CipherKind, Uuid};
use gpui_kit::{
    component::{button::Button, scroll::ScrollableElement as _},
    prelude::FluentBuilder as _,
    *,
};

use super::{
    ToggleSidebar, assign, folders,
    menu::{self, MenuHost},
    model::{Scope, VaultModel},
    tree::Node,
};
use crate::{
    app, editor, errors, format,
    kit::{
        Icon, TextScale as _,
        button::{Look, icon_button, icon_button_for, painted},
        tabular, u,
    },
    send,
    shell::{Page, Shell},
    theme::p,
    tr,
};

pub struct Sidebar {
    shell: Entity<Shell>,
    model: Entity<VaultModel>,
    /// Icons only, 60 wide.
    rail: bool,
    menu: MenuHost,
    _subscriptions: [Subscription; 2],
    _clock: Task<()>,
}

pub fn kind_icon(kind: CipherKind) -> Icon {
    match kind {
        CipherKind::Login => Icon::Globe,
        CipherKind::Card => Icon::Card,
        CipherKind::Identity => Icon::Identity,
        CipherKind::SecureNote => Icon::Note,
        CipherKind::SshKey => Icon::Key,
        CipherKind::BankAccount => Icon::Bank,
        CipherKind::DriversLicense => Icon::License,
        CipherKind::Passport => Icon::Passport,
    }
}

pub fn kind_name(kind: CipherKind) -> SharedString {
    match kind {
        CipherKind::Login => tr!("logins"),
        CipherKind::Card => tr!("cards"),
        CipherKind::Identity => tr!("identities"),
        CipherKind::SecureNote => tr!("notes"),
        CipherKind::SshKey => tr!("ssh-keys"),
        CipherKind::BankAccount => tr!("bank-accounts"),
        CipherKind::DriversLicense => tr!("licenses"),
        CipherKind::Passport => tr!("passports"),
    }
}

/// The title of the list for a place in the sidebar.
pub fn scope_name(scope: Scope, model: &VaultModel) -> SharedString {
    let named = |id: Uuid| {
        let name = model.owner_name(id).unwrap_or_default();
        name.rsplit('/')
            .next()
            .unwrap_or_default()
            .trim()
            .to_owned()
            .into()
    };
    match scope {
        Scope::All => tr!("all-items"),
        Scope::Favorites => tr!("favorites"),
        Scope::Kind(kind) => kind_name(kind),
        Scope::Archive => tr!("archive"),
        Scope::Trash => tr!("trash"),
        Scope::Folder(None) => tr!("no-folder"),
        Scope::Folder(Some(id)) | Scope::Collection(id) => named(id),
        Scope::Organization(id) => model.owner_name(id).unwrap_or_default(),
    }
}

impl Sidebar {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let shell = Shell::global(cx);
        let model = shell.read(cx).vault.clone();
        // "Synced 3 min ago" has to age, once a minute.
        let clock = cx.spawn_in(window, async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(std::time::Duration::from_secs(60))
                    .await;
                if this.update(cx, |_, cx| cx.notify()).is_err() {
                    return;
                }
            }
        });
        Self {
            _subscriptions: [
                cx.observe(&shell, |_, _, cx| cx.notify()),
                cx.observe(&model, |_, _, cx| cx.notify()),
            ],
            shell,
            model,
            rail: false,
            menu: MenuHost::default(),
            _clock: clock,
        }
    }

    pub fn set_rail(&mut self, rail: bool, cx: &mut Context<Self>) {
        if self.rail != rail {
            self.rail = rail;
            cx.notify();
        }
    }

    /// One place to go. The selected one has a surface and a filled accent
    /// glyph.
    fn place(
        &self,
        scope: Scope,
        icon: AnyElement,
        label: SharedString,
        depth: usize,
        fold: Option<Button>,
        cx: &Context<Self>,
    ) -> Button {
        let on = self.is_at(scope, cx);
        let count = self
            .model
            .read(cx)
            .tree()
            .map_or(0, |tree| tree.count(scope));
        let id = SharedString::from(format!("{scope:?}"));
        self.line(id, on, icon, label, depth, count, fold, cx)
            .on_click(cx.listener(move |this, _, window, cx| {
                let (shell, model) = (this.shell.clone(), this.model.clone());
                // Back from a page to the place it was left at, draft included.
                if shell.read(cx).page().is_some() && model.read(cx).scope == scope {
                    return shell.update(cx, |shell, cx| shell.go(None, cx));
                }
                editor::leave(window, cx, move |_, cx| {
                    model.update(cx, |model, cx| model.set_scope(scope, cx));
                    shell.update(cx, |shell, cx| shell.go(None, cx));
                });
            }))
    }

    /// A screen beside the vault.
    fn page(&self, page: Page, icon: Icon, label: SharedString, cx: &Context<Self>) -> Button {
        let on = self.shell.read(cx).page() == Some(page);
        let glyph = icon
            .draw_state(on, 18.)
            .when(on, |icon| icon.text_color(p(cx).accent))
            .into_any_element();
        let id = SharedString::from(format!("{page:?}"));
        self.line(id, on, glyph, label, 0, 0, None, cx)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.shell.update(cx, |shell, cx| shell.go(Some(page), cx));
            }))
    }

    /// Sends by kind. A rail has one entry for all of them.
    fn sends(&self, cx: &Context<Self>) -> Vec<AnyElement> {
        if self.rail {
            let name = tr!("send");
            return vec![
                self.page(Page::Send, Icon::PaperPlane, name, cx)
                    .into_any_element(),
            ];
        }
        let model = self.model.read(cx);
        let here = self.shell.read(cx).page() == Some(Page::Send);
        let mut rows = vec![self.heading(tr!("send"), None, cx)];
        rows.extend(send::Kind::ALL.map(|kind| {
            let on = here && model.kept.send.kind == kind;
            let (icon, label) = kind.look();
            let glyph = icon
                .draw_state(on, 18.)
                .when(on, |icon| icon.text_color(p(cx).accent))
                .into_any_element();
            let count = model.vault.sends.iter().filter(|one| kind.has(one)).count();
            let id = SharedString::from(format!("send-{kind:?}"));
            self.line(id, on, glyph, label, 0, count, None, cx)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.model.update(cx, |model, cx| {
                        model.kept.send.kind = kind;
                        cx.notify();
                    });
                    this.shell
                        .update(cx, |shell, cx| shell.go(Some(Page::Send), cx));
                }))
                .into_any_element()
        }));
        rows
    }

    fn is_at(&self, scope: Scope, cx: &App) -> bool {
        self.shell.read(cx).page().is_none() && self.model.read(cx).scope == scope
    }

    #[expect(clippy::too_many_arguments, reason = "the parts of one row")]
    fn line(
        &self,
        id: SharedString,
        on: bool,
        icon: AnyElement,
        label: SharedString,
        depth: usize,
        count: usize,
        fold: Option<Button>,
        cx: &Context<Self>,
    ) -> Button {
        let palette = p(cx);
        let look = Look {
            back: if on {
                palette.surface_active.into()
            } else {
                transparent_black()
            },
            front: if on { palette.text } else { palette.secondary },
            hover: if on {
                palette.surface_active
            } else {
                palette.surface_hover
            },
            hover_front: palette.text,
        };
        let row = painted(id, look, cx)
            .aria_selected(on)
            .accessibility_label(label.clone())
            .w_full()
            .h(u(34.))
            .p_0();
        if self.rail {
            return row
                .tooltip(label)
                .tooltip_placement(component::Placement::Right)
                .child(icon);
        }
        row.child(
            div()
                .size_full()
                .flex()
                .items_center()
                .gap(u(10.))
                .pl(u(10. + depth as f32 * 16.))
                .pr(u(10.))
                .body()
                .when(on, |row| row.font_weight(FontWeight::MEDIUM))
                .child(icon)
                .child(div().one_line().text_left().child(label))
                .children(fold)
                .child(div().flex_1())
                .child(
                    div()
                        .flex_none()
                        .text_size(u(12.5))
                        .text_color(palette.secondary)
                        .font_features(tabular())
                        .when(count > 0, |slot| slot.child(count.to_string())),
                ),
        )
    }

    fn glyph(&self, scope: Scope, icon: Icon, cx: &App) -> AnyElement {
        let on = self.is_at(scope, cx);
        icon.draw_state(on, 18.)
            .when(on, |icon| icon.text_color(p(cx).accent))
            .into_any_element()
    }

    fn plain(&self, scope: Scope, icon: Icon, cx: &Context<Self>) -> Button {
        let label = scope_name(scope, self.model.read(cx));
        self.place(scope, self.glyph(scope, icon, cx), label, 0, None, cx)
    }

    /// Folders or collections, without what a closed parent hides.
    fn nodes(
        &self,
        nodes: &[Node],
        base_depth: usize,
        scope: fn(Uuid) -> Scope,
        icon: Icon,
        cx: &Context<Self>,
    ) -> Vec<AnyElement> {
        let collapsed = &self.model.read(cx).collapsed;
        nodes
            .iter()
            .filter(|node| !node.parents.iter().any(|parent| collapsed.contains(parent)))
            .map(|node| {
                let id = node.id;
                let place = scope(id);
                let closed = collapsed.contains(&id);
                let row = self.place(
                    place,
                    self.glyph(place, icon, cx),
                    node.label.clone(),
                    base_depth + node.depth,
                    node.has_children.then(|| self.fold_button(id, closed, cx)),
                    cx,
                );
                let is_folder = matches!(place, Scope::Folder(_));
                div()
                    .relative()
                    .child(row)
                    .when(is_folder, |line| {
                        line.on_mouse_down(
                            MouseButton::Right,
                            cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                                let model = this.model.clone();
                                let mut host = std::mem::take(&mut this.menu);
                                host.show(
                                    event.position,
                                    |this: &mut Self| &mut this.menu,
                                    |menu, _, cx| menu::folder_menu(id, &model, menu, cx),
                                    window,
                                    cx,
                                );
                                this.menu = host;
                            }),
                        )
                    })
                    .into_any_element()
            })
            .collect()
    }

    /// The caret that hides what is below a node.
    fn fold_button(&self, id: Uuid, closed: bool, cx: &Context<Self>) -> Button {
        let (icon, name) = if closed {
            (Icon::CaretRight, tr!("expand"))
        } else {
            (Icon::CaretDown, tr!("collapse"))
        };
        icon_button(SharedString::from(format!("fold-{id}")), icon, name, cx)
            .size(u(22.))
            .on_click(cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                this.model.update(cx, |model, cx| model.toggle_node(id, cx));
            }))
    }

    fn heading(&self, text: SharedString, action: Option<Button>, cx: &App) -> AnyElement {
        if self.rail {
            return div()
                .h(px(1.))
                .mx(u(8.))
                .my(u(8.))
                .bg(p(cx).outline)
                .into_any_element();
        }
        div()
            .flex()
            .items_center()
            .justify_between()
            .h(u(32.))
            .mt(u(12.))
            .pl(u(10.))
            .child(div().section_title(cx).one_line().child(text))
            .children(action)
            .into_any_element()
    }

    /// Quiet when all is well. Says so in words when the server is away.
    fn sync_state(&self, cx: &Context<Self>) -> impl IntoElement {
        let palette = p(cx);
        let shell = self.shell.read(cx);
        let account = shell.active();
        let syncing = account.is_some_and(|account| account.syncing);
        let last = account.and_then(|account| account.last_sync);
        let offline = shell.sync_error.as_ref();
        let text = match (offline, last) {
            _ if syncing => tr!("syncing"),
            (Some(error), Some(last)) if errors::is_offline(error) => {
                tr!("offline-since", when = format::ago(last))
            }
            (Some(error), None) if errors::is_offline(error) => tr!("offline"),
            (Some(_), _) => tr!("sync-failed"),
            (None, Some(last)) => tr!("synced-when", when = format::ago(last)),
            (None, None) => tr!("never-synced"),
        };
        // The rail has no room for the words, so its icon says it.
        let icon = if self.rail && offline.is_some() {
            Icon::CloudSlash
        } else {
            Icon::Sync
        };
        let sync = icon_button_for("sync", icon, tr!("sync-now"), &app::SyncNow, cx)
            .loading(syncing)
            .on_click(cx.listener(|this, _, window, cx| {
                this.shell.update(cx, |shell, cx| shell.sync(window, cx));
            }));
        div()
            .flex()
            .flex_none()
            .items_center()
            .h(u(48.))
            .border_t_1()
            .border_color(palette.outline)
            .map(|line| {
                if self.rail {
                    return line.justify_center().child(sync.tooltip(text));
                }
                line.pl(u(18.))
                    .pr(u(8.))
                    .gap(u(8.))
                    .when(offline.is_some(), |line| {
                        line.child(Icon::CloudSlash.draw(16.).text_color(palette.warning_text))
                    })
                    // Two lines fit the bar. "Offline, synced 3 min ago" needs
                    // them in French.
                    .child(
                        div()
                            .second_line(cx)
                            .flex_1()
                            .min_w_0()
                            .line_clamp(2)
                            .child(text),
                    )
                    .child(sync)
            })
    }
}

impl Render for Sidebar {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = p(cx);
        let model = self.model.read(cx);
        let tree = model.tree();
        let scroll = model.sidebar_scroll.clone();
        let mut rows: Vec<AnyElement> = vec![
            self.plain(Scope::All, Icon::AllItems, cx)
                .into_any_element(),
            self.plain(Scope::Favorites, Icon::Star, cx)
                .into_any_element(),
        ];
        for kind in CipherKind::ALL {
            rows.push(
                self.plain(Scope::Kind(kind), kind_icon(kind), cx)
                    .into_any_element(),
            );
        }
        rows.push(div().h(u(8.)).into_any_element());
        rows.push(
            self.plain(Scope::Archive, Icon::Archive, cx)
                .into_any_element(),
        );
        rows.push(self.plain(Scope::Trash, Icon::Trash, cx).into_any_element());
        rows.push(div().h(u(8.)).into_any_element());
        // The screens beside the vault, one line each.
        rows.extend(
            [
                self.page(Page::Generator, Icon::Dice, tr!("generator"), cx),
                self.page(Page::Reports, Icon::Clipboard, tr!("reports"), cx),
                self.page(Page::Import, Icon::Download, tr!("import"), cx),
                self.page(Page::Export, Icon::Upload, tr!("export"), cx),
                self.page(Page::Settings, Icon::Sliders, tr!("settings"), cx),
            ]
            .map(IntoElement::into_any_element),
        );
        rows.extend(self.sends(cx));
        // A rail cannot tell one folder from another. The folder chip can.
        if let Some(tree) = tree.filter(|_| !self.rail) {
            let add = icon_button("new-folder", Icon::Plus, tr!("new-folder"), cx)
                .on_click(|_, window, cx| folders::create(Vec::new(), window, cx));
            rows.push(self.heading(tr!("folders"), Some(add), cx));
            rows.extend(self.nodes(
                &tree.folders,
                0,
                |id| Scope::Folder(Some(id)),
                Icon::Folder,
                cx,
            ));
            if !tree.folders.is_empty() {
                rows.push(
                    self.plain(Scope::Folder(None), Icon::Folder, cx)
                        .into_any_element(),
                );
            }
            if !tree.organizations.is_empty() {
                rows.push(self.heading(tr!("organizations"), None, cx));
            }
            for organization in &tree.organizations {
                let scope = Scope::Organization(organization.id);
                let tile =
                    assign::organization_tile(&organization.name, organization.is_family, 20.);
                let label = if organization.enabled {
                    organization.name.clone()
                } else {
                    tr!("organization-disabled", name = organization.name.as_ref())
                };
                rows.push(
                    self.place(scope, tile.into_any_element(), label, 0, None, cx)
                        .into_any_element(),
                );
                rows.extend(self.nodes(
                    &organization.collections,
                    1,
                    Scope::Collection,
                    Icon::Folder,
                    cx,
                ));
            }
        }
        let toggle_name = if self.rail {
            tr!("show-sidebar")
        } else {
            tr!("hide-sidebar")
        };
        let toggle = icon_button_for("toggle", Icon::Sidebar, toggle_name, &ToggleSidebar, cx)
            .on_click(|_, window, cx| window.dispatch_action(Box::new(ToggleSidebar), cx));
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(palette.panel)
            .child(
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .h(u(64.))
                    .map(|bar| {
                        if self.rail {
                            return bar.justify_center().child(toggle.size(u(36.)));
                        }
                        bar.pl(u(16.))
                            .pr(u(8.))
                            .gap(u(10.))
                            .children([
                                app::mark(28., cx).into_any_element(),
                                div()
                                    .flex_1()
                                    .text_size(u(17.))
                                    .font_weight(FontWeight::BOLD)
                                    .one_line()
                                    .child(tr!("app-name"))
                                    .into_any_element(),
                            ])
                            .child(toggle)
                    }),
            )
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .child(
                        div()
                            .id("places")
                            .size_full()
                            .overflow_y_scroll()
                            .track_scroll(&scroll)
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(u(1.))
                                    .px(u(8.))
                                    .pb(u(12.))
                                    .children(rows),
                            ),
                    )
                    .vertical_scrollbar(&scroll),
            )
            .child(self.sync_state(cx))
            .children(self.menu.render())
    }
}

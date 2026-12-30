//! Export: the vault, or an organization's items, in a file of the user's.

use std::{
    fs, io,
    io::Write as _,
    os::unix::fs::DirBuilderExt as _,
    path::{Path, PathBuf},
    sync::Arc,
};

use fastwarden_core::model::{OffsetDateTime, OrganizationRole, Secret, Uuid, Vault};
use fastwarden_transfer::export::{self, ExportError, FileKind, Source};
use gpui_kit::{
    component::{
        Disableable as _,
        input::{InputEvent, InputState},
        menu::DropdownMenu as _,
        scroll::ScrollableElement as _,
    },
    prelude::FluentBuilder as _,
    *,
};

use crate::{
    backend::Backend,
    errors,
    kit::{
        Icon, Tone, button, chip, field, input,
        menu::{Rows as _, choice, sized},
        select::select,
        states, u,
    },
    page_frame,
    share::{self, Mood},
    shell::Shell,
    theme::p,
    tr,
};

/// What went into the file, for the user to compare.
#[derive(Clone, Debug, Default, PartialEq)]
struct Report {
    file: String,
    items: usize,
    skipped: usize,
    attachments: usize,
    missing: Vec<(String, String)>,
}

pub struct ExportPage {
    shell: Entity<Shell>,
    organization: Option<Uuid>,
    kind: FileKind,
    /// Tie an encrypted file to this account, instead of to a password.
    restricted: bool,
    password: Entity<InputState>,
    repeat: Entity<InputState>,
    master: Entity<InputState>,
    password_error: Option<SharedString>,
    repeat_error: Option<SharedString>,
    master_error: Option<SharedString>,
    error: Option<SharedString>,
    busy: bool,
    report: Option<Report>,
    scroll: ScrollHandle,
    /// Where the page starts for the Tab key.
    ground: FocusHandle,
    _subscriptions: Vec<Subscription>,
}

/// Which part of an organization the user may export, if any.
fn scope(vault: &Vault, organization: Option<Uuid>) -> Option<export::Scope> {
    let Some(id) = organization else {
        return Some(export::Scope::Individual);
    };
    let one = vault.organizations.iter().find(|one| one.id == id)?;
    let admin = matches!(one.role, OrganizationRole::Owner | OrganizationRole::Admin);
    let manages = vault
        .collections
        .iter()
        .any(|other| other.organization_id == id && other.manage);
    (one.enabled && (admin || manages)).then_some(export::Scope::Organization {
        id,
        managed_only: !admin,
    })
}

struct Job {
    backend: Backend,
    vault: Arc<Vault>,
    scope: export::Scope,
    organization: Option<Uuid>,
    kind: FileKind,
    /// `None` ties an encrypted file to the account.
    password: Option<Secret>,
}

/// A folder only this user can enter, gone when this is dropped.
struct Workshop(PathBuf);

impl Workshop {
    /// In memory where the system has such a place, because the files in it
    /// are not encrypted.
    fn new() -> io::Result<Self> {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|path| path.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let path = base.join(format!("fastwarden-export-{}", Uuid::new_v4().simple()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Workshop {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            tracing::warn!("a temporary folder stays: {error}");
        }
    }
}

impl Job {
    /// Call it off the main thread.
    fn write(self, target: &Path) -> Result<Report, SharedString> {
        let in_words = |error: ExportError| match error {
            ExportError::EmptyPassword => tr!("export-password-missing"),
            ExportError::KdfOutOfRange => tr!("export-failed"),
            ExportError::Io(error) => write_error(&error),
        };
        let source = Source {
            ciphers: &self.vault.ciphers,
            folders: &self.vault.folders,
            collections: &self.vault.collections,
        };
        let file = share::name_of(target);
        let exported = match self.kind {
            FileKind::Zip => {
                let workshop = Workshop::new().map_err(|error| write_error(&error))?;
                // The archive is written by blocking code, one file at a time.
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|error| write_error(&error))?;
                let report = share::write_private(target, |file| {
                    export::zip(source, io::BufWriter::new(file), |cipher, attachment| {
                        let id = cipher.id.ok_or(io::ErrorKind::NotFound)?;
                        let path = workshop.0.join(Uuid::new_v4().simple().to_string());
                        runtime
                            .block_on(self.backend.save_attachment(
                                id,
                                attachment.id.clone(),
                                path.clone(),
                                |_| {},
                            ))
                            .map_err(io::Error::other)?;
                        // Without a name, the content goes when it is read.
                        let opened = fs::File::open(&path);
                        fs::remove_file(&path)?;
                        opened
                    })
                })
                .map_err(in_words)?;
                return Ok(Report {
                    file,
                    items: report.items,
                    skipped: report.skipped,
                    attachments: report.attachments,
                    missing: report.missing,
                });
            }
            FileKind::Json => export::json(source, self.scope),
            FileKind::Csv => export::csv(source, self.scope),
            FileKind::EncryptedJson => match &self.password {
                Some(password) => export::password_protected_json(
                    source,
                    self.scope,
                    password,
                    export::Kdf::default(),
                )
                .map_err(in_words)?,
                None => {
                    let mut encrypt = self
                        .backend
                        .export_encryptor(self.organization)
                        .map_err(|error| errors::text(&error))?;
                    export::account_encrypted_json(source, self.scope, &mut *encrypt)
                }
            },
        };
        share::write_private(target, |file| file.write_all(&exported.content))
            .map_err(|error: io::Error| write_error(&error))?;
        Ok(Report {
            file,
            items: exported.items,
            skipped: exported.skipped,
            ..Report::default()
        })
    }
}

fn write_error(error: &io::Error) -> SharedString {
    tracing::warn!("the export could not be written: {error}");
    match error.kind() {
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => tr!("export-disk-full"),
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => {
            tr!("export-not-allowed-there")
        }
        _ => tr!("export-failed"),
    }
}

impl ExportPage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let shell = Shell::global(cx);
        let fields = [(); 3].map(|()| input::secret(window, cx));
        let mut subscriptions = vec![
            cx.observe(&shell, |_, _, cx| cx.notify()),
            cx.observe(&shell.read(cx).vault.clone(), |_, _, cx| cx.notify()),
        ];
        for field in &fields {
            subscriptions.push(
                cx.subscribe_in(field, window, |this, _, event, window, cx| match event {
                    InputEvent::PressEnter { .. } => this.export(window, cx),
                    InputEvent::Change => {
                        this.clear_errors();
                        cx.notify();
                    }
                    _ => {}
                }),
            );
        }
        let [password, repeat, master] = fields;
        let ground = cx.focus_handle();
        ground.focus(window, cx);
        Self {
            shell,
            organization: None,
            kind: FileKind::EncryptedJson,
            restricted: false,
            password,
            repeat,
            master,
            password_error: None,
            repeat_error: None,
            master_error: None,
            error: None,
            busy: false,
            report: None,
            scroll: ScrollHandle::new(),
            ground,
            _subscriptions: subscriptions,
        }
    }

    fn clear_errors(&mut self) {
        self.password_error = None;
        self.repeat_error = None;
        self.master_error = None;
        self.error = None;
    }

    fn vault(&self, cx: &App) -> Arc<Vault> {
        self.shell.read(cx).vault.read(cx).vault.clone()
    }

    fn has_master_password(&self, cx: &App) -> bool {
        self.shell
            .read(cx)
            .active()
            .is_none_or(|account| account.methods.master_password)
    }

    fn clear_secrets(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        for state in [&self.password, &self.repeat, &self.master] {
            state.update(cx, |state, cx| {
                state.set_value("", window, cx);
                state.set_masked(true, window, cx);
            });
        }
    }

    fn export(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let backend = self.shell.read(cx).backend.clone();
        if self.busy || backend.policies().export_disabled {
            return;
        }
        self.clear_errors();
        self.report = None;
        let typed = |state: &Entity<InputState>, cx: &App| -> Secret {
            state.read(cx).value().as_ref().into()
        };
        let master = typed(&self.master, cx);
        let ask_master = self.has_master_password(cx);
        let with_password = self.kind == FileKind::EncryptedJson && !self.restricted;
        let password = with_password.then(|| typed(&self.password, cx));
        if let Some(password) = &password {
            if password.is_empty() {
                self.password_error = Some(tr!("export-password-missing"));
            } else if *password != typed(&self.repeat, cx) {
                self.repeat_error = Some(tr!("passwords-differ"));
            }
        }
        if ask_master && master.is_empty() {
            self.master_error = Some(tr!("password-missing"));
        }
        cx.notify();
        if self.password_error.is_some()
            || self.repeat_error.is_some()
            || self.master_error.is_some()
        {
            return;
        }
        let vault = self.vault(cx);
        let Some(scope) = scope(&vault, self.organization) else {
            self.error = Some(tr!("export-no-access"));
            return;
        };
        if self.kind == FileKind::EncryptedJson
            && self.restricted
            && let Err(error) = backend.export_encryptor(self.organization)
        {
            self.error = Some(errors::text(&error));
            return;
        }
        let job = Job {
            backend: backend.clone(),
            vault,
            scope,
            organization: self.organization,
            kind: self.kind,
            password,
        };
        self.busy = true;
        cx.spawn_in(window, async move |this, cx| {
            let stop = |this: &WeakEntity<Self>, cx: &mut AsyncWindowContext| {
                let _ = this.update(cx, |this, cx| {
                    this.busy = false;
                    cx.notify();
                });
            };
            if ask_master && let Err(error) = backend.verify_password(master).await {
                let _ = this.update(cx, |this, _| {
                    this.master_error = Some(errors::text(&error));
                });
                return stop(&this, cx);
            }
            let name = export::file_name(job.kind, job.scope, OffsetDateTime::now_utc());
            let Some(target) = share::choose_target(name, cx).await else {
                return stop(&this, cx);
            };
            // The vault may have been locked while the dialog was open.
            if !matches!(
                cx.update(|_, cx| Shell::global(cx).read(cx).is_unlocked()),
                Ok(true)
            ) {
                return;
            }
            let result = cx.background_spawn(async move { job.write(&target) }).await;
            let _ = this.update_in(cx, |this, window, cx| {
                match result {
                    Ok(report) => {
                        this.report = Some(report);
                        this.clear_secrets(window, cx);
                    }
                    Err(text) => this.error = Some(text),
                }
                this.scroll.scroll_to_bottom();
            });
            stop(&this, cx);
        })
        .detach();
    }

    fn change(&mut self, cx: &mut Context<Self>) {
        self.clear_errors();
        self.report = None;
        cx.notify();
    }

    fn scope_field(&self, vault: &Vault, cx: &Context<Self>) -> Div {
        let organizations: Vec<(Uuid, SharedString)> = vault
            .organizations
            .iter()
            .filter(|one| scope(vault, Some(one.id)).is_some())
            .map(|one| (one.id, one.name.clone().into()))
            .collect();
        let current = self.organization;
        let shown = current
            .and_then(|id| organizations.iter().find(|(one, _)| *one == id))
            .map_or_else(|| tr!("my-vault"), |(_, name)| name.clone());
        let page = cx.entity().downgrade();
        let field = select("scope", tr!("export-from"), None, shown, cx)
            .disabled(self.busy)
            .dropdown_menu(move |menu, _, _| {
                std::iter::once((None, tr!("my-vault")))
                    .chain(
                        organizations
                            .iter()
                            .map(|(id, name)| (Some(*id), name.clone())),
                    )
                    .fold(sized(menu), |menu, (id, name)| {
                        let page = page.clone();
                        menu.entry(choice(name, id == current), move |_, cx| {
                            let _ = page.update(cx, |page, cx| {
                                page.organization = id;
                                if id.is_some() && page.kind == FileKind::Zip {
                                    page.kind = FileKind::EncryptedJson;
                                }
                                page.change(cx);
                            });
                        })
                    })
            });
        let help = match scope(vault, current) {
            Some(export::Scope::Organization {
                managed_only: true, ..
            }) => tr!("export-from-managed"),
            Some(export::Scope::Organization { .. }) => tr!("export-from-organization"),
            _ => tr!("export-from-mine"),
        };
        share::labeled(tr!("export-from"), field).children(share::below(Some(help), None, cx))
    }

    fn format_field(&self, cx: &Context<Self>) -> Div {
        let name = |kind| match kind {
            FileKind::EncryptedJson => tr!("export-encrypted"),
            FileKind::Json => tr!("export-json"),
            FileKind::Csv => tr!("export-csv"),
            FileKind::Zip => tr!("export-zip"),
        };
        let help = match self.kind {
            FileKind::EncryptedJson => tr!("export-encrypted-help"),
            FileKind::Json => tr!("export-json-help"),
            FileKind::Csv => tr!("export-csv-help"),
            FileKind::Zip => tr!("export-zip-help"),
        };
        let mut kinds = vec![FileKind::EncryptedJson, FileKind::Json, FileKind::Csv];
        if self.organization.is_none() {
            kinds.push(FileKind::Zip);
        }
        let (current, page) = (self.kind, cx.entity().downgrade());
        let field = select("format", tr!("export-format"), None, name(current), cx)
            .disabled(self.busy)
            .dropdown_menu(move |menu, _, _| {
                kinds.iter().fold(sized(menu), |menu, kind| {
                    let (kind, page) = (*kind, page.clone());
                    menu.entry(choice(name(kind), kind == current), move |_, cx| {
                        let _ = page.update(cx, |page, cx| {
                            page.kind = kind;
                            page.change(cx);
                        });
                    })
                })
            });
        share::labeled(tr!("export-format"), field).children(share::below(Some(help), None, cx))
    }

    fn encryption(&self, cx: &Context<Self>) -> Div {
        let one = |id: &'static str, label: SharedString, restricted: bool| {
            chip(id, label, self.restricted == restricted, false, cx)
                .disabled(self.busy)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.restricted = restricted;
                    this.change(cx);
                }))
        };
        let help = if self.restricted {
            tr!("export-restricted-help")
        } else {
            tr!("export-password-help")
        };
        div()
            .flex()
            .flex_col()
            .gap(u(16.))
            .child(
                share::labeled(
                    tr!("export-protect"),
                    div()
                        .flex()
                        .flex_wrap()
                        .gap(u(8.))
                        .child(one("by-password", tr!("export-by-password"), false))
                        .child(one("by-account", tr!("export-by-account"), true)),
                )
                .children(share::below(Some(help), None, cx)),
            )
            .when(!self.restricted, |column| {
                column
                    .child(
                        input::labeled(tr!("export-password"), &self.password)
                            .secret()
                            .disabled(self.busy)
                            .error(self.password_error.clone()),
                    )
                    .child(
                        input::labeled(tr!("export-repeat"), &self.repeat)
                            .secret()
                            .disabled(self.busy)
                            .error(self.repeat_error.clone()),
                    )
            })
    }

    fn result(&self, report: &Report, cx: &App) -> Div {
        let missing = report.missing.iter().enumerate().map(|(at, (item, file))| {
            field::row(
                item.clone(),
                field::value(("missing", at), file.clone()),
                [],
                cx,
            )
            .into_any_element()
        });
        div()
            .flex()
            .flex_col()
            .gap(u(12.))
            .child(share::notice(
                Mood::Success,
                if report.attachments > 0 {
                    tr!(
                        "export-done-attachments",
                        count = report.items as i64,
                        attachments = report.attachments as i64,
                        file = report.file.as_str()
                    )
                } else {
                    tr!(
                        "export-done",
                        count = report.items as i64,
                        file = report.file.as_str()
                    )
                },
                cx,
            ))
            .when(report.skipped > 0, |column| {
                column.child(share::notice(
                    Mood::Warning,
                    tr!("export-skipped", count = report.skipped as i64),
                    cx,
                ))
            })
            .when(!report.missing.is_empty(), |column| {
                column.child(field::card(tr!("export-missing"), missing, cx))
            })
    }

    fn form(&self, window: &Window, cx: &Context<Self>) -> Div {
        let vault = self.vault(cx);
        let plain = self.kind != FileKind::EncryptedJson;
        div()
            .flex()
            .flex_col()
            .gap(u(20.))
            .w_full()
            .max_w(u(560.))
            .px(share::margin(window, cx))
            .pt(u(4.))
            .pb(u(28.))
            .child(self.scope_field(&vault, cx))
            .child(self.format_field(cx))
            .when(plain, |column| {
                column.child(share::notice(
                    Mood::Warning,
                    tr!("export-plain-warning"),
                    cx,
                ))
            })
            .when(!plain, |column| column.child(self.encryption(cx)))
            .map(|column| {
                if self.has_master_password(cx) {
                    column.child(
                        input::labeled(tr!("master-password"), &self.master)
                            .secret()
                            .disabled(self.busy)
                            .help(tr!("export-master-help"))
                            .error(self.master_error.clone()),
                    )
                } else {
                    column.child(share::notice(Mood::Plain, tr!("export-no-master"), cx))
                }
            })
            .children(
                self.error
                    .clone()
                    .map(|error| share::notice(Mood::Danger, error, cx)),
            )
            .child(
                div().flex().child(
                    button("export", tr!("export-action"), Tone::Primary, cx)
                        .loading(self.busy)
                        .on_click(cx.listener(|this, _, window, cx| this.export(window, cx))),
                ),
            )
            .children(self.report.as_ref().map(|report| self.result(report, cx)))
    }
}

impl Render for ExportPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let forbidden = self.shell.read(cx).backend.policies().export_disabled;
        div()
            .id("export-page")
            .key_context("SharePage")
            .track_focus(&self.ground)
            .size_full()
            .flex()
            .flex_col()
            .bg(p(cx).window)
            .child(page_frame::header(tr!("export"), None, window, cx))
            .child(div().relative().flex_1().min_h_0().map(|area| {
                if forbidden {
                    let back = button("to-vault", tr!("import-show-vault"), Tone::Plain, cx)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.shell.update(cx, |shell, cx| shell.go(None, cx));
                        }));
                    return area.child(states::empty(
                        Icon::Prohibit,
                        tr!("export-forbidden"),
                        tr!("export-forbidden-text"),
                        Some(back),
                        cx,
                    ));
                }
                area.child(
                    div()
                        .id("export-form")
                        .size_full()
                        .overflow_y_scroll()
                        .track_scroll(&self.scroll)
                        .child(self.form(window, cx)),
                )
                .vertical_scrollbar(&self.scroll)
            }))
    }
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use fastwarden_core::model::{Collection, Organization};

    use super::*;

    #[test]
    fn only_managers_export_an_organization() {
        let id = Uuid::from_u128(1);
        let mut vault = Vault {
            organizations: vec![Organization {
                id,
                name: "a".into(),
                enabled: true,
                role: OrganizationRole::User,
                use_totp: true,
                is_family: false,
            }],
            ..Vault::default()
        };
        assert_eq!(scope(&vault, None), Some(export::Scope::Individual));
        assert_eq!(scope(&vault, Some(id)), None);
        vault.collections.push(Collection {
            id: Uuid::from_u128(2),
            organization_id: id,
            name: "b".into(),
            read_only: false,
            hide_passwords: false,
            manage: true,
            is_default: false,
        });
        let managed = |managed_only| Some(export::Scope::Organization { id, managed_only });
        assert_eq!(scope(&vault, Some(id)), managed(true));
        vault.organizations[0].role = OrganizationRole::Owner;
        assert_eq!(scope(&vault, Some(id)), managed(false));
        vault.organizations[0].enabled = false;
        assert_eq!(scope(&vault, Some(id)), None);
    }
}

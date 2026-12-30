//! Import: choose a program, give its file, look at what is in it, send it.
//! Nothing leaves this computer before the last step.

use std::{path::PathBuf, sync::Arc};

use fastwarden_core::{
    ImportBatch,
    model::{CipherKind, OrganizationRole, Secret, Uuid},
};
use fastwarden_platform::browser_profiles::{BrowserKind, BrowserProfile};
use fastwarden_transfer::import::{self, ImportError, ImportFormat, Imported, Options};
use gpui_kit::{
    component::{
        Disableable as _,
        button::Button,
        input::{InputEvent, InputState, TextareaState},
        menu::DropdownMenu as _,
        scroll::ScrollableElement as _,
    },
    prelude::FluentBuilder as _,
    *,
};
use zeroize::Zeroizing;

use super::{browser::BrowserError, formats};
use crate::{
    backend::Backend,
    editor, errors,
    kit::{
        Icon, TextScale as _, Tone, button,
        button::{Look, icon_button, painted},
        field, input,
        menu::{Rows as _, choice, sized},
        select::select,
        states, tabular, toast, u,
    },
    page_frame,
    share::{self, Mood},
    shell::Shell,
    theme::p,
    tr,
    vault::{Back, CopyMain, FocusSearch, Next, Previous, Scope, VaultModel, kind_icon},
};

/// `fastwarden-transfer` refuses more.
const LARGEST: u64 = 512 * 1024 * 1024;
/// More warnings than this say nothing new.
const MOST_WARNINGS: usize = 100;

/// Where the items come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Browser(usize),
    /// A place in `import::formats()`.
    Format(usize),
}

#[derive(Clone, Default, PartialEq)]
enum Stage {
    #[default]
    Choose,
    Reading,
    /// `true` after a wrong one.
    Password(bool),
    Preview(Arc<Imported>),
    Sending(Arc<Imported>),
    Done(usize, Arc<Imported>),
}

type Bytes = Arc<Zeroizing<Vec<u8>>>;

pub struct ImportPage {
    shell: Entity<Shell>,
    model: Entity<VaultModel>,
    profiles: Vec<BrowserProfile>,
    search: Entity<InputState>,
    paste: Entity<TextareaState>,
    pasting: bool,
    password: Entity<InputState>,
    /// The name and content of a KeePass key file.
    key_file: Option<(String, Bytes)>,
    source: Option<Source>,
    content: Option<Bytes>,
    stage: Stage,
    /// The part of the items that is on the server, while sending.
    sent: f32,
    error: Option<SharedString>,
    organization: Option<Uuid>,
    /// A folder, or a collection of the organization.
    place: Option<Uuid>,
    /// Counts readings, so a slow old one does not replace a new one.
    run: u64,
    list_scroll: ScrollHandle,
    scroll: ScrollHandle,
    focus: FocusHandle,
    _subscriptions: Vec<Subscription>,
}

fn all_formats() -> &'static [ImportFormat] {
    import::formats()
}

/// How many items of each kind, without the kinds that are not there.
fn counts(imported: &Imported) -> Vec<(CipherKind, usize)> {
    CipherKind::ALL
        .into_iter()
        .map(|kind| {
            let of_kind = imported
                .ciphers
                .iter()
                .filter(|cipher| cipher.kind() == kind);
            (kind, of_kind.count())
        })
        .filter(|(_, count)| *count > 0)
        .collect()
}

fn kind_name(kind: CipherKind) -> SharedString {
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

fn error_text(error: ImportError) -> SharedString {
    match error {
        ImportError::UnknownFormat | ImportError::Unsupported => tr!("import-error-unsupported"),
        ImportError::WrongFormat => tr!("import-error-format"),
        ImportError::Damaged => tr!("import-error-damaged"),
        ImportError::TooLarge => tr!("import-error-large"),
        ImportError::PasswordNeeded => tr!("import-error-password-needed"),
        ImportError::WrongPassword => tr!("import-error-password"),
        ImportError::Encrypted => tr!("import-error-encrypted"),
        ImportError::OtherAccount => tr!("import-error-account"),
        ImportError::Forbidden => tr!("import-error-forbidden"),
    }
}

enum ReadError {
    Import(ImportError),
    /// Something else, in words.
    Other(SharedString),
}

/// Off the main thread: a KeePass file takes as long as its key derivation.
fn read(
    format: &str,
    bytes: &[u8],
    password: Option<Secret>,
    key_file: Option<Bytes>,
    organization: bool,
    backend: &Backend,
) -> Result<Imported, ReadError> {
    let mut decrypt = backend.export_decryptor();
    let mut options = Options {
        password: password.as_ref().map(Secret::expose),
        key_file: key_file.as_ref().map(|file| file.as_slice()),
        organization,
        decrypt: None,
        old_kinds_only: false,
    };
    if let Ok(decrypt) = &mut decrypt {
        options.decrypt = Some(&mut **decrypt);
    }
    let read = import::import(format, bytes, &mut options);
    match (read, decrypt) {
        // Whose file it is cannot be known without the decryptor.
        (Err(ImportError::OtherAccount), Err(error)) => Err(ReadError::Other(errors::text(&error))),
        (read, _) => read.map_err(ReadError::Import),
    }
}

impl ImportPage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let shell = Shell::global(cx);
        let model = shell.read(cx).vault.clone();
        let search = input::text(tr!("import-search"), window, cx);
        search.update(cx, |search, cx| search.focus(window, cx));
        let password = input::secret(window, cx);
        let paste = cx.new(|cx| TextareaState::new(window, cx));
        let backend = shell.read(cx).backend.clone();
        cx.spawn(async move |this, cx| {
            let profiles = cx
                .background_spawn(async move { backend.browser_profiles() })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.profiles = profiles;
                cx.notify();
            });
        })
        .detach();
        let mut page = Self {
            _subscriptions: vec![
                cx.observe(&shell, |_, _, cx| cx.notify()),
                cx.observe(&model, |_, _, cx| cx.notify()),
                cx.observe(&search, |_, _, cx| cx.notify()),
                cx.observe(&paste, |_, _, cx| cx.notify()),
                cx.subscribe_in(&password, window, |this, _, event, window, cx| {
                    if matches!(event, InputEvent::PressEnter { .. }) {
                        this.parse(window, cx);
                    }
                }),
            ],
            shell,
            model,
            profiles: Vec::new(),
            search,
            paste,
            pasting: false,
            password,
            key_file: None,
            source: None,
            content: None,
            stage: Stage::Choose,
            sent: 0.,
            error: None,
            organization: None,
            place: None,
            run: 0,
            list_scroll: ScrollHandle::new(),
            scroll: ScrollHandle::new(),
            focus: cx.focus_handle(),
        };
        page.organization = page.first_owner(cx);
        page
    }

    /// The vault, unless the organization forbids items of one's own.
    fn first_owner(&self, cx: &App) -> Option<Uuid> {
        let limits = self.shell.read(cx).backend.policies();
        limits
            .personal_ownership_disabled
            .then(|| self.owners(cx).first().map(|(id, _)| *id))
            .flatten()
    }

    /// Organizations with a place where the user may add items.
    fn owners(&self, cx: &App) -> Vec<(Uuid, SharedString)> {
        let vault = &self.model.read(cx).vault;
        vault
            .organizations
            .iter()
            .filter(|one| one.enabled)
            .filter(|one| {
                is_admin(one.role)
                    || vault
                        .collections
                        .iter()
                        .any(|other| other.organization_id == one.id && !other.read_only)
            })
            .map(|one| (one.id, one.name.clone().into()))
            .collect()
    }

    /// Whether items may go into the organization without a collection.
    fn collection_is_optional(&self, organization: Uuid, cx: &App) -> bool {
        let vault = &self.model.read(cx).vault;
        vault
            .organizations
            .iter()
            .any(|one| one.id == organization && is_admin(one.role))
    }

    /// Folders, or the organization's collections, by name.
    fn places(&self, cx: &App) -> Vec<(Uuid, SharedString)> {
        let vault = &self.model.read(cx).vault;
        let mut places: Vec<(Uuid, SharedString)> = match self.organization {
            None => vault
                .folders
                .iter()
                .map(|folder| (folder.id, folder.name.clone().into()))
                .collect(),
            Some(id) => vault
                .collections
                .iter()
                .filter(|one| one.organization_id == id && !one.read_only)
                .map(|one| (one.id, one.name.clone().into()))
                .collect(),
        };
        places.sort_by_cached_key(|(_, name)| name.to_lowercase());
        places
    }

    /// What the list shows for the text in the search field.
    fn found(&self, cx: &App) -> (Vec<Source>, Vec<Source>, Vec<Source>) {
        let query = self.search.read(cx).value().to_lowercase();
        let words: Vec<&str> = query.split_whitespace().collect();
        let fits = |name: &str| {
            let name = name.to_lowercase();
            words.iter().all(|word| name.contains(word))
        };
        let browsers = (0..self.profiles.len())
            .filter(|at| {
                let profile = &self.profiles[*at];
                fits(&format!("{} {}", profile.browser, profile.name))
            })
            .map(Source::Browser)
            .collect();
        let (featured, others) = (0..all_formats().len())
            .filter(|at| fits(all_formats()[*at].name))
            .partition::<Vec<_>, _>(|at| all_formats()[*at].featured);
        let formats = |list: Vec<usize>| list.into_iter().map(Source::Format).collect();
        (browsers, formats(featured), formats(others))
    }

    fn is_sending(&self) -> bool {
        matches!(self.stage, Stage::Sending(_))
    }

    fn pick(&mut self, source: Option<Source>, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_sending() {
            return;
        }
        self.run += 1;
        self.source = source;
        self.start_over(window, cx);
        self.scroll.set_offset(Point::default());
    }

    /// Forgets the file and everything typed for it.
    fn start_over(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.content = None;
        self.key_file = None;
        self.pasting = false;
        self.error = None;
        self.stage = Stage::Choose;
        self.password.update(cx, |state, cx| {
            state.set_value("", window, cx);
            state.set_masked(true, window, cx);
        });
        self.paste
            .update(cx, |state, cx| state.set_value("", window, cx));
        cx.notify();
    }

    /// The arrows in the search field walk through the list.
    fn step(&mut self, by: isize, window: &mut Window, cx: &mut Context<Self>) {
        let (browsers, featured, others) = self.found(cx);
        let all: Vec<Source> = [browsers, featured, others].concat();
        let Some(last) = all.len().checked_sub(1) else {
            return;
        };
        let at = self
            .source
            .and_then(|source| all.iter().position(|one| *one == source))
            .map_or(0, |at| at.saturating_add_signed(by).min(last));
        if !share::has_room(window, cx) {
            return;
        }
        self.pick(Some(all[at]), window, cx);
    }

    fn set_file(&mut self, path: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        self.load(path, window, cx, |this, _, bytes, window, cx| {
            this.content = Some(bytes);
            this.parse(window, cx);
        });
    }

    fn set_key_file(&mut self, path: PathBuf, window: &mut Window, cx: &mut Context<Self>) {
        self.load(path, window, cx, |this, name, bytes, _, cx| {
            this.key_file = Some((name, bytes));
            cx.notify();
        });
    }

    fn load(
        &mut self,
        path: PathBuf,
        window: &mut Window,
        cx: &mut Context<Self>,
        then: impl FnOnce(&mut Self, String, Bytes, &mut Window, &mut Context<Self>) + 'static,
    ) {
        self.run += 1;
        let run = self.run;
        self.error = None;
        let name = share::name_of(&path);
        let content = cx.background_spawn(async move { share::read_file(&path, LARGEST) });
        cx.spawn_in(window, async move |this, cx| {
            let content = content.await;
            let _ = this.update_in(cx, |this, window, cx| {
                if this.run != run {
                    return;
                }
                match content {
                    Ok(bytes) => then(this, name, Arc::new(bytes), window, cx),
                    Err(error) => {
                        tracing::warn!("cannot read the chosen file: {error}");
                        this.error = Some(match error.kind() {
                            std::io::ErrorKind::FileTooLarge => tr!("import-error-large"),
                            std::io::ErrorKind::InvalidInput => tr!("not-a-file"),
                            _ => tr!("file-unreadable"),
                        });
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    fn read_paste(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = Zeroizing::new(self.paste.read(cx).value().as_bytes().to_vec());
        self.content = Some(Arc::new(text));
        self.parse(window, cx);
    }

    fn parse(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(source) = self.source else { return };
        let backend = self.shell.read(cx).backend.clone();
        let typed = self.password.read(cx).value();
        let password = (!typed.is_empty()).then(|| Secret::from(typed.as_ref()));
        let had_password = password.is_some() || self.key_file.is_some();
        let organization = self.organization.is_some();
        let job = match source {
            Source::Format(at) => {
                let Some(bytes) = self.content.clone() else {
                    return;
                };
                let key_file = self.key_file.as_ref().map(|(_, bytes)| bytes.clone());
                let format = all_formats()[at].id;
                cx.background_spawn(async move {
                    read(format, &bytes, password, key_file, organization, &backend)
                })
            }
            Source::Browser(at) => {
                let Some(profile) = self.profiles.get(at).cloned() else {
                    return;
                };
                cx.background_spawn(async move {
                    backend.browser_passwords(profile, password).await.map_err(
                        |error| match error {
                            BrowserError::Files => ReadError::Other(tr!("import-browser-files")),
                            BrowserError::KeyringLocked => {
                                ReadError::Other(tr!("import-browser-locked"))
                            }
                            BrowserError::Import(error) => ReadError::Import(error),
                        },
                    )
                })
            }
        };
        self.run += 1;
        let run = self.run;
        self.error = None;
        self.stage = Stage::Reading;
        cx.notify();
        cx.spawn_in(window, async move |this, cx| {
            let result = job.await;
            let _ = this.update_in(cx, |this, window, cx| {
                if this.run != run {
                    return;
                }
                this.stage = match result {
                    Ok(imported) if imported.ciphers.is_empty() => {
                        this.error = Some(tr!("import-nothing"));
                        Stage::Choose
                    }
                    Ok(imported) => Stage::Preview(Arc::new(imported)),
                    Err(ReadError::Import(
                        ImportError::PasswordNeeded | ImportError::WrongPassword,
                    )) => {
                        this.password
                            .update(cx, |state, cx| state.focus(window, cx));
                        Stage::Password(had_password)
                    }
                    Err(ReadError::Import(error)) => {
                        this.error = Some(error_text(error));
                        Stage::Choose
                    }
                    Err(ReadError::Other(text)) => {
                        this.error = Some(text);
                        Stage::Choose
                    }
                };
                cx.notify();
            });
        })
        .detach();
    }

    fn set_owner(&mut self, owner: Option<Uuid>, window: &mut Window, cx: &mut Context<Self>) {
        let was_organization = self.organization.is_some();
        self.organization = owner;
        self.place = None;
        cx.notify();
        // Groups are read differently: an item has one folder, but may have
        // several collections.
        if was_organization != owner.is_some() && matches!(self.source, Some(Source::Format(_))) {
            self.parse(window, cx);
        }
    }

    fn send(&mut self, imported: Arc<Imported>, window: &mut Window, cx: &mut Context<Self>) {
        let batch = ImportBatch {
            ciphers: imported.ciphers.clone(),
            groups: imported.folders.clone(),
            links: imported.links.clone(),
            organization: self.organization,
            target: self.place,
        };
        self.stage = Stage::Sending(imported.clone());
        self.error = None;
        cx.notify();
        self.sent = 0.;
        let report = editor::progress(cx, |this: &mut Self, part, cx| {
            this.sent = part;
            cx.notify();
        });
        let backend = self.shell.read(cx).backend.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = backend
                .import(batch, move |done, total| {
                    report(done as f32 / total.max(1) as f32);
                })
                .await;
            let here = this.update_in(cx, |this, window, cx| {
                match &result {
                    Ok(count) => {
                        this.start_over(window, cx);
                        this.stage = Stage::Done(*count, imported);
                    }
                    Err(error) => {
                        this.error = Some(errors::text(error));
                        this.stage = Stage::Preview(imported);
                    }
                }
                cx.notify();
            });
            if here.is_err() {
                // On another page by now.
                let _ = cx.update(|window, cx| match result {
                    Ok(count) => toast::done(tr!("import-done", count = count as i64), window, cx),
                    Err(error) => toast::failed(errors::text(&error), window, cx),
                });
            }
        })
        .detach();
    }

    fn name(&self, source: Source) -> SharedString {
        match source {
            Source::Format(at) => all_formats()[at].name.into(),
            Source::Browser(at) => self
                .profiles
                .get(at)
                .map(|profile| profile.browser.clone())
                .unwrap_or_default()
                .into(),
        }
    }

    fn row(&self, source: Source, cx: &Context<Self>) -> Button {
        let palette = p(cx);
        let on = self.source == Some(source);
        let (id, detail): (SharedString, SharedString) = match source {
            Source::Format(at) => {
                let format = &all_formats()[at];
                let endings: Vec<_> = format
                    .extensions
                    .iter()
                    .map(|ending| format!(".{ending}"))
                    .collect();
                (format.id.into(), endings.join(" ").into())
            }
            Source::Browser(at) => (
                format!("browser-{at}").into(),
                self.profiles[at].name.clone().into(),
            ),
        };
        let name = self.name(source);
        let look = Look {
            back: if on {
                palette.surface_active.into()
            } else {
                transparent_black()
            },
            front: palette.text,
            hover: palette.surface_hover,
            hover_front: palette.text,
        };
        painted(id, look, cx)
            .aria_selected(on)
            .accessibility_label(name.clone())
            .w_full()
            .h(u(40.))
            .p_0()
            .disabled(self.is_sending())
            .child(
                div()
                    .size_full()
                    .flex()
                    .items_center()
                    .gap(u(10.))
                    .px(u(10.))
                    .body()
                    .when(matches!(source, Source::Browser(_)), |row| {
                        row.child(Icon::Globe.draw(18.).text_color(palette.secondary))
                    })
                    .child(div().flex_1().text_left().one_line().child(name))
                    .child(
                        div()
                            .flex_none()
                            .max_w(relative(0.45))
                            .second_line(cx)
                            .one_line()
                            .child(detail),
                    ),
            )
            .on_click(cx.listener(move |this, _, window, cx| this.pick(Some(source), window, cx)))
    }

    fn list(&self, window: &Window, cx: &Context<Self>) -> Div {
        let (browsers, featured, others) = self.found(cx);
        let nothing = browsers.is_empty() && featured.is_empty() && others.is_empty();
        let group = |title: SharedString, sources: Vec<Source>| {
            (!sources.is_empty()).then(|| {
                div()
                    .flex()
                    .flex_col()
                    .gap(u(1.))
                    .pb(u(14.))
                    .child(div().section_title(cx).px(u(10.)).pb(u(6.)).child(title))
                    .children(sources.into_iter().map(|source| self.row(source, cx)))
            })
        };
        let content = if nothing {
            let query = self.search.read(cx).value();
            let clear = button("clear-query", tr!("clear-search"), Tone::Plain, cx).on_click(
                cx.listener(|this, _, window, cx| {
                    this.search
                        .update(cx, |search, cx| search.set_value("", window, cx));
                }),
            );
            states::empty(
                Icon::Search,
                tr!("no-match"),
                tr!("import-no-format", query = query.trim()),
                Some(clear),
                cx,
            )
        } else {
            div()
                .px(u(8.))
                .children(group(tr!("import-on-this-computer"), browsers))
                .children(group(tr!("import-featured"), featured))
                .children(group(tr!("import-others"), others))
        };
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(p(cx).window)
            .child(page_frame::header(tr!("import"), None, window, cx))
            .child(
                div()
                    .px(share::margin(window, cx))
                    .pb(u(14.))
                    .child(share::search_field(&self.search, tr!("import-search"), cx)),
            )
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .child(
                        div()
                            .id("formats")
                            .size_full()
                            .overflow_y_scroll()
                            .track_scroll(&self.list_scroll)
                            .child(content),
                    )
                    .vertical_scrollbar(&self.list_scroll),
            )
    }

    /// How to get the file, and the ways to give it.
    fn choose(&self, source: Source, cx: &Context<Self>) -> Div {
        let error = self
            .error
            .clone()
            .map(|error| share::notice(Mood::Danger, error, cx));
        let column = div().flex().flex_col().gap(u(18.));
        match source {
            Source::Browser(at) => {
                let Some(profile) = self.profiles.get(at) else {
                    return column;
                };
                let how = match profile.kind {
                    BrowserKind::Chromium => tr!("import-browser-chromium"),
                    BrowserKind::Firefox => tr!("import-browser-firefox"),
                };
                column
                    .child(div().body().child(tr!(
                        "import-browser-profile",
                        profile = profile.name.as_str()
                    )))
                    .child(div().body().text_color(p(cx).secondary).child(how))
                    .children(error)
                    .child(
                        div().flex().child(
                            button(
                                "read-browser",
                                tr!("import-browser-read"),
                                Tone::Primary,
                                cx,
                            )
                            .on_click(cx.listener(|this, _, window, cx| this.parse(window, cx))),
                        ),
                    )
            }
            Source::Format(at) => {
                let format = &all_formats()[at];
                let column = column
                    .child(share::labeled(
                        tr!("import-how"),
                        div()
                            .body()
                            .text_color(p(cx).secondary)
                            .child(formats::instructions(format.id)),
                    ))
                    .children(error);
                if self.pasting {
                    let empty = self.paste.read(cx).value().trim().is_empty();
                    return column
                        .child(share::area(
                            tr!("import-paste-label"),
                            &self.paste,
                            220.,
                            true,
                            false,
                            cx,
                        ))
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .gap(u(8.))
                                .child(
                                    button(
                                        "read-paste",
                                        tr!("import-paste-read"),
                                        Tone::Primary,
                                        cx,
                                    )
                                    .disabled(empty)
                                    .on_click(cx.listener(
                                        |this, _, window, cx| this.read_paste(window, cx),
                                    )),
                                )
                                .child(
                                    button("use-file", tr!("import-use-file"), Tone::Plain, cx)
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.start_over(window, cx)
                                        })),
                                ),
                        );
                }
                // An archive or a database is not text.
                let has_text = format
                    .extensions
                    .iter()
                    .any(|ending| !matches!(*ending, "zip" | "kdbx" | "1pux"));
                let paste = has_text.then(|| {
                    button("paste", tr!("import-paste"), Tone::Plain, cx).on_click(cx.listener(
                        |this, _, window, cx| {
                            this.pasting = true;
                            this.error = None;
                            this.paste.update(cx, |state, cx| state.focus(window, cx));
                            cx.notify();
                        },
                    ))
                });
                column.child(share::drop_zone(
                    tr!("import-drop"),
                    paste,
                    false,
                    Self::set_file,
                    cx,
                ))
            }
        }
    }

    fn ask_password(&self, source: Source, wrong: bool, cx: &Context<Self>) -> Div {
        let is_database =
            matches!(source, Source::Format(at) if all_formats()[at].id == "keepasskdbx");
        let (label, text, open) = match source {
            Source::Browser(_) => (
                tr!("import-primary-password"),
                tr!("import-primary-text"),
                tr!("import-browser-read"),
            ),
            Source::Format(_) => (
                tr!("import-file-password"),
                tr!("import-file-text"),
                tr!("import-open"),
            ),
        };
        div()
            .flex()
            .flex_col()
            .gap(u(18.))
            .child(div().body().text_color(p(cx).secondary).child(text))
            .child(
                input::labeled(label, &self.password)
                    .secret()
                    .error(wrong.then(|| match is_database {
                        true => tr!("import-error-password-or-key"),
                        false => error_text(ImportError::WrongPassword),
                    })),
            )
            .when(is_database, |column| {
                column.child(share::labeled(
                    tr!("import-key-file"),
                    match &self.key_file {
                        Some((name, _)) => div()
                            .flex()
                            .items_center()
                            .gap(u(8.))
                            .child(div().flex_1().body().one_line().child(name.clone()))
                            .child(
                                icon_button("no-key-file", Icon::Close, tr!("remove"), cx)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.key_file = None;
                                        cx.notify();
                                    })),
                            ),
                        None => div().flex().child(
                            button("key-file", tr!("choose-file"), Tone::Plain, cx).on_click(
                                cx.listener(|_, _, window, cx| {
                                    share::choose_file(Self::set_key_file, window, cx)
                                }),
                            ),
                        ),
                    },
                ))
            })
            .children(
                self.error
                    .clone()
                    .map(|error| share::notice(Mood::Danger, error, cx)),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(u(8.))
                    .child(
                        button("open-file", open, Tone::Primary, cx)
                            .on_click(cx.listener(|this, _, window, cx| this.parse(window, cx))),
                    )
                    .child(
                        button("other-file", tr!("import-start-over"), Tone::Plain, cx).on_click(
                            cx.listener(|this, _, window, cx| this.start_over(window, cx)),
                        ),
                    ),
            )
    }

    fn warnings(&self, imported: &Imported, cx: &App) -> Option<Div> {
        if imported.warnings.is_empty() {
            return None;
        }
        let total = imported.warnings.len();
        let rows = imported
            .warnings
            .iter()
            .take(MOST_WARNINGS)
            .enumerate()
            .map(|(at, text)| {
                field::frame()
                    .min_h(u(44.))
                    .items_start()
                    .child(
                        Icon::Warning
                            .draw(16.)
                            .mt(u(2.))
                            .text_color(p(cx).warning_text),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(field::value(("warning", at), text.clone())),
                    )
                    .into_any_element()
            });
        Some(
            field::card(tr!("import-warnings", count = total as i64), rows, cx).when(
                total > MOST_WARNINGS,
                |card| {
                    card.child(div().second_line(cx).child(tr!(
                        "import-more-warnings",
                        count = (total - MOST_WARNINGS) as i64
                    )))
                },
            ),
        )
    }

    fn destination(&self, cx: &Context<Self>) -> Div {
        let owners = self.owners(cx);
        let limits = self.shell.read(cx).backend.policies();
        let mine = !limits.personal_ownership_disabled;
        let current = self.organization;
        let owner_name = current
            .and_then(|id| owners.iter().find(|(one, _)| *one == id))
            .map_or_else(|| tr!("my-vault"), |(_, name)| name.clone());
        let page = cx.entity().downgrade();
        let busy = self.is_sending();
        let owner = select("owner", tr!("owner"), None, owner_name, cx)
            .disabled(busy)
            .dropdown_menu(move |menu, _, _| {
                let mut rows: Vec<(Option<Uuid>, SharedString)> = Vec::new();
                if mine {
                    rows.push((None, tr!("my-vault")));
                }
                rows.extend(owners.iter().map(|(id, name)| (Some(*id), name.clone())));
                rows.into_iter().fold(sized(menu), |menu, (id, name)| {
                    let page = page.clone();
                    menu.entry(choice(name, id == current), move |window, cx| {
                        let _ = page.update(cx, |page, cx| page.set_owner(id, window, cx));
                    })
                })
            });
        let places = self.places(cx);
        let (label, none) = match current {
            None => (tr!("import-into-folder"), Some(tr!("no-folder"))),
            Some(id) => (
                tr!("import-into-collection"),
                self.collection_is_optional(id, cx)
                    .then(|| tr!("import-no-collection")),
            ),
        };
        let chosen = self.place;
        let shown = chosen
            .and_then(|id| places.iter().find(|(one, _)| *one == id))
            .map(|(_, name)| name.clone())
            .or_else(|| none.clone())
            .unwrap_or_else(|| tr!("import-choose-collection"));
        let page = cx.entity().downgrade();
        let place = select("place", label.clone(), None, shown, cx)
            .disabled(busy)
            .dropdown_menu(move |menu, _, _| {
                let rows = none
                    .clone()
                    .map(|name| (None, name))
                    .into_iter()
                    .chain(places.iter().map(|(id, name)| (Some(*id), name.clone())));
                rows.fold(
                    sized(menu).scrollable(true).max_h(px(320.)),
                    |menu, (id, name)| {
                        let page = page.clone();
                        menu.entry(choice(name, id == chosen), move |_, cx| {
                            let _ = page.update(cx, |page, cx| {
                                page.place = id;
                                cx.notify();
                            });
                        })
                    },
                )
            });
        div()
            .flex()
            .flex_col()
            .gap(u(14.))
            .when(!mine, |column| {
                column.child(share::notice(Mood::Plain, tr!("import-policy"), cx))
            })
            .child(share::labeled(tr!("owner"), owner))
            .child(share::labeled(label, place))
    }

    fn preview(&self, imported: &Arc<Imported>, cx: &Context<Self>) -> Div {
        let palette = p(cx);
        let total = imported.ciphers.len();
        let line = |icon: Icon, name: SharedString, count: usize| {
            field::frame()
                .min_h(u(44.))
                .child(icon.draw(18.).text_color(palette.secondary))
                .child(div().flex_1().body().one_line().child(name))
                .child(
                    div()
                        .pr(u(6.))
                        .body()
                        .font_features(tabular())
                        .child(count.to_string()),
                )
                .into_any_element()
        };
        let mut rows: Vec<AnyElement> = counts(imported)
            .into_iter()
            .map(|(kind, count)| line(kind_icon(kind), kind_name(kind), count))
            .collect();
        if !imported.folders.is_empty() {
            let name = if self.organization.is_some() {
                tr!("collections")
            } else {
                tr!("folders")
            };
            rows.push(line(Icon::Folder, name, imported.folders.len()));
        }
        let limits = self.shell.read(cx).backend.policies();
        let ready = match self.organization {
            None => !limits.personal_ownership_disabled,
            Some(id) => self.place.is_some() || self.collection_is_optional(id, cx),
        };
        let sending = self.is_sending();
        let to_send = imported.clone();
        div()
            .flex()
            .flex_col()
            .gap(u(20.))
            .child(field::card(tr!("import-found"), rows, cx))
            .children(self.warnings(imported, cx))
            .child(self.destination(cx))
            .children(
                self.error
                    .clone()
                    .map(|error| share::notice(Mood::Danger, error, cx)),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(u(8.))
                    .child(
                        button(
                            "import-now",
                            tr!("import-action", count = total as i64),
                            Tone::Primary,
                            cx,
                        )
                        .disabled(!ready)
                        .loading(sending)
                        .on_click(cx.listener(
                            move |this, _, window, cx| this.send(to_send.clone(), window, cx),
                        )),
                    )
                    .child(
                        button("start-over", tr!("import-start-over"), Tone::Plain, cx)
                            .disabled(sending)
                            .on_click(
                                cx.listener(|this, _, window, cx| this.start_over(window, cx)),
                            ),
                    ),
            )
            .when(sending, |column| {
                column.child(share::progress(tr!("import-sending"), self.sent, cx))
            })
            .when(!sending, |column| {
                column.child(div().second_line(cx).child(tr!("import-duplicates")))
            })
    }

    fn done(&self, count: usize, imported: &Imported, cx: &Context<Self>) -> Div {
        div()
            .flex()
            .flex_col()
            .gap(u(20.))
            .child(share::notice(
                Mood::Success,
                tr!("import-done", count = count as i64),
                cx,
            ))
            // Reading a browser leaves no file behind.
            .when(matches!(self.source, Some(Source::Format(_))), |column| {
                column.child(div().body().child(tr!("import-delete-file")))
            })
            .children(self.warnings(imported, cx))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(u(8.))
                    .child(
                        button("show-vault", tr!("import-show-vault"), Tone::Primary, cx).on_click(
                            cx.listener(|this, _, window, cx| {
                                let (model, shell) = (this.model.clone(), this.shell.clone());
                                window.defer(cx, move |window, cx| {
                                    editor::leave(window, cx, move |_, cx| {
                                        model.update(cx, |model, cx| {
                                            model.clear_narrowing(cx);
                                            model.set_scope(Scope::All, cx);
                                        });
                                        shell.update(cx, |shell, cx| shell.go(None, cx));
                                    });
                                });
                            }),
                        ),
                    )
                    .child(
                        button("import-again", tr!("import-again"), Tone::Plain, cx).on_click(
                            cx.listener(|this, _, window, cx| this.start_over(window, cx)),
                        ),
                    ),
            )
    }

    fn pane(&self, source: Source, covering: bool, cx: &Context<Self>) -> Div {
        let content = match &self.stage {
            Stage::Choose => self.choose(source, cx),
            Stage::Reading => div().child(states::waiting(tr!("import-reading"), cx)),
            Stage::Password(wrong) => self.ask_password(source, *wrong, cx),
            Stage::Preview(imported) | Stage::Sending(imported) => self.preview(imported, cx),
            Stage::Done(count, imported) => self.done(*count, imported, cx),
        };
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(p(cx).panel)
            .child(
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap(u(8.))
                    .h(u(60.))
                    .px(u(16.))
                    .when(covering, |line| {
                        line.child(
                            icon_button("back", Icon::ArrowLeft, tr!("back-to-list"), cx)
                                .disabled(self.is_sending())
                                .on_click(
                                    cx.listener(|this, _, window, cx| this.pick(None, window, cx)),
                                ),
                        )
                    })
                    .child(
                        div()
                            .dialog_title()
                            .flex_1()
                            .one_line()
                            .child(self.name(source)),
                    ),
            )
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .child(
                        div()
                            .id("import-steps")
                            .size_full()
                            .overflow_y_scroll()
                            .track_scroll(&self.scroll)
                            .child(
                                content
                                    .px(u(16.))
                                    .pt(u(4.))
                                    .pb(u(24.))
                                    .w_full()
                                    .max_w(u(620.)),
                            ),
                    )
                    .vertical_scrollbar(&self.scroll),
            )
    }
}

fn is_admin(role: OrganizationRole) -> bool {
    matches!(role, OrganizationRole::Owner | OrganizationRole::Admin)
}

impl Render for ImportPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let beside = share::has_room(window, cx);
        let pane = match self.source {
            Some(source) => Some(self.pane(source, !beside, cx).into_any_element()),
            None if beside => Some(
                div()
                    .size_full()
                    .bg(p(cx).panel)
                    .child(states::empty(
                        Icon::Download,
                        tr!("import-start"),
                        tr!("import-start-text"),
                        None,
                        cx,
                    ))
                    .into_any_element(),
            ),
            None => None,
        };
        let list = (beside || pane.is_none()).then(|| self.list(window, cx).into_any_element());
        div()
            .id("import-page")
            .key_context("SharePage")
            .track_focus(&self.focus)
            .size_full()
            .on_action(cx.listener(|this, _: &FocusSearch, window, cx| {
                this.search
                    .update(cx, |search, cx| search.focus(window, cx));
            }))
            .on_action(cx.listener(|this, _: &Back, window, cx| {
                if this.source.is_some() {
                    this.pick(None, window, cx);
                }
                this.search
                    .update(cx, |search, cx| search.focus(window, cx));
            }))
            .on_action(cx.listener(|this, _: &Previous, window, cx| this.step(-1, window, cx)))
            .on_action(cx.listener(|this, _: &Next, window, cx| this.step(1, window, cx)))
            .on_action(cx.listener(|this, _: &CopyMain, window, cx| {
                // Enter in the search field takes the first match.
                let (browsers, featured, others) = this.found(cx);
                let first = [browsers, featured, others].concat().first().copied();
                if this.source.is_none() || !this.search.read(cx).value().is_empty() {
                    this.pick(first, window, cx);
                }
            }))
            .child(share::panes(
                list,
                pane,
                share::Fixed::List(340.),
                window,
                cx,
            ))
    }
}

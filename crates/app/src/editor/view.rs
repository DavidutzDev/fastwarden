//! The open form: its fields, and what saving does.
//!
//! The draft holds the values. A field here writes to it when the user types,
//! and only then, so opening an item changes nothing in it.

use std::collections::HashMap;

use fastwarden_core::{
    Error, PolicyLimits,
    model::{Cipher, CustomField, FieldValue, LoginUri, Secret, SshKey, Uuid},
};
use fastwarden_transfer::{
    ssh_keys::{self, SshKeyKind},
    strength::{self, Strength},
    totp::Totp,
};
use gpui_kit::{
    component::input::{InputEvent, InputState, TextareaState},
    *,
};

use super::{
    backend::{Stop, progress, unless_stopped},
    form::{self, Draft, Place, Problem, Slot, Step},
    keys, texts,
};
use crate::{
    backend::Backend,
    errors, format,
    generator::{self, Purpose},
    kit::{dialog, follow::Follow, toast},
    shell::Shell,
    tr,
    vault::{TotpCode, VaultModel},
};

/// A website, and its field.
pub struct UriLine {
    pub state: Entity<InputState>,
    _change: Subscription,
}

pub enum ValueLine {
    One(Entity<InputState>),
    /// Text that has line breaks already.
    Many(Entity<TextareaState>),
    /// A switch or a link, which are no text.
    None,
}

/// A custom field, by the place it has in the draft.
pub struct FieldLine {
    pub name: Entity<InputState>,
    pub value: ValueLine,
    _changes: Vec<Subscription>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Breach {
    #[default]
    Unknown,
    Checking,
    Found(u64),
}

pub struct Editor {
    pub draft: Entity<Draft>,
    pub model: Entity<VaultModel>,
    pub limits: PolicyLimits,
    backend: Backend,
    pub lines: HashMap<Slot, Entity<InputState>>,
    pub notes: Entity<TextareaState>,
    pub uris: Vec<UriLine>,
    pub fields: Vec<FieldLine>,
    pub code: Option<Entity<TotpCode>>,
    pub strength: Option<Strength>,
    pub breach: Breach,
    /// The brand the number had before the last change. A brand the user chose
    /// is another one, and stays.
    detected: Option<&'static str>,
    /// Saving was tried once. From then on problems show as they come and go.
    pub tried: bool,
    pub busy: bool,
    pub error: Option<SharedString>,
    /// Another device saved the item first.
    pub conflict: bool,
    pub key_error: Option<SharedString>,
    pub making_key: bool,
    /// The file being added, and how much of it is there.
    pub sending: Option<(SharedString, f32)>,
    pub stop_sending: Option<Stop>,
    /// The attachment being deleted.
    pub deleting: Option<String>,
    /// The form covers the list, so closing goes back to it.
    pub covering: bool,
    pub follow: Follow,
    _rate: Task<()>,
    _lines: Vec<Subscription>,
    _model: Subscription,
}

impl Editor {
    pub fn new(draft: Entity<Draft>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let shell = Shell::global(cx);
        let (backend, model) = (shell.read(cx).backend.clone(), shell.read(cx).vault.clone());
        let mut shown = model.read(cx).vault.clone();
        let watch = cx.observe(&model, move |this, model, cx| {
            let vault = model.read(cx).vault.clone();
            if !std::sync::Arc::ptr_eq(&vault, &shown) {
                shown = vault.clone();
                let id = this.draft.read(cx).cipher.id;
                // While it is being saved, the answer brings the new version.
                if let Some(stored) = id.and_then(|id| vault.cipher(id))
                    && !this.busy
                {
                    this.draft.update(cx, |draft, _| draft.follow(stored));
                }
            }
            cx.notify();
        });
        let mut editor = Self {
            limits: backend.policies(),
            draft,
            model,
            backend,
            lines: HashMap::new(),
            notes: cx.new(|cx| TextareaState::new(window, cx)),
            uris: Vec::new(),
            fields: Vec::new(),
            code: None,
            strength: None,
            breach: Breach::Unknown,
            detected: None,
            tried: false,
            busy: false,
            error: None,
            conflict: false,
            key_error: None,
            making_key: false,
            sending: None,
            stop_sending: None,
            deleting: None,
            covering: false,
            follow: Follow::default(),
            _rate: Task::ready(()),
            _lines: Vec::new(),
            _model: watch,
        };
        editor.fill(window, cx);
        let name = editor.lines.get(&Slot::Name).cloned();
        window.defer(cx, move |window, cx| {
            if let Some(name) = name {
                name.update(cx, |name, cx| name.focus(window, cx));
            }
        });
        editor
    }

    /// Makes every field again, from the draft.
    fn fill(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cipher = self.draft.read(cx).cipher.clone();
        self._lines.clear();
        self.lines.clear();
        let slots = form::sections(cipher.kind())
            .iter()
            .flat_map(|(_, slots)| slots.iter().copied())
            .chain([Slot::Name]);
        for slot in slots {
            let text = form::read(slot, &cipher).unwrap_or_default();
            let text = match slot {
                Slot::CardNumber => format::card_number(text),
                _ => text.to_owned(),
            };
            let state = cx.new(|cx| {
                InputState::new(window, cx)
                    .masked(slot.is_secret())
                    .default_value(text)
            });
            self._lines.push(cx.subscribe_in(
                &state,
                window,
                move |this, state, event, window, cx| match event {
                    InputEvent::Change => this.typed(slot, state, window, cx),
                    InputEvent::PressEnter { .. } => this.save(window, cx),
                    _ => {}
                },
            ));
            self.lines.insert(slot, state);
        }
        self.detected = form::read(Slot::CardNumber, &cipher).and_then(form::brand_of);
        self.notes = cx.new(|cx| {
            TextareaState::new(window, cx)
                .auto_grow(4, 14)
                .default_value(cipher.notes.expose().to_owned())
        });
        self._lines
            .push(cx.subscribe(&self.notes, |this, notes, event, cx| {
                if matches!(event, InputEvent::Change) {
                    let text = notes.read(cx).value();
                    this.put(Slot::Notes, &text, cx);
                }
            }));
        self.uris = cipher
            .login()
            .map(|login| login.uris.as_slice())
            .unwrap_or_default()
            .iter()
            .map(|uri| self.uri_line(&uri.uri, window, cx))
            .collect();
        self.fields = cipher
            .fields
            .iter()
            .map(|field| self.field_line(field, window, cx))
            .collect();
        self.breach = Breach::Unknown;
        self.read_code(cx);
        self.rate(cx);
        cx.notify();
    }

    fn uri_line(&self, text: &str, window: &mut Window, cx: &mut Context<Self>) -> UriLine {
        let text = text.to_owned();
        let state = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("https://example.com")
                .default_value(text)
        });
        let change = cx.subscribe_in(
            &state,
            window,
            |this, state, event, window, cx| match event {
                InputEvent::Change => {
                    let text = state.read(cx).value().to_string();
                    let at = this.uris.iter().position(|line| line.state == *state);
                    this.change(cx, |draft| {
                        if let Some(uri) = at.and_then(|at| draft.uris()?.get_mut(at)) {
                            uri.uri = text;
                        }
                    });
                }
                InputEvent::PressEnter { .. } => this.save(window, cx),
                _ => {}
            },
        );
        UriLine {
            state,
            _change: change,
        }
    }

    fn field_line(
        &self,
        field: &CustomField,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> FieldLine {
        let mut changes = Vec::new();
        let mut line =
            |text: String, hidden: bool, set: fn(&mut CustomField, String)| {
                let state = cx.new(|cx| {
                    InputState::new(window, cx)
                        .masked(hidden)
                        .default_value(text)
                });
                changes.push(cx.subscribe_in(
                    &state,
                    window,
                    move |this, state, event, window, cx| match event {
                        InputEvent::Change => {
                            let text = state.read(cx).value().to_string();
                            this.typed_field(state.entity_id(), text, set, cx);
                        }
                        InputEvent::PressEnter { .. } => this.save(window, cx),
                        _ => {}
                    },
                ));
                state
            };
        let name = line(field.name.clone(), false, |field, text| field.name = text);
        let value = match &field.value {
            FieldValue::Text(text) if text.contains(['\n', '\r', '\t']) => {
                let state = cx.new(|cx| {
                    TextareaState::new(window, cx)
                        .auto_grow(2, 8)
                        .default_value(text.clone())
                });
                changes.push(cx.subscribe(&state, |this, state, event, cx| {
                    if matches!(event, InputEvent::Change) {
                        let text = state.read(cx).value().to_string();
                        this.typed_field(
                            state.entity_id(),
                            text,
                            |field, text| field.value = FieldValue::Text(text),
                            cx,
                        );
                    }
                }));
                ValueLine::Many(state)
            }
            FieldValue::Text(text) => ValueLine::One(line(text.clone(), false, |field, text| {
                field.value = FieldValue::Text(text)
            })),
            FieldValue::Hidden(text) => {
                ValueLine::One(line(text.expose().to_owned(), true, |field, text| {
                    field.value = FieldValue::Hidden(text.into())
                }))
            }
            FieldValue::Boolean(_) | FieldValue::Linked(_) => ValueLine::None,
        };
        FieldLine {
            name,
            value,
            _changes: changes,
        }
    }

    fn typed_field(
        &mut self,
        input: EntityId,
        text: String,
        set: fn(&mut CustomField, String),
        cx: &mut Context<Self>,
    ) {
        let at = self.fields.iter().position(|line| {
            line.name.entity_id() == input
                || match &line.value {
                    ValueLine::One(state) => state.entity_id() == input,
                    ValueLine::Many(state) => state.entity_id() == input,
                    ValueLine::None => false,
                }
        });
        self.change(cx, |draft| {
            if let Some(field) = at.and_then(|at| draft.cipher.fields.get_mut(at)) {
                set(field, text);
            }
        });
    }

    pub fn change(&mut self, cx: &mut Context<Self>, change: impl FnOnce(&mut Draft)) {
        self.draft.update(cx, |draft, cx| {
            change(draft);
            cx.notify();
        });
        cx.notify();
    }

    fn put(&mut self, slot: Slot, text: &str, cx: &mut Context<Self>) {
        self.change(cx, |draft| form::write(slot, &mut draft.cipher, text));
        match slot {
            Slot::Password => {
                self.breach = Breach::Unknown;
                self.rate(cx);
            }
            Slot::Username => self.rate(cx),
            Slot::Totp => self.read_code(cx),
            _ => {}
        }
    }

    fn typed(
        &mut self,
        slot: Slot,
        state: &Entity<InputState>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let text = Secret::from(state.read(cx).value().as_ref());
        if slot != Slot::CardNumber {
            return self.put(slot, &text, cx);
        }
        let number = Secret::from(form::plain_number(&text));
        self.put(slot, &number, cx);
        let grouped = format::card_number(&number);
        if grouped != text.expose() {
            let cursor = state.read(cx).cursor();
            let digits = text
                .get(..cursor)
                .unwrap_or(&text)
                .chars()
                .filter(|c| !c.is_whitespace())
                .count();
            let at = form::cursor_after(&grouped, digits);
            state.update(cx, |state, cx| {
                state.set_value(grouped, window, cx);
                state.set_selected_range(at..at, cx);
            });
        }
        let brand = form::brand_of(&number);
        let shown = form::read(Slot::Brand, &self.draft.read(cx).cipher).unwrap_or_default();
        if brand != self.detected && shown == self.detected.unwrap_or_default() {
            self.put(Slot::Brand, brand.unwrap_or_default(), cx);
        }
        self.detected = brand;
    }

    /// Sets a text field as if the user had typed it.
    pub fn enter(&mut self, slot: Slot, text: &str, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(state) = self.lines.get(&slot) {
            let text = text.to_owned();
            state.update(cx, |state, cx| state.set_value(text, window, cx));
        }
        self.put(slot, text, cx);
    }

    fn read_code(&mut self, cx: &mut Context<Self>) {
        let key = self.draft.read(cx).cipher.login().map(|l| l.totp.clone());
        self.code = key
            .filter(|key| !key.trim().is_empty() && Totp::parse(key).is_ok())
            .map(|key| cx.new(|cx| TotpCode::new(&key, cx)));
    }

    /// Off the main thread: a long password takes milliseconds.
    fn rate(&mut self, cx: &mut Context<Self>) {
        let login = self.draft.read(cx).cipher.login();
        let Some(login) = login.filter(|login| !login.password.is_empty()) else {
            self.strength = None;
            self._rate = Task::ready(());
            return;
        };
        let (password, username) = (login.password.clone(), login.username.clone());
        self._rate = cx.spawn(async move |this, cx| {
            let strength = cx
                .background_spawn(async move {
                    strength::strength(&password, &strength::words_about(&username))
                })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.strength = Some(strength);
                cx.notify();
            });
        });
    }

    pub fn check_breach(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let login = self.draft.read(cx).cipher.login();
        let Some(password) = login.map(|login| login.password.clone()) else {
            return;
        };
        self.breach = Breach::Checking;
        cx.notify();
        let backend = self.backend.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = backend.breach_count(password.clone()).await;
            let _ = this.update_in(cx, |this, window, cx| {
                let now = this.draft.read(cx).cipher.login();
                // The answer is about a password that is gone.
                if now.is_none_or(|login| login.password != password) {
                    return;
                }
                this.breach = match result {
                    Ok(count) => Breach::Found(count),
                    Err(error) => {
                        toast::failed(errors::text(&error), window, cx);
                        Breach::Unknown
                    }
                };
                cx.notify();
            });
        })
        .detach();
    }

    pub fn generate(&mut self, slot: Slot, window: &mut Window, cx: &mut Context<Self>) {
        let purpose = match slot {
            Slot::Password => Purpose::Password,
            _ => Purpose::Username,
        };
        let website = self
            .draft
            .read(cx)
            .cipher
            .login()
            .and_then(|login| login.uris.first())
            .map(|uri| uri.uri.clone())
            .filter(|uri| !uri.trim().is_empty());
        let this = cx.entity().downgrade();
        generator::open(purpose, website, window, cx, move |value, window, cx| {
            let _ = this.update(cx, |this, cx| this.enter(slot, &value, window, cx));
        });
    }

    pub fn paste_totp(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let text = clipboard_text(cx);
        match text.filter(|text| Totp::parse(text.trim()).is_ok()) {
            Some(text) => self.enter(Slot::Totp, text.trim(), window, cx),
            None => toast::failed(tr!("totp-not-in-clipboard"), window, cx),
        }
    }

    // Websites and custom fields.

    pub fn add_uri(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let line = self.uri_line("", window, cx);
        line.state.update(cx, |state, cx| state.focus(window, cx));
        self.uris.push(line);
        self.follow.show_focus();
        self.change(cx, |draft| {
            if let Some(uris) = draft.uris() {
                uris.push(LoginUri::default());
            }
        });
    }

    pub fn move_uri(&mut self, from: usize, to: usize, cx: &mut Context<Self>) {
        if from.max(to) < self.uris.len() {
            self.uris.swap(from, to);
            self.change(cx, |draft| {
                if let Some(uris) = draft.uris() {
                    uris.swap(from, to);
                }
            });
        }
    }

    pub fn remove_uri(&mut self, at: usize, cx: &mut Context<Self>) {
        if at < self.uris.len() {
            self.uris.remove(at);
            self.change(cx, |draft| {
                if let Some(uris) = draft.uris() {
                    uris.remove(at);
                }
            });
        }
    }

    pub fn add_field(&mut self, value: FieldValue, window: &mut Window, cx: &mut Context<Self>) {
        let field = CustomField {
            name: String::new(),
            value,
        };
        let line = self.field_line(&field, window, cx);
        line.name.update(cx, |name, cx| name.focus(window, cx));
        self.fields.push(line);
        self.follow.show_focus();
        self.change(cx, |draft| draft.cipher.fields.push(field));
    }

    pub fn move_field(&mut self, from: usize, to: usize, cx: &mut Context<Self>) {
        if from.max(to) < self.fields.len() {
            self.fields.swap(from, to);
            self.change(cx, |draft| draft.cipher.fields.swap(from, to));
        }
    }

    pub fn remove_field(&mut self, at: usize, cx: &mut Context<Self>) {
        if at < self.fields.len() {
            self.fields.remove(at);
            self.change(cx, |draft| {
                draft.cipher.fields.remove(at);
            });
        }
    }

    // SSH keys.

    pub fn make_key(&mut self, kind: SshKeyKind, window: &mut Window, cx: &mut Context<Self>) {
        self.making_key = true;
        self.key_error = None;
        cx.notify();
        // RSA looks for primes, which takes seconds.
        let key = cx.background_spawn(async move { ssh_keys::generate(kind) });
        cx.spawn_in(window, async move |this, cx| {
            let key = key.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.making_key = false;
                this.take_key(Ok(key), window, cx);
            });
        })
        .detach();
    }

    fn take_key(
        &mut self,
        key: Result<SshKey, SharedString>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match key {
            Ok(key) => {
                self.key_error = None;
                for (slot, text) in [
                    (Slot::PrivateKey, key.private_key.expose()),
                    (Slot::PublicKey, key.public_key.as_str()),
                    (Slot::Fingerprint, key.fingerprint.as_str()),
                ] {
                    if let Some(state) = self.lines.get(&slot) {
                        let text = text.to_owned();
                        state.update(cx, |state, cx| state.set_value(text, window, cx));
                    }
                }
                self.change(cx, |draft| draft.set_key(key));
            }
            Err(error) => self.key_error = Some(error),
        }
        cx.notify();
    }

    fn read_key(&mut self, text: Secret, window: &mut Window, cx: &mut Context<Self>) {
        let this = cx.entity().downgrade();
        keys::import(text, window, cx, move |key, window, cx| {
            let _ = this.update(cx, |this, cx| this.take_key(key, window, cx));
        });
    }

    pub fn paste_key(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match clipboard_text(cx) {
            Some(text) => self.read_key(text, window, cx),
            None => {
                self.key_error = Some(tr!("key-invalid"));
                cx.notify();
            }
        }
    }

    pub fn open_key_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.choose_file(window, cx, |this, path, window, cx| {
            match keys::read_file(&path) {
                Ok(text) => this.read_key(text, window, cx),
                Err(error) => {
                    this.key_error = Some(error);
                    cx.notify();
                }
            }
        });
    }

    fn choose_file(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        then: impl FnOnce(&mut Self, std::path::PathBuf, &mut Window, &mut Context<Self>) + 'static,
    ) {
        let paths = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: None,
        });
        cx.spawn_in(window, async move |this, cx| {
            let path = match paths.await {
                Ok(Ok(Some(paths))) => paths.into_iter().next(),
                Ok(Err(error)) => {
                    tracing::warn!("no file dialog: {error:#}");
                    let _ =
                        cx.update(|window, cx| toast::failed(tr!("no-file-dialog"), window, cx));
                    None
                }
                _ => None,
            };
            if let Some(path) = path {
                let _ = this.update_in(cx, |this, window, cx| then(this, path, window, cx));
            }
        })
        .detach();
    }

    // Attachments. They belong to the stored item, so these act at once.

    pub fn add_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.choose_file(window, cx, |this, path, window, cx| {
            let (Some(id), None) = (this.draft.read(cx).cipher.id, &this.sending) else {
                return;
            };
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            this.sending = Some((name.into_owned().into(), 0.));
            cx.notify();
            let report = progress(cx, |this: &mut Self, part, cx| {
                if let Some((_, shown)) = &mut this.sending {
                    *shown = part;
                    cx.notify();
                }
            });
            let backend = this.backend.clone();
            let (stop, stopped) = tokio::sync::oneshot::channel();
            this.stop_sending = Some(stop);
            cx.spawn_in(window, async move |this, cx| {
                let work = backend.add_attachment(id, path, report);
                let result = unless_stopped(work, stopped).await;
                let _ = this.update(cx, |this, cx| {
                    this.sending = None;
                    this.stop_sending = None;
                    cx.notify();
                });
                // The user may have left the item by now.
                let _ = cx.update(|window, cx| match result {
                    Some(Ok(())) => toast::done(tr!("file-added"), window, cx),
                    Some(Err(error)) => toast::failed(errors::text(&error), window, cx),
                    None => {}
                });
            })
            .detach();
        });
    }

    pub fn delete_file(
        &mut self,
        file: String,
        name: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let this = cx.entity();
        dialog::confirm(
            tr!("file-delete-title", file = name),
            tr!("delete-text"),
            tr!("file-delete"),
            true,
            window,
            cx,
            move |window, cx| {
                this.update(cx, |this, cx| {
                    let Some(id) = this.draft.read(cx).cipher.id else {
                        return;
                    };
                    this.deleting = Some(file.clone());
                    cx.notify();
                    let backend = this.backend.clone();
                    cx.spawn_in(window, async move |this, cx| {
                        let result = backend.delete_attachment(id, file).await;
                        let _ = this.update_in(cx, |this, window, cx| {
                            this.deleting = None;
                            cx.notify();
                            match result {
                                Ok(()) => toast::done(tr!("file-deleted"), window, cx),
                                Err(error) => toast::failed(errors::text(&error), window, cx),
                            }
                        });
                    })
                    .detach();
                });
            },
        );
    }

    // Saving.

    pub fn problems(&self, cx: &App) -> Vec<(Place, Problem)> {
        if !self.tried {
            return Vec::new();
        }
        self.draft
            .read(cx)
            .problems(self.limits.personal_ownership_disabled)
    }

    pub fn problem_at(problems: &[(Place, Problem)], place: Place) -> Option<SharedString> {
        problems
            .iter()
            .find(|(other, _)| *other == place)
            .map(|(_, problem)| texts::problem(*problem))
    }

    /// Takes the user to a problem.
    fn show(&mut self, place: Place, window: &mut Window, cx: &mut Context<Self>) {
        let field = match place {
            Place::Slot(slot) => self
                .lines
                .get(&slot)
                .filter(|_| slot != Slot::PrivateKey)
                .cloned(),
            Place::Field(at) => self.fields.get(at).map(|line| line.name.clone()),
            Place::Owner | Place::Collections => None,
        };
        match field {
            Some(state) => state.update(cx, |state, cx| state.focus(window, cx)),
            None => self.follow.show(part_id(place), window, cx),
        }
        self.follow.show_focus();
    }

    pub fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.sending.is_some() || self.deleting.is_some() {
            return;
        }
        self.tried = true;
        self.error = None;
        self.conflict = false;
        cx.notify();
        if let Some((place, _)) = self.problems(cx).first() {
            return self.show(*place, window, cx);
        }
        let draft = self.draft.read(cx);
        let steps = draft.steps();
        if let ([], Some(id)) = (&steps[..], draft.cipher.id) {
            return self.done(id, false, window, cx);
        }
        self.busy = true;
        let (backend, draft) = (self.backend.clone(), self.draft.clone());
        let mut id = draft.read(cx).cipher.id;
        cx.spawn_in(window, async move |this, cx| {
            let result: Result<Option<Uuid>, Error> = async {
                for step in steps {
                    match (step, id) {
                        (Step::Save(cipher), _) => {
                            let stored = backend.save_cipher(*cipher).await?;
                            id = stored.id;
                            // A later step may fail. What is stored stays so.
                            draft.update(cx, |draft, _| draft.saved(stored));
                        }
                        (Step::Share(owner, collections), Some(id)) => {
                            backend.share(vec![id], owner, collections).await?;
                        }
                        (Step::SetCollections(collections), Some(id)) => {
                            backend.set_collections(id, collections).await?;
                        }
                        _ => {}
                    }
                }
                Ok(id)
            }
            .await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                cx.notify();
                match result {
                    Ok(Some(id)) => this.done(id, true, window, cx),
                    Ok(None) => this.error = Some(errors::text(&Error::NotFound)),
                    Err(error) => {
                        this.conflict = matches!(error, Error::Conflict);
                        this.error = Some(errors::text(&error));
                    }
                }
            });
        })
        .detach();
    }

    fn done(&mut self, id: Uuid, stored: bool, window: &mut Window, cx: &mut Context<Self>) {
        if stored {
            toast::done(tr!("item-saved"), window, cx);
        }
        let model = self.model.clone();
        // The pane drops this view when the draft goes.
        window.defer(cx, move |_, cx| {
            model.update(cx, |model, cx| {
                model.draft = None;
                model.open(id, cx);
            });
        });
    }

    /// Reads the version of the other device. With `keep`, the user's changes
    /// go on top of it and are saved.
    pub fn resolve(&mut self, keep: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.draft.read(cx).cipher.id.filter(|_| !self.busy) else {
            return;
        };
        self.busy = true;
        cx.notify();
        let backend = self.backend.clone();
        cx.spawn_in(window, async move |this, cx| {
            let result = backend.sync().await;
            let newest: Option<Cipher> = backend
                .vault()
                .and_then(|vault| vault.cipher(id).cloned())
                .filter(|cipher| !cipher.is_deleted());
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                cx.notify();
                let newest = match (result, newest) {
                    (Ok(()), Some(newest)) => newest,
                    (Ok(()), None) => {
                        this.conflict = false;
                        this.error = Some(errors::text(&Error::NotFound));
                        return;
                    }
                    (Err(error), _) => {
                        this.error = Some(errors::text(&error));
                        return;
                    }
                };
                this.conflict = false;
                this.error = None;
                this.change(cx, |draft| {
                    if keep {
                        draft.merge(&newest);
                    } else {
                        *draft = Draft::new(newest);
                    }
                });
                this.fill(window, cx);
                if keep {
                    this.save(window, cx);
                }
            });
        })
        .detach();
    }
}

/// The names of the form's parts that have no text field to focus.
pub fn part_id(place: Place) -> &'static str {
    match place {
        Place::Owner => "owner",
        Place::Collections => "collections",
        Place::Slot(Slot::PrivateKey) => "key",
        _ => "",
    }
}

fn clipboard_text(cx: &App) -> Option<Secret> {
    cx.read_from_clipboard()
        .and_then(|item| item.text())
        .filter(|text| !text.trim().is_empty())
        .map(Secret::from)
}

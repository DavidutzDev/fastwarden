//! Reports: which passwords to change first. Everything is worked out on this
//! computer, except the search for exposed passwords, which runs only when the
//! user starts it.

use std::{collections::HashMap, sync::Arc};

use fastwarden_core::model::{Cipher, Secret, Uuid, Vault};
use fastwarden_transfer::{
    health::{self, Health, Missing, TwoStepDirectory},
    strength::Strength,
};
use gpui_kit::{component::scroll::ScrollableElement as _, prelude::FluentBuilder as _, *};

use crate::{
    editor, errors,
    icons::Icons,
    kit::{Icon, TextScale as _, Tone, button, button::icon_button, chip, focus_ring, states, u},
    page_frame,
    share::{self, Mood},
    shell::Shell,
    theme::p,
    tr,
    vault::{Back, CopyMain, First, Last, Next, OpenItem, Previous, Scope, VaultModel, tile_of},
};

/// Questions to the breach service at the same time. It has no limit, but others
/// use it too.
const AT_ONCE: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    #[default]
    Reused,
    Weak,
    Exposed,
    Unsecured,
    Incomplete,
    TwoStep,
}

impl Kind {
    const ALL: [Self; 6] = [
        Self::Reused,
        Self::Weak,
        Self::Exposed,
        Self::Unsecured,
        Self::Incomplete,
        Self::TwoStep,
    ];

    fn name(self) -> SharedString {
        match self {
            Self::Reused => tr!("report-reused"),
            Self::Weak => tr!("report-weak"),
            Self::Exposed => tr!("report-exposed"),
            Self::Unsecured => tr!("report-unsecured"),
            Self::Incomplete => tr!("report-incomplete"),
            Self::TwoStep => tr!("report-two-step"),
        }
    }

    fn about(self) -> SharedString {
        match self {
            Self::Reused => tr!("report-reused-text"),
            Self::Weak => tr!("report-weak-text"),
            Self::Exposed => tr!("report-exposed-text"),
            Self::Unsecured => tr!("report-unsecured-text"),
            Self::Incomplete => tr!("report-incomplete-text"),
            Self::TwoStep => tr!("report-two-step-text"),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Line {
    Heading(SharedString),
    Item(Uuid, SharedString),
    /// With the page that explains two-step sign-in there.
    TwoStep(Uuid, Option<SharedString>),
}

impl Line {
    fn item(&self) -> Option<Uuid> {
        match self {
            Self::Heading(_) => None,
            Self::Item(id, _) | Self::TwoStep(id, _) => Some(*id),
        }
    }
}

/// A search for exposed passwords, while it runs.
struct Search {
    done: usize,
    total: usize,
    _task: Task<()>,
}

pub struct ReportsPage {
    shell: Entity<Shell>,
    model: Entity<VaultModel>,
    icons: Entity<Icons>,
    vault: Arc<Vault>,
    health: Option<Arc<Health>>,
    lines: Vec<Line>,
    coverage: Coverage,
    cursor: Option<usize>,
    search: Option<Search>,
    /// Logins without two-step sign-in, once the list is there.
    two_step: Option<usize>,
    /// Fetches the list of websites with two-step sign-in.
    fetching: Option<Task<()>>,
    error: Option<SharedString>,
    list: ListState,
    focus: FocusHandle,
    /// Has the keys while there is no list to give them to.
    ground: FocusHandle,
    _checking: Task<()>,
    _subscriptions: Vec<Subscription>,
}

/// How far the search for exposed passwords came, for the vault as it is now.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct Coverage {
    checked: usize,
    total: usize,
    /// Items with an exposed password.
    found: usize,
}

fn coverage(ciphers: &[Cipher], exposed: &HashMap<Secret, u64>) -> Coverage {
    let all = passwords(ciphers);
    let mut so_far = Coverage {
        total: all.len(),
        ..Coverage::default()
    };
    for (password, items) in all {
        if let Some(count) = exposed.get(&password) {
            so_far.checked += 1;
            so_far.found += if *count > 0 { items.len() } else { 0 };
        }
    }
    so_far
}

/// Each different password once, with the items that have it.
fn passwords(ciphers: &[Cipher]) -> Vec<(Secret, Vec<Uuid>)> {
    let mut at: HashMap<&str, usize> = HashMap::new();
    let mut found: Vec<(Secret, Vec<Uuid>)> = Vec::new();
    for cipher in ciphers {
        if cipher.is_deleted() || cipher.broken || !cipher.access.view_password {
            continue;
        }
        let (Some(id), Some(login)) = (cipher.id, cipher.login()) else {
            continue;
        };
        if login.password.is_empty() {
            continue;
        }
        let place = *at.entry(login.password.expose()).or_insert_with(|| {
            found.push((login.password.clone(), Vec::new()));
            found.len() - 1
        });
        found[place].1.push(id);
    }
    found
}

fn lines(
    kind: Kind,
    ciphers: &[Cipher],
    health: &Health,
    exposed: &HashMap<Secret, u64>,
    two_step: Option<&TwoStepDirectory>,
) -> Vec<Line> {
    let item = |at: usize, reason: SharedString| Some(Line::Item(ciphers.get(at)?.id?, reason));
    match kind {
        Kind::Reused => health
            .reused
            .iter()
            .flat_map(|group| {
                let title = tr!("report-reused-group", count = group.len() as i64);
                std::iter::once(Line::Heading(title)).chain(
                    group
                        .iter()
                        .filter_map(|at| item(*at, SharedString::default())),
                )
            })
            .collect(),
        Kind::Weak => health
            .weak
            .iter()
            .filter_map(|(at, strength)| {
                let word = match strength {
                    Strength::VeryWeak => tr!("strength-very-weak"),
                    Strength::Weak => tr!("strength-weak"),
                    Strength::Fair => tr!("strength-fair"),
                    Strength::Good => tr!("strength-good"),
                    Strength::Strong => tr!("strength-strong"),
                };
                item(*at, word)
            })
            .collect(),
        Kind::Unsecured => health
            .unsecured
            .iter()
            .filter_map(|at| item(*at, SharedString::default()))
            .collect(),
        Kind::Incomplete => health
            .incomplete
            .iter()
            .filter_map(|(at, missing)| item(*at, missing_text(*missing)))
            .collect(),
        Kind::TwoStep => two_step
            .map(|directory| directory.missing(ciphers))
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(at, page)| {
                Some(Line::TwoStep(ciphers.get(at)?.id?, page.map(Into::into)))
            })
            .collect(),
        Kind::Exposed => {
            let mut found: Vec<(Uuid, u64)> = passwords(ciphers)
                .into_iter()
                .filter_map(|(password, items)| {
                    let count = exposed.get(&password).copied().filter(|count| *count > 0)?;
                    Some(items.into_iter().map(move |id| (id, count)))
                })
                .flatten()
                .collect();
            found.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
            found
                .into_iter()
                .map(|(id, count)| {
                    let count = i64::try_from(count).unwrap_or(i64::MAX);
                    Line::Item(id, tr!("report-exposed-count", count = count))
                })
                .collect()
        }
    }
}

fn missing_text(missing: Missing) -> SharedString {
    let parts: Vec<SharedString> = [
        (missing.username, tr!("report-no-username")),
        (missing.password, tr!("report-no-password")),
        (missing.address, tr!("report-no-website")),
    ]
    .into_iter()
    .filter_map(|(is, text)| is.then_some(text))
    .collect();
    parts.join(", ").into()
}

impl ReportsPage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let shell = Shell::global(cx);
        let (model, icons) = (shell.read(cx).vault.clone(), shell.read(cx).icons.clone());
        let mut page = Self {
            _subscriptions: vec![
                cx.observe(&shell, |_, _, cx| cx.notify()),
                cx.observe(&icons, |_, _, cx| cx.notify()),
                cx.observe(&model, |this, model, cx| {
                    if !Arc::ptr_eq(&this.vault, &model.read(cx).vault) {
                        this.vault = model.read(cx).vault.clone();
                        this.check(cx);
                    }
                    cx.notify();
                }),
            ],
            vault: model.read(cx).vault.clone(),
            shell,
            model,
            icons,
            health: None,
            lines: Vec::new(),
            coverage: Coverage::default(),
            cursor: None,
            search: None,
            two_step: None,
            fetching: None,
            error: None,
            list: ListState::new(0, ListAlignment::Top, px(400.)),
            focus: cx.focus_handle().tab_stop(true),
            ground: cx.focus_handle(),
            _checking: Task::ready(()),
        };
        page.check(cx);
        page.ground.focus(window, cx);
        page
    }

    fn kind(&self, cx: &App) -> Kind {
        self.model.read(cx).kept.report
    }

    /// Off the main thread: rating thousands of passwords takes a while.
    fn check(&mut self, cx: &mut Context<Self>) {
        let vault = self.vault.clone();
        self._checking = cx.spawn(async move |this, cx| {
            let health = cx
                .background_spawn(async move { health::check(&vault.ciphers) })
                .await;
            let _ = this.update(cx, |this, cx| {
                this.health = Some(Arc::new(health));
                this.fill(cx);
            });
        });
    }

    fn fill(&mut self, cx: &mut Context<Self>) {
        let Some(health) = &self.health else { return };
        let kept = &self.model.read(cx).kept;
        let lines = lines(
            kept.report,
            &self.vault.ciphers,
            health,
            &kept.exposed,
            kept.two_step.as_deref(),
        );
        self.two_step =
            (kept.two_step.as_ref()).map(|directory| directory.missing(&self.vault.ciphers).len());
        self.coverage = coverage(&self.vault.ciphers, &kept.exposed);
        if lines != self.lines {
            self.list.reset(lines.len());
            self.lines = lines;
            self.cursor = None;
        }
        cx.notify();
    }

    fn choose(&mut self, kind: Kind, cx: &mut Context<Self>) {
        self.model.update(cx, |model, _| model.kept.report = kind);
        self.lines.clear();
        self.error = None;
        self.cursor = None;
        self.list.reset(0);
        self.fill(cx);
    }

    fn open(&mut self, id: Uuid, window: &mut Window, cx: &mut Context<Self>) {
        let (model, shell) = (self.model.clone(), self.shell.clone());
        window.defer(cx, move |window, cx| {
            editor::leave(window, cx, move |_, cx| {
                model.update(cx, |model, cx| {
                    model.clear_narrowing(cx);
                    model.set_scope(Scope::All, cx);
                    model.open(id, cx);
                });
                shell.update(cx, |shell, cx| shell.go(None, cx));
            });
        });
    }

    /// Moves to the next item, over headings.
    fn step(&mut self, by: isize, cx: &mut Context<Self>) {
        let items: Vec<usize> = (0..self.lines.len())
            .filter(|at| self.lines[*at].item().is_some())
            .collect();
        let Some(last) = items.len().checked_sub(1) else {
            return;
        };
        let next = match self
            .cursor
            .and_then(|at| items.iter().position(|one| *one == at))
        {
            Some(at) => at.saturating_add_signed(by).min(last),
            None if by == isize::MAX => last,
            None => 0,
        };
        self.cursor = Some(items[next]);
        self.list.scroll_to_reveal_item(items[next]);
        cx.notify();
    }

    fn open_cursor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(id) = self.cursor.and_then(|at| self.lines.get(at)?.item()) {
            self.open(id, window, cx);
        }
    }

    fn search_breaches(&mut self, cx: &mut Context<Self>) {
        let wanted = passwords(&self.vault.ciphers);
        let total = wanted.len();
        let backend = self.shell.read(cx).backend.clone();
        self.error = None;
        self.model.update(cx, |model, _| model.kept.exposed.clear());
        self.fill(cx);
        let task = cx.spawn(async move |this, cx| {
            let mut done = 0;
            for group in wanted.chunks(AT_ONCE) {
                let questions: Vec<_> = group
                    .iter()
                    .map(|(password, _)| {
                        let (backend, password) = (backend.clone(), password.clone());
                        cx.spawn(async move |_| {
                            let count = backend.breach_count(password.clone()).await;
                            (password, count)
                        })
                    })
                    .collect();
                let mut answers = Vec::new();
                for question in questions {
                    answers.push(question.await);
                }
                done += group.len();
                let failed = answers.iter().any(|(_, count)| count.is_err());
                let gone = this.update(cx, |this, cx| {
                    for (password, count) in answers {
                        match count {
                            Ok(count) => this.model.update(cx, |model, _| {
                                model.kept.exposed.insert(password, count);
                            }),
                            // What was found so far stays.
                            Err(error) => this.error = Some(errors::text(&error)),
                        }
                    }
                    if let Some(search) = &mut this.search {
                        search.done = done;
                    }
                    this.fill(cx);
                });
                if failed || gone.is_err() {
                    break;
                }
            }
            let _ = this.update(cx, |this, cx| {
                this.search = None;
                cx.notify();
            });
        });
        self.search = Some(Search {
            done: 0,
            total,
            _task: task,
        });
        cx.notify();
    }

    fn fetch_two_step(&mut self, cx: &mut Context<Self>) {
        let backend = self.shell.read(cx).backend.clone();
        self.error = None;
        self.fetching = Some(cx.spawn(async move |this, cx| {
            let directory = backend.two_step_directory().await;
            let _ = this.update(cx, |this, cx| {
                this.fetching = None;
                match directory {
                    Some(directory) => this.model.update(cx, |model, _| {
                        model.kept.two_step = Some(Arc::new(directory));
                    }),
                    None => this.error = Some(tr!("report-two-step-failed")),
                }
                this.fill(cx);
            });
        }));
        cx.notify();
    }

    fn two_step_head(&self, cx: &Context<Self>) -> Option<Div> {
        let column = div().flex().flex_col().gap(u(12.));
        if self.fetching.is_some() {
            return Some(column.child(states::waiting(tr!("report-two-step-fetching"), cx)));
        }
        if self.model.read(cx).kept.two_step.is_some() {
            return None;
        }
        let fetch = button(
            "fetch-two-step",
            tr!("report-two-step-fetch"),
            Tone::Primary,
            cx,
        )
        .on_click(cx.listener(|this, _, _, cx| this.fetch_two_step(cx)));
        Some(
            column
                .child(share::notice(Mood::Plain, tr!("report-two-step-how"), cx))
                .children(
                    self.error
                        .clone()
                        .map(|error| share::notice(Mood::Danger, error, cx)),
                )
                .child(div().flex().child(fetch)),
        )
    }

    fn row(&mut self, at: usize, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let palette = p(cx);
        let Some(line) = self.lines.get(at).cloned() else {
            return div().into_any_element();
        };
        let (id, reason, page) = match line {
            Line::Heading(text) => {
                return div()
                    .id(("heading", at))
                    .role(Role::Heading)
                    .section_title(cx)
                    .px(u(16.))
                    .pt(u(14.))
                    .pb(u(6.))
                    .child(text)
                    .into_any_element();
            }
            Line::Item(id, reason) => (id, reason, None),
            Line::TwoStep(id, page) => (id, SharedString::default(), page),
        };
        let Some(info) = self.model.read(cx).info(id).cloned() else {
            return div().into_any_element();
        };
        let show_icons = self.shell.read(cx).settings.show_website_icons;
        let tile = tile_of(&info, &self.icons, show_icons, cx);
        let name = if info.name.is_empty() {
            tr!("no-name")
        } else {
            info.name.clone()
        };
        let on = self.cursor == Some(at);
        let ring = on && self.focus.is_focused(window) && window.last_input_was_keyboard();
        div()
            .id(("item", at))
            .role(Role::ListItem)
            .aria_label(name.clone())
            .aria_selected(on)
            .h(u(56.))
            .w_full()
            .px(u(8.))
            .child(
                div()
                    .relative()
                    .size_full()
                    .flex()
                    .items_center()
                    .gap(u(12.))
                    .px(u(8.))
                    .rounded(u(8.))
                    .when(on, |row| row.bg(palette.surface_active))
                    .when(!on, |row| {
                        row.hover(|style| style.bg(palette.surface_hover))
                    })
                    .child(tile)
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .body()
                                    .font_weight(FontWeight::MEDIUM)
                                    .one_line()
                                    .child(name),
                            )
                            .child(div().second_line(cx).one_line().child(info.subtitle)),
                    )
                    .child(
                        div()
                            .flex_none()
                            .max_w(relative(0.42))
                            .second_line(cx)
                            .text_right()
                            .line_clamp(2)
                            .child(reason),
                    )
                    .children(page.map(|page| {
                        icon_button("how-to", Icon::Open, tr!("report-two-step-page"), cx).on_click(
                            move |_, _, cx| {
                                cx.stop_propagation();
                                cx.open_url(&page);
                            },
                        )
                    }))
                    .when(ring, |row| row.child(focus_ring(8., cx))),
            )
            .on_click(cx.listener(move |this, _, window, cx| this.open(id, window, cx)))
            .into_any_element()
    }

    /// The question first, then the progress and what was found.
    fn exposed_head(&self, cx: &Context<Self>) -> Div {
        let column = div().flex().flex_col().gap(u(12.));
        if let Some(search) = &self.search {
            let label = tr!(
                "report-searching",
                done = search.done as i64,
                total = search.total as i64
            );
            return column
                .child(share::progress(
                    label,
                    search.done as f32 / search.total.max(1) as f32,
                    cx,
                ))
                .child(div().flex().child(
                    button("stop", tr!("report-stop"), Tone::Plain, cx).on_click(cx.listener(
                        |this, _, _, cx| {
                            // Dropping the task ends it.
                            this.search = None;
                            cx.notify();
                        },
                    )),
                ));
        }
        let so_far = self.coverage;
        let again = so_far.checked > 0;
        let (label, tone) = if again {
            (tr!("report-search-again"), Tone::Plain)
        } else {
            (tr!("report-search"), Tone::Primary)
        };
        column
            .child(share::notice(Mood::Plain, tr!("report-exposed-how"), cx))
            .children(
                self.error
                    .clone()
                    .map(|error| share::notice(Mood::Danger, error, cx)),
            )
            // A search that was stopped, or a password that changed since. A
            // short list must not pass for a good result.
            .when(again && so_far.checked < so_far.total, |column| {
                let text = tr!(
                    "report-partly",
                    done = so_far.checked as i64,
                    total = so_far.total as i64
                );
                column.child(share::notice(Mood::Warning, text, cx))
            })
            .child(
                div().flex().child(
                    button("search-breaches", label, tone, cx)
                        .on_click(cx.listener(|this, _, _, cx| this.search_breaches(cx))),
                ),
            )
    }

    fn nothing(&self, kind: Kind, health: &Health, cx: &Context<Self>) -> Option<Div> {
        if health.checked == 0 {
            let vault = button("to-vault", tr!("import-show-vault"), Tone::Plain, cx).on_click(
                cx.listener(|this, _, _, cx| {
                    this.shell.update(cx, |shell, cx| shell.go(None, cx));
                }),
            );
            return Some(states::empty(
                Icon::Clipboard,
                tr!("report-no-logins"),
                tr!("report-no-logins-text"),
                Some(vault),
                cx,
            ));
        }
        let checked = tr!("report-checked", count = health.checked as i64);
        let title = match kind {
            Kind::Reused => tr!("report-reused-none"),
            Kind::Weak => tr!("report-weak-none"),
            Kind::Unsecured => tr!("report-unsecured-none"),
            Kind::Incomplete => tr!("report-incomplete-none"),
            Kind::TwoStep => {
                self.model.read(cx).kept.two_step.as_ref()?;
                tr!("report-two-step-none")
            }
            Kind::Exposed => {
                let Coverage { checked, total, .. } = self.coverage;
                if checked == 0 || checked < total || self.search.is_some() {
                    return None;
                }
                return Some(states::empty(
                    Icon::CheckCircle,
                    tr!("report-exposed-none"),
                    tr!(
                        "report-searching",
                        done = checked as i64,
                        total = total as i64
                    ),
                    None,
                    cx,
                ));
            }
        };
        Some(states::empty(Icon::CheckCircle, title, checked, None, cx))
    }
}

impl Render for ReportsPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (from, to) = if self.lines.is_empty() {
            (&self.focus, &self.ground)
        } else {
            (&self.ground, &self.focus)
        };
        if from.is_focused(window) {
            let to = to.clone();
            window.defer(cx, move |window, cx| to.focus(window, cx));
        }
        let kind = self.kind(cx);
        let so_far = self.coverage;
        let chips = Kind::ALL.map(|one| {
            let count = self.health.as_ref().and_then(|health| match one {
                Kind::Reused => Some(health.reused.iter().map(Vec::len).sum()),
                Kind::Weak => Some(health.weak.len()),
                Kind::Unsecured => Some(health.unsecured.len()),
                Kind::Incomplete => Some(health.incomplete.len()),
                // Unknown until the user asks.
                Kind::Exposed => (so_far.checked > 0).then_some(so_far.found),
                Kind::TwoStep => self.two_step,
            });
            let label = match count {
                Some(count) => {
                    tr!("report-chip", name = one.name(), count = count as i64)
                }
                None => one.name(),
            };
            chip(
                SharedString::from(format!("report-{one:?}")),
                label,
                one == kind,
                false,
                cx,
            )
            .on_click(cx.listener(move |this, _, _, cx| this.choose(one, cx)))
        });
        let head = div()
            .flex()
            .flex_col()
            .flex_none()
            .gap(u(12.))
            .px(share::margin(window, cx))
            .pb(u(8.))
            .child(div().flex().flex_wrap().gap(u(8.)).children(chips))
            .child(
                div()
                    .body()
                    .max_w(u(640.))
                    .text_color(p(cx).secondary)
                    .child(kind.about()),
            )
            .children(
                self.health
                    .as_ref()
                    .filter(|health| health.checked > 0)
                    .and_then(|_| match kind {
                        Kind::Exposed => Some(self.exposed_head(cx)),
                        Kind::TwoStep => self.two_step_head(cx),
                        _ => None,
                    })
                    .map(|head| head.max_w(u(640.))),
            );
        let area = div().id("report").relative().flex_1().min_h_0();
        let area = match &self.health {
            None => area.child(
                div()
                    .p(u(16.))
                    .child(states::waiting(tr!("report-working"), cx)),
            ),
            Some(health) if self.lines.is_empty() => area.children(self.nothing(kind, health, cx)),
            Some(_) => area
                .role(Role::List)
                .key_context("VaultList")
                .track_focus(&self.focus)
                .child(
                    list(self.list.clone(), cx.processor(Self::row))
                        .size_full()
                        .pb(u(8.)),
                )
                .vertical_scrollbar(&self.list),
        };
        div()
            .id("reports-page")
            .key_context("SharePage")
            .track_focus(&self.ground)
            .size_full()
            .flex()
            .flex_col()
            .bg(p(cx).window)
            .on_action(cx.listener(|this, _: &Previous, _, cx| this.step(-1, cx)))
            .on_action(cx.listener(|this, _: &Next, _, cx| this.step(1, cx)))
            .on_action(cx.listener(|this, _: &First, _, cx| this.step(isize::MIN, cx)))
            .on_action(cx.listener(|this, _: &Last, _, cx| this.step(isize::MAX, cx)))
            .on_action(cx.listener(|this, _: &CopyMain, window, cx| this.open_cursor(window, cx)))
            .on_action(cx.listener(|this, _: &OpenItem, window, cx| this.open_cursor(window, cx)))
            .on_action(cx.listener(|this, _: &Back, _, cx| {
                this.shell.update(cx, |shell, cx| shell.go(None, cx));
            }))
            .child(page_frame::header(tr!("reports"), None, window, cx))
            .child(head)
            .child(area)
    }
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use fastwarden_core::model::{CipherData, Login};

    use super::*;

    #[test]
    fn missing_parts_are_named() {
        let text = missing_text(Missing {
            username: true,
            password: false,
            address: true,
        });
        assert_eq!(
            text,
            format!(
                "{}, {}",
                tr!("report-no-username"),
                tr!("report-no-website")
            )
        );
    }

    fn login(id: u128, password: &str) -> Cipher {
        let mut cipher = Cipher::new(CipherData::Login(Login {
            password: password.into(),
            ..Login::default()
        }));
        cipher.id = Some(Uuid::from_u128(id));
        cipher.access.view_password = true;
        cipher
    }

    #[test]
    fn a_changed_password_counts_as_unchecked() {
        let mut ciphers = vec![login(1, "summer"), login(2, "summer"), login(3, "winter")];
        let mut exposed = HashMap::from([(Secret::from("summer"), 12)]);
        let so_far = |ciphers: &[Cipher], exposed: &HashMap<Secret, u64>| {
            let Coverage {
                checked,
                total,
                found,
            } = coverage(ciphers, exposed);
            (checked, total, found)
        };
        assert_eq!(so_far(&ciphers, &exposed), (1, 2, 2));
        exposed.insert("winter".into(), 0);
        assert_eq!(so_far(&ciphers, &exposed), (2, 2, 2));
        ciphers[0] = login(1, "autumn");
        assert_eq!(so_far(&ciphers, &exposed), (2, 3, 1));
    }
}

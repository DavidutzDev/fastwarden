//! Questions another program waits on: may it use a key, may it unlock. They come
//! in a small window of their own, one at a time, and count as refused when
//! nobody answers.

use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use gpui_kit::{component::button::Button, prelude::FluentBuilder as _, *};

use super::float::{self, Place};
use crate::{
    kit::{TextScale as _, Tile, Tone, button, tabular, u},
    theme::p,
    tr,
};

/// Programs give up by themselves after about this time.
const PATIENCE: Duration = Duration::from_secs(60);
/// The window takes the keyboard while the user may be typing. What was meant for
/// another program must not agree to anything. Enter never does, see
/// [`may_agree`].
const DEAF: Duration = Duration::from_millis(600);

/// What a question shows.
pub struct Card {
    pub tile: Tile,
    pub title: SharedString,
    pub text: Option<SharedString>,
    pub rows: Vec<(SharedString, AnyElement)>,
    pub warning: Option<SharedString>,
}

pub trait Ask: 'static {
    /// The program went away and needs no answer any more.
    fn is_gone(&self) -> bool;
    fn card(&self, cx: &App) -> Card;
    /// The labels of the ways to agree, the main one first.
    fn agreements(&self) -> Vec<SharedString>;
    /// `None` refuses. Else it is a position in [`Self::agreements`].
    fn answer(self: Box<Self>, agreement: Option<usize>, cx: &mut App);
}

actions!(question, [Refuse]);

pub fn bind(cx: &mut App) {
    cx.bind_keys([KeyBinding::new("escape", Refuse, Some("Question"))]);
}

#[derive(Default)]
struct Queue {
    waiting: VecDeque<Box<dyn Ask>>,
    /// When the first one came into view.
    shown: Option<Instant>,
    window: Option<AnyWindowHandle>,
    opening: bool,
    ticking: bool,
}

struct TheQueue(Entity<Queue>);
impl Global for TheQueue {}

fn queue(cx: &mut App) -> Entity<Queue> {
    if !cx.has_global::<TheQueue>() {
        let queue = cx.new(|_| Queue::default());
        cx.set_global(TheQueue(queue));
    }
    cx.global::<TheQueue>().0.clone()
}

pub fn ask(question: impl Ask, cx: &mut App) {
    queue(cx).update(cx, |queue, cx| {
        queue.waiting.push_back(Box::new(question));
        queue.show(cx);
        queue.tick(cx);
        cx.notify();
    });
}

impl Queue {
    fn show(&mut self, cx: &mut Context<Self>) {
        if self.window.is_some() || self.opening {
            return;
        }
        self.opening = true;
        let this = cx.entity();
        let opening = float::open(
            tr!("app-name"),
            (480., 440.),
            cx,
            move |place, window, cx| {
                let queue = this.clone();
                cx.new(|cx| QuestionView::new(queue, place, window, cx))
            },
        );
        cx.spawn(async move |this, cx| {
            let opened = opening.await;
            let _ = this.update(cx, |this, cx| {
                this.opening = false;
                match opened {
                    Ok(window) => {
                        this.window = Some(window);
                        this.shown = Some(Instant::now());
                        this.settle(cx);
                    }
                    Err(error) => {
                        tracing::error!("no window for a question, refusing it: {error:#}");
                        this.refuse_all(cx);
                    }
                }
            });
        })
        .detach();
    }

    /// Looks after deadlines and programs that went away, while there are any.
    fn tick(&mut self, cx: &mut Context<Self>) {
        if std::mem::replace(&mut self.ticking, true) {
            return;
        }
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(500))
                    .await;
                let more = this.update(cx, |this, cx| {
                    let first = this.waiting.front().map(|ask| ask.is_gone());
                    this.waiting.retain(|ask| !ask.is_gone());
                    if first == Some(true) {
                        this.shown = Some(Instant::now());
                    }
                    if this.left() == Some(Duration::ZERO) {
                        this.answer(None, cx);
                    }
                    let closed = this
                        .window
                        .is_some_and(|window| window.update(cx, |_, _, _| {}).is_err());
                    if closed {
                        this.window = None;
                        this.refuse_all(cx);
                    }
                    this.settle(cx);
                    cx.notify();
                    this.ticking = !this.waiting.is_empty();
                    this.ticking
                });
                if !more.unwrap_or(false) {
                    return;
                }
            }
        })
        .detach();
    }

    fn left(&self) -> Option<Duration> {
        Some(PATIENCE.saturating_sub(self.shown?.elapsed()))
    }

    fn answer(&mut self, agreement: Option<usize>, cx: &mut Context<Self>) {
        let deaf = self.shown.is_none_or(|shown| shown.elapsed() < DEAF);
        if agreement.is_some() && deaf {
            return;
        }
        if let Some(question) = self.waiting.pop_front() {
            self.shown = Some(Instant::now());
            // Later: an answer may come back to this queue.
            cx.defer(move |cx| question.answer(agreement, cx));
        }
        self.settle(cx);
        cx.notify();
    }

    fn refuse_all(&mut self, cx: &mut Context<Self>) {
        for question in self.waiting.drain(..) {
            cx.defer(move |cx| question.answer(None, cx));
        }
    }

    /// Closes the window when nothing is left to ask.
    fn settle(&mut self, cx: &mut Context<Self>) {
        if self.waiting.is_empty()
            && let Some(window) = self.window.take()
        {
            self.shown = None;
            cx.defer(move |cx| {
                let _ = window.update(cx, |_, window, _| window.remove_window());
            });
        }
    }
}

/// Enter is the key people press blindly, in a terminal above all, and it can come
/// long after [`DEAF`]. From the keyboard, only Space on a button agrees.
fn may_agree(event: &ClickEvent) -> bool {
    !matches!(
        event,
        ClickEvent::Keyboard(KeyboardClickEvent {
            button: KeyboardButton::Enter,
            ..
        })
    )
}

struct QuestionView {
    queue: Entity<Queue>,
    place: Place,
    refuse: FocusHandle,
    /// Enter was pressed on a button that agrees. Says why nothing happened.
    tried_enter: bool,
    /// Which question the focus was given for.
    focused: Option<Instant>,
    _changes: Subscription,
}

impl QuestionView {
    fn new(
        queue: Entity<Queue>,
        place: Place,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let refuse = cx.focus_handle();
        refuse.focus(window, cx);
        Self {
            _changes: cx.observe_in(&queue, window, |this, queue, window, cx| {
                let shown = queue.read(cx).shown;
                if shown != this.focused {
                    this.focused = shown;
                    this.tried_enter = false;
                    this.refuse.focus(window, cx);
                }
                cx.notify();
            }),
            queue,
            place,
            refuse,
            tried_enter: false,
            focused: None,
        }
    }

    fn answer(&self, agreement: Option<usize>, cx: &mut Context<Self>) {
        self.queue
            .update(cx, |queue, cx| queue.answer(agreement, cx));
    }

    fn buttons(&self, labels: Vec<SharedString>, cx: &Context<Self>) -> Vec<Button> {
        let mut buttons = vec![
            button("refuse", tr!("refuse"), Tone::Plain, cx)
                .track_focus(&self.refuse)
                .on_click(cx.listener(|this, _, _, cx| this.answer(None, cx))),
        ];
        // The main one last, where every dialog has it.
        for (at, label) in labels.into_iter().enumerate().rev() {
            let tone = if at == 0 { Tone::Primary } else { Tone::Plain };
            buttons.push(button(("agree", at), label, tone, cx).on_click(cx.listener(
                move |this, event, _, cx| {
                    if may_agree(event) {
                        this.answer(Some(at), cx);
                    } else {
                        this.tried_enter = true;
                        cx.notify();
                    }
                },
            )));
        }
        buttons
    }
}

impl Render for QuestionView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = p(cx);
        let queue = self.queue.read(cx);
        let left = queue.left().unwrap_or(PATIENCE).as_secs_f32().ceil() as usize;
        let Some(question) = queue.waiting.front() else {
            return div().into_any_element();
        };
        let (card, labels) = (question.card(cx), question.agreements());
        let others = queue.waiting.len() - 1;
        let rows = card
            .rows
            .into_iter()
            .enumerate()
            .map(|(at, (label, value))| {
                div()
                    .when(at > 0, |row| row.border_t_1().border_color(palette.outline))
                    .flex()
                    .gap(u(12.))
                    .py(u(9.))
                    .px(u(14.))
                    .child(
                        div()
                            .second_line(cx)
                            .w(u(84.))
                            .flex_none()
                            .pt(u(1.))
                            .child(label),
                    )
                    .child(div().flex_1().min_w_0().child(value))
            });
        let content = div()
            .key_context("Question")
            .on_action(cx.listener(|this, _: &Refuse, _, cx| this.answer(None, cx)))
            .flex()
            .flex_col()
            .gap(u(16.))
            .p(u(24.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(u(14.))
                    .child(card.tile.size(48.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(div().dialog_title().child(card.title))
                            .children(card.text.map(|text| div().second_line(cx).child(text))),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .rounded(u(8.))
                    .bg(palette.surface)
                    .children(rows),
            )
            .children(card.warning.map(|text| {
                div()
                    .flex()
                    .gap(u(8.))
                    .second_line(cx)
                    .text_color(palette.warning_text)
                    .child(crate::kit::Icon::Warning.draw(16.).mt(u(1.)))
                    .child(div().flex_1().min_w_0().child(text))
            }))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .justify_end()
                    .gap(u(8.))
                    .children(self.buttons(labels, cx)),
            )
            .when(self.tried_enter, |column| {
                column.child(crate::kit::input::warning_line(tr!("space-agrees"), cx))
            })
            .child(
                div()
                    .second_line(cx)
                    .font_features(tabular())
                    .flex()
                    .justify_between()
                    .gap(u(12.))
                    .child(tr!("refused-in", seconds = left))
                    .when(others > 0, |line| {
                        line.child(tr!("more-questions", count = others))
                    }),
            );
        float::surface(self.place, 480., None, content, cx).into_any_element()
    }
}

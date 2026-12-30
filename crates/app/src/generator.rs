//! The generator: passwords, passphrases, usernames, and their history.
//!
//! `store` is what it remembers, `view` the options and the result. The page
//! here and the dialog that the editor opens show the same view.

pub mod store;
mod view;

use fastwarden_core::model::Secret;
use fastwarden_transfer::strength::Strength;
use gpui_kit::{component::scroll::ScrollableElement as _, *};

use self::view::GeneratorView;
pub use self::view::Purpose;
use crate::{
    kit::{TextScale as _, dialog, u},
    page_frame,
    shell::{Page, Shell},
    theme::p,
    tr,
};

actions!(fastwarden, [OpenGenerator]);

pub fn bind(cx: &mut App) {
    cx.bind_keys([KeyBinding::new("ctrl-g", OpenGenerator, None)]);
    cx.on_action(|_: &OpenGenerator, cx| {
        let shell = Shell::global(cx);
        if shell.read(cx).is_unlocked() {
            shell.update(cx, |shell, cx| shell.go(Some(Page::Generator), cx));
        }
    });
}

/// Opens the generator for one field. `then` gets the value the user takes.
/// `website` is the address the value is for.
pub fn open(
    purpose: Purpose,
    website: Option<String>,
    window: &mut Window,
    cx: &mut App,
    then: impl Fn(Secret, &mut Window, &mut App) + 'static,
) {
    let view = cx.new(|cx| GeneratorView::for_field(purpose, website, then, window, cx));
    dialog::open(view, 480., window, cx);
}

pub struct GeneratorPage {
    view: Entity<GeneratorView>,
}

impl GeneratorPage {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let view = cx.new(|cx| GeneratorView::for_page(window, cx));
        // Tab goes on from here to the options, not through the sidebar.
        view.focus_handle(cx).focus(window, cx);
        Self { view }
    }
}

impl Render for GeneratorPage {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let small = page_frame::page_width(window, cx) < 420.;
        let scroll = self.view.read(cx).follow.scroll.clone();
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(p(cx).window)
            .child(page_frame::header(tr!("generator"), [], window, cx))
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .child(
                        div()
                            .id("generator")
                            .size_full()
                            .overflow_y_scroll()
                            .track_scroll(&scroll)
                            .child(
                                div()
                                    .max_w(u(672.))
                                    .px(u(if small { 12. } else { 16. }))
                                    .pt(u(8.))
                                    .pb(u(24.))
                                    .child(self.view.clone()),
                            ),
                    )
                    .vertical_scrollbar(&scroll),
            )
    }
}

/// Five bars and the word for them.
pub fn meter(strength: Option<Strength>, cx: &App) -> Div {
    let palette = p(cx);
    let score = strength.map_or(0, |strength| usize::from(strength.score()) + 1);
    let (color, word) = match strength {
        None => (palette.secondary, SharedString::default()),
        Some(Strength::VeryWeak) => (palette.danger_text, tr!("strength-very-weak")),
        Some(Strength::Weak) => (palette.danger_text, tr!("strength-weak")),
        Some(Strength::Fair) => (palette.warning_text, tr!("strength-fair")),
        Some(Strength::Good) => (palette.success_text, tr!("strength-good")),
        Some(Strength::Strong) => (palette.success_text, tr!("strength-strong")),
    };
    div()
        .flex()
        .items_center()
        .gap(u(10.))
        .h(u(18.))
        .child(
            div()
                .flex()
                .flex_1()
                .max_w(u(220.))
                .gap(u(4.))
                .children((0..5).map(|at| {
                    div().flex_1().h(u(4.)).rounded(u(2.)).bg(if at < score {
                        color
                    } else {
                        palette.surface_active
                    })
                })),
        )
        .child(div().second_line(cx).text_color(color).child(word))
}

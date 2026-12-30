//! About: what this is, whose work it uses.

use gpui_kit::{component::scroll::ScrollableElement as _, *};

use super::{
    SettingsPage,
    rows::{Group, Row, note, text, with},
};
use crate::{
    app,
    kit::{Icon, TextScale as _, Tone, button, dialog, u},
    theme::MONO,
    tr,
};

/// Written by `tools/licenses.sh` from the crates this is built from.
const LICENSES: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../assets/licenses.txt"
));

pub fn groups(_: &SettingsPage, width: f32, cx: &Context<SettingsPage>) -> Vec<Group> {
    let version = tr!("version", version = env!("CARGO_PKG_VERSION"));
    let title = Row {
        words: format!("Fastwarden {version}"),
        element: div()
            .flex()
            .items_center()
            .gap(u(14.))
            .p(u(14.))
            .child(app::mark(48., cx))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .child(div().dialog_title().child(tr!("app-name")))
                    .child(div().second_line(cx).child(version)),
            )
            .into_any_element(),
    };
    vec![Group::new(
        tr!("settings-about"),
        [
            title,
            note(Icon::Info, tr!("not-affiliated"), false, cx),
            with(
                text(tr!("license")).help(tr!("license-help")),
                width,
                button("license", tr!("license-open"), Tone::Plain, cx)
                    .on_click(|_, _, cx| cx.open_url("https://mozilla.org/MPL/2.0/")),
                cx,
            ),
            with(
                text(tr!("third-party")).help(tr!("third-party-help")),
                width,
                button("third-party", tr!("third-party-open"), Tone::Plain, cx).on_click(
                    |_, window, cx| {
                        let view = cx.new(|cx| Licenses {
                            lines: LICENSES.lines().map(SharedString::new_static).collect(),
                            scroll: UniformListScrollHandle::new(),
                            focus: cx.focus_handle(),
                        });
                        dialog::open(view, 680., window, cx);
                    },
                ),
                cx,
            ),
        ],
    )]
}

/// The texts, drawn line by line: there are thousands.
struct Licenses {
    lines: Vec<SharedString>,
    scroll: UniformListScrollHandle,
    focus: FocusHandle,
}

impl Focusable for Licenses {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for Licenses {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        use component::WindowExt as _;
        let height = window.viewport_size().height * 0.55;
        dialog::frame(
            tr!("third-party"),
            div()
                .relative()
                .h(height)
                .child(
                    uniform_list(
                        "licenses",
                        self.lines.len(),
                        cx.processor(|this, range: std::ops::Range<usize>, _, _| {
                            range
                                .map(|at| {
                                    div()
                                        .h(u(17.))
                                        .text_size(u(11.5))
                                        .line_height(u(17.))
                                        .font_family(MONO)
                                        .whitespace_nowrap()
                                        .child(this.lines[at].clone())
                                })
                                .collect::<Vec<_>>()
                        }),
                    )
                    .with_horizontal_sizing_behavior(ListHorizontalSizingBehavior::Unconstrained)
                    .size_full()
                    .track_scroll(&self.scroll),
                )
                .vertical_scrollbar(&self.scroll),
            [button("close-licenses", tr!("close"), Tone::Plain, cx)
                .track_focus(&self.focus)
                .on_click(|_, window, cx| window.close_dialog(cx))],
            cx,
        )
    }
}

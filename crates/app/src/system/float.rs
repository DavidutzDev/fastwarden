//! Small windows over everything: the SSH question and quick access.
//!
//! On compositors with layer-shell (Hyprland, Sway, KDE) they are an overlay over
//! the screen that gets the keyboard at once, whatever window had it. Elsewhere
//! (GNOME) they are normal windows, which take the focus when the desktop lets
//! them.

use gpui_kit::{
    layer_shell::{Anchor, KeyboardInteractivity, Layer, LayerShellOptions},
    prelude::FluentBuilder as _,
    *,
};

use crate::{
    app::APP_ID,
    kit::{TextScale as _, u},
    theme::{self, p},
};

/// The width of the shadow and border that the component library draws around
/// every window that has no decorations from the desktop, which is every overlay.
/// The overlay is larger than the screen by this much, so that they fall outside.
const FRAME: Pixels = px(21.);

/// How a small window sits on the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// It covers the screen, and draws its card in the middle of nothing.
    Overlay,
    /// A window of its own, as large as the card.
    Window,
}

/// Opens a window for `build`, which is told where it ended up. `size` is for
/// [`Place::Window`], in design pixels.
pub fn open<V: Render>(
    title: SharedString,
    size_as_window: (f32, f32),
    cx: &mut App,
    build: impl Fn(Place, &mut Window, &mut App) -> Entity<V> + Clone + 'static,
) -> Task<Result<AnyWindowHandle>> {
    let overlay = WindowOptions {
        app_id: Some(APP_ID.into()),
        titlebar: None,
        // Zero takes what the anchors give: the whole output.
        window_bounds: Some(WindowBounds::Windowed(Bounds::new(
            Point::default(),
            size(px(0.), px(0.)),
        ))),
        window_background: WindowBackgroundAppearance::Transparent,
        kind: WindowKind::LayerShell(LayerShellOptions {
            namespace: "fastwarden".into(),
            layer: Layer::Overlay,
            anchor: Anchor::TOP | Anchor::BOTTOM | Anchor::LEFT | Anchor::RIGHT,
            // Over panels too, so that the middle is the middle of the screen.
            exclusive_zone: Some(px(-1.)),
            margin: Some((-FRAME, -FRAME, -FRAME, -FRAME)),
            keyboard_interactivity: KeyboardInteractivity::Exclusive,
            ..Default::default()
        }),
        ..Default::default()
    };
    let build_overlay = build.clone();
    let opening = gpui_kit::open_window(overlay, cx, move |window, cx| {
        build_overlay(Place::Overlay, window, cx)
    });
    cx.spawn(async move |cx| {
        match opening.await {
            Ok((window, _)) => {
                window.update(cx, |_, window, cx| {
                    component::Root::update(window, cx, |root, _, cx| {
                        root.style().background = Some(transparent_black().into());
                        cx.notify();
                    });
                })?;
                return Ok(window);
            }
            Err(error) => tracing::debug!("no overlay, opening a window: {error}"),
        }
        let opening = cx.update(|cx| {
            let zoom = f32::from(component::Theme::global(cx).font_size) / 16.;
            let (width, height) = size_as_window;
            let bounds = size(px(width * zoom), px(height * zoom));
            let options = WindowOptions {
                app_id: Some(APP_ID.into()),
                titlebar: Some(TitlebarOptions {
                    title: Some(title),
                    ..Default::default()
                }),
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(None, bounds, cx))),
                is_resizable: false,
                ..Default::default()
            };
            gpui_kit::open_window(options, cx, move |window, cx| {
                build(Place::Window, window, cx)
            })
        });
        let (window, _) = opening.await?;
        window.update(cx, |_, window, _| window.activate_window())?;
        Ok(window)
    })
}

/// The base of a small window: colors, font, and the card at its place. `top` is
/// the distance to the upper edge as a part of the screen; `None` is the middle.
pub fn surface(
    place: Place,
    width: f32,
    top: Option<f32>,
    card: impl Styled + ParentElement + IntoElement,
    cx: &App,
) -> Div {
    let palette = p(cx);
    let card = card
        .text_color(palette.text)
        .bg(palette.panel)
        .font_family(theme::SANS)
        .body();
    match place {
        Place::Window => div().size_full().flex().child(card.size_full()),
        Place::Overlay => div()
            .size_full()
            .flex()
            .flex_col()
            .items_center()
            .px(u(12.))
            .when(top.is_none(), |screen| screen.justify_center())
            .when_some(top, |screen, top| {
                screen.child(div().h(relative(top)).flex_shrink_1())
            })
            .child(
                card.w_full()
                    .max_w(u(width))
                    .rounded(u(12.))
                    .border_1()
                    .border_color(palette.outline)
                    // It floats over other programs' windows.
                    .shadow_lg()
                    .overflow_hidden(),
            ),
    }
}

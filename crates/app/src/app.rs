//! The process: starts with or without a window, opens one on demand, frees
//! it on close.

use std::time::Instant;

use gpui_kit::*;

use crate::{
    backend::Backend,
    clipboard,
    kit::Icon,
    quick_access, remote,
    root::RootView,
    shell::{Overrides, Shell},
    system, theme,
};

pub const APP_ID: &str = "org.fastwarden.Fastwarden";

#[derive(Debug, Default)]
pub struct Options {
    /// Start without a window.
    pub background: bool,
    /// Invented data. Nothing real is read or changed.
    pub demo: bool,
    /// What to do once everything runs.
    pub first: Option<fastwarden_platform::single_instance::Command>,
    pub overrides: Overrides,
}

actions!(
    fastwarden,
    [
        /// Closes the window. The process stays while it runs in the background.
        CloseWindow,
        Quit,
        LockVault,
        SyncNow,
        ZoomIn,
        ZoomOut,
        ZoomReset
    ]
);

type Then = Box<dyn FnOnce(&mut Window, &mut App)>;

#[derive(Default)]
struct TheWindow {
    handle: Option<AnyWindowHandle>,
    opening: bool,
    /// For the window that is still opening.
    then: Vec<Then>,
}
impl Global for TheWindow {}

pub fn run(options: Options, role: Option<remote::Role>, open: impl FnOnce() -> Backend + 'static) {
    let started = Instant::now();
    gpui_kit::application()
        .with_assets(crate::kit::icon::Assets)
        // Closing the last window does not end the process. `close_window`
        // decides that from the settings.
        .with_quit_mode(QuitMode::Explicit)
        .run(move |cx| {
            gpui_kit::init(cx);
            load_fonts(cx);
            cx.set_global(TheWindow::default());
            let backend = open();
            theme::init(themes_dir(), theme::SYSTEM, 1., cx);
            Shell::start(backend, options.overrides, cx);
            bind(cx);
            system::start(options.demo, cx);
            if let Some(role) = role {
                remote::listen(role, cx);
            }
            cx.on_app_quit(|cx| {
                clipboard::stop(cx);
                async {}
            })
            .detach();
            if !options.background {
                show_window(None, cx);
            }
            if let Some(command) = options.first {
                remote::obey(command, cx).detach();
            }
            tracing::info!("ready in {:?}", started.elapsed());
        });
}

fn themes_dir() -> std::path::PathBuf {
    fastwarden_core::Engine::default_paths()
        .config
        .join("themes")
}

fn load_fonts(cx: &mut App) {
    macro_rules! fonts {
        ($($name:literal),*) => {
            vec![$(std::borrow::Cow::Borrowed(
                &include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../assets/fonts/", $name, ".ttf"))[..]
            )),*]
        };
    }
    let fonts = fonts!(
        "Inter-Regular",
        "Inter-Medium",
        "Inter-SemiBold",
        "Inter-Bold",
        "JetBrainsMono-Regular",
        "JetBrainsMono-Medium"
    );
    if let Err(error) = cx.text_system().add_fonts(fonts) {
        tracing::error!("fonts: {error}");
    }
}

fn bind(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("ctrl-w", CloseWindow, None),
        KeyBinding::new("ctrl-q", Quit, None),
        KeyBinding::new("ctrl-l", LockVault, None),
        KeyBinding::new("ctrl-r", SyncNow, None),
        KeyBinding::new("ctrl-=", ZoomIn, None),
        KeyBinding::new("ctrl-+", ZoomIn, None),
        KeyBinding::new("ctrl--", ZoomOut, None),
        KeyBinding::new("ctrl-0", ZoomReset, None),
    ]);
    crate::vault::bind(cx);
    crate::page_frame::bind(cx);
    crate::generator::bind(cx);
    crate::share::bind(cx);
    crate::editor::bind(cx);
    crate::settings::bind(cx);
    quick_access::bind(cx);
    system::question::bind(cx);
    cx.on_action(|_: &Quit, cx| {
        if has_window(cx) {
            with_window(cx, |window, cx| {
                crate::editor::leave(window, cx, |_, cx| cx.quit())
            });
        } else {
            cx.quit();
        }
    });
    cx.on_action(|_: &CloseWindow, cx| with_window(cx, close_window));
    cx.on_action(|_: &LockVault, cx| {
        let shell = Shell::global(cx).read(cx);
        let (backend, account) = (
            shell.backend.clone(),
            shell.active().map(|account| account.id),
        );
        if let Some(account) = account {
            with_window(cx, move |window, cx| {
                crate::shell::act(async move { backend.lock(account).await }, None, window, cx);
            });
        }
    });
    cx.on_action(|_: &SyncNow, cx| {
        with_window(cx, |window, cx| {
            let shell = Shell::global(cx);
            if shell.read(cx).is_unlocked() {
                shell.update(cx, |shell, cx| shell.sync(window, cx));
            }
        });
    });
    let zoom = |change: fn(f32) -> f32, cx: &mut App| {
        Shell::global(cx).read(cx).update_settings(|settings| {
            settings.zoom = (change(settings.zoom) * 10.).round().clamp(7., 20.) / 10.;
        });
    };
    cx.on_action(move |_: &ZoomIn, cx| zoom(|zoom| zoom + 0.1, cx));
    cx.on_action(move |_: &ZoomOut, cx| zoom(|zoom| zoom - 0.1, cx));
    cx.on_action(move |_: &ZoomReset, cx| zoom(|_| 1., cx));
}

/// Runs `then` with the window, if there is one, after the current update.
pub fn with_window(cx: &mut App, then: impl FnOnce(&mut Window, &mut App) + 'static) {
    cx.defer(move |cx| {
        let the = cx.default_global::<TheWindow>();
        if let Some(window) = the.handle {
            let _ = window.update(cx, |_, window, cx| then(window, cx));
        } else if the.opening {
            the.then.push(Box::new(then));
        }
    });
}

pub fn has_window(cx: &App) -> bool {
    cx.try_global::<TheWindow>()
        .is_some_and(|window| window.handle.is_some() || window.opening)
}

/// Brings a window to the front. `token` comes from the program the user just
/// used; without one the compositor may only mark the window as urgent.
fn raise(window: &Window, token: Option<String>) {
    let raised = token.and_then(|token| activate_with(window, token).ok());
    if raised.is_none() {
        window.activate_window();
    }
}

#[allow(unsafe_code)]
fn activate_with(window: &Window, token: String) -> anyhow::Result<()> {
    use raw_window_handle::{HasDisplayHandle, HasWindowHandle, RawDisplayHandle, RawWindowHandle};
    let display = HasDisplayHandle::display_handle(window)?;
    let surface = HasWindowHandle::window_handle(window)?;
    let (RawDisplayHandle::Wayland(display), RawWindowHandle::Wayland(surface)) =
        (display.as_raw(), surface.as_raw())
    else {
        anyhow::bail!("not a Wayland window");
    };
    // SAFETY: both pointers are of the open `window`, which this borrows until the
    // call returns.
    unsafe { fastwarden_platform::activation::activate(display.display, surface.surface, token)? };
    Ok(())
}

/// Opens the window, or brings the open one to the front.
pub fn show_window(token: Option<String>, cx: &mut App) {
    if let Some(window) = cx.global::<TheWindow>().handle
        && window
            .update(cx, |_, window, _| raise(window, token.clone()))
            .is_ok()
    {
        return;
    }
    if std::mem::replace(&mut cx.global_mut::<TheWindow>().opening, true) {
        return;
    }
    let started = Instant::now();
    let options = WindowOptions {
        app_id: Some(APP_ID.into()),
        titlebar: Some(TitlebarOptions {
            title: Some(crate::tr!("app-name")),
            ..Default::default()
        }),
        window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
            None,
            size(px(1240.), px(800.)),
            cx,
        ))),
        window_min_size: Some(size(px(360.), px(420.))),
        ..Default::default()
    };
    let opening = gpui_kit::open_window(options, cx, |window, cx| {
        window.on_window_should_close(cx, |window, cx| {
            close_window(window, cx);
            false
        });
        cx.new(|cx| RootView::new(window, cx))
    });
    cx.spawn(async move |cx| match opening.await {
        Ok((window, _)) => {
            tracing::info!("window in {:?}", started.elapsed());
            cx.update(|cx| {
                let the = cx.global_mut::<TheWindow>();
                the.handle = Some(window);
                the.opening = false;
                let then = std::mem::take(&mut the.then);
                let _ = window.update(cx, |_, window, cx| {
                    if token.is_some() {
                        raise(window, token);
                    }
                    for then in then {
                        then(window, cx);
                    }
                });
            });
        }
        Err(error) => {
            tracing::error!("the window did not open: {error:#}");
            cx.update(|cx| cx.quit());
        }
    })
    .detach();
}

/// Frees the window. Ends the process when it should not run without one, after
/// a question if an item is being edited. In the background the draft stays.
pub fn close_window(window: &mut Window, cx: &mut App) {
    let close = |window: &mut Window, cx: &mut App| {
        window.remove_window();
        cx.set_global(TheWindow::default());
    };
    if Shell::global(cx).read(cx).settings.run_in_background {
        return close(window, cx);
    }
    crate::editor::leave(window, cx, move |window, cx| {
        close(window, cx);
        cx.quit();
    });
}

/// The product mark: a shield that leans forward, see `DESIGN.md`.
pub fn mark(size: f32, cx: &App) -> impl IntoElement {
    let palette = theme::p(cx);
    let u = crate::kit::u;
    div()
        .size(u(size))
        .flex_none()
        .rounded(u(size * 0.24))
        .bg(palette.surface_active)
        .flex()
        .items_center()
        .justify_center()
        .child(Icon::Mark.draw(size * 0.8).text_color(palette.accent))
}

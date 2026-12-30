//! General: how Fastwarden looks, copies, starts and stays.

use std::time::Duration;

use gpui_kit::{component::menu::DropdownMenu as _, prelude::FluentBuilder as _, *};

use super::{
    SettingsPage,
    rows::{Change, Group, Row, note, select_width, text, toggle, with},
};
use crate::{
    i18n::LANGUAGES,
    kit::{
        Icon, TextScale as _, Tone, button,
        button::{Look, painted},
        menu::{Rows as _, choice, sized},
        select::select,
        u,
    },
    shell::Shell,
    system::{
        System,
        startup::{self, By},
    },
    theme::{self, Palette, p},
    tr,
};

const ZOOMS: [f32; 9] = [0.8, 0.9, 1., 1.1, 1.2, 1.3, 1.5, 1.8, 2.];
const CLEAR_AFTER: [Option<u64>; 7] = [
    Some(10),
    Some(20),
    Some(30),
    Some(60),
    Some(120),
    Some(300),
    None,
];

pub fn groups(page: &SettingsPage, width: f32, cx: &Context<SettingsPage>) -> Vec<Group> {
    vec![
        appearance(page, width, cx),
        copying(page, width, cx),
        running(page, cx),
    ]
}

/// A theme as a small picture of the app in its colors.
fn swatch(
    at: usize,
    name: &str,
    palette: Palette,
    second: Option<Palette>,
    on: bool,
    fixed: bool,
    cx: &App,
) -> impl IntoElement {
    let ours = p(cx);
    let half = |palette: Palette| {
        let line =
            |width: f32, color: Rgba| div().w(relative(width)).h(u(4.)).rounded(u(2.)).bg(color);
        div()
            .flex_1()
            .h_full()
            .min_w_0()
            .flex()
            .bg(palette.window)
            .child(div().w(relative(0.26)).h_full().bg(palette.panel))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .p(u(7.))
                    .flex()
                    .flex_col()
                    .gap(u(5.))
                    .child(line(0.8, palette.text))
                    .child(line(0.55, palette.secondary))
                    .child(
                        div()
                            .mt(u(3.))
                            .w(u(22.))
                            .h(u(9.))
                            .rounded(u(3.))
                            .bg(palette.accent),
                    ),
            )
    };
    let chosen = name.to_owned();
    let label: SharedString = if name == theme::SYSTEM {
        tr!("theme-system")
    } else {
        name.to_owned().into()
    };
    painted(
        ("theme", at),
        Look {
            back: transparent_black(),
            front: ours.text,
            hover: ours.surface_hover,
            hover_front: ours.text,
        },
        cx,
    )
    .role(Role::RadioButton)
    .toggled(on)
    .accessibility_label(label.clone())
    .w(u(118.))
    .h_auto()
    .p(u(5.))
    .when(!fixed, |button| {
        button.on_click(move |_, _, cx| {
            Shell::global(cx)
                .read(cx)
                .update_settings(|settings| settings.theme = chosen.clone());
        })
    })
    .child(
        div()
            .w_full()
            .flex()
            .flex_col()
            .gap(u(5.))
            .child(
                div()
                    .h(u(58.))
                    .w_full()
                    .flex()
                    .rounded(u(8.))
                    .overflow_hidden()
                    .border_2()
                    .border_color(if on { ours.text } else { ours.outline })
                    .child(half(palette))
                    .children(second.map(half)),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(u(4.))
                    .text_size(u(12.5))
                    .line_height(u(18.))
                    .when(on, |line| {
                        line.font_weight(FontWeight::SEMIBOLD)
                            .child(Icon::Check.draw(13.))
                    })
                    .child(div().one_line().child(label)),
            ),
    )
}

fn appearance(page: &SettingsPage, width: f32, cx: &Context<SettingsPage>) -> Group {
    let settings = &page.shell.read(cx).settings;
    let fixed = page.read_only.is_some();
    let themes = theme::all(cx);
    let known = themes
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case(&settings.theme));
    let mut swatches = vec![
        swatch(
            0,
            theme::SYSTEM,
            theme::named("Catppuccin Mocha"),
            Some(theme::named("Catppuccin Latte")),
            !known,
            fixed,
            cx,
        )
        .into_any_element(),
    ];
    swatches.extend(themes.iter().enumerate().map(|(at, (name, palette))| {
        let on = name.eq_ignore_ascii_case(&settings.theme);
        swatch(at + 1, name, *palette, None, on, fixed, cx).into_any_element()
    }));
    let names: Vec<_> = themes.iter().map(|(name, _)| name.as_str()).collect();
    let theme_row = Row {
        words: format!("{} {}", tr!("theme"), names.join(" ")),
        element: div()
            .px(u(9.))
            .py(u(10.))
            .child(div().body().px(u(5.)).pb(u(6.)).child(tr!("theme")))
            .child(
                div()
                    .id("themes")
                    .role(Role::RadioGroup)
                    .aria_label(tr!("theme"))
                    .flex()
                    .flex_wrap()
                    .gap(u(2.))
                    .children(swatches),
            )
            .into_any_element(),
    };

    let language = settings.language.clone();
    let shown = language
        .as_deref()
        .and_then(|code| LANGUAGES.iter().find(|(known, ..)| *known == code))
        .map_or_else(|| tr!("language-system"), |(_, name, _)| (*name).into());
    let language_select = select("language", tr!("language"), None, shown, cx)
        .w(select_width(width))
        .disabled_when(fixed)
        .dropdown_menu_with_anchor(Anchor::TopRight, move |menu, _, _| {
            let set = |code: Option<&'static str>| {
                move |_: &mut Window, cx: &mut App| {
                    Shell::global(cx).read(cx).update_settings(|settings| {
                        settings.language = code.map(Into::into);
                    });
                }
            };
            LANGUAGES.iter().fold(
                sized(menu).entry(
                    choice(tr!("language-system"), language.is_none()),
                    set(None),
                ),
                |menu, (code, name, _)| {
                    menu.entry(
                        choice(*name, language.as_deref() == Some(code)),
                        set(Some(code)),
                    )
                },
            )
        });

    let zoom = settings.zoom;
    let percent = |zoom: f32| -> SharedString { format!("{:.0} %", zoom * 100.).into() };
    let zoom_select = select("zoom", tr!("zoom"), None, percent(zoom), cx)
        .w(select_width(width))
        .disabled_when(fixed)
        .dropdown_menu_with_anchor(Anchor::TopRight, move |menu, _, _| {
            ZOOMS.into_iter().fold(sized(menu), |menu, this| {
                menu.entry(
                    choice(percent(this), (this - zoom).abs() < 0.01),
                    move |_, cx| {
                        Shell::global(cx)
                            .read(cx)
                            .update_settings(|settings| settings.zoom = this);
                    },
                )
            })
        });

    let folder =
        button("themes-folder", tr!("themes-folder-open"), Tone::Plain, cx).on_click(|_, _, cx| {
            let dir = theme::dir(cx);
            if let Err(error) = std::fs::create_dir_all(&dir) {
                tracing::warn!("{}: {error}", dir.display());
            }
            cx.open_with_system(&dir);
        });
    Group::new(
        tr!("group-appearance"),
        [
            theme_row,
            with(
                text(tr!("themes-folder")).help(tr!("themes-folder-help")),
                width,
                folder,
                cx,
            ),
            with(text(tr!("language")), width, language_select, cx),
            with(
                text(tr!("zoom")).help(tr!("zoom-help")),
                width,
                zoom_select,
                cx,
            ),
            toggle(
                "icons",
                text(tr!("website-icons")).help(tr!("website-icons-help")),
                settings.show_website_icons,
                page.setting(|settings, on| settings.show_website_icons = on),
                cx,
            ),
            toggle(
                "motion",
                text(tr!("reduce-motion")).help(tr!("reduce-motion-help")),
                settings.reduce_motion,
                page.setting(|settings, on| settings.reduce_motion = on),
                cx,
            ),
        ],
    )
}

fn copying(page: &SettingsPage, width: f32, cx: &Context<SettingsPage>) -> Group {
    let settings = &page.shell.read(cx).settings;
    let now = settings.clear_clipboard_after;
    let label = |after: Option<u64>| match after {
        None => tr!("clear-never"),
        Some(seconds) if seconds >= 60 => tr!("minutes", count = (seconds / 60) as i64),
        Some(seconds) => tr!("seconds", count = seconds as i64),
    };
    let clear = select(
        "clear",
        tr!("clear-clipboard"),
        None,
        label(now.map(|after| after.as_secs())),
        cx,
    )
    .w(select_width(width))
    .disabled_when(page.read_only.is_some())
    .dropdown_menu_with_anchor(Anchor::TopRight, move |menu, _, _| {
        CLEAR_AFTER.into_iter().fold(sized(menu), |menu, after| {
            let after_time = after.map(Duration::from_secs);
            menu.entry(choice(label(after), after_time == now), move |_, cx| {
                Shell::global(cx)
                    .read(cx)
                    .update_settings(|settings| settings.clear_clipboard_after = after_time);
            })
        })
    });
    Group::new(
        tr!("group-copying"),
        [
            with(
                text(tr!("clear-clipboard")).help(tr!("clear-clipboard-help")),
                width,
                clear,
                cx,
            ),
            toggle(
                "quick-copy",
                text(tr!("quick-copy")).help(tr!("quick-copy-help")),
                settings.show_quick_copy,
                page.setting(|settings, on| settings.show_quick_copy = on),
                cx,
            ),
            toggle(
                "minimize",
                text(tr!("minimize-on-copy")),
                settings.minimize_on_copy,
                page.setting(|settings, on| settings.minimize_on_copy = on),
                cx,
            ),
        ],
    )
}

fn running(page: &SettingsPage, cx: &Context<SettingsPage>) -> Group {
    let settings = &page.shell.read(cx).settings;
    let mut rows = vec![
        toggle(
            "background",
            text(tr!("run-in-background")).help(tr!("run-in-background-help")),
            settings.run_in_background,
            page.setting(|settings, on| settings.run_in_background = on),
            cx,
        ),
        toggle(
            "tray",
            text(tr!("tray-icon")).help(tr!("tray-icon-help")),
            settings.tray_icon,
            page.setting(|settings, on| settings.tray_icon = on),
            cx,
        ),
    ];
    let this = cx.entity();
    let help = match page.startup.map(|startup| startup.by) {
        None => tr!("login-looking"),
        Some(By::Managed) => tr!("login-managed"),
        Some(By::Unit) => tr!("login-unit"),
        Some(By::Entry) => tr!("login-entry"),
    };
    let may_change = page
        .startup
        .is_some_and(|startup| startup.by != By::Managed);
    rows.push(toggle(
        "login",
        text(tr!("open-at-login"))
            .help(help)
            .error(page.startup_error.clone()),
        page.startup.is_some_and(|startup| startup.on),
        may_change.then(|| {
            Box::new(move |on: bool, _: &mut Window, cx: &mut App| {
                this.update(cx, |page, cx| page.set_startup(on, cx));
            }) as Change
        }),
        cx,
    ));
    if !settings.run_in_background && (settings.ssh_agent || settings.browser_integration) {
        rows.push(note(Icon::Warning, tr!("background-needed"), true, cx));
    }
    Group::new(tr!("group-running"), rows)
}

impl SettingsPage {
    fn set_startup(&mut self, on: bool, cx: &mut Context<Self>) {
        let demo = System::get(cx).demo;
        // The setting follows what the desktop does, for the engine's file.
        if self.read_only.is_none() {
            self.shell
                .read(cx)
                .update_settings(|settings| settings.open_at_login = on);
        }
        cx.spawn(async move |this, cx| {
            let result = crate::system::on_runtime(startup::set(demo, on)).await;
            let _ = this.update(cx, |this, cx| {
                this.startup_error = result
                    .err()
                    .map(|reason| tr!("login-failed", reason = reason));
                this.look_at_startup(cx);
            });
        })
        .detach();
    }
}

/// `Button::disabled` by its other name: the trait also has it for menus.
trait DisabledWhen: Sized {
    fn disabled_when(self, disabled: bool) -> Self;
}

impl DisabledWhen for component::button::Button {
    fn disabled_when(self, disabled: bool) -> Self {
        component::Disableable::disabled(self, disabled)
    }
}

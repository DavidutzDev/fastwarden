//! Color roles, the theme in use, and how it reaches the component library.
//!
//! Views read [`p`]. A theme is chosen by name in the settings: `System`, a
//! built-in one, or a file in the themes directory.

mod builtin;
mod file;
mod library;

use std::path::PathBuf;

use gpui_kit::*;

pub use builtin::BUILT_IN;
pub use file::UserTheme;
pub use library::start;

pub const SYSTEM: &str = "System";
pub const SANS: &str = "Inter";
pub const MONO: &str = "JetBrains Mono";

/// The roles of `DESIGN.md`. The second group is computed from the first, so
/// theme files stay small and old ones keep working.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Palette {
    pub dark: bool,
    pub window: Rgba,
    pub panel: Rgba,
    pub surface: Rgba,
    pub surface_hover: Rgba,
    pub surface_active: Rgba,
    pub outline: Rgba,
    pub text: Rgba,
    pub secondary: Rgba,
    pub dim: Rgba,
    pub accent: Rgba,
    pub accent_hover: Rgba,
    pub on_accent: Rgba,
    pub danger: Rgba,
    pub warning: Rgba,
    pub success: Rgba,

    /// The edge of an input or an outlined button: 3:1 on every background.
    pub control: Rgba,
    /// The focus ring: the accent, or the text color where the accent is too
    /// close to a background.
    pub focus: Rgba,
    /// `danger`, `warning`, `success` and `accent` moved towards the text
    /// color until they read as text, 4.5:1.
    pub danger_text: Rgba,
    /// The same on a button, whose ground is `surface_hover`.
    pub danger_on_hover: Rgba,
    pub warning_text: Rgba,
    pub success_text: Rgba,
    pub accent_text: Rgba,
}

impl Palette {
    /// The backgrounds text sits on.
    pub fn grounds(&self) -> [Rgba; 5] {
        [
            self.window,
            self.panel,
            self.surface,
            self.surface_hover,
            self.surface_active,
        ]
    }

    fn derive(mut self) -> Self {
        let resting = [self.window, self.panel, self.surface];
        let reach = |from: Rgba, ratio: f32| {
            (0..=20)
                .map(|step| mix(from, self.text, step as f32 / 20.))
                .find(|color| {
                    resting
                        .iter()
                        .all(|ground| contrast(*color, *ground) >= ratio)
                })
                .unwrap_or(self.text)
        };
        self.control = reach(self.outline, 3.);
        self.focus = if self
            .grounds()
            .iter()
            .all(|ground| contrast(self.accent, *ground) >= 3.)
        {
            self.accent
        } else {
            self.text
        };
        self.danger_text = reach(self.danger, 4.5);
        self.danger_on_hover = (0..=20)
            .map(|step| mix(self.danger, self.text, step as f32 / 20.))
            .find(|color| {
                [self.surface_hover, self.surface_active]
                    .iter()
                    .all(|ground| contrast(*color, *ground) >= 4.5)
            })
            .unwrap_or(self.text);
        self.warning_text = reach(self.warning, 4.5);
        self.success_text = reach(self.success, 4.5);
        self.accent_text = reach(self.accent, 4.5);
        self
    }
}

pub fn mix(a: Rgba, b: Rgba, amount: f32) -> Rgba {
    let channel = |a: f32, b: f32| a + (b - a) * amount;
    Rgba {
        r: channel(a.r, b.r),
        g: channel(a.g, b.g),
        b: channel(a.b, b.b),
        a: channel(a.a, b.a),
    }
}

pub fn luminance(color: Rgba) -> f32 {
    let linear = |c: f32| {
        if c <= 0.03928 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * linear(color.r) + 0.7152 * linear(color.g) + 0.0722 * linear(color.b)
}

/// The WCAG contrast ratio, 1 to 21.
pub fn contrast(a: Rgba, b: Rgba) -> f32 {
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

/// The palette in use.
pub fn p(cx: &App) -> Palette {
    cx.global::<Themes>().palette
}

pub struct Themes {
    palette: Palette,
    /// The setting, `System` included.
    choice: String,
    zoom: f32,
    dir: PathBuf,
    user: Vec<UserTheme>,
    _watcher: Option<notify::RecommendedWatcher>,
}

impl Global for Themes {}

/// Reads the theme files in `dir` and follows changes to them and to the
/// desktop's light or dark preference.
pub fn init(dir: PathBuf, choice: &str, zoom: f32, cx: &mut App) {
    let (watcher, mut changes) = file::watch(&dir);
    cx.set_global(Themes {
        palette: builtin::dark(),
        choice: choice.to_owned(),
        zoom,
        user: file::load(&dir),
        dir,
        _watcher: watcher,
    });
    apply(cx);
    cx.spawn(async move |cx| {
        while changes.recv().await.is_some() {
            // Editors write a file in several steps.
            cx.background_executor()
                .timer(std::time::Duration::from_millis(80))
                .await;
            while changes.try_recv().is_ok() {}
            cx.update(|cx| {
                let user = file::load(&cx.global::<Themes>().dir);
                cx.global_mut::<Themes>().user = user;
                apply(cx);
            });
        }
    })
    .detach();
}

/// Every theme but `System`, the user's after the built-in ones.
pub fn all(cx: &App) -> Vec<(String, Palette)> {
    let user = &cx.global::<Themes>().user;
    let replaced = |name: &str| {
        user.iter()
            .any(|theme| theme.name.eq_ignore_ascii_case(name))
    };
    BUILT_IN
        .iter()
        .filter(|(name, _)| !replaced(name))
        .map(|(name, build)| ((*name).to_owned(), build()))
        .chain(user.iter().map(|theme| (theme.name.clone(), theme.palette)))
        .collect()
}

/// A built-in theme.
pub fn named(name: &str) -> Palette {
    find(name, &[], true)
}

/// Where the user's theme files are.
pub fn dir(cx: &App) -> PathBuf {
    cx.global::<Themes>().dir.clone()
}

/// Called when the settings change.
pub fn choose(choice: &str, zoom: f32, cx: &mut App) {
    let themes = cx.global_mut::<Themes>();
    if themes.choice != choice || themes.zoom != zoom {
        themes.choice = choice.to_owned();
        themes.zoom = zoom;
        apply(cx);
    }
}

/// Picks the palette again and hands it to every view and to the library.
pub fn apply(cx: &mut App) {
    let dark = matches!(
        cx.window_appearance(),
        WindowAppearance::Dark | WindowAppearance::VibrantDark
    );
    let themes = cx.global_mut::<Themes>();
    themes.palette = find(&themes.choice, &themes.user, dark);
    let (palette, zoom) = (themes.palette, themes.zoom);
    library::apply(&palette, zoom, cx);
    cx.refresh_windows();
}

/// A user's file wins over a built-in theme of the same name. An unknown name
/// falls back to the system's preference instead of failing.
fn find(choice: &str, user: &[UserTheme], dark: bool) -> Palette {
    user.iter()
        .find(|theme| theme.name.eq_ignore_ascii_case(choice))
        .map(|theme| theme.palette)
        .or_else(|| {
            BUILT_IN
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(choice))
                .map(|(_, build)| build())
        })
        .unwrap_or_else(|| {
            if dark {
                builtin::dark()
            } else {
                builtin::light()
            }
        })
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use super::*;

    #[test]
    fn built_in_themes_are_readable() {
        let mut failures = Vec::new();
        for (name, build) in BUILT_IN {
            let palette = build();
            let mut check = |what: &str, color: Rgba, grounds: &[Rgba], minimum: f32| {
                for (at, ground) in grounds.iter().enumerate() {
                    let ratio = contrast(color, *ground);
                    if ratio < minimum {
                        failures.push(format!("{name}: {what} on ground {at} is {ratio:.2}"));
                    }
                }
            };
            let all = palette.grounds();
            let resting = &all[..3];
            check("text", palette.text, &all, 4.5);
            check("secondary", palette.secondary, &all, 4.5);
            check(
                "on_accent",
                palette.on_accent,
                &[palette.accent, palette.accent_hover],
                4.5,
            );
            check("control", palette.control, resting, 3.);
            check("focus", palette.focus, &all, 3.);
            check("accent", palette.accent, resting, 3.);
            check("danger button", palette.danger_on_hover, &all[3..], 4.5);
            for (what, color) in [
                ("danger", palette.danger_text),
                ("warning", palette.warning_text),
                ("success", palette.success_text),
                ("accent text", palette.accent_text),
            ] {
                check(what, color, resting, 4.5);
            }
        }
        assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    }

    #[test]
    fn contrast_matches_published_pairs() {
        let gray = |hex| rgb(hex);
        assert!((contrast(gray(0xffffff), gray(0x000000)) - 21.).abs() < 0.01);
        assert!((contrast(gray(0xffffff), gray(0x777777)) - 4.48).abs() < 0.01);
        assert!((contrast(gray(0x555555), gray(0x000000)) - 2.82).abs() < 0.01);
    }

    #[test]
    fn a_missing_theme_follows_the_system() {
        assert_eq!(find("gone", &[], true), builtin::dark());
        assert_eq!(find(SYSTEM, &[], false), builtin::light());
        assert_eq!(find("nord", &[], false), find("Nord", &[], true));
    }
}

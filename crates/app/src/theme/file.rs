//! Theme files, in Spotifast's format: `base` is `dark` or `light`, `colors`
//! overrides any role, and the file's name is the theme's name.

use std::{collections::BTreeMap, path::Path};

use gpui_kit::Rgba;
use notify::Watcher as _;
use serde::Deserialize;
use tokio::sync::mpsc;

use super::{Palette, builtin};

#[derive(Clone, Debug, PartialEq)]
pub struct UserTheme {
    pub name: String,
    pub palette: Palette,
}

#[derive(Deserialize)]
struct File {
    #[serde(default)]
    base: Base,
    #[serde(default)]
    colors: BTreeMap<String, String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Base {
    #[default]
    Dark,
    Light,
}

/// Roles this version does not know are skipped, so a theme made for a newer
/// one still loads. A known role with a broken color is an error.
pub fn parse(text: &str) -> Result<Palette, String> {
    let file: File = serde_json::from_str(text).map_err(|error| error.to_string())?;
    let mut palette = match file.base {
        Base::Dark => builtin::dark(),
        Base::Light => builtin::light(),
    };
    for (role, value) in &file.colors {
        let slot = match role.as_str() {
            "window" => &mut palette.window,
            "panel" => &mut palette.panel,
            "surface" => &mut palette.surface,
            "surface_hover" => &mut palette.surface_hover,
            "surface_active" => &mut palette.surface_active,
            "outline" => &mut palette.outline,
            "text" => &mut palette.text,
            "secondary" => &mut palette.secondary,
            "dim" => &mut palette.dim,
            "accent" => &mut palette.accent,
            "accent_hover" => &mut palette.accent_hover,
            "on_accent" => &mut palette.on_accent,
            "danger" => &mut palette.danger,
            "warning" => &mut palette.warning,
            "success" => &mut palette.success,
            _ => continue,
        };
        let color = Rgba::try_from(value.as_str())
            .map_err(|_| format!("{role}: {value} is not a color"))?;
        // A see-through panel would show the desktop behind the vault.
        *slot = Rgba { a: 1., ..color };
    }
    Ok(palette.derive())
}

/// Every readable theme in `dir`, by name. A broken file is logged and
/// skipped.
pub fn load(dir: &Path) -> Vec<UserTheme> {
    let mut themes: Vec<UserTheme> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .filter_map(|path| {
            let name = path.file_stem()?.to_str()?.to_owned();
            let parsed = std::fs::read_to_string(&path).map_err(|error| error.to_string());
            match parsed.and_then(|text| parse(&text)) {
                Ok(palette) => Some(UserTheme { name, palette }),
                Err(error) => {
                    tracing::warn!("theme {}: {error}", path.display());
                    None
                }
            }
        })
        .collect();
    themes.sort_by_key(|theme| theme.name.to_lowercase());
    themes
}

/// Sends on every change in `dir`. A directory that does not exist is not
/// created just to watch it: its themes appear at the next start.
pub fn watch(
    dir: &Path,
) -> (
    Option<notify::RecommendedWatcher>,
    mpsc::UnboundedReceiver<()>,
) {
    let (sender, receiver) = mpsc::unbounded_channel();
    let watcher = notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
        if event.is_ok_and(|event| !event.kind.is_access()) {
            let _ = sender.send(());
        }
    })
    .and_then(|mut watcher| {
        watcher.watch(dir, notify::RecursiveMode::NonRecursive)?;
        Ok(watcher)
    });
    (watcher.ok(), receiver)
}

#[cfg(test)]
mod tests {
    use gpui_kit::rgb;

    use super::*;

    /// A Spotifast theme from a real setup, unchanged.
    const SPOTIFAST: &str = include_str!("../../tests/spotifast.json");

    #[test]
    fn reads_a_spotifast_theme() {
        let palette = parse(SPOTIFAST).unwrap();
        assert!(palette.dark);
        assert_eq!(palette.accent, rgb(0xcba6f7));
        assert_eq!(palette.window, rgb(0x11111b));
        // Not in the file: comes from the base.
        assert_eq!(palette.success, builtin::dark().success);
        // Computed for this theme, not left over from the base.
        let palette = parse(r##"{"base": "dark", "colors": {"outline": "#a03030"}}"##).unwrap();
        assert_ne!(palette.control, builtin::dark().control);
    }

    #[test]
    fn names_the_broken_role() {
        let error = parse(r##"{"colors": {"accent": "brass"}}"##).unwrap_err();
        assert!(error.contains("accent"), "{error}");
        assert!(parse("{").is_err());
        assert!(parse(r##"{"base": "light", "colors": {"from_the_future": "x"}}"##).is_ok());
    }

    #[test]
    fn broken_files_do_not_hide_good_ones() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("spotifast.json"), SPOTIFAST).unwrap();
        std::fs::write(dir.path().join("broken.json"), "{").unwrap();
        std::fs::write(dir.path().join("notes.txt"), "").unwrap();
        let names: Vec<String> = load(dir.path())
            .into_iter()
            .map(|theme| theme.name)
            .collect();
        assert_eq!(names, ["spotifast"]);
    }
}

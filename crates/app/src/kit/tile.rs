//! The tile: the motif of the interface. A website's icon on a surface, or an
//! initial or glyph on a color derived from the name.

use std::{path::PathBuf, sync::Arc};

use gpui_kit::*;

use super::{Icon, u};
use crate::theme::p;

/// White text reads on each of them at 4.5:1 or more. Muted, like printed
/// covers, so a long list stays quiet.
const COLORS: [u32; 10] = [
    0x9a4a3c, 0x87591d, 0x5d6826, 0x2b6e4c, 0x216d6c, 0x2a628b, 0x4a57a2, 0x764795, 0x923d6b,
    0x59626f,
];

/// The same name always gets the same color, on every device.
pub fn color_of(name: &str) -> Rgba {
    // FNV-1a. The standard hasher may change between Rust versions.
    let hash = name.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
    });
    rgb(COLORS[((hash >> 32) % COLORS.len() as u64) as usize])
}

pub fn initial_of(name: &str) -> SharedString {
    name.chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().collect::<String>())
        .unwrap_or_else(|| "?".into())
        .into()
}

/// Two letters, for a person or an organization.
pub fn initials_of(name: &str) -> SharedString {
    let mut words = name
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty());
    let first = words.next().and_then(|word| word.chars().next());
    let second = words.next().and_then(|word| word.chars().next());
    first
        .into_iter()
        .chain(second)
        .flat_map(char::to_uppercase)
        .collect::<String>()
        .into()
}

#[derive(Clone, Debug, PartialEq)]
pub enum TileKind {
    /// One or two letters.
    Letters(SharedString),
    Glyph(Icon),
    Image {
        path: Arc<PathBuf>,
        /// A dark icon needs a light tile and the other way round.
        ground: Ground,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Ground {
    #[default]
    Surface,
    Light,
    Dark,
}

#[derive(Clone, Debug, IntoElement)]
pub struct Tile {
    pub kind: TileKind,
    /// The color behind letters and glyphs, and of the detail header.
    pub color: Rgba,
    pub size: f32,
}

impl Tile {
    pub fn size(mut self, size: f32) -> Self {
        self.size = size;
        self
    }

    pub fn letters(name: &str) -> Self {
        Self {
            kind: TileKind::Letters(initial_of(name)),
            color: color_of(name),
            size: 40.,
        }
    }

    pub fn person(name: &str) -> Self {
        Self {
            kind: TileKind::Letters(initials_of(name)),
            color: color_of(name),
            size: 32.,
        }
    }

    pub fn glyph(icon: Icon, name: &str) -> Self {
        Self {
            kind: TileKind::Glyph(icon),
            color: color_of(name),
            size: 40.,
        }
    }
}

impl RenderOnce for Tile {
    fn render(self, _: &mut Window, cx: &mut App) -> impl IntoElement {
        let palette = p(cx);
        // Small tiles get a smaller corner, or they turn into circles.
        let radius = if self.size < 28. { 5. } else { 8. };
        let base = div()
            .size(u(self.size))
            .flex_none()
            .rounded(u(radius))
            .overflow_hidden()
            .flex()
            .items_center()
            .justify_center()
            .text_color(white());
        match self.kind {
            TileKind::Letters(letters) => base
                .bg(self.color)
                .text_size(u(self.size
                    * if letters.chars().count() > 1 {
                        0.38
                    } else {
                        0.46
                    }))
                .line_height(u(self.size))
                .font_weight(FontWeight::SEMIBOLD)
                .child(letters),
            TileKind::Glyph(icon) => base
                .bg(self.color)
                .child(icon.draw_filled(self.size * 0.55)),
            TileKind::Image { path, ground } => {
                let back = match (ground, palette.dark) {
                    (Ground::Light, true) => rgb(0xe9eaee),
                    (Ground::Dark, false) => rgb(0x24272e),
                    _ => palette.surface_hover,
                };
                base.bg(back).child(
                    img(path.as_path().to_owned())
                        .size(u(self.size * 0.62))
                        .rounded(u(3.)),
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use super::*;
    use crate::theme::contrast;

    #[test]
    fn white_reads_on_every_color() {
        for color in COLORS {
            let ratio = contrast(rgb(0xffffff), rgb(color));
            assert!(ratio >= 4.5, "{color:06x} is {ratio:.2}");
        }
    }

    #[test]
    fn letters() {
        assert_eq!(initial_of("  éclair"), "É");
        assert_eq!(initial_of("@!"), "?");
        assert_eq!(initial_of("4 seasons"), "4");
        assert_eq!(initials_of("Alice Martin"), "AM");
        assert_eq!(initials_of("alice@example.org"), "AE");
        assert_eq!(initials_of("bob"), "B");
        assert_eq!(color_of("GitHub"), color_of("GitHub"));
    }
}

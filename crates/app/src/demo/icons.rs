//! Invented website icons: plain shapes in PNG files, so the demo goes through
//! the same path as real icons without showing anybody's logo.

use std::path::{Path, PathBuf};

use image::{Rgba, RgbaImage};

type Shape = fn(f32, f32) -> bool;

/// Hosts that have an icon, its colors, and the shape on it.
const ICONS: [(&str, [u32; 2], Shape); 14] = [
    ("github", [0x00000000, 0x1b1f24ff], |x, y| {
        x.hypot(y) < 0.95 && !(x.abs() < 0.3 && y > 0.1)
    }),
    ("gitlab", [0xf2683cff, 0xffffffff], |x, y| {
        y > x.abs() - 0.5 && y < 0.5 - x.abs() * 0.4
    }),
    ("hetzner", [0xc5123aff, 0xffffffff], |x, y| {
        (x.abs() - 0.4).abs() < 0.16 && y.abs() < 0.6 || y.abs() < 0.14 && x.abs() < 0.5
    }),
    ("credit-cooperatif", [0x1c4e80ff, 0xf5c043ff], |x, y| {
        (x.hypot(y) - 0.5).abs() < 0.16
    }),
    ("wise", [0x9fe870ff, 0x163300ff], |x, y| {
        (y + x * 0.5).abs() < 0.2 && x.abs() < 0.6
    }),
    ("amazon", [0xf7a23bff, 0x232f3eff], |x, y| {
        (x.hypot(y + 0.6) - 0.95).abs() < 0.13 && y > 0.
    }),
    ("etsy", [0xe8632cff, 0xffffffff], |x, y| {
        x.abs() < 0.4 && ((y.abs() - 0.5).abs() < 0.12 || y.abs() < 0.1)
            || (x + 0.3).abs() < 0.12 && y.abs() < 0.6
    }),
    ("mastodon", [0x6157e8ff, 0xffffffff], |x, y| {
        x.abs() < 0.6 && y.abs() < 0.45 && !(x.abs() < 0.12 && y > -0.1)
    }),
    ("reddit", [0xff5a1fff, 0xffffffff], |x, y| {
        x.hypot(y * 1.4) < 0.6 && (x.abs() - 0.25).hypot(y) > 0.12
    }),
    ("steampowered", [0x14314dff, 0xdfe9f2ff], |x, y| {
        (x - 0.2).hypot(y + 0.2) < 0.34 || (x + 0.35).hypot(y - 0.35) < 0.22
    }),
    ("proton", [0x6d4affff, 0xffffffff], |x, y| {
        y.abs() < 0.45 && x.abs() < 0.6 && y > x.abs() * 0.6 - 0.5
    }),
    ("atelier-nord", [0x0f766eff, 0xf0fdfaff], |x, y| {
        y < 0.5 && y > x.abs() * 1.6 - 0.6
    }),
    ("print", [0x334155ff, 0xf8fafcff], |x, y| {
        x.abs() < 0.5 && y.abs() < 0.5 && y.abs() >= 0.12
    }),
    ("railway", [0xb4233cff, 0xffffffff], |x, y| {
        (x.abs() - 0.3).abs() < 0.1 && y.abs() < 0.65
            || x.abs() < 0.5 && (y * 3.).fract().abs() < 0.3 && y.abs() < 0.6
    }),
];

const SIZE: u32 = 96;

/// Draws them all once per process. An icon that cannot be written is missing,
/// which is a case the interface handles.
pub fn write() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fastwarden-demo-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    for (host, [back, front], shape) in ICONS {
        let image = RgbaImage::from_fn(SIZE, SIZE, |x, y| {
            // Four samples per pixel smooth the edges.
            let inside = [(0.25, 0.25), (0.75, 0.25), (0.25, 0.75), (0.75, 0.75)]
                .iter()
                .filter(|(dx, dy)| {
                    let unit = |at: u32, d: f32| (at as f32 + d) / SIZE as f32 * 2. - 1.;
                    shape(unit(x, *dx), unit(y, *dy))
                })
                .count() as u32;
            let (back, front) = (back.to_be_bytes(), front.to_be_bytes());
            Rgba(std::array::from_fn(|channel| {
                // A clear background takes the shape's color, or its edge turns dark.
                let behind = if back[3] == 0 && channel < 3 {
                    front[channel]
                } else {
                    back[channel]
                };
                ((u32::from(front[channel]) * inside + u32::from(behind) * (4 - inside)) / 4) as u8
            }))
        });
        let _ = image.save(dir.join(format!("{host}.png")));
    }
    dir
}

pub fn file(dir: &Path, uri: &str) -> Option<PathBuf> {
    let host = fastwarden_transfer::uri::host(uri)?;
    let (name, ..) = ICONS.iter().find(|(name, ..)| host.contains(name))?;
    Some(dir.join(format!("{name}.png"))).filter(|path| path.exists())
}

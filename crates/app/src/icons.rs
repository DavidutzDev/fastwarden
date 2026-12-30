//! Website icons: which hosts have one, and the color each gives its item.

use std::{collections::HashMap, path::Path, sync::Arc};

use fastwarden_core::WebsiteIcon;
use gpui_kit::*;

use crate::{backend::Backend, kit::tile::Ground};

/// Scrolling fast through a large vault asks for hundreds of icons. The rows
/// on screen were asked for last, so they are served first.
const AT_ONCE: usize = 6;

#[derive(Clone, Debug, PartialEq)]
pub struct SiteIcon {
    pub path: Arc<std::path::PathBuf>,
    pub ground: Ground,
    /// Its main color, for the detail header. `None` for a gray icon.
    pub color: Option<Rgba>,
}

pub struct Icons {
    backend: Backend,
    /// `None` while loading and for hosts without an icon.
    known: HashMap<SharedString, Option<SiteIcon>>,
    waiting: Vec<SharedString>,
    running: usize,
}

impl Icons {
    pub fn new(backend: Backend) -> Self {
        Self {
            backend,
            known: HashMap::new(),
            waiting: Vec::new(),
            running: 0,
        }
    }

    /// The icon of `host` if it is known, and a request for it if not.
    pub fn get(this: &Entity<Self>, host: &SharedString, cx: &mut App) -> Option<SiteIcon> {
        if let Some(known) = this.read(cx).known.get(host) {
            return known.clone();
        }
        this.update(cx, |this, cx| {
            this.known.insert(host.clone(), None);
            this.waiting.push(host.clone());
            this.pump(cx);
        });
        None
    }

    fn pump(&mut self, cx: &mut Context<Self>) {
        while self.running < AT_ONCE {
            let Some(host) = self.waiting.pop() else {
                return;
            };
            self.running += 1;
            let backend = self.backend.clone();
            cx.spawn(async move |this, cx| {
                let icon = match backend.icon(host.to_string()).await {
                    WebsiteIcon::Image(path) => {
                        cx.background_spawn(async move { read(&path) }).await
                    }
                    WebsiteIcon::None => None,
                };
                let _ = this.update(cx, |this, cx| {
                    this.running -= 1;
                    if icon.is_some() {
                        this.known.insert(host, icon);
                        cx.notify();
                    }
                    this.pump(cx);
                });
            })
            .detach();
        }
    }
}

/// Any website chooses its icon, and a small file can unpack to a huge picture.
fn limits() -> image::Limits {
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(2048);
    limits.max_image_height = Some(2048);
    limits.max_alloc = Some(32 * 1024 * 1024);
    limits
}

/// Decodes the image once, to see its colors. A file that is not an image, or an
/// oversized one, counts as no icon and is never drawn.
fn read(path: &Path) -> Option<SiteIcon> {
    let mut reader = image::ImageReader::open(path)
        .ok()?
        .with_guessed_format()
        .ok()?;
    reader.limits(limits());
    let image = reader.decode().ok()?;
    let (ground, color) = look(&image.thumbnail(24, 24).to_rgba8());
    Some(SiteIcon {
        path: Arc::new(path.to_owned()),
        ground,
        color,
    })
}

fn look(image: &image::RgbaImage) -> (Ground, Option<Rgba>) {
    let (mut light, mut seen) = (0., 0.);
    let (mut sum, mut weight) = ([0f32; 3], 0.);
    for pixel in image.pixels() {
        let [r, g, b, a] = pixel.0.map(|channel| f32::from(channel) / 255.);
        if a < 0.5 {
            continue;
        }
        let (high, low) = (r.max(g).max(b), r.min(g).min(b));
        light += 0.2126 * r + 0.7152 * g + 0.0722 * b;
        seen += 1.;
        // Colorful pixels count more, so a white ring does not wash out a logo.
        let colorful = (high - low) * (high - low);
        for (sum, channel) in sum.iter_mut().zip([r, g, b]) {
            *sum += channel * colorful;
        }
        weight += colorful;
    }
    if seen == 0. {
        return (Ground::Surface, None);
    }
    // An icon that fills its square brings its own background.
    let full = seen > 0.95 * (image.width() * image.height()) as f32;
    let ground = match light / seen {
        _ if full => Ground::Surface,
        ..0.28 => Ground::Light,
        0.86.. => Ground::Dark,
        _ => Ground::Surface,
    };
    let color = (weight / seen > 0.01).then(|| Rgba {
        r: sum[0] / weight,
        g: sum[1] / weight,
        b: sum[2] / weight,
        a: 1.,
    });
    (ground, color)
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use image::{Rgba as Pixel, RgbaImage};

    use super::*;

    #[test]
    fn a_dark_glyph_gets_a_light_ground() {
        let mut image = RgbaImage::new(10, 10);
        for at in 0..5 {
            image.put_pixel(at, at, Pixel([10, 10, 10, 255]));
        }
        assert_eq!(look(&image), (Ground::Light, None));
    }

    #[test]
    fn the_color_ignores_white() {
        let mut image = RgbaImage::from_pixel(10, 10, Pixel([255, 255, 255, 255]));
        for at in 0..10 {
            image.put_pixel(at, 3, Pixel([200, 20, 20, 255]));
        }
        let color = look(&image).1.unwrap();
        assert!(color.r > 0.75 && color.g < 0.15, "{color:?}");
    }

    #[test]
    fn an_oversized_picture_is_no_icon() {
        let write = |width, height| {
            let file = tempfile::NamedTempFile::with_suffix(".png").unwrap();
            RgbaImage::new(width, height).save(file.path()).unwrap();
            file
        };
        assert!(read(write(512, 512).path()).is_some());
        assert_eq!(read(write(2049, 1).path()), None);
        assert_eq!(read(write(1, 2049).path()), None);
    }

    #[test]
    fn a_broken_file_is_no_icon() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"\x89PNG broken").unwrap();
        assert_eq!(read(file.path()), None);
    }
}
